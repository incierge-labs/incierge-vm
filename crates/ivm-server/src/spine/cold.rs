// SPDX-License-Identifier: Apache-2.0
//! The cold log: signed, hash-chained transactions in JSON lines.
//!
//! Each line is `{"record": …, "hash": …, "sig": …}`, where `hash` is the SHA-256
//! of the exact text of the record, and `sig` the [seal](ivm_proto::Seal) of that,
//! which are signatures by Ed25519, ML-DSA-65 and the Secure Enclave. A record contains the hash of its predecessor. Segments are numbered files, and
//! the first record of each names the digest of the previous file, so that the
//! chain goes on through all of them.
//!
//! The hash chain shows that nothing was changed, and the signature that it was
//! written by the holder of the keys. Those are in the file `signing.sealed`, which
//! only the Secure Enclave of this computer can open. Verifying takes no secrets, and
//! works on any computer.
//!
//! On another computer, a copy of the log can only go on with new keys. Then the first
//! record of the next segment names the digest of the old public keys. So whoever trusts
//! the new keys knows which ones to verify the older segments with.
//!
//! What neither shows is that the end is missing. For that, compare a
//! [`LedgerHead`] that was noted elsewhere, as the index does.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ivm_attest::{Attestor, BundleError, PublicKeys};
use ivm_proto::{LedgerHead, Seal, Sealer, Sha256Digest};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;

use super::{Result, Rows, Unmeasurable, sync_dir};
use crate::state::since_epoch;

pub const SCHEMA: &str = "incierge-vm.spine.v2";
pub(super) const KEY: &str = "signing.sealed";
const DIR: &str = "cold";
/// Keeps signatures of the log from being valid for anything else.
const SIGNATURE_DOMAIN: &[u8] = b"incierge-vm.spine.record.v2";

/// One row, as written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Put {
    pub stream: String,
    pub key: String,
    /// `null` deletes the row.
    pub body: Value,
    /// Set for copies at the start of a segment: when the row was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carried_from: Option<u64>,
}

/// In the first record of a segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentStart {
    pub schema: String,
    pub segment: u64,
    /// Legacy segments and ordinary rotation belong to the same logical epoch.
    #[serde(default = "first_epoch", skip_serializing_if = "is_first_epoch")]
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_epoch_tail: Option<Sha256Digest>,
    /// The [public keys](PublicKeys) of this segment, in hexadecimal.
    pub verifying_key: String,
    /// Digest of those of the previous segment, if they were others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces_key: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<Seal>,
    /// Digest of the complete file of the previous segment.
    pub previous_sha256: Option<Sha256Digest>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub seq: u64,
    pub prev: Sha256Digest,
    pub at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<SegmentStart>,
    pub puts: Vec<Put>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    record: Box<RawValue>,
    hash: Sha256Digest,
    sig: Seal,
}

/// What an append has added.
pub struct Appended {
    pub seq: u64,
    pub at_unix_ms: u64,
}

/// The log, open for appending.
pub struct Cold {
    dir: PathBuf,
    key: Arc<Attestor>,
    file: File,
    segment: u64,
    epoch: u64,
    head: LedgerHead,
    /// Where each record of this segment ends, starting with `first_seq`.
    first_seq: u64,
    hashes: Vec<Sha256Digest>,
    first_record_len: u64,
    len: u64,
    intact: bool,
    // Detect same-length changes as well as replacement or truncation.
    stamp: (i64, i64, i64, i64),
}

pub struct Opened {
    pub cold: Cold,
    pub rows: Rows,
    /// All records of the segment, to index.
    pub records: Vec<Record>,
}

fn segment_path(dir: &Path, segment: u64) -> PathBuf {
    dir.join(DIR).join(format!("{segment:06}.jsonl"))
}

/// On a verified restore, only the tail is open for append. Old backups
/// can carry the read-only mode of a rotation that followed their capture.
pub(super) fn prepare_restored_segments(dir: &Path) -> Result<()> {
    let last = segments(dir)?;
    for n in 1..=last {
        let path = segment_path(dir, n);
        let mode = if n == last { 0o600 } else { 0o400 };
        let io = |e: io::Error| Unmeasurable::at(&path, e);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(io)?;
        if file.metadata().map_err(io)?.mode() & 0o7777 != mode {
            file.set_permissions(Permissions::from_mode(mode))
                .map_err(io)?;
            file.sync_all().map_err(io)?;
        }
    }
    Ok(())
}

/// Create the key and the first segment in the empty directory `dir`.
pub(super) fn create(dir: &Path) -> Result<()> {
    let io = |e: io::Error| Unmeasurable::at(dir, e);
    let key = create_key(dir)?;
    fs::create_dir(dir.join(DIR)).map_err(io)?;
    let first = Record {
        seq: 0,
        prev: Sha256Digest::ZERO,
        at_unix_ms: now_ms(),
        start: Some(segment_start(key.public_keys(), 1, None)),
        puts: Vec::new(),
    };
    let (line, _) = sign(&key, &first)?;
    write_segment(dir, 1, &line)?;
    sync_dir(dir).map_err(io)
}

fn create_key(dir: &Path) -> Result<Attestor> {
    let path = dir.join(KEY);
    let (key, bundle) = Attestor::create().map_err(|e| Unmeasurable::at(&path, e))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| Unmeasurable::at(&path, e))?;
    file.write_all(&bundle)
        .and_then(|()| file.sync_all())
        .map_err(|e| Unmeasurable::at(&path, e))?;
    Ok(key)
}

fn first_epoch() -> u64 {
    1
}
fn is_first_epoch(epoch: &u64) -> bool {
    *epoch == first_epoch()
}

fn segment_start(key: &PublicKeys, segment: u64, previous: Option<Sha256Digest>) -> SegmentStart {
    SegmentStart {
        schema: SCHEMA.into(),
        epoch: first_epoch(),
        prev_epoch_tail: None,
        segment,
        verifying_key: hex(&key.encode()),
        replaces_key: None,
        authorization: None,
        previous_sha256: previous,
    }
}

fn now_ms() -> u64 {
    since_epoch().as_millis() as u64
}

/// Write a whole segment so that it is there completely or not at all.
/// On error, the boolean says whether the new segment file was already persisted.
fn write_segment_checked(
    dir: &Path,
    segment: u64,
    line: &str,
) -> std::result::Result<(), (Unmeasurable, bool)> {
    let path = segment_path(dir, segment);
    let io = |e: io::Error| Unmeasurable::at(&path, e);
    let folder = dir.join(DIR);
    let mut file = tempfile::NamedTempFile::new_in(&folder).map_err(|e| (io(e), false))?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.as_file().sync_all())
        .map_err(|e| (io(e), false))?;
    file.persist_noclobber(&path)
        .map_err(|e| (io(e.error), false))?;
    sync_dir(&folder).map_err(|e| (io(e), true))
}

fn write_segment(dir: &Path, segment: u64, line: &str) -> Result<()> {
    write_segment_checked(dir, segment, line).map_err(|(e, _)| e)
}

fn read_key(dir: &Path) -> Result<Vec<u8>> {
    let path = dir.join(KEY);
    if dir.join("signing.key").exists() {
        let why = "it has a signing key that is not sealed, of a version before M14";
        return Err(Unmeasurable::at(dir, why));
    }
    let meta = fs::metadata(&path).map_err(|e| Unmeasurable::at(&path, e))?;
    // It is encrypted, but for this computer, not for this user.
    if meta.mode() & 0o077 != 0 {
        return Err(Unmeasurable::at(&path, "others have access to it"));
    }
    fs::read(&path).map_err(|e| Unmeasurable::at(&path, e))
}

fn load_key(dir: &Path) -> Result<Attestor> {
    Attestor::open(&read_key(dir)?).map_err(|e| {
        let e = match e {
            BundleError::Foreign(_) => format!("{e}; restore a backup with new keys"),
            e => e.to_string(),
        };
        Unmeasurable::at(&dir.join(KEY), e)
    })
}

/// The keys to verify the last segment with. This also works on another computer.
pub(super) fn public_keys(dir: &Path) -> Result<PublicKeys> {
    Attestor::public_keys_of(&read_key(dir)?).map_err(|e| Unmeasurable::at(&dir.join(KEY), e))
}

fn sign(key: &Attestor, record: &Record) -> Result<(String, Sha256Digest)> {
    let encode = |e: serde_json::Error| Unmeasurable(format!("cannot encode a record: {e}"));
    let record = serde_json::value::to_raw_value(record).map_err(encode)?;
    let hash = Sha256Digest::of(record.get().as_bytes());
    let line = Line {
        record,
        hash,
        sig: sign_digest(key, SIGNATURE_DOMAIN, &hash)?,
    };
    let mut line = serde_json::to_string(&line).map_err(encode)?;
    line.push('\n');
    Ok((line, hash))
}

pub(super) fn sign_digest(key: &Attestor, domain: &[u8], digest: &Sha256Digest) -> Result<Seal> {
    key.seal(domain, digest)
        .map_err(|e| Unmeasurable(e.to_string()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes().chunks(2);
    let byte = |d| u8::from_str_radix(str::from_utf8(d).ok()?, 16).ok();
    let bytes = digits.map(byte).collect::<Option<Vec<u8>>>()?;
    // There is one way to write something.
    (hex(&bytes) == text).then_some(bytes)
}

/// Verified contents of one segment.
struct Segment {
    records: Vec<Record>,
    hashes: Vec<Sha256Digest>,
    first_record_len: u64,
    len: u64,
}

/// Verify the text of a segment. `prev` is the hash that its first record must
/// continue from, if known.
fn verify(
    path: &Path,
    text: &str,
    segment: u64,
    key: &PublicKeys,
    prev: Option<Sha256Digest>,
) -> Result<Segment> {
    let mut records: Vec<Record> = Vec::new();
    let mut hashes: Vec<Sha256Digest> = Vec::new();
    let mut first_record_len = 0;
    let mut len = 0;
    if !text.ends_with('\n') {
        return Err(Unmeasurable::at(path, "torn record, log preserved"));
    }
    for text in text.split_inclusive('\n') {
        let bad = |why: &str| {
            let n = records.len() + 1;
            Err(Unmeasurable::at(path, format!("line {n}: {why}")))
        };
        let Ok(line) = serde_json::from_str::<Line>(text) else {
            return bad("malformed");
        };
        if line.hash != Sha256Digest::of(line.record.get().as_bytes()) {
            return bad("the hash does not match");
        }
        if let Err(e) = key.verify(SIGNATURE_DOMAIN, &line.hash, &line.sig.0) {
            return bad(&e.to_string());
        }
        // Only one way to write it, so nothing can hide between the fields.
        if serde_json::to_string(&line).ok().as_deref() != text.strip_suffix('\n') {
            return bad("malformed");
        }
        let Ok(record) = serde_json::from_str::<Record>(line.record.get()) else {
            return bad("malformed record");
        };
        let linked = match (records.last(), hashes.last()) {
            (Some(last), Some(&hash)) => {
                Some(record.seq) == last.seq.checked_add(1)
                    && record.prev == hash
                    && record.start.is_none()
                    && record.puts.iter().all(|p| p.carried_from.is_none())
            }
            _ => {
                let start = segment_start_of(&record, segment, key);
                start && prev.is_none_or(|prev| prev == record.prev)
            }
        };
        if !linked {
            return bad("it does not continue the log");
        }
        len += text.len() as u64;
        if records.is_empty() {
            first_record_len = len;
        }
        hashes.push(line.hash);
        records.push(record);
    }
    if records.is_empty() {
        return Err(Unmeasurable::at(path, "there is no complete record"));
    }
    Ok(Segment {
        records,
        hashes,
        first_record_len,
        len,
    })
}

fn segment_start_of(record: &Record, segment: u64, key: &PublicKeys) -> bool {
    record.start.as_ref().is_some_and(|start| {
        start.schema == SCHEMA
            && start.segment == segment
            && start.epoch > 0
            && (segment > 1 || start.epoch == 1)
            && start
                .prev_epoch_tail
                .is_none_or(|tail| start.epoch > 1 && tail == record.prev)
            && start.verifying_key == hex(&key.encode())
            && start.previous_sha256.is_some() == (segment > 1)
            && (segment > 1 || start.replaces_key.is_none())
            && (segment > 1 || (record.seq == 0 && record.prev == Sha256Digest::ZERO))
    })
}

/// The numbers of the segments, which must be 1 to n.
fn segments(dir: &Path) -> Result<u64> {
    let folder = dir.join(DIR);
    let io = |e: io::Error| Unmeasurable::at(&folder, e);
    let mut numbers = Vec::new();
    for entry in fs::read_dir(&folder).map_err(io)? {
        let name = entry.map_err(io)?.file_name();
        let number = name.to_str().and_then(|n| n.strip_suffix(".jsonl"));
        // Others are left over from a crash during a rotation.
        if let Some(number) = number.and_then(|n| n.parse::<u64>().ok()) {
            numbers.push(number);
        }
    }
    numbers.sort_unstable();
    let count = numbers.len() as u64;
    if count == 0 || numbers != (1..=count).collect::<Vec<_>>() {
        return Err(Unmeasurable::at(&folder, "segments of the log are missing"));
    }
    Ok(count)
}

fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|e| Unmeasurable::at(path, e))
}

/// The start of a segment, of which nothing has been verified.
fn claimed_start(path: &Path) -> Result<SegmentStart> {
    let mut line = String::new();
    BufReader::new(File::open(path).map_err(|e| Unmeasurable::at(path, e))?)
        .read_line(&mut line)
        .map_err(|e| Unmeasurable::at(path, e))?;
    let line = serde_json::from_str::<Line>(&line).ok();
    let record = line.and_then(|l| serde_json::from_str::<Record>(l.record.get()).ok());
    record
        .and_then(|record| record.start)
        .ok_or_else(|| Unmeasurable::at(path, "malformed"))
}

const ROTATION: &[u8] = b"incierge-vm.spine.rotation.v1";
fn rotation(key: &PublicKeys, n: u64, previous: Sha256Digest) -> Sha256Digest {
    Sha256Digest::of(
        &ivm_proto::wire::Writer::new()
            .u64(n)
            .digest(&previous)
            .digest(&key.digest())
            .finish(),
    )
}

pub(super) fn root(dir: &Path) -> Result<Sha256Digest> {
    keys_of_segments(dir, segments(dir)?)?
        .first()
        .map(PublicKeys::digest)
        .ok_or_else(|| Unmeasurable::at(dir, "missing root key"))
}

/// The keys of all segments. The last one has those of the bundle, and each says which
/// ones came before, if they were others.
fn keys_of_segments(dir: &Path, count: u64) -> Result<Vec<PublicKeys>> {
    let mut keys = vec![public_keys(dir)?];
    let mut start = claimed_start(&segment_path(dir, count))?;
    for n in (1..count).rev() {
        let path = segment_path(dir, n);
        let earlier = claimed_start(&path)?;
        let following = keys
            .last()
            .ok_or_else(|| Unmeasurable::at(&path, "missing signing key"))?;
        let mut key = following.clone();
        if let Some(replaced) = start.replaces_key {
            key = unhex(&earlier.verifying_key)
                .and_then(|bytes| PublicKeys::decode(&bytes))
                .filter(|key| key.digest() == replaced)
                .ok_or_else(|| Unmeasurable::at(&path, "its keys are not those that follow"))?;
            let proof = start
                .authorization
                .as_ref()
                .ok_or_else(|| Unmeasurable::at(&path, "missing rotation authorization"))?;
            let previous = start
                .previous_sha256
                .ok_or_else(|| Unmeasurable::at(&path, "missing prior segment"))?;
            let transition = rotation(following, n + 1, previous);
            key.verify(ROTATION, &transition, &proof.0)
                .map_err(|e| Unmeasurable::at(&path, e))?;
        } else if start.authorization.is_some() {
            return Err(Unmeasurable::at(&path, "unexpected rotation"));
        }
        keys.push(key);
        start = earlier;
    }
    keys.reverse();
    Ok(keys)
}

impl Segment {
    fn start(&self) -> Result<&SegmentStart> {
        self.records
            .first()
            .and_then(|r| r.start.as_ref())
            .ok_or_else(|| Unmeasurable("missing segment start".into()))
    }

    fn head(&self) -> Result<LedgerHead> {
        self.records
            .last()
            .zip(self.hashes.last())
            .map(|(record, &hash)| LedgerHead {
                seq: record.seq,
                hash,
            })
            .ok_or_else(|| Unmeasurable("missing segment head".into()))
    }
}

/// Reconstruct each carry from its predecessor. Only an explicit epoch
/// boundary may include a fencing transaction after the carried rows.
pub(super) fn verify_history(dir: &Path) -> Result<LedgerHead> {
    verify_history_with(dir, |_, _| Ok(())).map(|(head, _)| head)
}

pub(super) fn verify_history_with(
    dir: &Path,
    check: impl Fn(&PublicKeys, &Put) -> Result<()>,
) -> Result<(LedgerHead, Rows)> {
    let keys = keys_of_segments(dir, segments(dir)?)?;
    let mut previous: Option<(LedgerHead, Sha256Digest)> = None;
    let mut epoch = first_epoch();
    let mut rows = Rows::default();
    for (i, key) in keys.iter().enumerate() {
        let n = i as u64 + 1;
        let path = segment_path(dir, n);
        let text = read(&path)?;
        let segment = verify(&path, &text, n, key, previous.map(|(head, _)| head.hash))?;
        let start = segment.start()?;
        if let Some((head, digest)) = previous {
            let first = segment
                .records
                .first()
                .ok_or_else(|| Unmeasurable::at(&path, "empty"))?;
            if let Some(tail) = start.prev_epoch_tail {
                if tail != head.hash {
                    return Err(Unmeasurable::at(&path, "different previous epoch tail"));
                }
                epoch = epoch
                    .checked_add(1)
                    .ok_or_else(|| Unmeasurable::at(&path, "epoch overflow"))?;
            }
            let carry = rows.carry();
            if Some(first.seq) != head.seq.checked_add(1)
                || start.previous_sha256 != Some(digest)
                || start.epoch != epoch
                || !first.puts.starts_with(&carry)
                || first.puts[carry.len()..]
                    .iter()
                    .any(|p| start.prev_epoch_tail.is_none() || p.carried_from.is_some())
            {
                return Err(Unmeasurable::at(&path, "it does not continue the log"));
            }
        }
        for record in &segment.records {
            for put in &record.puts {
                // Verify seals at the original write. Later carries match the
                // preceding state exactly. A sequence-zero carry is a signed
                // checkpoint verified against the source history before re-rooting.
                if !put.body.is_null() && put.carried_from.is_none() {
                    check(key, put)?;
                }
            }
        }
        rows = rows_of(&segment.records);
        previous = Some((segment.head()?, Sha256Digest::of(text.as_bytes())));
    }
    previous
        .map(|(head, _)| (head, rows))
        .ok_or_else(|| Unmeasurable::at(dir, "missing history"))
}

/// The current rows, without the keys, and without changing anything.
pub(super) fn read_rows(dir: &Path) -> Result<Rows> {
    Ok(rows_of(&read_records(dir)?))
}

/// All records of the current segment, verified.
pub(super) fn read_records(dir: &Path) -> Result<Vec<Record>> {
    let segment = segments(dir)?;
    let path = segment_path(dir, segment);
    let text = read(&path)?;
    let verified = verify(&path, &text, segment, &public_keys(dir)?, None)?;
    Ok(verified.records)
}

pub(super) fn rows_of(records: &[Record]) -> Rows {
    let mut rows = Rows::default();
    for record in records {
        rows.apply(record.seq, &record.puts);
    }
    rows
}

/// Continue a copy of a log with new keys, in a new segment. If the old keys are sealed
/// to another computer's Secure Enclave, re-root the verified state to new keys of this
/// computer so a backup can be restored after host loss. If this fails in between, the
/// copy is of no use, so do this before it is put into its place.
pub(super) fn replace_key(dir: &Path) -> Result<()> {
    match Attestor::open(&read_key(dir)?) {
        Ok(prior) => {
            let (head, rows) = verify_history_with(dir, |_, _| Ok(()))?;
            let old = prior.public_keys().digest();
            let segment = segments(dir)?;
            let text = read(&segment_path(dir, segment))?;
            let path = dir.join(KEY);
            fs::remove_file(&path).map_err(|e| Unmeasurable::at(&path, e))?;
            let key = create_key(dir)?;
            let previous = Sha256Digest::of(text.as_bytes());
            let start = SegmentStart {
                epoch: claimed_start(&segment_path(dir, segment))?.epoch,
                replaces_key: Some(old),
                authorization: Some(sign_digest(
                    &prior,
                    ROTATION,
                    &rotation(key.public_keys(), segment + 1, previous),
                )?),
                ..segment_start(key.public_keys(), segment + 1, Some(previous))
            };
            let record = Record {
                seq: next_seq(head)?,
                prev: head.hash,
                at_unix_ms: now_ms(),
                start: Some(start),
                puts: rows.carry(),
            };
            write_segment(dir, segment + 1, &sign(&key, &record)?.0)?;
            sync_dir(dir).map_err(|e| Unmeasurable::at(dir, e))?;
            verify_history(dir).map(drop)
        }
        Err(BundleError::Foreign(_)) => reroot_with_new_keys(dir),
        Err(e) => Err(Unmeasurable::at(&dir.join(KEY), e.to_string())),
    }
}

/// Check inner seals while their original public keys are still available.
/// Carry the exact rows from that replay to preserve the signed state digest.
fn reroot_with_new_keys(dir: &Path) -> Result<()> {
    let (_, rows) = verify_history_with(dir, super::epoch::check_sealed_row)?;
    let count = segments(dir)?;
    for n in 1..=count {
        let seg = segment_path(dir, n);
        let _ = fs::set_permissions(&seg, Permissions::from_mode(0o600));
        fs::remove_file(&seg).map_err(|e| Unmeasurable::at(&seg, e))?;
    }
    let key_path = dir.join(KEY);
    fs::remove_file(&key_path).map_err(|e| Unmeasurable::at(&key_path, e))?;
    let key = create_key(dir)?;
    let record = Record {
        seq: 0,
        prev: Sha256Digest::ZERO,
        at_unix_ms: now_ms(),
        start: Some(segment_start(key.public_keys(), 1, None)),
        puts: rows.carry(),
    };
    write_segment(dir, 1, &sign(&key, &record)?.0)?;
    sync_dir(dir).map_err(|e| Unmeasurable::at(dir, e))?;
    verify_history(dir).map(drop)
}

fn next_seq(head: LedgerHead) -> Result<u64> {
    head.seq
        .checked_add(1)
        .filter(|seq| *seq <= i64::MAX as u64)
        .ok_or_else(|| Unmeasurable("transaction sequence exhausted".into()))
}

fn stamp(meta: &fs::Metadata) -> (i64, i64, i64, i64) {
    (
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

impl Cold {
    /// Reject incomplete as well as invalid records before opening for append.
    /// The original bytes remain available for independent recovery.
    pub(super) fn open(dir: &Path) -> Result<Opened> {
        let key = load_key(dir)?;
        let segment = segments(dir)?;
        let path = segment_path(dir, segment);
        let verified = verify(&path, &read(&path)?, segment, key.public_keys(), None)?;
        let first = verified
            .records
            .first()
            .ok_or_else(|| Unmeasurable::at(&path, "empty"))?;
        let file = OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| Unmeasurable::at(&path, e))?;
        let rows = rows_of(&verified.records);
        Ok(Opened {
            cold: Self {
                dir: dir.to_path_buf(),
                key: Arc::new(key),
                stamp: stamp(&file.metadata().map_err(|e| Unmeasurable::at(&path, e))?),
                file,
                segment,
                epoch: verified.start()?.epoch,
                head: verified.head()?,
                first_seq: first.seq,
                hashes: verified.hashes,
                first_record_len: verified.first_record_len,
                len: verified.len,
                intact: true,
            },
            rows,
            records: verified.records,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn head(&self) -> LedgerHead {
        self.head
    }

    pub(super) fn key(&self) -> &Arc<Attestor> {
        &self.key
    }

    pub fn segment(&self) -> u64 {
        self.segment
    }

    /// Bytes in the current segment.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Never the case for one that is open, as each segment starts with a record.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn first_record_len(&self) -> u64 {
        self.first_record_len
    }

    pub fn first_seq(&self) -> u64 {
        self.first_seq
    }

    /// Whether the file is as it was after the last successful append.
    pub(super) fn is_intact(&self) -> bool {
        self.intact
    }

    /// Check that the record at `head` is, or was, part of this log.
    pub(super) fn check_contains(&self, head: &LedgerHead) -> Result<()> {
        // Older segments are not read here. That they are the ones that this one
        // continues is for `verify_history` to say.
        let Some(index) = head.seq.checked_sub(self.first_seq) else {
            return Ok(());
        };
        if self.hashes.get(index as usize) == Some(&head.hash) {
            return Ok(());
        }
        Err(Unmeasurable::at(
            &segment_path(&self.dir, self.segment),
            format!("record {} is missing or was replaced", head.seq),
        ))
    }

    /// Check that the open file is still the one that has the name of the current segment, and
    /// that it ends at `len`. What is appended to any other could not be read again.
    fn check_tail(&self, len: u64) -> Result<fs::Metadata> {
        let path = segment_path(&self.dir, self.segment);
        let io = |e: io::Error| Unmeasurable::at(&path, e);
        let open = self.file.metadata().map_err(io)?;
        let named = fs::symlink_metadata(&path).map_err(io)?;
        if (open.dev(), open.ino()) != (named.dev(), named.ino()) {
            return Err(Unmeasurable::at(
                &path,
                "it was replaced outside the writer",
            ));
        }
        if open.len() != len {
            let why = format!("it has {} bytes instead of {len}", open.len());
            return Err(Unmeasurable::at(&path, why));
        }
        Ok(open)
    }

    fn check_unchanged(&mut self) -> Result<()> {
        let check = self.check_tail(self.len).and_then(|meta| {
            if stamp(&meta) != self.stamp {
                let path = segment_path(&self.dir, self.segment);
                let verified = verify(
                    &path,
                    &read(&path)?,
                    self.segment,
                    self.key.public_keys(),
                    None,
                )?;
                if verified.head()? != self.head {
                    return Err(Unmeasurable::at(&path, "the current segment changed"));
                }
                self.stamp = stamp(&meta);
            }
            Ok(())
        });
        check.inspect_err(|_| self.intact = false)
    }

    pub(super) fn append(&mut self, puts: &[Put]) -> Result<Appended> {
        let record = self.next(None, puts)?;
        let (line, hash) = sign(&self.key, &record)?;
        self.check_unchanged()?;
        let end = self.len + line.len() as u64;
        let written = self
            .file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.sync_all())
            .map_err(|e| Unmeasurable::at(&segment_path(&self.dir, self.segment), e))
            .and_then(|()| self.check_tail(end));
        if let Ok(meta) = &written {
            self.stamp = stamp(meta);
        }
        if let Err(e) = written {
            // The caller is told that this failed, so nothing of it may stay. A file that was
            // cut meanwhile is not made longer, which would only fill it with zeros.
            let restored = self.file.metadata().and_then(|found| {
                if found.len() > self.len {
                    self.file.set_len(self.len)?;
                }
                self.file.sync_all()
            });
            self.intact = restored.is_ok() && self.check_tail(self.len).is_ok();
            return Err(e);
        }
        self.len = end;
        self.hashes.push(hash);
        self.head = LedgerHead {
            seq: record.seq,
            hash,
        };
        Ok(Appended {
            seq: record.seq,
            at_unix_ms: record.at_unix_ms,
        })
    }

    fn next(&self, start: Option<SegmentStart>, puts: &[Put]) -> Result<Record> {
        Ok(Record {
            seq: next_seq(self.head)?,
            prev: self.head.hash,
            at_unix_ms: now_ms(),
            start,
            puts: puts.to_vec(),
        })
    }

    /// Start the next segment, with `carried` in its first record.
    pub(super) fn rotate(&mut self, carried: &[Put], rollover: bool) -> Result<Appended> {
        // The next segment names the digest of this one, which has to be that of all of it.
        self.check_unchanged()?;
        let old = segment_path(&self.dir, self.segment);
        let text = read(&old).inspect_err(|_| self.intact = false)?;
        let verified = verify(&old, &text, self.segment, self.key.public_keys(), None)
            .inspect_err(|_| self.intact = false)?;
        if verified.head()? != self.head {
            self.intact = false;
            return Err(Unmeasurable::at(&old, "the current segment changed"));
        }
        let digest = Sha256Digest::of(text.as_bytes());
        let segment = self.segment + 1;
        let mut start = segment_start(self.key.public_keys(), segment, Some(digest));
        start.epoch = self.epoch;
        if rollover {
            start.epoch = self
                .epoch
                .checked_add(1)
                .ok_or_else(|| Unmeasurable("epoch exhausted".into()))?;
            start.prev_epoch_tail = Some(self.head.hash);
        }
        let epoch = start.epoch;
        let record = self.next(Some(start), carried)?;
        let (line, hash) = sign(&self.key, &record)?;
        if let Err((e, persisted)) = write_segment_checked(&self.dir, segment, &line) {
            if persisted {
                self.intact = false;
            }
            return Err(e);
        }
        // The new segment is there, and is what everybody continues with.
        let path = segment_path(&self.dir, segment);
        let opened = OpenOptions::new().append(true).open(&path);
        self.file = opened
            .and_then(|file| {
                self.stamp = stamp(&file.metadata()?);
                Ok(file)
            })
            .map_err(|e| {
                self.intact = false;
                Unmeasurable::at(&path, e)
            })?;
        // Only a reminder; the digest is what protects it.
        let _ = fs::set_permissions(&old, Permissions::from_mode(0o400));
        self.segment = segment;
        self.epoch = epoch;
        self.first_seq = record.seq;
        self.hashes = vec![hash];
        self.first_record_len = line.len() as u64;
        self.len = line.len() as u64;
        self.head = LedgerHead {
            seq: record.seq,
            hash,
        };
        Ok(Appended {
            seq: record.seq,
            at_unix_ms: record.at_unix_ms,
        })
    }
}

/// The number and the length of the current segment, for readers to compare the
/// index with.
pub(super) fn position(dir: &Path) -> Result<(u64, u64)> {
    let segment = segments(dir)?;
    let path = segment_path(dir, segment);
    let meta = fs::metadata(&path).map_err(|e| Unmeasurable::at(&path, e))?;
    Ok((segment, meta.len()))
}

#[test]
fn signed_epoch_start_must_continue_both_the_tail_and_the_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spine");
    let spine = super::Spine::create(&path).unwrap();
    spine.transact(|tx| tx.put("s", "k", &1)).unwrap();
    spine.continue_as_new_epoch().unwrap();
    let file = segment_path(&path, 2);
    let original = read(&file).unwrap();
    let line: Line = serde_json::from_str(&original).unwrap();
    let record: Record = serde_json::from_str(line.record.get()).unwrap();
    for change in 0..3 {
        let mut changed = record.clone();
        let start = changed.start.as_mut().unwrap();
        match change {
            0 => start.prev_epoch_tail = Some(Sha256Digest::ZERO),
            1 => start.epoch += 1,
            _ => changed.puts.clear(),
        }
        let (signed, _) = sign(&spine.sealer(), &changed).unwrap();
        fs::write(&file, signed).unwrap();
        assert!(verify_history(&path).is_err());
    }
    fs::write(file, original).unwrap();
    assert_eq!(verify_history(&path).unwrap(), spine.head());
}

#[test]
fn replacement_signed_only_by_the_new_key_has_no_authority() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spine");
    drop(super::Spine::create(&path).unwrap());
    let root = root(&path).unwrap();
    replace_key(&path).unwrap();
    assert_eq!(self::root(&path).unwrap(), root);
    verify_history(&path).unwrap();
    let second = segment_path(&path, 2);
    let original = read(&second).unwrap();
    let line: Line = serde_json::from_str(&original).unwrap();
    let mut record: Record = serde_json::from_str(line.record.get()).unwrap();
    record.start.as_mut().unwrap().authorization = None;
    let replacement = load_key(&path).unwrap();
    let signed = sign(&replacement, &record).unwrap().0;
    fs::set_permissions(&second, Permissions::from_mode(0o600)).unwrap();
    fs::write(&second, &signed).unwrap();
    // The segment alone verifies, but it cannot continue the pinned history.
    assert!(verify(&second, &signed, 2, replacement.public_keys(), None).is_ok());
    assert!(
        verify_history(&path)
            .unwrap_err()
            .0
            .contains("missing rotation authorization")
    );
    fs::write(&second, original).unwrap();
    verify_history(&path).unwrap();
}

#[test]
fn carried_flights_survive_sequence_zero_and_republished_digests() {
    use crate::cas::{Batch, Cas, FlightRecord, Pruning};
    use crate::engine::model::stream;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spine");
    let cas = Cas::open(dir.path().join("cas"), 4096, vec![]).unwrap();
    let mut batch = Batch::default();
    cas.capture(&mut batch, "stdout", b"kept");
    let digest = batch.refs["stdout"].body.sha256;
    let append = |spine: &super::Spine| {
        spine.transact(|tx| {
            cas.publish(tx,&batch)?;
            let (sequence,n) = tx.next_position();
            let row = serde_json::json!({"sequence":sequence,"at_unix_ms":0,"task":"t","epoch":1,
                "event":"vm.exec","state":"failed","blobs":batch.refs});
            tx.put(stream::FLIGHT,&format!("{sequence:020}/{n:020}"),&row)?;
            Ok::<_,ActionableRefusal>(sequence)
        }).unwrap()
    };
    use ivm_proto::ActionableRefusal;
    let spine = super::Spine::create(&path).unwrap();
    let first = append(&spine);
    spine
        .transact(|tx| {
            let sequence = tx.next_position().0;
            tx.put(
                stream::PRUNING,
                &format!("{sequence:020}"),
                &Pruning {
                    sequence,
                    at_unix_ms: 0,
                    digests: vec![digest],
                },
            )
        })
        .unwrap();
    assert_eq!(spine.transact(|tx| cas.gc(tx)).unwrap().removed, [digest]);
    let second = append(&spine);
    assert!(second > first);
    drop(spine);
    fs::remove_file(path.join("hot.sqlite")).unwrap();
    reroot_with_new_keys(&path).unwrap();
    let restored = super::Spine::open(&path).unwrap();
    assert_eq!(restored.head().seq, 0);
    assert!(
        restored
            .transact(|tx| cas.gc(tx))
            .unwrap()
            .removed
            .is_empty()
    );
    assert_eq!(cas.get(digest).unwrap(), b"kept");
    assert!(append(&restored) > second);
    drop(restored);
    let reopened = super::Spine::open(&path).unwrap();
    assert_eq!(
        reopened.list::<FlightRecord>(stream::FLIGHT).unwrap().len(),
        3
    );
    assert!(
        reopened
            .transact(|tx| cas.gc(tx))
            .unwrap()
            .removed
            .is_empty()
    );
}

#[test]
fn restore_drill_checks_receipts_under_their_original_keys_across_host_loss() {
    use super::Spine;
    use crate::engine::model::stream;
    use ivm_proto::{Epoch, ExecutionId, Receipt, TaskId, WagLedger};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spine");
    let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
    let artifacts = dir.path().join("artifacts");
    let source = Spine::create(&path).unwrap();
    let receipt = Receipt {
        task: TaskId::new("task").unwrap(),
        branch: ExecutionId::new("branch").unwrap(),
        epoch: Epoch(1),
        artifact: Sha256Digest::of(b"artifact"),
        experience_id: Sha256Digest::of(b"experience"),
        at_unix_ms: 1,
    }
    .seal(&*source.sealer())
    .unwrap();
    let write = |spine: &Spine| {
        spine
            .transact(|tx| tx.put(stream::RECEIPT, "task", &receipt))
            .unwrap();
    };
    write(&source);
    let state = source.state_digest();
    drop(source);
    fs::remove_file(path.join("hot.sqlite")).unwrap();
    // Even the last key of the source history differs from the receipt's signer.
    replace_key(&path).unwrap();
    reroot_with_new_keys(&path).unwrap();
    let restored = Spine::open(&path).unwrap();
    assert_eq!(restored.state_digest(), state);
    assert!(receipt.verified(&*restored.sealer()).is_err());
    let drill = || restored.restore_drill(&ledger, &artifacts);
    assert_eq!(drill().unwrap().head_digest, restored.head().hash);
    restored.rotate().unwrap();
    restored.continue_as_new_epoch().unwrap();
    assert_eq!(drill().unwrap().verified_epochs, 2);

    // The same bytes as a new write must have the new host's seal.
    write(&restored);
    let head = restored.head();
    assert_eq!(verify_history(&path).unwrap(), head);
    assert!(drill().is_err());
    drop(restored);
    assert!(reroot_with_new_keys(&path).is_err());
    assert_eq!(verify_history(&path).unwrap(), head);
}

#[test]
fn reroot_with_new_keys_preserves_state_under_fresh_root() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spine");
    let spine = super::Spine::create(&path).unwrap();
    spine
        .transact(|tx| tx.put("s", "k", &serde_json::json!(42)))
        .unwrap();
    let before_digest = spine.state_digest();
    let old_root = root(&path).unwrap();
    drop(spine);
    // A restored backup has no hot.sqlite index (it is rebuilt on Spine::open).
    for entry in fs::read_dir(&path).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("hot.sqlite"))
        {
            fs::remove_file(p).unwrap();
        }
    }

    reroot_with_new_keys(&path).unwrap();
    let new_root = root(&path).unwrap();
    assert_ne!(new_root, old_root);
    let reopened = super::Spine::open(&path).unwrap();
    assert_eq!(reopened.state_digest(), before_digest);
    assert_eq!(reopened.head().seq, 0);
    verify_history(&path).unwrap();

    // Whoever follows the changes from the start is told that there was something before.
    let put = |key| reopened.transact(|tx| tx.put("s", key, &serde_json::json!(1)));
    put("new").unwrap();
    let reader = super::hot::Reader::open(&path).unwrap();
    let changes = reader.changes(0, 100).unwrap();
    assert_eq!((changes.rows.len(), changes.incomplete), (1, true));
    // Control: whoever goes on from there has missed nothing.
    put("newer").unwrap();
    let changes = reader.changes(changes.next_seq, 100).unwrap();
    assert_eq!((changes.rows.len(), changes.incomplete), (1, false));
}
