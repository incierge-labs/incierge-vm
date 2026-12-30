// SPDX-License-Identifier: Apache-2.0
//! Signed backups and scrubbed exports with explicit CAS omission accounting.
//!
//! A backup is a directory with all segments of the log, their sealed keys, the
//! WAG ledger, the artifacts, and a signed manifest with the digests of all of
//! that. Anybody can verify it. Only the computer that it is from can go on with the
//! same keys, see [`Keys`].
//!
//! The index is not in it, as it is made from the log.

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ivm_proto::{LedgerHead, Seal, Sha256Digest, WagLedger};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use super::cold;
use super::{Result, Spine, Unmeasurable, sync_dir};
use crate::state::since_epoch;

const SCHEMA: &str = "incierge-vm.backup.v2";
const SIGNATURE_DOMAIN: &[u8] = b"incierge-vm.backup.manifest.v2";
const MANIFEST: &str = "manifest.json";
/// Without it, a log cannot be opened.
const LOCK: &str = "LOCK";
pub(crate) const SPINE: &str = "spine";
pub(crate) const LEDGER: &str = "wag.jsonl";
pub(crate) const ARTIFACTS: &str = "artifacts";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OmittedBlob {
    pub sha256: Sha256Digest,
    pub size_bytes: u64,
}

fn complete_by_default() -> bool {
    true
}

/// What is in a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub root: Sha256Digest,
    /// Everything up to this time can be recovered, and nothing after.
    pub created_at_unix_ms: u64,
    pub spine_head: LedgerHead,
    pub ledger_head: LedgerHead,
    /// See [`Rows::digest`](super::Rows::digest).
    pub state_sha256: Sha256Digest,
    /// By path, relative to the backup.
    pub files: BTreeMap<String, Sha256Digest>,
    // Old v2 backups had no omissions and must still verify as complete.
    #[serde(default = "complete_by_default")]
    pub complete: bool,
    #[serde(default)]
    pub omitted_binary_blobs: Vec<OmittedBlob>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    manifest: Box<RawValue>,
    sig: Seal,
}

/// What a restored log goes on with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keys {
    /// The same keys, which must be in the Secure Enclave of this computer.
    Same,
    /// New ones of this computer. The log says so, and which ones they replace.
    New,
}

/// Copy the state to `dest`, which must not exist, and verify the copy.
pub fn create(
    spine: &Spine,
    ledger: &WagLedger,
    artifacts: &Path,
    dest: &Path,
) -> Result<Manifest> {
    if dest.exists() {
        return Err(Unmeasurable::at(dest, "exists already"));
    }
    let io = |e: io::Error| Unmeasurable::at(dest, e);
    let parent = dest.parent().filter(|p| *p != Path::new(""));
    let parent = parent.unwrap_or(Path::new("."));
    let staging = tempfile::Builder::new()
        .prefix(".backup-")
        .tempdir_in(parent)
        .map_err(io)?;
    let to = staging.path();
    fs::set_permissions(to, Permissions::from_mode(0o700)).map_err(io)?;

    // Record names, lengths and permissions while the writer is still. Appending to
    // the current segment or rotating it cannot change its recorded prefix.
    let (mut manifest, log, objects, cas, text) = spine.frozen(|rows, spine_head| {
        let log = Tree::capture(spine.dir(), &|name| {
            matches!(name, LOCK | cold::KEY | "cold") || name.ends_with(".jsonl")
        })
        .map_err(io)?;
        let objects = artifacts
            .try_exists()
            .map_err(io)?
            .then(|| Tree::capture(artifacts, &|name| !name.starts_with('.')))
            .transpose()
            .map_err(io)?;
        // Include precisely the pinned bodies. Scratch can be reclaimed as soon
        // as the writer lock is released and must not be exported.
        use crate::engine::model::stream;
        let index = rows.flights.checked()?;
        let blobs = artifacts.with_file_name("cas").join("blobs");
        let mut roots = std::collections::BTreeSet::new();
        let mut omitted_binary_blobs = vec![];
        for sha256 in index.required().collect::<std::collections::BTreeSet<_>>() {
            let name = sha256.to_string();
            if let Some(size_bytes) = index.omitted_size(&sha256)
                && !blobs.join(&name).try_exists().map_err(io)?
            {
                omitted_binary_blobs.push(OmittedBlob { sha256, size_bytes });
            } else {
                roots.insert(name);
            }
        }
        for id in crate::cas::Cas::sealed_refs(
            all(rows, stream::EXPERIENCE)?,
            all(rows, stream::RECEIPT)?,
            all(rows, stream::SUBMISSION)?,
        ) {
            let name = id.to_string();
            if blobs.join(&name).try_exists().map_err(io)? {
                roots.insert(name);
            }
        }
        let cas = if roots.is_empty() {
            None
        } else {
            let guard = crate::cas::reader_guard(&blobs).map_err(io)?;
            Some((
                Tree::capture(&blobs, &|name| roots.contains(name)).map_err(io)?,
                guard,
            ))
        };
        let (text, ledger_head) = ledger.export().map_err(|e| Unmeasurable(e.to_string()))?;
        let manifest = Manifest {
            schema: SCHEMA.into(),
            root: cold::root(spine.dir())?,
            created_at_unix_ms: since_epoch().as_millis() as u64,
            spine_head,
            ledger_head,
            state_sha256: rows.digest(),
            files: BTreeMap::new(),
            complete: omitted_binary_blobs.is_empty(),
            omitted_binary_blobs,
        };
        Ok((manifest, log, objects, cas, text))
    })?;
    let copied = to.join(SPINE);
    log.copy(&copied).map_err(io)?;
    let lock = copied.join(LOCK);
    if !lock.try_exists().map_err(io)? {
        // The running daemon can have lost the name of its empty lock.
        write(&lock, b"").map_err(io)?;
        sync_dir(&copied).map_err(io)?;
    }
    if let Some(objects) = objects {
        objects.copy(&to.join(ARTIFACTS)).map_err(io)?;
    }
    if let Some((cas, _guard)) = cas {
        fs::create_dir(to.join("cas")).map_err(io)?;
        cas.copy(&to.join("cas/blobs")).map_err(io)?;
        sync_dir(&to.join("cas")).map_err(io)?;
    }
    write(&to.join(LEDGER), &text).map_err(io)?;
    manifest.files = digests(to, true)?;

    sign_manifest(spine, to, &manifest)?;
    // A backup that cannot be restored is none.
    verify(to, manifest.root)?;
    sync_dir(to).map_err(io)?;
    fs::rename(to, dest).map_err(io)?;
    sync_dir(parent).map_err(io)?;
    Ok(manifest)
}

fn sign_manifest(spine: &Spine, to: &Path, manifest: &Manifest) -> Result<()> {
    let encode = |e: serde_json::Error| Unmeasurable(format!("cannot encode the manifest: {e}"));
    let text = serde_json::value::to_raw_value(manifest).map_err(encode)?;
    let digest = Sha256Digest::of(text.get().as_bytes());
    let signed = Signed {
        manifest: text,
        sig: cold::sign_digest(&spine.sealer(), SIGNATURE_DOMAIN, &digest)?,
    };
    let signed = serde_json::to_vec(&signed).map_err(encode)?;
    let path = to.join(MANIFEST);
    write(&path, &signed).map_err(|e| Unmeasurable::at(&path, e))
}

/// Only an offline export can remove bodies. Start from a verified full copy,
/// checking signed flight references again after signing the omissions.
pub(crate) fn omit_binary(
    spine: &Spine,
    dir: &Path,
    manifest: &mut Manifest,
    omitted: Vec<OmittedBlob>,
) -> Result<()> {
    if omitted.is_empty() {
        return Ok(());
    }
    for blob in &omitted {
        let name = format!("cas/blobs/{}", blob.sha256);
        if manifest.files.remove(&name) != Some(blob.sha256) {
            return Err(Unmeasurable::at(dir, "unexpected omitted blob"));
        }
        fs::remove_file(dir.join(name)).map_err(|e| Unmeasurable::at(dir, e))?;
    }
    sync_dir(&dir.join("cas/blobs")).map_err(|e| Unmeasurable::at(dir, e))?;
    manifest.complete = false;
    manifest.omitted_binary_blobs.extend(omitted);
    manifest.omitted_binary_blobs.sort_by_key(|b| b.sha256);
    sign_manifest(spine, dir, manifest)
}

/// Verify the backup or export, including its declared completeness.
pub fn verify(dir: &Path, trusted_root: Sha256Digest) -> Result<Manifest> {
    let path = dir.join(MANIFEST);
    let bad = |why: &str| Unmeasurable::at(&path, why);
    let text = fs::read(&path).map_err(|e| Unmeasurable::at(&path, e))?;
    let signed: Signed = serde_json::from_slice(&text).map_err(|_| bad("malformed"))?;
    let key = cold::public_keys(&dir.join(SPINE))?;
    let digest = Sha256Digest::of(signed.manifest.get().as_bytes());
    key.verify(SIGNATURE_DOMAIN, &digest, &signed.sig.0)
        .map_err(|e| bad(&e.to_string()))?;
    let manifest: Manifest =
        serde_json::from_str(signed.manifest.get()).map_err(|_| bad("malformed"))?;
    if manifest.root != trusted_root || cold::root(&dir.join(SPINE))? != trusted_root {
        return Err(bad("backup is not authorized by the pinned root"));
    }
    if manifest.schema != SCHEMA {
        return Err(bad("the version is not supported"));
    }
    if digests(dir, true)? != manifest.files {
        return Err(bad("files were altered, added or removed"));
    }
    if !manifest.files.contains_key(&format!("{SPINE}/{LOCK}")) {
        return Err(bad("the log has no lock, so nobody could open it"));
    }

    // The manifest only says that the files are the ones that were copied.
    let spine = dir.join(SPINE);
    let rows = cold::read_rows(&spine)?;
    if cold::verify_history(&spine)? != manifest.spine_head
        || rows.digest() != manifest.state_sha256
    {
        return Err(bad("the log is not the one that was backed up"));
    }
    // A consistent delivery requires every object referred to by the
    // signed state, even when it vanished before the copy was made.
    use crate::engine::model::{
        Call, Execution, LEDGER_ANCHOR, Operation, Submission, Task, stream,
    };
    for (name, digest) in &manifest.files {
        if let Some(id) = name.strip_prefix("cas/blobs/")
            && id != digest.to_string()
        {
            return Err(bad("a CAS body does not match its name"));
        }
    }
    if manifest.complete != manifest.omitted_binary_blobs.is_empty() {
        return Err(bad("inconsistent completeness claim"));
    }
    let mut omitted = BTreeMap::new();
    for blob in &manifest.omitted_binary_blobs {
        if manifest
            .files
            .contains_key(&format!("cas/blobs/{}", blob.sha256))
            || omitted.insert(blob.sha256, blob.size_bytes).is_some()
        {
            return Err(bad("duplicate or present omitted blob"));
        }
    }
    if !omitted.is_empty() {
        let mut unmatched = omitted.clone();
        for (key, value) in rows.list(stream::FLIGHT) {
            let flight = super::decode::<crate::cas::FlightRecord>(stream::FLIGHT, key, value)?;
            for (role, blob) in flight.blobs {
                if let Some(size) = omitted.get(&blob.body.sha256) {
                    if *size != blob.body.size_bytes || role == "court" {
                        return Err(bad("invalid omission for signed flight role or size"));
                    }
                    unmatched.remove(&blob.body.sha256);
                }
            }
        }
        if !unmatched.is_empty() {
            return Err(bad("omission has no signed flight reference"));
        }
    }
    let mut unused = omitted.clone();
    for digest in rows.flights.checked()?.required() {
        if omitted.contains_key(&digest) {
            unused.remove(&digest);
            continue;
        }
        if manifest.files.get(&format!("cas/blobs/{digest}")) != Some(&digest) {
            return Err(bad("a referenced flight blob is missing or altered"));
        }
    }
    if !unused.is_empty() {
        return Err(bad("omission is not a required blob"));
    }
    let require = |digest: Sha256Digest| {
        if manifest.files.get(&format!("{ARTIFACTS}/{digest}")) != Some(&digest) {
            return Err(bad("a referenced artifact is missing or altered"));
        }
        Ok(())
    };
    for (key, value) in rows.list(stream::SUBMISSION) {
        let submission = super::decode::<Submission>(stream::SUBMISSION, key, value)?;
        require(submission.artifact)?;
        if let Some(proof) = submission.evidence.strip_prefix("court:") {
            require(
                proof
                    .parse()
                    .map_err(|_| bad("invalid Court evidence reference"))?,
            )?;
        }
    }
    let operations: Vec<Operation> = all(&rows, stream::OPERATION)?;
    for op in &operations {
        require(op.request)?;
        if let Some(result) = op.result {
            require(result)?;
        }
    }
    for (key, value) in rows.list(stream::CALL) {
        if let Some(output) = super::decode::<Call>(stream::CALL, key, value)?.output {
            require(output)?;
        }
    }
    let unusable = |e: ivm_proto::WagError| Unmeasurable(e.to_string());
    let ledger = WagLedger::open(dir.join(LEDGER)).map_err(unusable)?;
    if ledger.head().map_err(unusable)? != manifest.ledger_head {
        return Err(bad("the ledger is not the one that was backed up"));
    }
    // Nor could a control plane start with a ledger that is older than its state.
    let anchor: Option<LedgerHead> = rows
        .get(stream::CONTROL, LEDGER_ANCHOR)
        .map(|value| super::decode(stream::CONTROL, LEDGER_ANCHOR, value))
        .transpose()?;
    let tasks: Vec<Task> = all(&rows, stream::TASK)?;
    let executions: Vec<Execution> = all(&rows, stream::EXECUTION)?;
    crate::engine::check_ledger(&ledger, anchor.as_ref(), &tasks, &operations, &executions)
        .map_err(|refusal| bad(&refusal.to_string()))?;
    Ok(manifest)
}

fn all<T: serde::de::DeserializeOwned>(rows: &super::Rows, stream: &str) -> Result<Vec<T>> {
    let rows = rows.list(stream);
    rows.map(|(key, value)| super::decode(stream, key, value))
        .collect()
}

/// Copy the files of a verified backup to where a control plane can use them.
/// Nothing must exist at any of the destinations. What is there after a failure is of no
/// use.
pub(crate) fn copy_out(
    backup: &Path,
    trusted_root: Sha256Digest,
    keys: Keys,
    spine: &Path,
    artifacts: &Path,
    ledger: &Path,
) -> Result<Manifest> {
    let manifest = verify(backup, trusted_root)?;
    let cas = artifacts.with_file_name("cas");
    for path in [spine, artifacts, ledger, &cas] {
        if path.exists() {
            return Err(Unmeasurable::at(path, "exists already"));
        }
    }
    let copy = || {
        copy_tree(&backup.join(SPINE), spine, &|_| true)?;
        if backup.join(ARTIFACTS).is_dir() {
            copy_tree(&backup.join(ARTIFACTS), artifacts, &|_| true)?;
        }
        if backup.join("cas").is_dir() {
            copy_tree(&backup.join("cas"), &cas, &|_| true)?;
        }
        write(ledger, &fs::read(backup.join(LEDGER))?)
    };
    copy().map_err(|e| Unmeasurable::at(backup, e))?;
    let mut copied = BTreeMap::new();
    for (prefix, path) in [(SPINE, spine), (ARTIFACTS, artifacts), ("cas", &cas)] {
        if path.exists() {
            for (name, digest) in digests(path, false)? {
                copied.insert(format!("{prefix}/{name}"), digest);
            }
        }
    }
    copied.insert(
        LEDGER.into(),
        Sha256Digest::of(&fs::read(ledger).map_err(|e| Unmeasurable::at(ledger, e))?),
    );
    if copied != manifest.files
        || cold::root(spine)? != trusted_root
        || cold::verify_history(spine)? != manifest.spine_head
    {
        return Err(Unmeasurable::at(backup, "backup changed during restore"));
    }
    if keys == Keys::New {
        cold::replace_key(spine)?;
    }
    cold::prepare_restored_segments(spine)?;
    Ok(manifest)
}

fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    fs::write(path, contents)?;
    File::open(path)?.sync_all()
}

/// Only published, regular files are copied. Keep paths instead of open
/// descriptors so large stores do not exhaust the descriptor limit.
#[derive(Default)]
struct Tree {
    dirs: Vec<(PathBuf, Tree)>,
    files: Vec<(PathBuf, u64, Permissions)>,
}

impl Tree {
    fn capture(from: &Path, include: &dyn Fn(&str) -> bool) -> io::Result<Self> {
        let mut tree = Self::default();
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            if !entry.file_name().to_str().is_some_and(include) {
                continue;
            }
            let path = entry.path();
            let meta = entry.metadata()?;
            if meta.is_dir() {
                let subtree = Self::capture(&path, include)?;
                tree.dirs.push((path, subtree));
            } else if meta.is_file() {
                tree.files.push((path, meta.len(), meta.permissions()));
            } else {
                return Err(io::Error::other(
                    "backup source contains a non-regular file",
                ));
            }
        }
        Ok(tree)
    }

    fn copy(self, to: &Path) -> io::Result<()> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        fs::create_dir(to)?;
        fs::set_permissions(to, Permissions::from_mode(0o700))?;
        for (path, subtree) in self.dirs {
            subtree.copy(
                &to.join(
                    path.file_name()
                        .ok_or_else(|| io::Error::other("missing entry name"))?,
                ),
            )?;
        }
        for (path, len, permissions) in self.files {
            let target = to.join(
                path.file_name()
                    .ok_or_else(|| io::Error::other("missing entry name"))?,
            );
            let source = File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?;
            let meta = source.metadata()?;
            if !meta.is_file() {
                return Err(io::Error::other("backup source changed type"));
            }
            let mut output = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(target)?;
            if io::copy(&mut source.take(len), &mut output)? != len {
                return Err(io::Error::other("backup source was truncated"));
            }
            // Rotation can seal the source after capture. The captured tail
            // remains the append target when this copy is restored.
            output.set_permissions(permissions)?;
            output.sync_all()?;
        }
        sync_dir(to)
    }
}

fn copy_tree(from: &Path, to: &Path, include: &dyn Fn(&str) -> bool) -> io::Result<()> {
    Tree::capture(from, include)?.copy(to)
}

#[test]
fn a_captured_log_keeps_its_prefix_across_an_append_and_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let spine = Spine::create(dir.path().join("live")).unwrap();
    let put = |n: u64| spine.transact(|tx| tx.put("s", "k", &n)).unwrap();
    put(1);
    let old = spine.head();
    let tree = Tree::capture(spine.dir(), &|name| !name.starts_with("hot.")).unwrap();
    put(2);
    spine.rotate().unwrap();
    put(3);
    let copy = dir.path().join("copy");
    tree.copy(&copy).unwrap();
    assert_eq!(cold::verify_history(&copy).unwrap(), old);
    assert_ne!(cold::verify_history(spine.dir()).unwrap(), old);
    let mode = |dir: &Path| {
        fs::metadata(dir.join("cold/000001.jsonl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(spine.dir()), 0o400);
    assert_eq!(mode(&copy), 0o600);
    let restored = Spine::open(&copy).unwrap();
    assert_eq!(restored.get::<u64>("s", "k").unwrap(), Some(1));
    restored.transact(|tx| tx.put("s", "k", &4)).unwrap();
    assert_eq!(restored.get::<u64>("s", "k").unwrap(), Some(4));
    assert_eq!(spine.get::<u64>("s", "k").unwrap(), Some(3));
}

#[test]
fn same_key_restore_repairs_a_sealed_tail_only_in_the_copy() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let spine = Spine::create(path("live")).unwrap();
    let ledger = WagLedger::create(path("ledger")).unwrap();
    spine.rotate().unwrap();
    let backup = path("backup");
    let manifest = create(&spine, &ledger, &path("objects"), &backup).unwrap();
    let tail = backup.join("spine/cold/000002.jsonl");
    fs::set_permissions(&tail, Permissions::from_mode(0o400)).unwrap();
    let restored = path("restored");
    copy_out(
        &backup,
        manifest.root,
        Keys::Same,
        &restored,
        &path("objects"),
        &path("copy-ledger"),
    )
    .unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&tail), 0o400);
    assert_eq!(mode(&restored.join("cold/000001.jsonl")), 0o400);
    assert_eq!(mode(&restored.join("cold/000002.jsonl")), 0o600);
    let reopened = Spine::open(&restored).unwrap();
    reopened.transact(|tx| tx.put("s", "k", &1)).unwrap();
    assert_eq!(
        cold::verify_history(&restored).unwrap().seq,
        manifest.spine_head.seq + 1
    );
    assert_eq!(verify(&backup, manifest.root).unwrap(), manifest);
}

/// Digests of all files below `root`, optionally skipping the top-level manifest.
pub(crate) fn digests(root: &Path, skip_manifest: bool) -> Result<BTreeMap<String, Sha256Digest>> {
    let mut digests = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let io = |e: io::Error| Unmeasurable::at(&dir, e);
        for entry in fs::read_dir(&dir).map_err(io)? {
            let entry = entry.map_err(io)?;
            let path = entry.path();
            let kind = entry.file_type().map_err(io)?;
            let name = path
                .strip_prefix(root)
                .map_err(|e| Unmeasurable::at(&path, e))?;
            if kind.is_dir() {
                pending.push(path);
            } else if !kind.is_file() {
                return Err(Unmeasurable::at(&path, "neither a file nor a directory"));
            } else if !(skip_manifest && name == Path::new(MANIFEST)) {
                let digest = Sha256Digest::of(&fs::read(&path).map_err(io)?);
                digests.insert(name.to_string_lossy().into_owned(), digest);
            }
        }
    }
    Ok(digests)
}
