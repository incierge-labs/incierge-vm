// SPDX-License-Identifier: Apache-2.0
//! An export uses the signed backup format so it can be checked and restored
//! offline. Refuse unsafe bytes instead of modifying any signed data.
use super::*;
use crate::{
    cas::{Cas, FlightRecord},
    engine::{
        check_rows,
        model::{ExperienceRow, stream},
    },
    spine::{Spine, backup},
};
use ivm_devices::Secret;
use ivm_proto::{ExperienceAtom, Receipt, Verdict, wire::Reader};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::io::{BufRead, BufReader};

fn check_bytes(cas: &Cas, bytes: &[u8]) -> Result<()> {
    if cas.scrub(bytes) != bytes {
        return Err("export withheld: unredacted data detected".into());
    }
    Ok(())
}

// Check deserialized strings too. JSON escapes must not change the result.
fn check_json(cas: &Cas, value: &Value) -> Result<()> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                check_bytes(cas, k.as_bytes())?;
                check_json(cas, v)?;
            }
        }
        Value::Array(items) => {
            for v in items {
                check_json(cas, v)?;
            }
        }
        Value::String(s) => check_bytes(cas, s.as_bytes())?,
        _ => {}
    }
    Ok(())
}

fn text(cas: &Cas, bytes: &[u8]) -> Result<()> {
    if bytes.contains(&0) || std::str::from_utf8(bytes).is_err() {
        return Err("export withheld: uninspectable payload".into());
    }
    check_bytes(cas, bytes)?;
    if let Ok(value) = serde_json::from_slice::<Value>(bytes) {
        check_json(cas, &value)?;
    }
    Ok(())
}

// Accept exactly one complete zlib stream. A valid prefix must never
// authorize exporting an unchecked suffix. Bound expansion to the recorder's
// workspace limit, withholding larger objects.
fn inflate(mut bytes: &[u8]) -> Option<Vec<u8>> {
    use miniz_oxide::inflate::{
        TINFLStatus,
        core::{DecompressorOxide, decompress, inflate_flags::*},
    };
    const MAX: usize = 64 << 20;
    let flags = TINFL_FLAG_PARSE_ZLIB_HEADER | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let mut decoder = Box::<DecompressorOxide>::default();
    let mut output = vec![0; 4096];
    let mut offset = 0;
    loop {
        let (status, used, written) = decompress(&mut decoder, bytes, &mut output, offset, flags);
        bytes = &bytes[used..];
        offset += written;
        match status {
            TINFLStatus::Done if bytes.is_empty() => {
                output.truncate(offset);
                return Some(output);
            }
            TINFLStatus::HasMoreOutput if output.len() < MAX => output.resize(output.len() * 2, 0),
            _ => return None,
        }
    }
}

fn inspect_blob(cas: &Cas, bytes: &[u8]) -> Result<bool> {
    let inflated = if bytes.len() >= 2
        && bytes[0] & 15 == 8
        && u16::from_be_bytes([bytes[0], bytes[1]]) % 31 == 0
    {
        inflate(bytes)
    } else {
        None
    };
    let mut body = inflated.as_deref().unwrap_or(bytes);
    // Git loose objects carry a NUL-delimited type and decimal length.
    // Check the payload independently so JSON escapes are also inspected.
    if inflated.is_some()
        && let Some(end) = body.iter().position(|b| *b == 0)
    {
        let Some((kind, len)) = std::str::from_utf8(&body[..end])
            .ok()
            .and_then(|s| s.split_once(' '))
        else {
            return Ok(false);
        };
        body = &body[end + 1..];
        if !matches!(kind, "blob" | "commit" | "tag") || len != body.len().to_string() {
            return Ok(false);
        }
    }
    if body.contains(&0) || std::str::from_utf8(body).is_err() {
        return Ok(false);
    }
    text(cas, body)?;
    if inflated.is_some() {
        check_bytes(cas, bytes)?;
    }
    Ok(true)
}

fn proof(bytes: &[u8]) -> Result<()> {
    let mut reader = Reader::new(bytes);
    let atom = ExperienceAtom::decode(reader.bytes(1 << 20)?)?;
    reader.bytes(65536)?;
    let evidence = reader.bytes(6 << 20)?;
    reader.finish()?;
    if Sha256Digest::of(evidence) != atom.experience().verification.evidence_digest {
        return Err("wrong Court evidence digest".into());
    }
    Ok(())
}

/// Check the encoding written by `CourtPolicy::specification`.
pub(crate) fn check_specification(cas: &Cas, bytes: &[u8]) -> Result<()> {
    let mut spec = Reader::new(bytes);
    spec.take(3 * 32 + 8)?;
    text(cas, spec.bytes(bytes.len())?)?;
    text(cas, spec.bytes(bytes.len())?)?;
    // CourtPolicy writes the optional gates after the last pin, or
    // immediately after historical_failure for an unpinned workspace.
    let mut have_artifact_path = false;
    while !spec.clone().rest().is_empty() {
        if spec.clone().u32()? == u32::MAX {
            spec.u32()?;
            let require_diff = spec.flag()?;
            let min_tests = spec.u32()?;
            if !require_diff && min_tests == 0 {
                return Err("invalid Court gate trailer".into());
            }
            break;
        }
        text(cas, spec.bytes(bytes.len())?)?;
        if have_artifact_path {
            spec.digest()?;
        }
        have_artifact_path = true;
    }
    spec.finish()?;
    Ok(())
}

// The binary formats with user-supplied fields are checked by role. In
// particular the artifact in the Court request can differ from its scrubbed
// representation in CAS. Do not accept arbitrary opaque binary objects.
fn archive(cas: &Cas, bytes: &[u8]) -> Result<()> {
    let mut reader = Reader::new(bytes);
    check_specification(cas, reader.bytes(bytes.len())?)?;
    text(cas, reader.bytes(bytes.len())?)?;
    let mut request = Reader::new(reader.bytes(bytes.len())?);
    text(cas, request.bytes(128)?)?;
    text(cas, request.bytes(128)?)?;
    request.u64()?;
    text(cas, request.bytes(1 << 20)?)?;
    request.u64()?;
    text(cas, request.bytes(bytes.len())?)?;
    let prior = request.bytes(bytes.len())?;
    let candidate = request.bytes(bytes.len())?;
    let pins = request.bytes(32)?;
    request.finish()?;
    for body in [prior, candidate] {
        text(
            cas,
            body.get(pins.len()..)
                .ok_or("missing workspace commitment")?,
        )?;
    }
    check_court_signature(reader)
}

pub(crate) fn verify_court_archive(bytes: &[u8]) -> Result<()> {
    let mut reader = Reader::new(bytes);
    // Specification, host report, and request precede the signed response.
    for _ in 0..3 {
        reader.bytes(bytes.len())?;
    }
    check_court_signature(reader)
}

fn check_court_signature(mut reader: Reader<'_>) -> Result<()> {
    let key = PublicKeys::decode(reader.bytes(PublicKeys::LEN)?).ok_or("invalid Court key")?;
    let response = reader.bytes(8 << 20)?;
    reader.finish()?;
    proof(response)?;
    let mut inner = Reader::new(response);
    let atom = ExperienceAtom::decode(inner.bytes(1 << 20)?)?;
    key.verify(
        ivm_proto::experience::SEAL_DOMAIN,
        &atom.id(),
        inner.bytes(65536)?,
    )?;
    Ok(())
}

fn inspect(
    spine: &Spine,
    cas: &Cas,
    dir: &Path,
    manifest: &backup::Manifest,
) -> Result<Vec<backup::OmittedBlob>> {
    let mut omitted = vec![];
    let key = spine.sealer();
    let mut atoms = BTreeMap::new();
    let mut archives = BTreeSet::new();
    for row in spine.list::<ExperienceRow>(stream::EXPERIENCE)? {
        let atom = row.sealed.verified(&*key)?;
        let evidence = &atom.experience().verification;
        if let Some(digest) = evidence.reason.strip_prefix("court:") {
            archives.insert(format!("artifacts/{digest}"));
        }
        atoms.insert(atom.id(), row);
    }
    for signed in spine.list::<Sealed<Receipt>>(stream::RECEIPT)? {
        let receipt = signed.verified(&*key)?;
        let row = atoms
            .get(&receipt.experience_id)
            .ok_or("receipt missing its experience")?;
        let atom = &row.sealed.value;
        let exp = atom.experience();
        if row.task != receipt.task
            || atom.verdict() != Verdict::Pass
            || exp.execution.branch_id != receipt.branch
            || exp.execution.epoch != receipt.epoch
            || exp.state.delta_digest != receipt.artifact
        {
            return Err("receipt does not match its sealed verdict".into());
        }
    }
    let mut proofs = BTreeSet::new();
    for flight in spine.list::<FlightRecord>(stream::FLIGHT)? {
        if let Some(body) = flight.blobs.get("court") {
            proofs.insert(format!("cas/blobs/{}", body.body.sha256));
        }
    }
    for (name, digest) in &manifest.files {
        let path = dir.join(name);
        if name == "spine/signing.sealed" {
            // Only a validated Secure Enclave wrapped bundle may be carried.
            if Attestor::public_keys_of(&fs::read(path)?)?.encode() != key.public_keys().encode() {
                return Err("wrong signing bundle".into());
            }
        } else if name == "wag.jsonl" || name.starts_with("spine/cold/") {
            for line in BufReader::new(File::open(path)?).lines() {
                let line = line?;
                check_bytes(cas, line.as_bytes())?;
                check_json(cas, &serde_json::from_str(&line)?)?;
            }
        } else {
            let bytes = fs::read(path)?;
            if name == "spine/LOCK" && bytes.is_empty() {
                continue;
            }
            if name != &format!("cas/blobs/{digest}") && name != &format!("artifacts/{digest}") {
                return Err("unexpected export entry".into());
            }
            if name.starts_with("cas/blobs/") && !proofs.contains(name) {
                if !inspect_blob(cas, &bytes)? {
                    omitted.push(backup::OmittedBlob {
                        sha256: *digest,
                        size_bytes: bytes.len() as u64,
                    });
                }
                continue;
            }
            check_bytes(cas, &bytes)?;
            if archives.contains(name) {
                archive(cas, &bytes)?;
            } else if proofs.contains(name) {
                proof(&bytes)?;
            } else {
                text(cas, &bytes)?;
            }
        }
    }
    Ok(omitted)
}

fn redaction_inputs(layout: &Layout, spine: &Spine, supplied: &[PathBuf]) -> Result<Vec<Secret>> {
    let runtime = Runtime::load(layout, spine.sealer().public_keys())?;
    let mut required = spine.get::<BTreeSet<Sha256Digest>>(stream::CONTROL, INPUTS)?;
    if existing(&layout.dir().join(RECORD))?.is_none()
        && (required.as_ref().is_none_or(BTreeSet::is_empty) || supplied.is_empty())
    {
        return Err("missing runtime record or retained redaction inputs".into());
    }
    // A signed local record is also the migration source for pre-digest histories.
    let required = required.get_or_insert_default();
    required.extend(runtime.inputs.iter().map(|(_, digest)| *digest));
    let mut found = BTreeMap::new();
    for path in supplied {
        regular(path)?;
        let bytes = fs::read(path)?;
        let digest = Sha256Digest::of(&bytes);
        if !required.contains(&digest) {
            return Err("redaction input does not match a recorded digest".into());
        }
        found.insert(digest, bytes);
    }
    for (path, digest) in runtime.inputs {
        if found.contains_key(&digest) {
            continue;
        }
        if let Ok(bytes) = fs::read(path)
            && digest == Sha256Digest::of(&bytes)
        {
            found.insert(digest, bytes);
        }
    }
    if !required.iter().all(|id| found.contains_key(id)) {
        return Err("cannot verify prior redaction inputs, supply --redaction-input PATH for each retained file".into());
    }
    let mut secrets = vec![];
    for bytes in found.into_values() {
        secrets.push(Secret::new(std::str::from_utf8(&bytes)?.trim().as_bytes())?);
    }
    if existing(&layout.operator_token())?.is_some() {
        regular(&layout.operator_token())?;
        secrets.push(Secret::new(fs::read(layout.operator_token())?)?);
    }
    Ok(secrets)
}

pub fn export(ledger: &Path, dest: &Path) -> Result<Value> {
    export_with_options(ledger, dest, &[], false)
}

pub fn export_with_options(
    ledger: &Path,
    dest: &Path,
    supplied: &[PathBuf],
    require_complete: bool,
) -> Result<Value> {
    let layout = Layout::beside(ledger);
    ensure_not_purging(&layout)?;
    regular(ledger)?;
    let parent = dest
        .parent()
        .ok_or("missing export parent")?
        .canonicalize()?;
    if parent.starts_with(layout.dir().canonicalize()?) || existing(dest)?.is_some() {
        return Err("use a new destination outside the control directory".into());
    }
    let spine = Spine::open(layout.spine())?;
    check_rows(&spine)?;
    let secrets = redaction_inputs(&layout, &spine, supplied)?;
    let stage = tempfile::Builder::new()
        .prefix(".export-")
        .tempdir_in(&parent)?;
    fs::set_permissions(
        stage.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    let bundle = stage.path().join("bundle");
    let cas = Cas::open(stage.path().join("inspection"), 0, secrets)?;
    let mut manifest = backup::create(
        &spine,
        &WagLedger::open(ledger)?,
        &layout.artifacts(),
        &bundle,
    )?;
    let omitted = inspect(&spine, &cas, &bundle, &manifest)?;
    if require_complete && (!manifest.complete || !omitted.is_empty()) {
        return Err("complete export requires every blob to be inspectable".into());
    }
    backup::omit_binary(&spine, &bundle, &mut manifest, omitted)?;
    if backup::verify(&bundle, manifest.root)? != manifest {
        return Err("bundle changed during verification".into());
    }
    renameat_with(CWD, &bundle, CWD, dest, RenameFlags::NOREPLACE)?;
    sync_dir(&parent)?;
    Ok(
        json!({"root":manifest.root,"scrub_verified":true,"complete":manifest.complete,
              "omitted_uninspectable_blobs":manifest.omitted_binary_blobs,"files":manifest.files.len(),
              "state_sha256":manifest.state_sha256,"spine_head":manifest.spine_head}),
    )
}
