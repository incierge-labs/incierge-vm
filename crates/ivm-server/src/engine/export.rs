// SPDX-License-Identifier: Apache-2.0
//! Host-side handoff of a quiescent VM. Review and write the same captured bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ivm_attest::PublicKeys;
use ivm_guest_init::workspace::open_directory;
use ivm_oracle::{ClassCReceipt, TestTamperGate};
use ivm_proto::{BackendError, IsolationTier, Sha256Digest};
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, mkdirat, openat, readlinkat, renameat, statat,
};
use serde::Serialize;

use crate::rpc::{ExportReport, ExportWorkspaceParams, ExportedFile};

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
const DIRECTORY: OFlags = READ.union(OFlags::DIRECTORY);

/// Other VMs share the daemon, so a workspace must not decide how much memory its
/// export takes. The recorder has the same limit for the contents.
const MAX_BYTES: u64 = 64 << 20;
const MAX_ENTRIES: usize = 100_000;
/// Both sides of a review, with room for escapes, which can multiply the contents.
const MAX_MANIFEST: usize = 256 << 20;

/// Keep policy decisions distinct from a failed read or a changing workspace.
#[derive(Debug, thiserror::Error)]
enum CaptureError {
    #[error("unsupported workspace entry")]
    Rejected,
    #[error(transparent)]
    Io(#[from] io::Error),
}

use CaptureError::Rejected;

#[derive(Debug)]
enum Entry {
    File { bytes: Vec<u8>, executable: bool },
    Symlink(String),
}

type Tree = BTreeMap<String, Entry>;

/// What a capture may still take. Directories count as entries, too.
struct Budget {
    bytes: u64,
    entries: usize,
}

impl Budget {
    fn entry(&mut self) -> io::Result<()> {
        self.entries = self.entries.checked_sub(1).ok_or_else(|| {
            io::Error::other(format!(
                "workspace exceeds the export limit of {MAX_ENTRIES} entries"
            ))
        })?;
        Ok(())
    }

    fn contents(&mut self, path: &str, size: u64) -> io::Result<()> {
        self.bytes = self.bytes.checked_sub(size).ok_or_else(|| {
            io::Error::other(format!(
                "workspace exceeds the export limit of {} MiB at {path}",
                MAX_BYTES >> 20
            ))
        })?;
        Ok(())
    }
}

/// Keep scanning eligible files after a policy refusal so even a refused
/// transfer can be checked on disk. A partial capture can never be published.
#[derive(Debug, Default)]
struct Capture {
    tree: Tree,
    rejected: bool,
}

impl Capture {
    fn checked(self) -> Result<Tree, CaptureError> {
        if self.rejected {
            return Err(Rejected);
        }
        Ok(self.tree)
    }
}

fn capture(root: &Path, reserved: &[&str]) -> io::Result<Capture> {
    capture_dir(&File::from(open_directory(root)?.1), reserved)
}

fn capture_dir(root: &File, reserved: &[&str]) -> io::Result<Capture> {
    let mut capture = Capture::default();
    let mut budget = Budget {
        bytes: MAX_BYTES,
        entries: MAX_ENTRIES,
    };
    walk(root, "", 0, &mut budget, &mut capture, reserved)?;
    Ok(capture)
}

fn walk(
    dir: &File,
    prefix: &str,
    depth: usize,
    budget: &mut Budget,
    capture: &mut Capture,
    reserved: &[&str],
) -> io::Result<()> {
    if depth > 128 {
        capture.rejected = true;
        return Ok(());
    }
    let initial = dir.metadata()?;
    let mut names = BTreeSet::new();
    for item in Dir::read_from(dir)? {
        let item = item?;
        if matches!(item.file_name().to_bytes(), b"." | b"..") {
            continue;
        }
        budget.entry()?;
        let Ok(name) = item.file_name().to_str() else {
            capture.rejected = true;
            continue;
        };
        let path = format!("{prefix}{name}");
        if name.contains('\\')
            || !TestTamperGate::path_key_with_reserved(&path, reserved)
                .is_some_and(|key| names.insert(key))
        {
            capture.rejected = true;
            continue;
        }
        let stat = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let entry = match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let child = File::from(openat(dir, name, DIRECTORY, Mode::empty())?);
                walk(
                    &child,
                    &format!("{path}/"),
                    depth + 1,
                    budget,
                    capture,
                    reserved,
                )?;
                continue;
            }
            FileType::RegularFile => {
                let file = File::from(openat(dir, name, READ, Mode::empty())?);
                let meta = file.metadata()?;
                if !meta.is_file() || meta.ino() != stat.st_ino {
                    return Err(io::Error::other("workspace changed during export"));
                }
                // A sparse file can report any length, so check it before reading.
                budget.contents(&path, meta.len())?;
                let mut bytes = Vec::new();
                (&file)
                    .take(meta.len().saturating_add(1))
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 != meta.len() || changed(&meta, &file.metadata()?) {
                    return Err(io::Error::other("workspace file changed during export"));
                }
                Entry::File {
                    bytes,
                    executable: meta.mode() & 0o111 != 0,
                }
            }
            FileType::Symlink => {
                let target = readlinkat(dir, name, Vec::new())?;
                budget.contents(&path, target.as_bytes().len() as u64)?;
                let Ok(target) = target.into_string() else {
                    capture.rejected = true;
                    continue;
                };
                Entry::Symlink(target)
            }
            _ => {
                capture.rejected = true;
                continue;
            }
        };
        capture.tree.insert(path, entry);
    }
    if changed(&initial, &dir.metadata()?) {
        return Err(io::Error::other("directory changed during export"));
    }
    Ok(())
}

fn changed(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Node<'a> {
    File(&'a str),
    Symlink(&'a str),
}

fn node(entry: Option<&Entry>) -> Result<Option<Node<'_>>, CaptureError> {
    Ok(match entry {
        Some(Entry::File { bytes, .. }) => {
            Some(Node::File(std::str::from_utf8(bytes).map_err(|_| Rejected)?))
        }
        Some(Entry::Symlink(target)) => Some(Node::Symlink(target)),
        None => None,
    })
}

#[derive(Serialize)]
struct Change<'a> {
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<Node<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<Node<'a>>,
}

/// A review manifest that refuses to grow over its limit.
struct Manifest {
    json: Vec<u8>,
    limit: usize,
}

impl Write for Manifest {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.json.len() {
            return Err(io::Error::other(format!(
                "review manifest exceeds the export limit of {} MiB",
                MAX_MANIFEST >> 20
            )));
        }
        self.json.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Include unchanged nodes as well, since a link may depend on one on either side.
fn review(
    before: &Tree,
    after: &Tree,
    approval: Option<&(ClassCReceipt, PublicKeys)>,
    reserved: &[&str],
) -> Result<(), CaptureError> {
    let paths: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    // The gate refuses an empty manifest as missing evidence. Here both sides
    // were captured completely, so there is nothing to review.
    if paths.is_empty() {
        return Ok(());
    }
    let mut changes = Vec::with_capacity(paths.len());
    for path in paths {
        changes.push(Change {
            path,
            before: node(before.get(path))?,
            after: node(after.get(path))?,
        });
    }
    let mut manifest = Manifest {
        json: Vec::new(),
        limit: MAX_MANIFEST,
    };
    serde_json::to_writer(&mut manifest, &changes).map_err(io::Error::other)?;
    TestTamperGate::check_with_reserved(
        &manifest.json,
        reserved,
        IsolationTier::LinuxHvVm,
        approval.map(|(receipt, keys)| (receipt, keys)),
    )
    .map_err(|_| Rejected)?;
    Ok(())
}

fn hashes(tree: &Tree) -> Result<BTreeMap<String, ExportedFile>, CaptureError> {
    tree.iter()
        .map(|(path, entry)| {
            let Entry::File { bytes, .. } = entry else {
                return Err(Rejected);
            };
            let file = ExportedFile {
                bytes: bytes.len() as u64,
                sha256: Sha256Digest::of(bytes),
            };
            Ok((path.clone(), file))
        })
        .collect()
}

fn check_empty(dest: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dest) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(meta) if meta.is_dir() => {
            let (_, fd) = open_directory(dest)?;
            for entry in Dir::read_from(&fd)? {
                if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
                    return Err(io::Error::other("export destination is not empty"));
                }
            }
            Ok(())
        }
        Ok(_) => Err(io::Error::other("expected a directory or absent destination")),
    }
}

pub(super) fn destination(path: &Path) -> io::Result<PathBuf> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::other("expected a named destination"));
    };
    let dest = crate::state::source_directory(parent)?.join(name);
    check_empty(&dest)?;
    Ok(dest)
}

/// All components are single checked names. O_EXCL is create_new(true) relative
/// to the pinned directory, including on case-insensitive host volumes.
fn write_file(root: &File, path: &str, bytes: &[u8], executable: bool) -> io::Result<()> {
    let mut dir = root.try_clone()?;
    let mut parts = path.split('/');
    let file = parts
        .next_back()
        .ok_or_else(|| io::Error::other("empty path"))?;
    for name in parts {
        match mkdirat(&dir, name, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        dir = File::from(openat(&dir, name, DIRECTORY, Mode::empty())?);
    }
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut output = File::from(openat(&dir, file, flags, Mode::from_raw_mode(0o600))?);
    output.write_all(bytes)?;
    let mode = if executable { 0o755 } else { 0o644 };
    output.set_permissions(Permissions::from_mode(mode))?;
    output.sync_all()
}

enum Decision {
    Publish,
    Missing(Vec<String>),
    Reject,
}

fn stage(
    dest: &Path,
    source: &Tree,
    expected: &BTreeMap<String, ExportedFile>,
    decision: &Decision,
    reserved: &[&str],
) -> io::Result<()> {
    let (Some(parent), Some(dest_name)) = (dest.parent(), dest.file_name()) else {
        return Err(io::Error::other("expected a named destination"));
    };
    let (_, parent_fd) = open_directory(parent)?;
    let stage = tempfile::Builder::new()
        .prefix(".ivm-export-")
        .suffix(".tmp")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let name = stage.path().file_name().expect("named temporary directory");
    let root = File::from(openat(&parent_fd, name, DIRECTORY, Mode::empty())?);
    for (path, entry) in source {
        let Entry::File { bytes, executable } = entry else {
            return Err(io::Error::other("unexpected link during staging"));
        };
        write_file(&root, path, bytes, *executable)?;
    }
    let staged = capture_dir(&root, reserved)?
        .checked()
        .map_err(io::Error::other)?;
    if hashes(&staged).map_err(io::Error::other)? != *expected {
        return Err(io::Error::other("staged workspace failed SHA-256 verification"));
    }
    if !matches!(decision, Decision::Publish) {
        return stage.close();
    }
    check_empty(dest)?;
    // Relative rename pins both names to the same parent. The kernel also
    // refuses to replace a link, regular file or newly nonempty directory.
    let staged_dir = statat(&parent_fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if staged_dir.st_ino != root.metadata()?.ino() {
        return Err(io::Error::other("staging directory changed"));
    }
    renameat(&parent_fd, name, &parent_fd, dest_name)?;
    let _ = stage.keep();
    Ok(())
}

pub(super) fn publish(
    p: &ExportWorkspaceParams,
    root: &Path,
    base: Option<&Path>,
    dest: &Path,
    reserved: &[&str],
) -> Result<ExportReport, BackendError> {
    let approval = match &p.class_c {
        Some((receipt, keys)) => {
            let receipt: ClassCReceipt = serde_json::from_slice(receipt)
                .map_err(|e| BackendError::InvalidRequest(e.to_string()))?;
            let keys = PublicKeys::decode(keys)
                .ok_or_else(|| BackendError::InvalidRequest("invalid reviewer keys".into()))?;
            Some((receipt, keys))
        }
        None => None,
    };
    let mut current = capture(root, reserved)?;
    let decision = match decide(p, &current, base, approval.as_ref(), reserved) {
        Ok(decision) => decision,
        Err(Rejected) => Decision::Reject,
        Err(CaptureError::Io(e)) => return Err(e.into()),
    };

    // Links belong in the review manifest, never in the transport. Verify
    // the complete eligible regular-file map even for a negative decision.
    current
        .tree
        .retain(|_, entry| matches!(entry, Entry::File { .. }));
    let files = hashes(&current.tree).map_err(io::Error::other)?;
    let tree_sha256 = Sha256Digest::of(&serde_json::to_vec(&files).map_err(io::Error::other)?);
    stage(dest, &current.tree, &files, &decision, reserved)?;
    Ok(match decision {
        Decision::Missing(missing_required) => ExportReport::MissingRequiredFiles {
            accepted: false,
            transport_verified: true,
            missing_required,
        },
        Decision::Reject => ExportReport::QuarantineRejected {
            accepted: false,
            transport_verified: true,
            class: "ClassBReject".into(),
        },
        Decision::Publish => ExportReport::Ok {
            accepted: true,
            quarantine_reviewed: !p.unreviewed,
            transport_verified: true,
            file_count: files.len(),
            tree_sha256,
            files,
        },
    })
}

fn decide(
    p: &ExportWorkspaceParams,
    current: &Capture,
    base: Option<&Path>,
    approval: Option<&(ClassCReceipt, PublicKeys)>,
    reserved: &[&str],
) -> Result<Decision, CaptureError> {
    if current.rejected {
        return Ok(Decision::Reject);
    }
    let tree = &current.tree;
    if !p.unreviewed {
        let base = base.ok_or_else(|| io::Error::other("missing review snapshot"))?;
        review(
            &capture(base, reserved)?.checked()?,
            tree,
            approval,
            reserved,
        )?;
    }
    if tree.values().any(|entry| matches!(entry, Entry::Symlink(_))) {
        return Ok(Decision::Reject);
    }
    let missing: Vec<_> = p
        .require
        .iter()
        .filter(|path| !matches!(tree.get(*path), Some(Entry::File { .. })))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Ok(Decision::Missing(missing));
    }
    Ok(Decision::Publish)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_checks_bytes_and_membership_and_removes_failed_stages() {
        let parent = tempfile::tempdir().unwrap();
        let dest = parent.path().join("out");
        let source = Tree::from([(
            "main.py".into(),
            Entry::File {
                bytes: b"pass".to_vec(),
                executable: false,
            },
        )]);
        let mut expected = hashes(&source).unwrap();
        expected.get_mut("main.py").unwrap().sha256 = Sha256Digest::of(b"fail");
        for files in [expected, BTreeMap::new()] {
            for decision in [
                Decision::Publish,
                Decision::Missing(vec!["x".into()]),
                Decision::Reject,
            ] {
                let error = stage(&dest, &source, &files, &decision, &[]).unwrap_err();
                assert!(error.to_string().contains("SHA-256 verification"));
                assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
            }
        }
    }

    #[test]
    fn refusals_require_a_verified_stage_and_never_replace_the_destination() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("workspace");
        let dest = parent.path().join("empty");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&dest).unwrap();
        fs::write(root.join("main.py"), b"pass").unwrap();
        let original = dest.metadata().unwrap().ino();
        let mut params = ExportWorkspaceParams {
            vm: ivm_proto::VmId::new("work").unwrap(),
            dest: dest.clone(),
            base: None,
            require: vec!["absent.py".into()],
            unreviewed: true,
            class_c: None,
        };
        for missing in [true, false] {
            if !missing {
                params.require.clear();
                fs::create_dir(root.join(".git")).unwrap();
            }
            // No staging parent means no verified report, even on refusal.
            let unavailable = parent.path().join("absent/out");
            assert!(publish(&params, &root, None, &unavailable, &[]).is_err());
            let report = publish(&params, &root, None, &dest, &[]).unwrap();
            match report {
                ExportReport::MissingRequiredFiles { transport_verified, .. } => {
                    assert!(missing && transport_verified);
                }
                ExportReport::QuarantineRejected { transport_verified, .. } => {
                    assert!(!missing && transport_verified);
                }
                _ => panic!("unexpected publication"),
            }
            assert_eq!(dest.metadata().unwrap().ino(), original);
            assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
            assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 2);
        }
    }

    #[test]
    fn capture_and_manifest_are_bounded() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a"), b"1234").unwrap();
        fs::create_dir(root.path().join("d")).unwrap();
        fs::write(root.path().join("d/b"), b"56").unwrap();
        let dir = File::open(root.path()).unwrap();
        let limited = |bytes, entries| {
            let mut budget = Budget { bytes, entries };
            walk(&dir, "", 0, &mut budget, &mut Capture::default(), &[])
        };
        limited(6, 3).unwrap();
        for (bytes, entries, why) in [(5, 3, "64 MiB"), (6, 2, "100000 entries")] {
            let error = limited(bytes, entries).unwrap_err();
            assert!(error.to_string().contains(why), "{error}");
        }

        // The reported length is enough to refuse a file that takes no space on disk.
        let sparse = File::create(root.path().join("sparse")).unwrap();
        sparse.set_len(1 << 40).unwrap();
        let error = capture(root.path(), &[]).unwrap_err();
        assert!(error.to_string().ends_with("64 MiB at sparse"), "{error}");

        let mut manifest = Manifest {
            json: Vec::new(),
            limit: 2,
        };
        manifest.write_all(b"[]").unwrap();
        assert!(manifest.write_all(b" ").is_err());
        assert_eq!(manifest.json, b"[]");
    }

    #[test]
    fn unreviewed_capture_rejects_decomposed_and_reserved_names() {
        for name in [
            "cafe\u{301}.rs",
            ".gitmodules",
            ".ext-config.json",
            ".Gemini",
        ] {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir(root.path().join(name)).unwrap();
            assert!(
                capture(root.path(), &[".ext-config.json"])
                    .unwrap()
                    .rejected,
                "{name}"
            );
        }
    }
}
