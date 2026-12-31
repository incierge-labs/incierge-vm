// SPDX-License-Identifier: Apache-2.0
//! Workspace exchange between a stopped worker and its private host directory.
//!
//! A directory contains a sorted sequence of individual names, never paths.
//! Only a newly created directory can have children. Links are opaque data
//! and are never traversed. Like the snapshot manifest, the digest covers
//! everything below the root, excluding ownership and timestamps.

mod delta;

pub(crate) use delta::delta_target;
pub use delta::{Update, apply_delta, pack_delta, pack_update};

use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use ivm_proto::Sha256Digest;
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, openat, readlinkat, renameat_with,
    statat,
};

use crate::codec::{put_bytes, put_len};
use crate::frame::MAX_SERIAL_FRAME_LEN;

const MAX_TREE: usize = MAX_SERIAL_FRAME_LEN - 13; // tag, request id, length
const MAX_DEPTH: usize = 128;
const MAX_ENTRIES: usize = 100_000;
const END: u8 = 0;
const DIRECTORY: u8 = 1;
const FILE: u8 = 2;
const LINK: u8 = 3;

fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.into())
}

fn check(depth: usize, len: usize) -> io::Result<()> {
    if depth > MAX_DEPTH || len > MAX_TREE {
        return Err(invalid("workspace exceeds transfer limits"));
    }
    Ok(())
}

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);
const READ_DIR: OFlags = READ.union(OFlags::DIRECTORY);

/// Check every directory component without resolving symbolic links. The
/// caller must retain exclusive access when using the returned path later.
pub fn checked_directory(path: &Path) -> io::Result<PathBuf> {
    open_directory(path).map(|(path, _)| path)
}

/// Open a directory component by component, retaining a handle for relative operations.
pub fn open_directory(path: &Path) -> io::Result<(PathBuf, OwnedFd)> {
    let path = std::path::absolute(path)?;
    let mut resolved = PathBuf::from("/");
    let mut fd = openat(CWD, "/", READ_DIR, Mode::empty())?;
    for part in path.components() {
        match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => {
                // Spell the standard Darwin system aliases directly, without
                // opening a link even when TMPDIR begins with /var or /tmp.
                #[cfg(target_os = "macos")]
                if resolved == Path::new("/") && matches!(name.as_bytes(), b"tmp" | b"var" | b"etc")
                {
                    fd = openat(&fd, "private", READ_DIR, Mode::empty())?;
                    resolved.push("private");
                }
                fd = openat(&fd, name, READ_DIR, Mode::empty())?;
                resolved.push(name);
            }
            _ => return Err(invalid("invalid workspace directory component")),
        }
    }
    Ok((resolved, fd))
}

/// The bytes end with the SHA-256 of all preceding bytes. The caller holds
/// exclusive access to the source throughout the scan.
pub fn pack(root: &Path) -> io::Result<Vec<u8>> {
    let (_, fd) = open_directory(root)?;
    let mut bytes = Vec::new();
    let mut remaining = MAX_ENTRIES;
    encode(root, &fd, 0, &mut remaining, &mut bytes)?;
    bytes.extend(Sha256Digest::of(&bytes).0);
    Ok(bytes)
}

// Reserve one END for each open directory and the final digest. Attribute
// the first overflow to the entry that caused it, before reading its bytes.
fn export_size(path: &Path, depth: usize, encoded: usize, size: u64) -> io::Result<()> {
    let required = size.saturating_add((encoded + depth + 1 + 32) as u64);
    if required > MAX_TREE as u64 {
        return Err(invalid(format!(
            "workspace export {path:?} ({size} bytes) needs {required} tree bytes, limit {MAX_TREE} in a 64 MiB frame"
        )));
    }
    Ok(())
}

fn encode(
    dir: &Path,
    fd: &OwnedFd,
    depth: usize,
    remaining: &mut usize,
    into: &mut Vec<u8>,
) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(invalid(format!(
            "workspace export {dir:?} exceeds depth {MAX_DEPTH}"
        )));
    }
    export_size(dir, depth, into.len(), 0)?;
    let mut names = Vec::new();
    let scan_error = |e: rustix::io::Errno| {
        let e = io::Error::from(e);
        io::Error::new(e.kind(), format!("workspace export {dir:?}: {e}"))
    };
    for entry in Dir::read_from(fd).map_err(scan_error)? {
        let entry = entry.map_err(scan_error)?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        *remaining = remaining.checked_sub(1).ok_or_else(|| {
            invalid(format!(
                "workspace export {dir:?} exceeds {MAX_ENTRIES} entries"
            ))
        })?;
        names.push(OsStr::from_bytes(name).to_owned());
    }
    names.sort_unstable();
    for name in names {
        let path = dir.join(&name);
        let node = statat(fd, &name, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
            io::Error::new(
                io::Error::from(e).kind(),
                format!("workspace export {path:?}: {e}"),
            )
        })?;
        let size = node.st_size as u64;
        let read_error = |e: io::Error| {
            io::Error::new(
                e.kind(),
                format!("workspace export {path:?} ({size} bytes): {e}"),
            )
        };
        // Darwin mode_t is 16 bits. The wire always uses a 32-bit mode.
        let mode = node.st_mode & 0o1777;
        #[cfg(target_vendor = "apple")]
        let mode = u32::from(mode);
        let tag = match FileType::from_raw_mode(node.st_mode) {
            FileType::Directory => DIRECTORY,
            FileType::RegularFile => FILE,
            FileType::Symlink => LINK,
            other => {
                let kind = match other {
                    FileType::Fifo => "FIFO",
                    FileType::Socket => "socket",
                    _ => "special file",
                };
                return Err(invalid(format!(
                    "workspace export {path:?} ({size} bytes) contains an unsupported {kind}"
                )));
            }
        };
        into.push(tag);
        put_bytes(into, name.as_bytes());
        if tag == DIRECTORY {
            into.extend((mode & 0o1777).to_be_bytes());
            let child =
                openat(fd, &name, READ_DIR, Mode::empty()).map_err(|e| read_error(e.into()))?;
            encode(&path, &child, depth + 1, remaining, into)?;
        } else if tag == FILE {
            export_size(&path, depth, into.len() + 8, size)?;
            let len = size as usize;
            into.extend((mode & 0o777).to_be_bytes());
            put_len(into, len);
            let start = into.len();
            into.resize(start + len, 0);
            let mut file = File::from(
                openat(fd, &name, READ, Mode::empty()).map_err(|e| read_error(e.into()))?,
            );
            if !file.metadata()?.is_file() {
                return Err(read_error(invalid("workspace changed while opening")));
            }
            file.read_exact(&mut into[start..]).map_err(read_error)?;
            if file.read(&mut [0]).map_err(read_error)? != 0 {
                return Err(read_error(invalid("workspace changed while reading")));
            }
        } else {
            let target = readlinkat(fd, &name, Vec::new()).map_err(|e| read_error(e.into()))?;
            let bytes = target.as_bytes();
            export_size(&path, depth, into.len() + 4, bytes.len() as u64)?;
            put_bytes(into, bytes);
        }
    }
    into.push(END);
    Ok(())
}

/// Replace the tree in one filesystem operation. Invalid content, name
/// collisions on APFS and failed writes leave the old root untouched.
pub fn unpack(root: &Path, tree: &[u8]) -> io::Result<()> {
    stage(root, tree)?.publish()
}

pub(crate) struct StagedTree<'a> {
    dir: tempfile::TempDir,
    parent: OwnedFd,
    name: &'a OsStr,
    flags: RenameFlags,
    cleanup: bool,
}

impl Drop for StagedTree<'_> {
    fn drop(&mut self) {
        // A partial decode or the previous checkout can contain read-only directories.
        if self.cleanup {
            let _ = make_removable(self.path());
        } else {
            self.dir.disable_cleanup(true);
        }
    }
}

impl StagedTree<'_> {
    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn publish(self) -> io::Result<()> {
        self.publish_then(|| Ok(()))
    }

    // PID 1 has exclusive access. Retain the original directory until the
    // second rename commits, so rollback requires no decoding or file writes.
    pub(crate) fn publish_then(mut self, next: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let staged = self
            .path()
            .file_name()
            .ok_or_else(|| invalid("missing stage name"))?;
        let fd = &self.parent;
        renameat_with(fd, staged, fd, self.name, self.flags)?;
        if let Err(error) = next() {
            if let Err(undo) = renameat_with(fd, self.name, fd, staged, self.flags) {
                // Preserve the original tree if the filesystem cannot restore it.
                self.cleanup = false;
                return Err(io::Error::other(format!(
                    "import failed ({error}), rollback failed ({undo})"
                )));
            }
            return Err(error);
        }
        self.cleanup = self.flags == RenameFlags::EXCHANGE;
        Ok(())
    }
}

pub(crate) fn stage<'a>(root: &'a Path, tree: &[u8]) -> io::Result<StagedTree<'a>> {
    check(0, tree.len())?;
    let (mut bytes, digest) = tree
        .split_last_chunk::<32>()
        .ok_or_else(|| invalid("missing workspace digest"))?;
    if Sha256Digest::of(bytes).0 != *digest {
        return Err(invalid("workspace digest mismatch"));
    }
    let root = root.components().as_path();
    let name = root
        .file_name()
        .ok_or_else(|| invalid("missing workspace name"))?;
    let parent = root.parent().ok_or_else(|| invalid("missing parent"))?;
    let (parent, fd) = open_directory(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })?;
    let flags = match openat(&fd, name, READ_DIR, Mode::empty()) {
        Ok(_) => RenameFlags::EXCHANGE,
        Err(rustix::io::Errno::NOENT) => RenameFlags::NOREPLACE,
        Err(e) => return Err(e.into()),
    };
    let stage = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let stage = StagedTree {
        dir: stage,
        parent: fd,
        name,
        flags,
        cleanup: true,
    };
    let mut remaining = MAX_ENTRIES;
    decode(stage.path(), 0, &mut remaining, &mut bytes)?;
    if !bytes.is_empty() || pack(stage.path())? != tree {
        return Err(invalid("workspace verification failed"));
    }
    Ok(stage)
}

fn make_removable(dir: &Path) -> io::Result<()> {
    let mut pending = vec![dir.to_owned()];
    while let Some(path) = pending.pop() {
        fs::set_permissions(&path, Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

fn word(bytes: &mut &[u8]) -> io::Result<u32> {
    let mut value = [0; 4];
    bytes.read_exact(&mut value)?;
    Ok(u32::from_be_bytes(value))
}

fn field<'a>(bytes: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = word(bytes)? as usize;
    let (field, rest) = bytes
        .split_at_checked(len)
        .ok_or_else(|| invalid("incomplete workspace"))?;
    *bytes = rest;
    Ok(field)
}

fn decode(dir: &Path, depth: usize, remaining: &mut usize, bytes: &mut &[u8]) -> io::Result<()> {
    check(depth, bytes.len())?;
    let mut previous: &[u8] = b"";
    loop {
        let mut tag = [0];
        bytes.read_exact(&mut tag)?;
        if tag[0] == END {
            return Ok(());
        }
        *remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| invalid("too many workspace entries"))?;
        let name = field(bytes)?;
        if name <= previous
            || name.contains(&b'/')
            || name.contains(&0)
            || matches!(name, b"." | b"..")
        {
            return Err(invalid("invalid workspace entry"));
        }
        previous = name;
        let path = dir.join(OsStr::from_bytes(name));
        match tag[0] {
            LINK => symlink(OsStr::from_bytes(field(bytes)?), path)?,
            FILE => {
                let mode = word(bytes)?;
                if mode > 0o777 {
                    return Err(invalid("invalid file permissions"));
                }
                let mut file = File::create_new(path)?;
                file.write_all(field(bytes)?)?;
                file.set_permissions(Permissions::from_mode(mode))?;
            }
            DIRECTORY => {
                let mode = word(bytes)?;
                if mode > 0o1777 {
                    return Err(invalid("invalid directory permissions"));
                }
                fs::create_dir(&path)?;
                decode(&path, depth + 1, remaining, bytes)?;
                fs::set_permissions(path, Permissions::from_mode(mode))?;
            }
            _ => return Err(invalid("unknown workspace entry")),
        }
    }
}
