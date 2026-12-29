// SPDX-License-Identifier: Apache-2.0
//! Workspace exchange between a stopped worker and its private host directory.
//!
//! A directory contains a sorted sequence of individual names, never paths.
//! Only a newly created directory can have children. Links are opaque data
//! and are never traversed. Like the snapshot manifest, the digest covers
//! everything below the root, excluding ownership and timestamps.

use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;

use ivm_proto::Sha256Digest;
use rustix::fs::{CWD, RenameFlags, renameat_with};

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

fn require_directory(path: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(invalid("expected workspace directory"));
    }
    Ok(())
}

/// The bytes end with the SHA-256 of all preceding bytes. The caller holds
/// exclusive access to the source throughout the scan.
pub fn pack(root: &Path) -> io::Result<Vec<u8>> {
    let root = root.components().as_path();
    require_directory(root)?;
    let mut bytes = Vec::new();
    let mut remaining = MAX_ENTRIES;
    encode(root, 0, &mut remaining, &mut bytes)?;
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

fn encode(dir: &Path, depth: usize, remaining: &mut usize, into: &mut Vec<u8>) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(invalid(format!(
            "workspace export {dir:?} exceeds depth {MAX_DEPTH}"
        )));
    }
    export_size(dir, depth, into.len(), 0)?;
    let mut names = Vec::new();
    let scan_error =
        |e: io::Error| io::Error::new(e.kind(), format!("workspace export {dir:?}: {e}"));
    for entry in fs::read_dir(dir).map_err(scan_error)? {
        *remaining = remaining.checked_sub(1).ok_or_else(|| {
            invalid(format!(
                "workspace export {dir:?} exceeds {MAX_ENTRIES} entries"
            ))
        })?;
        names.push(entry.map_err(scan_error)?.file_name());
    }
    names.sort_unstable();
    for name in names {
        let path = dir.join(&name);
        let node = fs::symlink_metadata(&path)
            .map_err(|e| io::Error::new(e.kind(), format!("workspace export {path:?}: {e}")))?;
        let read_error = |e: io::Error| {
            io::Error::new(
                e.kind(),
                format!("workspace export {path:?} ({} bytes): {e}", node.len()),
            )
        };
        let mode = node.permissions().mode();
        let tag = if node.is_dir() {
            DIRECTORY
        } else if node.is_file() {
            FILE
        } else if node.is_symlink() {
            LINK
        } else {
            let kind = if node.file_type().is_fifo() {
                "FIFO"
            } else if node.file_type().is_socket() {
                "socket"
            } else {
                "special file"
            };
            return Err(invalid(format!(
                "workspace export {path:?} ({} bytes) contains an unsupported {kind}",
                node.len()
            )));
        };
        into.push(tag);
        put_bytes(into, name.as_bytes());
        if tag == DIRECTORY {
            into.extend((mode & 0o1777).to_be_bytes());
            encode(&path, depth + 1, remaining, into)?;
        } else if tag == FILE {
            export_size(&path, depth, into.len() + 8, node.len())?;
            let len = node.len() as usize;
            into.extend((mode & 0o777).to_be_bytes());
            put_len(into, len);
            let start = into.len();
            into.resize(start + len, 0);
            let mut file = File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)
                .map_err(read_error)?;
            file.read_exact(&mut into[start..]).map_err(read_error)?;
            if file.read(&mut [0]).map_err(read_error)? != 0 {
                return Err(read_error(invalid("workspace changed while reading")));
            }
        } else {
            let target = fs::read_link(&path).map_err(read_error)?;
            let bytes = target.as_os_str().as_bytes();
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
    check(0, tree.len())?;
    let (mut bytes, digest) = tree
        .split_last_chunk::<32>()
        .ok_or_else(|| invalid("missing workspace digest"))?;
    if Sha256Digest::of(bytes).0 != *digest {
        return Err(invalid("workspace digest mismatch"));
    }
    let root = root.components().as_path();
    let parent = root.parent().ok_or_else(|| invalid("missing parent"))?;
    let flags = match require_directory(root) {
        Ok(()) => RenameFlags::EXCHANGE,
        Err(e) if e.kind() == io::ErrorKind::NotFound => RenameFlags::NOREPLACE,
        Err(e) => return Err(e),
    };
    let stage = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let result = (|| {
        let mut remaining = MAX_ENTRIES;
        decode(stage.path(), 0, &mut remaining, &mut bytes)?;
        if !bytes.is_empty() || pack(stage.path())? != tree {
            return Err(invalid("workspace verification failed"));
        }
        renameat_with(CWD, stage.path(), CWD, root, flags)?;
        Ok(())
    })();
    if result.is_err() || flags == RenameFlags::EXCHANGE {
        // On failure this is the partial decode. After exchange it is the
        // previous checkout. Cleanup cannot change the outcome of the swap.
        let _ = make_removable(stage.path());
        let _ = stage.close();
    } else {
        let _ = stage.keep();
    }
    result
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
