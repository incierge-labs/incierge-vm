// SPDX-License-Identifier: Apache-2.0
//! The guest's port to the files in its workspace, a directory on the host.
//!
//! The guest executes `HVC #`[`HVC_IMM`] with [`READ`], [`WRITE`] or [`REMOVE`]
//! in `X0` and in `X1` the guest physical address of a descriptor in RAM. That
//! is five 64-bit words: the address and length of the path, the address and
//! length of the data or of the buffer for it, and the offset to read from. `X0`
//! returns the number of bytes read or written or, as a negative number, one of
//! the errors below.
//!
//! Paths are relative to the workspace and cannot leave it: `..` is refused, and
//! symbolic links, which a workspace may have been seeded with, are not
//! followed, wherever in a path they are.
//!
//! What the guest changes is logged to the [`VirtioTap`] by the host, as
//! [`TapEventKind::Mutation`], and paths that are refused as
//! [`TapEventKind::Denied`]. Reading is not logged. The host can have it
//! [observed](Workspace::observing) instead, to find out what a result depends on.
//!
//! When the host itself puts files into a workspace, or takes them out, the links in
//! there are no more to be trusted than when the guest does. [`Workspace::file`],
//! [`Workspace::check_replaceable`], [`Workspace::replace`], [`Workspace::place`] and
//! [`Workspace::unlink`] are for that. They refuse the same paths, since they are
//! what the device uses.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use ivm_proto::{Sha256Digest, TapEventKind};
use rustix::fs::{
    Access as Permission, AtFlags, FileType, Mode, OFlags, accessat, fstat, mkdirat, open, openat,
    renameat, unlinkat,
};
use rustix::io::Errno;
use serde_json::json;

use crate::{GuestMemoryMut, VirtioTap};

/// The immediate of the `HVC` instruction that reaches this device.
pub const HVC_IMM: u16 = 0xf5e;
/// Read from a regular file.
pub const READ: u64 = 1;
/// Create a regular file or replace its contents. Its directory must exist.
pub const WRITE: u64 = 2;
/// Remove anything but a directory.
pub const REMOVE: u64 = 3;

/// Error: there is no such function.
pub const NOT_SUPPORTED: u64 = -1i64 as u64;
/// Error: the descriptor, or something it refers to, is too long, not in RAM,
/// or, for a buffer, not in RAM the guest can write to.
pub const INVALID: u64 = -2i64 as u64;
/// Error: the path leaves the workspace, or might.
pub const PATH_DENIED: u64 = -3i64 as u64;
/// Error: there is no such file or directory.
pub const NOT_FOUND: u64 = -4i64 as u64;
/// Error: the host could not do it.
pub const FAILED: u64 = -5i64 as u64;
/// Error: the host has to drain the log first.
pub const LOG_FULL: u64 = -6i64 as u64;

/// Size of a descriptor, in bytes.
pub const DESCRIPTOR_LEN: usize = 40;
/// The longest path, in bytes.
pub const MAX_PATH: u64 = 1024;
/// The most data one call reads or writes, in bytes.
pub const MAX_DATA: u64 = 64 << 10;

/// The most paths that [`Access`] has of either kind. A guest that uses more is
/// [irregular](Access::irregular): the host only knows a part of what it depends on.
pub const MAX_OBSERVED: usize = 4096;
/// The longest file whose contents are observed, in bytes. A guest that reads from a longer
/// one is [irregular](Access::irregular), too.
pub const MAX_OBSERVED_FILE: u64 = 16 << 20;

/// The workspace of one VM.
#[derive(Debug)]
pub struct Workspace {
    root: OwnedFd,
    /// If anybody wants to know.
    observation: Option<Mutex<Observation>>,
}

#[derive(Debug, Default)]
struct Observation {
    access: Access,
    /// Device and inode of files written through the guest port.
    written: BTreeSet<(u64, u64)>,
    /// A missing path has no descriptor with which to rule out an alias.
    folded_writes: BTreeSet<String>,
}

impl Observation {
    /// An alias of a guest output cannot identify an original input.
    fn input_digest(&self, file: &File) -> Option<Sha256Digest> {
        let metadata = file.metadata().ok()?;
        if self.written.contains(&(metadata.dev(), metadata.ino()))
            || metadata.len() > MAX_OBSERVED_FILE
        {
            return None;
        }
        let mut contents = Vec::new();
        // It can grow in the meantime.
        file.take(MAX_OBSERVED_FILE + 1)
            .read_to_end(&mut contents)
            .ok()?;
        (contents.len() as u64 <= MAX_OBSERVED_FILE).then(|| Sha256Digest::of(&contents))
    }
}

/// What a guest has done with the files, as the host has seen it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Access {
    /// The files that what the guest does can depend on, as they were when it
    /// got to them first, or `None` if there was none. Without those that it had
    /// written itself by then.
    pub reads: BTreeMap<String, Option<Sha256Digest>>,
    /// The files that it has written or removed.
    pub writes: BTreeSet<String>,
    /// A failure or an ambiguous file alias may leave dependencies out of `reads`.
    pub irregular: bool,
}

/// Why a call failed.
enum Failure {
    Denied(&'static str),
    Os(io::Error),
}

impl From<Errno> for Failure {
    fn from(errno: Errno) -> Self {
        match errno {
            // What a component that is a symbolic link results in, or one that
            // is a file but should be a directory.
            Errno::LOOP | Errno::NOTDIR => Self::Denied("a component is not a directory or file"),
            errno => Self::Os(errno.into()),
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Os(error)
    }
}

impl From<Failure> for io::Error {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Denied(reason) => Self::new(io::ErrorKind::PermissionDenied, reason),
            Failure::Os(error) => error,
        }
    }
}

impl Failure {
    fn code(&self) -> u64 {
        match self {
            Self::Denied(_) => PATH_DENIED,
            Self::Os(e) if e.kind() == io::ErrorKind::NotFound => NOT_FOUND,
            Self::Os(_) => FAILED,
        }
    }

    fn reason(&self) -> String {
        match self {
            Self::Denied(reason) => (*reason).into(),
            Self::Os(error) => error.to_string(),
        }
    }
}

struct Request {
    path: String,
    data: u64,
    data_len: usize,
    offset: u64,
}

impl Workspace {
    /// Give the guest access to the directory `root` and what is below it. If
    /// another directory takes its place, this still refers to the old one.
    pub fn open(root: &Path) -> io::Result<Self> {
        let root = open(root, DIRECTORY, Mode::empty())?;
        Ok(Self {
            root,
            observation: None,
        })
    }

    /// Like [`Self::open`], and keep a record of what the guest accesses.
    pub fn observing(root: &Path) -> io::Result<Self> {
        Ok(Self {
            observation: Some(Mutex::default()),
            ..Self::open(root)?
        })
    }

    /// Open a regular file to read it.
    pub fn file(&self, path: &str) -> io::Result<File> {
        Ok(self.open_file(path, OFlags::RDONLY)?)
    }

    /// Check the target and its parent without creating the staging file.
    pub fn check_replaceable(&self, path: &str) -> io::Result<()> {
        let (parent, name) = self.parent(path)?;
        Self::replace_mode(parent.as_ref().unwrap_or(&self.root), name)?;
        Ok(())
    }

    fn replace_mode(parent: &OwnedFd, name: &str) -> Result<Option<Mode>, Failure> {
        let create = Permission::WRITE_OK | Permission::EXEC_OK;
        accessat(parent, ".", create, AtFlags::EACCESS)?;
        match Self::open_file_at(parent, name, OFlags::WRONLY) {
            Ok(file) => Ok(Some(Mode::from_raw_mode(fstat(file)?.st_mode & 0o777))),
            Err(Failure::Os(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(other) => Err(other),
        }
    }

    /// Atomically publish a host replacement. A short write or failed sync leaves
    /// the previous entry intact. Guest WRITE retains its in-place alias semantics.
    pub fn replace(&self, path: &str, data: &[u8]) -> io::Result<()> {
        let (parent, name) = self.parent(path)?;
        let parent = parent.as_ref().unwrap_or(&self.root);
        let mode = Self::replace_mode(parent, name)?;
        let staged = format!(".ivm-{}", ivm_proto::try_random_hex()?);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let initial = mode.unwrap_or_else(|| Mode::from_raw_mode(0o644));
        let mut file = File::from(openat(parent, staged.as_str(), flags, initial)?);
        let mut publish = || -> io::Result<()> {
            file.write_all(data)?;
            if let Some(mode) = mode {
                rustix::fs::fchmod(&file, mode)?;
            }
            file.sync_all()?;
            Ok(renameat(parent, staged.as_str(), parent, name)?)
        };
        publish().inspect_err(|_| {
            let _ = unlinkat(parent, staged.as_str(), AtFlags::empty());
        })
    }

    /// Like [`Self::replace`], and create the directories that are missing.
    pub fn place(&self, path: &str, data: &[u8]) -> io::Result<()> {
        check_plain(path)?;
        for (end, _) in path.match_indices('/') {
            let (parent, name) = self.parent(&path[..end])?;
            let parent = parent.as_ref().unwrap_or(&self.root);
            match mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
                // If it is something else, it is refused when it is opened.
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.replace(path, data)
    }

    /// Remove anything but a directory. Of a symbolic link, this removes the link.
    pub fn unlink(&self, path: &str) -> io::Result<()> {
        Ok(self.remove(path)?)
    }

    /// What was accessed so far. `None` unless this is [observing](Self::observing).
    pub fn access(&self) -> Option<Access> {
        let observation = self.observation.as_ref()?;
        let observation = observation.lock().unwrap_or_else(PoisonError::into_inner);
        Some(observation.access.clone())
    }

    fn observe(&self, note: impl FnOnce(&mut Observation)) {
        if let Some(observation) = &self.observation {
            note(&mut observation.lock().unwrap_or_else(PoisonError::into_inner));
        }
    }

    /// Hash the same open file the guest reads, even if its name changes.
    fn observe_read(&self, path: &str) -> Result<File, Failure> {
        let opened = self.open_file(path, OFlags::RDONLY);
        self.observe(|observation| {
            let access = &mut observation.access;
            if access.writes.contains(path) || access.reads.contains_key(path) {
                return;
            }
            if access.reads.len() >= MAX_OBSERVED {
                access.irregular = true;
                return;
            }
            let digest = match &opened {
                Ok(file) => {
                    let Some(digest) = observation.input_digest(file) else {
                        observation.access.irregular = true;
                        return;
                    };
                    Some(digest)
                }
                Err(Failure::Os(e))
                    if e.kind() == io::ErrorKind::NotFound
                        && !observation.folded_writes.contains(&path.to_lowercase()) =>
                {
                    None
                }
                Err(_) => {
                    observation.access.irregular = true;
                    return;
                }
            };
            observation.access.reads.insert(path.into(), digest);
        });
        opened
    }

    fn observe_write(&self, path: &str, file: Option<&File>) {
        self.observe(|observation| {
            let access = &mut observation.access;
            if access.writes.len() < MAX_OBSERVED {
                access.writes.insert(path.into());
                observation.folded_writes.insert(path.to_lowercase());
            } else if !access.writes.contains(path) {
                access.irregular = true;
                return;
            }
            if let Some(file) = file {
                let Ok(metadata) = file.metadata() else {
                    access.irregular = true;
                    return;
                };
                let id = (metadata.dev(), metadata.ino());
                if observation.written.len() < MAX_OBSERVED {
                    observation.written.insert(id);
                } else if !observation.written.contains(&id) {
                    access.irregular = true;
                }
            }
        });
    }

    /// Serve `HVC #`[`HVC_IMM`]. `args` are `X0` to `X7`; the result is for
    /// `X0`.
    pub fn hypercall(
        &self,
        memory: &impl GuestMemoryMut,
        tap: &mut VirtioTap,
        args: &[u64; 8],
    ) -> u64 {
        let [function, descriptor, ..] = *args;
        let deny = |tap: &mut VirtioTap, path: Option<&str>, reason: &str| {
            tap.observe(
                TapEventKind::Denied,
                json!({"denied": "workspace", "function": function, "path": path, "reason": reason}),
            );
        };
        // Until it turns out that it is not.
        let mut was_irregular = false;
        self.observe(|obs| was_irregular = std::mem::replace(&mut obs.access.irregular, true));
        if !matches!(function, READ | WRITE | REMOVE) {
            deny(tap, None, "there is no such function");
            return NOT_SUPPORTED;
        }
        let request = match Request::read(memory, descriptor) {
            Ok(request) => request,
            Err(reason) => {
                deny(tap, None, reason);
                return INVALID;
            }
        };
        // Whatever happens next, there is a slot to log it.
        if tap.room() < 1 {
            return LOG_FULL;
        }
        let path = request.path.as_str();
        self.observe(|obs| obs.access.irregular = was_irregular);
        if function == REMOVE && self.observation.is_some() {
            // The result of removing a file depends on what was there.
            let _ = self.observe_read(path);
        }
        let result = match function {
            READ => {
                let len = request.data_len;
                if len > 0 && !memory.is_writable(request.data, len) {
                    self.observe(|obs| obs.access.irregular = true);
                    deny(tap, Some(path), "the buffer is not in writable RAM");
                    return INVALID;
                }
                self.read(path, request.offset, len).map(|data| {
                    if !data.is_empty() && !memory.write(request.data, &data) {
                        self.observe(|obs| obs.access.irregular = true);
                        deny(tap, Some(path), "guest response write failed");
                        return INVALID;
                    }
                    data.len() as u64
                })
            }
            WRITE => {
                let mut data = vec![0; request.data_len];
                if !data.is_empty() && !memory.read(request.data, &mut data) {
                    self.observe(|obs| obs.access.irregular = true);
                    deny(tap, Some(path), "the data is not in RAM");
                    return INVALID;
                }
                self.write(path, &data).map(|file| {
                    self.observe_write(path, Some(&file));
                    let sha256 = Sha256Digest::of(&data);
                    tap.observe(
                        TapEventKind::Mutation,
                        json!({"write": path, "len": data.len(), "sha256": sha256}),
                    );
                    data.len() as u64
                })
            }
            _ => self.remove(path).map(|()| {
                self.observe_write(path, None);
                tap.observe(TapEventKind::Mutation, json!({"remove": path}));
                0
            }),
        };
        result.unwrap_or_else(|failure| {
            // That there is no such file is known from `reads`, but not that there
            // is no directory to write to.
            if failure.code() != NOT_FOUND || function == WRITE {
                self.observe(|obs| obs.access.irregular = true);
            }
            let reason = failure.reason();
            match failure {
                Failure::Denied(_) => deny(tap, Some(path), &reason),
                // It may have been written in part.
                Failure::Os(_) if function == WRITE => {
                    tap.observe(
                        TapEventKind::Mutation,
                        json!({"write": path, "failed": reason}),
                    );
                }
                Failure::Os(_) => {}
            }
            failure.code()
        })
    }

    fn read(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, Failure> {
        let file = self.observe_read(path)?;
        let mut data = vec![0; len];
        let mut filled = 0;
        while filled < len {
            let Some(at) = offset.checked_add(filled as u64) else {
                break;
            };
            match file.read_at(&mut data[filled..], at) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        data.truncate(filled);
        Ok(data)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<File, Failure> {
        let mut file = self.open_file(path, OFlags::WRONLY | OFlags::CREATE)?;
        // Only now that it is known to be a regular file.
        file.set_len(0)?;
        file.write_all(data)?;
        Ok(file)
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        let (parent, name) = self.parent(path)?;
        let parent = parent.as_ref().unwrap_or(&self.root);
        // Of a symbolic link, this removes the link.
        Ok(unlinkat(parent, name, AtFlags::empty())?)
    }

    fn open_file(&self, path: &str, flags: OFlags) -> Result<File, Failure> {
        let (parent, name) = self.parent(path)?;
        let parent = parent.as_ref().unwrap_or(&self.root);
        Self::open_file_at(parent, name, flags)
    }

    fn open_file_at(parent: &OwnedFd, name: &str, flags: OFlags) -> Result<File, Failure> {
        // Opening a FIFO would block.
        let flags = flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = openat(parent, name, flags, Mode::from_raw_mode(0o644))?;
        if FileType::from_raw_mode(fstat(&file)?.st_mode) != FileType::RegularFile {
            return Err(Failure::Denied("it is not a regular file"));
        }
        Ok(file.into())
    }

    /// The directory that `path` is in, unless that is the root, and its name
    /// there.
    fn parent<'a>(&self, path: &'a str) -> Result<(Option<OwnedFd>, &'a str), Failure> {
        check_plain(path)?;
        let Some((directories, name)) = path.rsplit_once('/') else {
            return Ok((None, path));
        };
        let mut parent = None;
        for directory in directories.split('/') {
            let from = parent.as_ref().unwrap_or(&self.root);
            parent = Some(openat(from, directory, DIRECTORY, Mode::empty())?);
        }
        Ok((parent, name))
    }
}

fn check_plain(path: &str) -> Result<(), Failure> {
    let proper = |name: &str| !matches!(name, "" | "." | "..") && !name.contains('\0');
    match path.split('/').all(proper) {
        true => Ok(()),
        false => Err(Failure::Denied("it is not a plain relative path")),
    }
}

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

impl Request {
    fn read(memory: &impl GuestMemoryMut, descriptor: u64) -> Result<Self, &'static str> {
        let mut bytes = [0; DESCRIPTOR_LEN];
        if !memory.read(descriptor, &mut bytes) {
            return Err("the descriptor is not in RAM");
        }
        let mut words = [0; DESCRIPTOR_LEN / 8];
        for (word, bytes) in words.iter_mut().zip(bytes.as_chunks().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        let [path, path_len, data, data_len, offset] = words;
        if path_len > MAX_PATH || data_len > MAX_DATA {
            return Err("the path or the data is too long");
        }
        let mut name = vec![0; path_len as usize];
        if !name.is_empty() && !memory.read(path, &mut name) {
            return Err("the path is not in RAM");
        }
        Ok(Self {
            path: String::from_utf8(name).map_err(|_| "the path is not UTF-8")?,
            data,
            data_len: data_len as usize,
            offset,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::fs::symlink;

    use ivm_proto::{TapEvent, VmId, verify_tap_events};
    use tempfile::TempDir;

    use super::*;
    use crate::GuestMemory;

    /// RAM from address 0 on, of which the guest can write to the second half.
    struct Ram(RefCell<Vec<u8>>);

    const PATH: usize = 0x100;
    const DATA: usize = 0x1000;
    const SIZE: usize = 0x2000;

    impl GuestMemory for Ram {
        fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
            let ram = self.0.borrow();
            let source = ram.get(ipa as usize..).and_then(|r| r.get(..buf.len()));
            source.map(|s| buf.copy_from_slice(s)).is_some()
        }
    }

    impl GuestMemoryMut for Ram {
        fn is_writable(&self, ipa: u64, len: usize) -> bool {
            let end = ipa.checked_add(len as u64);
            ipa >= DATA as u64 && end.is_some_and(|end| end <= SIZE as u64)
        }

        fn write(&self, ipa: u64, data: &[u8]) -> bool {
            let writable = self.is_writable(ipa, data.len());
            if writable {
                self.0.borrow_mut()[ipa as usize..][..data.len()].copy_from_slice(data);
            }
            writable
        }
    }

    struct Setup {
        dir: TempDir,
        workspace: Workspace,
        ram: Ram,
        tap: VirtioTap,
    }

    /// `ws` is the workspace, and `outside` a file next to it.
    fn setup() -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("ws");
        fs::create_dir_all(root.join("d")).unwrap();
        fs::write(root.join("d/f"), "content").unwrap();
        fs::write(dir.path().join("outside"), "host").unwrap();
        Setup {
            workspace: Workspace::open(&root).unwrap(),
            dir,
            ram: Ram(RefCell::new(vec![0; SIZE])),
            tap: VirtioTap::new(VmId::new("vm").unwrap(), 64),
        }
    }

    impl Setup {
        fn call(&mut self, function: u64, path: &str, words: [u64; 3]) -> u64 {
            let [data, data_len, offset] = words;
            let words = [PATH as u64, path.len() as u64, data, data_len, offset];
            let mut ram = self.ram.0.borrow_mut();
            ram[..DESCRIPTOR_LEN].copy_from_slice(&words.map(u64::to_le_bytes).concat());
            ram[PATH..][..path.len()].copy_from_slice(path.as_bytes());
            drop(ram);
            let args = [function, 0, 0, 0, 0, 0, 0, 0];
            self.workspace.hypercall(&self.ram, &mut self.tap, &args)
        }

        fn read(&mut self, path: &str, len: u64, offset: u64) -> Result<Vec<u8>, u64> {
            let n = self.call(READ, path, [DATA as u64, len, offset]);
            if n.cast_signed() < 0 {
                return Err(n);
            }
            Ok(self.ram.0.borrow()[DATA..][..n as usize].to_vec())
        }

        fn write(&mut self, path: &str, data: &str) -> u64 {
            self.ram.0.borrow_mut()[DATA..][..data.len()].copy_from_slice(data.as_bytes());
            self.call(WRITE, path, [DATA as u64, data.len() as u64, 0])
        }

        fn log(&mut self) -> Vec<TapEvent> {
            let log = self.tap.drain();
            assert_eq!(verify_tap_events(&log), Ok(()));
            log
        }
    }

    #[test]
    fn files_are_read_replaced_and_removed_and_changes_are_logged() {
        let mut s = setup();
        assert_eq!(s.read("d/f", 100, 0).unwrap(), b"content");
        assert_eq!(s.read("d/f", 3, 2).unwrap(), b"nte");
        assert_eq!(s.read("d/f", 3, 7).unwrap(), b"");
        assert_eq!(s.read("d/f", 3, u64::MAX), Err(FAILED));
        assert_eq!(s.read("d/none", 3, 0), Err(NOT_FOUND));
        assert_eq!(s.log(), [], "nothing has changed");

        assert_eq!(s.write("d/f", "new"), 3);
        assert_eq!(s.write("g", ""), 0);
        assert_eq!(s.write("none/f", "x"), NOT_FOUND);
        assert_eq!(s.read("d/f", 100, 0).unwrap(), b"new");
        assert_eq!(s.call(REMOVE, "g", [0; 3]), 0);
        assert_eq!(s.call(REMOVE, "g", [0; 3]), NOT_FOUND);
        assert_ne!(s.call(REMOVE, "d", [0; 3]).cast_signed(), 0);
        assert!(s.dir.path().join("ws/d/f").exists());
        assert!(!s.dir.path().join("ws/g").exists());
        let log = s.log();
        assert!(log.iter().all(|e| e.kind == TapEventKind::Mutation));
        let first: serde_json::Value = serde_json::from_slice(&log[0].payload).unwrap();
        assert_eq!(
            first,
            json!({"write": "d/f", "len": 3, "sha256": Sha256Digest::of(b"new")})
        );
        assert_eq!(log.len(), 4);
    }

    #[test]
    fn failed_read_delivery_marks_the_observation_irregular() {
        let mut s = setup();
        s.workspace = Workspace::observing(&s.dir.path().join("ws")).unwrap();
        assert_eq!(s.read("d/f", 3, 0).unwrap(), b"con");
        assert!(!s.workspace.access().unwrap().irregular);
        s.ram.0.borrow_mut()[DATA..DATA + 3].fill(0);
        let memory = crate::testing::RejectWrite(&s.ram);
        let args = [READ, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(s.workspace.hypercall(&memory, &mut s.tap, &args), INVALID);
        assert_eq!(&s.ram.0.borrow()[DATA..DATA + 3], &[0; 3]);
        assert!(s.workspace.access().unwrap().irregular);
        assert_eq!(s.log()[0].kind, TapEventKind::Denied);
    }

    #[test]
    fn buffers_that_go_beyond_all_addresses_are_refused() {
        let mut s = setup();
        for data in [u64::MAX, u64::MAX - 1, SIZE as u64 - 1] {
            assert_eq!(s.call(READ, "d/f", [data, 2, 0]), INVALID, "{data:#x}");
            assert_eq!(s.call(WRITE, "d/f", [data, 2, 0]), INVALID, "{data:#x}");
        }
        let log = s.log();
        assert_eq!(log.len(), 6, "each of them is logged");
        assert!(log.iter().all(|e| e.kind == TapEventKind::Denied));
        // Control: one that ends where RAM does is fine.
        assert_eq!(s.call(READ, "d/f", [SIZE as u64 - 2, 2, 0]), 2);
        assert_eq!(s.ram.0.borrow()[SIZE - 2..], *b"co");
    }

    #[test]
    fn what_a_guest_depends_on_is_observed_and_what_it_made_itself_is_not() {
        let mut s = setup();
        assert_eq!(s.workspace.access(), None);
        let root = s.dir.path().join("ws");
        s.workspace = Workspace::observing(&root).unwrap();
        // In parts, which is one file still, and then replaced.
        s.read("d/f", 3, 0).unwrap();
        s.read("d/f", 3, 3).unwrap();
        s.write("d/f", "new");
        s.read("d/f", 3, 0).unwrap();
        assert_eq!(s.read("absent", 3, 0), Err(NOT_FOUND));
        s.write("made", "x");
        s.read("made", 1, 0).unwrap();
        s.call(REMOVE, "made", [0; 3]);
        let access = s.workspace.access().unwrap();
        let reads = [
            ("absent".into(), None),
            ("d/f".into(), Some(Sha256Digest::of(b"content"))),
        ];
        assert_eq!(access.reads, reads.into());
        assert_eq!(access.writes, ["d/f", "made"].map(String::from).into());
        assert!(!access.irregular);

        // Whatever the guest learns otherwise makes the record incomplete.
        let irregular: [&dyn Fn(&mut Setup); 4] = [
            &|s| assert_eq!(s.read("../outside", 1, 0), Err(PATH_DENIED)),
            &|s| assert_eq!(s.write("none/f", "x"), NOT_FOUND),
            &|s| assert_eq!(s.call(9, "d/f", [0; 3]), NOT_SUPPORTED),
            &|s| assert_eq!(s.read("d/f", MAX_DATA + 1, 0), Err(INVALID)),
        ];
        for (n, call) in irregular.iter().enumerate() {
            s.workspace = Workspace::observing(&root).unwrap();
            call(&mut s);
            assert!(s.workspace.access().unwrap().irregular, "case {n}");
            s.read("d/f", 1, 0).unwrap();
            assert!(s.workspace.access().unwrap().irregular, "case {n}, later");
        }
    }

    #[test]
    fn observations_distinguish_written_files_from_distinct_inputs_on_this_volume() {
        let mut s = setup();
        let root = s.dir.path().join("ws");
        fs::write(root.join("result"), b"original").unwrap();
        let aliases = root.join("Result").exists();
        s.workspace = Workspace::observing(&root).unwrap();
        assert_eq!(s.write("Result", "output"), 6);
        assert_eq!(s.read("Result", 10, 0).unwrap(), b"output");
        let access = s.workspace.access().unwrap();
        assert!(access.reads.is_empty() && !access.irregular);
        assert_eq!(access.writes, ["Result".to_string()].into());
        assert_eq!(s.read("d/f", 10, 0).unwrap(), b"content");
        let bytes = s.read("result", 10, 0).unwrap();
        let access = s.workspace.access().unwrap();
        assert_eq!(access.reads["d/f"], Some(Sha256Digest::of(b"content")));
        if aliases {
            assert_eq!(bytes, b"output");
            assert!(!access.reads.contains_key("result"));
            assert!(access.irregular);
        } else {
            assert_eq!(bytes, b"original");
            assert_eq!(access.reads["result"], Some(Sha256Digest::of(b"original")));
            assert!(!access.irregular);
        }
    }

    #[test]
    fn aliases_of_written_or_removed_files_are_not_new_inputs() {
        let mut s = setup();
        let root = s.dir.path().join("ws");
        fs::hard_link(root.join("d/f"), root.join("alias")).unwrap();
        s.workspace = Workspace::observing(&root).unwrap();
        assert_eq!(s.read("d/f", 10, 0).unwrap(), b"content");
        assert_eq!(s.write("d/f", "new"), 3);
        assert_eq!(s.read("alias", 10, 0).unwrap(), b"new");
        let access = s.workspace.access().unwrap();
        assert_eq!(access.reads["d/f"], Some(Sha256Digest::of(b"content")));
        assert!(!access.reads.contains_key("alias"));
        assert!(access.irregular);

        s.workspace = Workspace::observing(&root).unwrap();
        assert_eq!(s.write("Result", "made"), 4);
        assert_eq!(s.call(REMOVE, "Result", [0; 3]), 0);
        assert!(!s.workspace.access().unwrap().irregular);
        assert_eq!(s.read("result", 10, 0), Err(NOT_FOUND));
        let access = s.workspace.access().unwrap();
        assert!(access.irregular && access.reads.is_empty());
    }

    #[test]
    fn a_guest_cannot_have_the_host_remember_ever_more_paths() {
        let mut s = setup();
        s.workspace = Workspace::observing(s.dir.path()).unwrap();
        for n in 0..MAX_OBSERVED {
            assert_eq!(s.read(&format!("no-{n}"), 0, 0), Err(NOT_FOUND));
        }
        let access = s.workspace.access().unwrap();
        assert_eq!(
            (access.reads.len(), access.irregular),
            (MAX_OBSERVED, false)
        );
        // What is known already is no news, but one more is.
        assert_eq!(s.read("no-0", 0, 0), Err(NOT_FOUND));
        assert!(!s.workspace.access().unwrap().irregular);
        assert_eq!(s.read("one-more", 0, 0), Err(NOT_FOUND));
        let access = s.workspace.access().unwrap();
        assert_eq!((access.reads.len(), access.irregular), (MAX_OBSERVED, true));
    }

    #[test]
    fn a_file_that_is_too_long_is_read_but_not_observed() {
        let mut s = setup();
        let root = s.dir.path().join("ws");
        // Neither takes up any space, and the second could not be held in memory.
        for (name, len) in [("longest", MAX_OBSERVED_FILE), ("sparse", 1 << 40)] {
            fs::File::create(root.join(name))
                .unwrap()
                .set_len(len)
                .unwrap();
        }
        s.workspace = Workspace::observing(&root).unwrap();
        assert_eq!(s.read("longest", 1, 0).unwrap(), [0]);
        let access = s.workspace.access().unwrap();
        assert!(access.reads.contains_key("longest") && !access.irregular);
        assert_eq!(s.read("sparse", 1, 0).unwrap(), [0]);
        let access = s.workspace.access().unwrap();
        assert!(!access.reads.contains_key("sparse") && access.irregular);
    }

    #[test]
    fn no_path_leaves_the_workspace() {
        let mut s = setup();
        let root = s.dir.path().join("ws");
        symlink("../outside", root.join("link")).unwrap();
        symlink("..", root.join("up")).unwrap();
        symlink("d", root.join("inside")).unwrap();
        let outside = s.dir.path().join("outside");
        let absolute = outside.to_str().unwrap();
        let paths = [
            "../outside",
            "d/../../outside",
            "link",
            "up/outside",
            "inside/f",
            absolute,
            "",
            ".",
            "d/",
            "d//f",
            "d/f\0",
            "d/f/g",
        ];
        for path in paths {
            assert_eq!(s.read(path, 100, 0), Err(PATH_DENIED), "read {path:?}");
            assert_eq!(s.write(path, "guest"), PATH_DENIED, "write {path:?}");
            let log = s.log();
            assert_eq!(log.len(), 2);
            assert!(log.iter().all(|e| e.kind == TapEventKind::Denied));
        }
        for path in ["../outside", "up/outside", absolute] {
            assert_eq!(s.call(REMOVE, path, [0; 3]), PATH_DENIED);
        }
        assert_eq!(fs::read(&outside).unwrap(), b"host");
        // Removing a link spares what it points to.
        assert_eq!(s.call(REMOVE, "link", [0; 3]), 0);
        assert!(outside.exists());
    }

    #[test]
    fn the_host_does_not_follow_links_in_a_workspace_either() {
        let s = setup();
        let root = s.dir.path().join("ws");
        let outside = s.dir.path().join("outside");
        fs::create_dir(s.dir.path().join("host")).unwrap();
        fs::write(s.dir.path().join("host/f"), "host").unwrap();
        symlink(&outside, root.join("link")).unwrap();
        symlink("../new", root.join("dangling")).unwrap();
        symlink("d/f", root.join("inside")).unwrap();
        symlink("../host", root.join("up")).unwrap();
        symlink("d", root.join("same")).unwrap();
        let mut mkfifo = std::process::Command::new("/usr/bin/mkfifo");
        assert!(mkfifo.arg(root.join("fifo")).status().unwrap().success());
        let w = &s.workspace;
        let links = ["link", "dangling", "inside", "up/f", "up/new", "same/f"];
        for path in links
            .into_iter()
            .chain(["../outside", "", "d", "fifo", "d//f", "new/../x"])
        {
            assert!(w.file(path).is_err(), "read {path:?}");
            assert!(w.check_replaceable(path).is_err(), "check {path:?}");
            assert!(w.replace(path, b"guest").is_err(), "replace {path:?}");
            assert!(w.place(path, b"guest").is_err(), "place {path:?}");
        }
        for path in links {
            let denied = w.replace(path, b"guest").unwrap_err();
            assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied, "{path}");
        }
        for path in ["up/f", "up/sub/f", "same/f", "../outside"] {
            assert!(w.unlink(path).is_err(), "unlink {path:?}");
            assert!(w.place(path, b"guest").is_err(), "place {path:?}");
        }
        assert_eq!(fs::read(&outside).unwrap(), b"host");
        assert_eq!(fs::read(s.dir.path().join("host/f")).unwrap(), b"host");
        assert_eq!(fs::read_dir(s.dir.path().join("host")).unwrap().count(), 1);
        assert!(!s.dir.path().join("new").exists());
        assert_eq!(fs::read(root.join("d/f")).unwrap(), b"content");

        // What is not a link works.
        let read = |path: &str| io::read_to_string(w.file(path).unwrap()).unwrap();
        w.check_replaceable("d/f").unwrap();
        w.check_replaceable("d/new").unwrap();
        assert_eq!(read("d/f"), "content", "checking has changed nothing");
        assert!(!root.join("d/new").exists());
        assert!(w.check_replaceable("none/f").is_err());
        assert!(w.replace("none/f", b"x").is_err());
        w.replace("d/f", b"y").unwrap();
        w.place("a/b/f", b"z").unwrap();
        w.place("a/b/g", b"").unwrap();
        assert_eq!((read("d/f"), read("a/b/f")), ("y".into(), "z".into()));
        w.unlink("d/f").unwrap();
        assert!(!root.join("d/f").exists());
        // Of a link itself, only the link goes.
        w.unlink("link").unwrap();
        assert!(outside.exists() && !root.join("link").is_symlink());
    }

    #[test]
    fn requests_outside_of_ram_or_limits_change_nothing() {
        let mut s = setup();
        let (data, end) = (DATA as u64, SIZE as u64);
        let bad = [
            (WRITE, [end - 1, 2, 0]),
            (WRITE, [data, MAX_DATA + 1, 0]),
            (READ, [end - 1, 2, 0]),
            // The guest cannot write there, so neither may the device.
            (READ, [0, 7, 0]),
            (READ, [data, u64::MAX, 0]),
        ];
        for (function, words) in bad {
            assert_eq!(s.call(function, "d/f", words), INVALID, "{words:?}");
        }
        assert_eq!(s.call(4, "d/f", [data, 1, 0]), NOT_SUPPORTED);
        let args = [READ, end - 1, 0, 0, 0, 0, 0, 0];
        assert_eq!(s.workspace.hypercall(&s.ram, &mut s.tap, &args), INVALID);
        let log = s.log();
        assert_eq!(log.len(), 7);
        assert!(log.iter().all(|e| e.kind == TapEventKind::Denied));

        // What cannot be logged is not done.
        s.tap = VirtioTap::new(VmId::new("vm").unwrap(), 2);
        s.tap.observe(TapEventKind::Lifecycle, json!(1));
        s.tap.observe(TapEventKind::Lifecycle, json!(2));
        assert_eq!(s.write("d/f", "x"), LOG_FULL);
        assert_eq!(fs::read(s.dir.path().join("ws/d/f")).unwrap(), b"content");
    }

    #[test]
    fn host_replacement_publishes_a_complete_new_file() {
        let s = setup();
        let old = s.workspace.file("d/f").unwrap();
        rustix::fs::fchmod(&old, Mode::from_raw_mode(0o750)).unwrap();
        s.workspace.replace("d/f", b"replacement").unwrap();
        let new = s.workspace.file("d/f").unwrap();
        assert_eq!(new.metadata().unwrap().mode() & 0o777, 0o750);
        assert_eq!(io::read_to_string(old).unwrap(), "content");
        assert_eq!(io::read_to_string(new).unwrap(), "replacement");
        assert_eq!(fs::read_dir(s.dir.path().join("ws/d")).unwrap().count(), 1);
    }

    #[test]
    fn a_missing_file_is_replaceable_only_where_one_can_be_created() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let closed = dir.path().join("closed");
        fs::create_dir(&closed).unwrap();
        let workspace = Workspace::open(dir.path()).unwrap();
        workspace.check_replaceable("closed/new").unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o555)).unwrap();
        let checked = workspace.check_replaceable("closed/new");
        let replaced = workspace.replace("closed/new", b"x");
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
        // For root, both work.
        assert_eq!(checked.is_ok(), replaced.is_ok());
    }
}
