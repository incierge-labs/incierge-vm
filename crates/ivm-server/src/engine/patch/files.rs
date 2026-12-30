// SPDX-License-Identifier: Apache-2.0
//! One file of a workspace, for the host to read and replace.
//!
//! Resolve guest paths one component at a time without following links. Only the host
//! chooses the storage for a pending backup. A process can outlive its command, so the
//! file being replaced must still be the one that was read.

use std::fs::{File, Metadata, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use ivm_proto::{ActionableRefusal, RefusalCode, random_hex};
use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, RenameFlags, fsync, mkdirat, openat, renameat, renameat_with,
    unlinkat,
};
use rustix::io::Errno;

use super::super::{Refusable, invalid};

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);
const DIRECTORY: OFlags = READ.union(OFlags::DIRECTORY);
const CREATE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

const MAX_PATH: usize = 1024;
/// As deep as a workspace can be handed to a guest.
const MAX_DEPTH: usize = 128;
/// Bound the amount read into memory for a single edit.
const MAX_FILE: u64 = 64 << 20;
const NEW_FILE: u32 = 0o644;

/// What changes with a file, or with its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    file: (u64, u64),
    mode: u32,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    fn of(meta: &Metadata) -> Self {
        Self {
            file: (meta.dev(), meta.ino()),
            mode: meta.mode() & 0o777,
            len: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

/// A file as it was read.
pub(super) struct Original {
    pub bytes: Vec<u8>,
    stamp: Stamp,
}

/// The Linux backend can exchange the entire workspace during a check. Keep the
/// original inode beside the workspace, out of both guest imports and recorded trees.
#[derive(Debug)]
struct Backup {
    dir: OwnedFd,
    name: String,
    stamp: Stamp,
}

#[derive(Debug)]
#[must_use]
pub(super) struct Undo {
    backup: Option<Backup>,
    created: Vec<usize>,
}

impl Undo {
    /// Only a durable edit can give up its original file.
    pub fn finish(self) -> Refusable<()> {
        if let Some(backup) = self.backup {
            unlinkat(&backup.dir, backup.name.as_str(), AtFlags::empty()).map_err(|e| {
                ActionableRefusal::unmeasurable(format!(
                    "edit already recorded but the backup could not be removed ({e})"
                ))
            })?;
        }
        Ok(())
    }
}

fn sync_dir(dir: &OwnedFd) -> Refusable<()> {
    fsync(dir).map_err(|e| io_error(e.into()))
}

/// A name in a workspace, whether or not there is a file.
pub(super) struct Slot {
    root: PathBuf,
    path: String,
    /// At least one.
    parts: Vec<String>,
}

fn io_error(e: io::Error) -> ActionableRefusal {
    let code = match e.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => RefusalCode::ResourceExhausted,
        _ => RefusalCode::Internal,
    };
    ActionableRefusal::new(code, format!("cannot edit the workspace: {e}"))
}

/// Split a path that has to stay in the workspace whatever is in there.
pub(super) fn components(path: &str) -> Refusable<Vec<String>> {
    let parts: Vec<String> = path.split('/').map(String::from).collect();
    let is_plain = |part: &String| !matches!(part.as_str(), "" | "." | "..");
    if path.contains('\0') || !parts.iter().all(is_plain) {
        return Err(invalid(
            "the path must be relative to the workspace, without empty, `.` or `..` components",
        ));
    }
    if path.len() > MAX_PATH || parts.len() > MAX_DEPTH {
        return Err(invalid("the path is too long"));
    }
    Ok(parts)
}

impl Slot {
    pub fn new(root: PathBuf, path: &str) -> Refusable<Self> {
        Ok(Self {
            root,
            path: path.into(),
            parts: components(path)?,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    fn name(&self) -> &str {
        &self.parts[self.parts.len() - 1]
    }

    fn parents(&self) -> &[String] {
        &self.parts[..self.parts.len() - 1]
    }

    fn refuse(&self, part: &str, e: Errno) -> ActionableRefusal {
        let path = &self.path;
        match e {
            Errno::LOOP | Errno::NOTDIR => invalid(format!(
                "{path}: {part} is a symbolic link, or not a directory"
            )),
            Errno::ACCESS
            | Errno::PERM
            | Errno::NAMETOOLONG
            | Errno::OPNOTSUPP
            | Errno::NXIO
            | Errno::ILSEQ => invalid(format!("{path}: {part}: {e}")),
            e => io_error(e.into()),
        }
    }

    fn raced(&self) -> ActionableRefusal {
        let why = format!("{} was changed by something else meanwhile", self.path);
        ActionableRefusal::unmeasurable(why)
    }

    fn open_root(&self) -> Refusable<OwnedFd> {
        openat(CWD, &self.root, DIRECTORY, Mode::empty()).map_err(|e| io_error(e.into()))
    }

    /// The directory that the first `depth` components lead to. `None` if there is none.
    fn directory(&self, depth: usize) -> Refusable<Option<OwnedFd>> {
        let mut dir = self.open_root()?;
        for part in &self.parts[..depth] {
            dir = match openat(&dir, part.as_str(), DIRECTORY, Mode::empty()) {
                Ok(next) => next,
                Err(Errno::NOENT) => return Ok(None),
                Err(e) => return Err(self.refuse(part, e)),
            };
        }
        Ok(Some(dir))
    }

    /// Open the file in its directory. Another name for it could be anywhere, so there must
    /// not be one.
    fn open(&self, dir: &OwnedFd) -> Refusable<Option<(File, Metadata)>> {
        self.open_named(dir, self.name())
    }

    fn open_named(&self, dir: &OwnedFd, name: &str) -> Refusable<Option<(File, Metadata)>> {
        let file = match openat(dir, name, READ, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(self.refuse(self.name(), e)),
        };
        let meta = file.metadata().map_err(io_error)?;
        if !meta.is_file() {
            return Err(invalid(format!("{} is not a regular file", self.path)));
        }
        if meta.nlink() != 1 {
            return Err(invalid(format!("{} has other hard links", self.path)));
        }
        Ok(Some((file, meta)))
    }

    /// Check that a file could be written here.
    pub fn check(&self) -> Refusable<()> {
        if let Some(dir) = self.directory(self.parents().len())? {
            self.open(&dir)?;
        }
        Ok(())
    }

    /// `None` if there is no file.
    pub fn read(&self) -> Refusable<Option<Original>> {
        let Some(dir) = self.directory(self.parents().len())? else {
            return Ok(None);
        };
        let Some((file, meta)) = self.open(&dir)? else {
            return Ok(None);
        };
        if meta.len() > MAX_FILE {
            let why = format!("{} exceeds {MAX_FILE} bytes", self.path);
            return Err(invalid(why));
        }
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        let stamp = Stamp::of(&meta);
        let after = file.metadata().map_err(io_error)?;
        if Stamp::of(&after) != stamp || bytes.len() as u64 != stamp.len {
            return Err(self.raced());
        }
        Ok(Some(Original { bytes, stamp }))
    }

    fn rollback_error(&self, e: ActionableRefusal) -> ActionableRefusal {
        ActionableRefusal::unmeasurable(format!("{}: rollback failed: {e}", self.path))
    }

    pub fn write(&self, before: Option<&Original>, bytes: &[u8]) -> Refusable<Undo> {
        self.write_with_sync(before, bytes, sync_dir)
    }

    fn write_with_sync(
        &self,
        before: Option<&Original>,
        bytes: &[u8],
        sync_installed: impl FnOnce(&OwnedFd) -> Refusable<()>,
    ) -> Refusable<Undo> {
        let mut created = Vec::new();
        let placed = self
            .make_parents(&mut created)
            .and_then(|dir| self.place(&dir, before, bytes, sync_installed));
        match placed {
            Ok(backup) => Ok(Undo { backup, created }),
            Err(error) => {
                self.remove_created(&created)
                    .map_err(|e| self.rollback_error(e))?;
                Err(error)
            }
        }
    }

    /// Resolve the path anew after a possible workspace exchange. A changed candidate
    /// or original makes restoration uncertain and must never yield a clean receipt.
    pub fn restore(&self, written: &[u8], undo: Undo) -> Refusable<()> {
        self.restore_checked(written, undo)
            .map_err(|e| self.rollback_error(e))
    }

    fn restore_checked(&self, written: &[u8], undo: Undo) -> Refusable<()> {
        let now = self.read()?.filter(|now| now.bytes == written);
        let now = now.ok_or_else(|| self.raced())?;
        let dir = self
            .directory(self.parents().len())?
            .ok_or_else(|| self.raced())?;
        if let Some(backup) = &undo.backup {
            let saved = self.open_named(&backup.dir, &backup.name)?;
            if saved.map(|(_, meta)| Stamp::of(&meta)) != Some(backup.stamp) {
                return Err(self.raced());
            }
        }
        self.check_same(&dir, Some(&now))?;
        let restored = self.put_back(&dir, undo.backup.as_ref());
        restored.and(self.remove_created(&undo.created))
    }

    fn put_back(&self, dir: &OwnedFd, backup: Option<&Backup>) -> Refusable<()> {
        if let Some(saved) = backup {
            renameat(&saved.dir, saved.name.as_str(), dir, self.name())
                .map_err(|e| self.refuse(self.name(), e))?;
            // Both directory entries changed. Attempt both syncs even if the first fails.
            sync_dir(dir).and(sync_dir(&saved.dir))
        } else {
            unlinkat(dir, self.name(), AtFlags::empty())
                .map_err(|e| self.refuse(self.name(), e))?;
            sync_dir(dir)
        }
    }

    fn make_parents(&self, created: &mut Vec<usize>) -> Refusable<OwnedFd> {
        let mut dir = self.open_root()?;
        for (depth, part) in self.parents().iter().enumerate() {
            let open = |dir: &OwnedFd| openat(dir, part.as_str(), DIRECTORY, Mode::empty());
            let next = match open(&dir) {
                Err(Errno::NOENT) => {
                    let mode = Mode::from_raw_mode(0o755);
                    mkdirat(&dir, part.as_str(), mode).map_err(|e| self.refuse(part, e))?;
                    created.push(depth);
                    sync_dir(&dir)?;
                    open(&dir)
                }
                found => found,
            };
            dir = next.map_err(|e| self.refuse(part, e))?;
        }
        Ok(dir)
    }

    /// Only remove directories this call made, even if creation stopped partway.
    fn remove_created(&self, created: &[usize]) -> Refusable<()> {
        let mut synced = Ok(());
        for &depth in created.iter().rev() {
            let Some(dir) = self.directory(depth)? else {
                continue;
            };
            let part = self.parts[depth].as_str();
            match unlinkat(&dir, part, AtFlags::REMOVEDIR) {
                Ok(()) => synced = synced.and(sync_dir(&dir)),
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(self.refuse(part, e)),
            }
        }
        synced
    }

    fn check_same(&self, dir: &OwnedFd, before: Option<&Original>) -> Refusable<()> {
        let now = self.open(dir)?.map(|(_, meta)| Stamp::of(&meta));
        if now != before.map(|b| b.stamp) {
            return Err(self.raced());
        }
        Ok(())
    }

    fn place(
        &self,
        dir: &OwnedFd,
        before: Option<&Original>,
        bytes: &[u8],
        sync_installed: impl FnOnce(&OwnedFd) -> Refusable<()>,
    ) -> Refusable<Option<Backup>> {
        let staged = format!(".ivm-edit-{}", random_hex());
        // Prepare the undo handle before EXCHANGE. At the instant the candidate
        // becomes visible, this name in the same directory holds the original.
        let mut backup = if let Some(original) = before {
            Some(Backup {
                dir: dir.try_clone().map_err(io_error)?,
                name: staged.clone(),
                stamp: original.stamp,
            })
        } else {
            None
        };
        let fd = openat(dir, staged.as_str(), CREATE, Mode::RUSR | Mode::WUSR)
            .map_err(|e| self.refuse(self.name(), e))?;
        let mut file = File::from(fd);
        let mut install = || {
            let mode = before.map_or(NEW_FILE, |b| b.stamp.mode);
            file.write_all(bytes)
                .and_then(|()| file.set_permissions(Permissions::from_mode(mode)))
                .and_then(|()| file.sync_all())
                .map_err(io_error)?;
            let ours = Stamp::of(&file.metadata().map_err(io_error)?).file;
            self.check_same(dir, before)?;
            let flags = if before.is_some() {
                RenameFlags::EXCHANGE
            } else {
                RenameFlags::NOREPLACE
            };
            renameat_with(dir, staged.as_str(), dir, self.name(), flags)
                .map_err(|e| self.refuse(self.name(), e))?;
            Ok(ours)
        };
        let ours = match install() {
            Ok(ours) => ours,
            Err(error) => {
                unlinkat(dir, staged.as_str(), AtFlags::empty())
                    .map_err(|e| self.rollback_error(io_error(e.into())))?;
                return Err(error);
            }
        };

        let synced = (|| {
            if let Some(saved) = &mut backup {
                self.move_backup_out_of_workspace(saved)?;
            }
            sync_installed(dir)
        })();
        // Both acceptance and rollback require the installed inode to still be here.
        match self.open(dir) {
            Ok(Some((_, current))) if Stamp::of(&current).file == ours => {}
            Ok(_) => return Err(self.rollback_error(self.raced())),
            Err(error) => return Err(self.rollback_error(error)),
        }
        if let Err(error) = synced {
            self.put_back(dir, backup.as_ref())
                .map_err(|e| self.rollback_error(e))?;
            return Err(error);
        }
        Ok(backup)
    }

    fn move_backup_out_of_workspace(&self, saved: &mut Backup) -> Refusable<()> {
        let parent = self.root.parent().ok_or_else(|| self.raced())?;
        let storage =
            openat(CWD, parent, DIRECTORY, Mode::empty()).map_err(|e| io_error(e.into()))?;
        let name = saved.name.as_str();
        renameat_with(&saved.dir, name, &storage, name, RenameFlags::NOREPLACE)
            .map_err(|e| io_error(e.into()))?;
        saved.dir = storage;
        sync_dir(&saved.dir)?;
        let (_, meta) = self
            .open_named(&saved.dir, name)?
            .ok_or_else(|| self.raced())?;
        let stamp = Stamp::of(&meta);
        // Renaming can change ctime. Keep its new value for the check at restoration.
        saved.stamp.changed = stamp.changed;
        if saved.stamp != stamp {
            return Err(self.raced());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::*;

    fn slot(root: &Path, path: &str) -> Slot {
        Slot::new(root.to_owned(), path).unwrap()
    }

    fn names(dir: &Path) -> Vec<String> {
        let entries = fs::read_dir(dir).unwrap();
        let mut names: Vec<_> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn paths_cannot_leave_the_workspace() {
        for bad in [
            "",
            "/",
            "/etc/hosts",
            ".",
            "..",
            "../a",
            "a/../b",
            "a/./b",
            "a//b",
            "a/",
            "a\0b",
        ] {
            assert!(components(bad).is_err(), "{bad:?}");
        }
        assert!(components(&"a/".repeat(200)).is_err());
        // Control: these only look like it.
        for good in ["a", "a/b", "..a", "a..", "...", "-rf", " "] {
            assert!(components(good).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn a_new_file_and_its_directories_can_be_taken_back() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("a")).unwrap();
        let new = slot(root, "a/b/c/f");
        assert!(new.read().unwrap().is_none());
        let undo = new.write(None, b"x").unwrap();
        assert_eq!(undo.created, [1, 2]);
        assert_eq!(fs::read(root.join("a/b/c/f")).unwrap(), b"x");
        // It is not removed if it is another one by now.
        fs::write(root.join("a/b/c/f"), b"y").unwrap();
        assert!(new.restore(b"x", undo).is_err());
        assert_eq!(fs::read(root.join("a/b/c/f")).unwrap(), b"y");
        fs::remove_dir_all(root.join("a/b")).unwrap();
        let undo = new.write(None, b"x").unwrap();
        new.restore(b"x", undo).unwrap();
        assert!(names(&root.join("a")).is_empty(), "something is left");
        // Control: what was there before stays.
        assert_eq!(names(root), ["a"]);
    }

    #[test]
    fn failure_after_installation_restores_the_original_or_removes_the_new_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("old"), b"old").unwrap();
        let inode = fs::metadata(root.join("old")).unwrap().ino();
        for path in ["old", "a/b/new"] {
            let file = slot(&root, path);
            let before = file.read().unwrap();
            let error = file
                .write_with_sync(before.as_ref(), b"candidate", |_| {
                    assert_eq!(fs::read(root.join(path)).unwrap(), b"candidate");
                    Err(io_error(Errno::NOSPC.into()))
                })
                .unwrap_err();
            assert_eq!(error.refusal_code, RefusalCode::ResourceExhausted);
            assert_eq!(fs::metadata(root.join("old")).unwrap().ino(), inode);
            assert_eq!(fs::read(root.join("old")).unwrap(), b"old");
            assert_eq!(names(&root), ["old"]);
            assert_eq!(names(dir.path()), ["workspace"]);
        }
    }

    #[test]
    fn failed_sync_preserves_another_writers_replacement_even_with_identical_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("old"), b"old").unwrap();
        for path in ["old", "new"] {
            let file = slot(&root, path);
            let before = file.read().unwrap();
            let replacement = root.join("other");
            fs::write(&replacement, b"candidate").unwrap();
            let inode = fs::metadata(&replacement).unwrap().ino();
            let error = file
                .write_with_sync(before.as_ref(), b"candidate", |_| {
                    fs::rename(&replacement, root.join(path)).unwrap();
                    Err(io_error(Errno::NOSPC.into()))
                })
                .unwrap_err();
            assert_eq!(error.refusal_code, RefusalCode::Unmeasurable);
            assert_eq!(fs::metadata(root.join(path)).unwrap().ino(), inode);
        }
    }

    #[test]
    fn cleanup_reports_a_nonempty_parent_and_keeps_the_other_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = slot(dir.path(), "a/b/c/new");
        let undo = file.write(None, b"x").unwrap();
        fs::write(dir.path().join("a/b/other"), b"other").unwrap();
        let error = file.restore(b"x", undo).unwrap_err();
        assert_eq!(error.refusal_code, RefusalCode::Unmeasurable);
        assert!(error.failed_invariant.contains("rollback failed"));
        assert_eq!(names(&dir.path().join("a/b")), ["other"]);
    }

    #[test]
    fn a_missing_backup_cannot_be_reported_as_restored() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("f"), b"old").unwrap();
        let file = slot(&root, "f");
        let before = file.read().unwrap();
        let undo = file.write(before.as_ref(), b"candidate").unwrap();
        let backup = undo.backup.as_ref().unwrap();
        fs::remove_file(dir.path().join(&backup.name)).unwrap();
        let error = file.restore(b"candidate", undo).unwrap_err();
        assert_eq!(error.refusal_code, RefusalCode::Unmeasurable);
        assert!(error.failed_invariant.contains("rollback failed"));
        assert_eq!(fs::read(root.join("f")).unwrap(), b"candidate");
    }

    #[test]
    fn only_the_file_that_was_read_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o750)).unwrap();
        let file = slot(dir.path(), "f");
        let before = file.read().unwrap().unwrap();
        // Another file with the same contents.
        fs::rename(&path, dir.path().join("moved")).unwrap();
        fs::write(&path, "old").unwrap();
        let error = file.write(Some(&before), b"new").unwrap_err();
        assert_eq!(error.refusal_code, RefusalCode::Unmeasurable);
        // Nor is one created where there is one already.
        assert!(file.write(None, b"new").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(names(dir.path()), ["f", "moved"]);

        // Control.
        fs::rename(dir.path().join("moved"), &path).unwrap();
        let before = file.read().unwrap().unwrap();
        let undo = file.write(Some(&before), b"new").unwrap();
        let mode = || fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!((fs::read(&path).unwrap(), mode()), (b"new".to_vec(), 0o750));
        file.restore(b"new", undo).unwrap();
        assert_eq!((fs::read(&path).unwrap(), mode()), (b"old".to_vec(), 0o750));
        assert_eq!(names(dir.path()), ["f"]);
    }

    #[test]
    fn links_and_special_files_are_never_opened() {
        let dir = tempfile::tempdir().unwrap();
        let (root, outside) = (dir.path().join("root"), dir.path().join("outside"));
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), "secret").unwrap();
        symlink(outside.join("secret"), root.join("link")).unwrap();
        symlink(outside.join("missing"), root.join("dangling")).unwrap();
        symlink(&outside, root.join("dir")).unwrap();
        fs::hard_link(outside.join("secret"), root.join("hard")).unwrap();
        fs::create_dir(root.join("plain")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(root.join("s")).unwrap();
        let refused = [
            "link",
            "dangling",
            "dir/secret",
            "dir/new",
            "dir/a/new",
            "hard",
            "plain",
            "s",
        ];
        for path in refused {
            let slot = slot(&root, path);
            let code = |e: ActionableRefusal| e.refusal_code;
            assert_eq!(slot.check().map_err(code), Err(RefusalCode::InvalidRequest));
            assert!(slot.read().is_err(), "{path}");
            assert!(slot.write(None, b"x").is_err(), "{path}");
        }
        assert_eq!(names(&outside), ["secret"]);
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret");
        assert_eq!(
            names(&root),
            ["dangling", "dir", "hard", "link", "plain", "s"]
        );
        // Control.
        slot(&root, "plain/new")
            .write(None, b"x")
            .unwrap()
            .finish()
            .unwrap();
    }
}
