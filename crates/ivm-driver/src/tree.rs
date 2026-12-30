// SPDX-License-Identifier: Apache-2.0
//! Copying, hashing and comparing workspace trees. Symlinks are never followed.

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use ivm_proto::{DiffEntry, Sha256Digest};
use sha2::{Digest, Sha256};

/// These numbers are part of the snapshot digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    File = 0,
    Dir = 1,
    Symlink = 2,
    Fifo = 3,
    Socket = 4,
    CharacterDevice = 5,
    BlockDevice = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Node {
    kind: Kind,
    /// Permission bits, and for directories the sticky bit, which restricts who may delete
    /// what is in them. Zero for symlinks, whose mode has no effect.
    mode: u32,
    /// Only device nodes have a meaningful st_rdev.
    device: u64,
}

impl Node {
    fn from_metadata(meta: &fs::Metadata) -> io::Result<Self> {
        let ty = meta.file_type();
        let (kind, mask, device) = if ty.is_dir() {
            (Kind::Dir, 0o1777, 0)
        } else if ty.is_file() {
            (Kind::File, 0o777, 0)
        } else if ty.is_symlink() {
            (Kind::Symlink, 0, 0)
        } else if ty.is_fifo() {
            (Kind::Fifo, 0o777, 0)
        } else if ty.is_socket() {
            (Kind::Socket, 0o777, 0)
        } else if ty.is_char_device() {
            (Kind::CharacterDevice, 0o777, meta.rdev())
        } else if ty.is_block_device() {
            (Kind::BlockDevice, 0o777, meta.rdev())
        } else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unknown file type",
            ));
        };
        Ok(Self {
            kind,
            mode: meta.mode() & mask,
            device,
        })
    }

    /// Special nodes are described by metadata alone. Opening one can block or perform I/O.
    fn special_digest(self) -> Sha256Digest {
        let mut identity = [0; 9];
        identity[0] = self.kind as u8;
        identity[1..].copy_from_slice(&self.device.to_le_bytes());
        Sha256Digest::of(&identity)
    }
}

/// Everything in a tree except its root, keyed by relative path. A directory
/// sorts before its contents.
#[derive(Debug, PartialEq, Eq)]
pub struct Manifest(BTreeMap<PathBuf, (Node, Sha256Digest)>);

impl Manifest {
    pub fn scan(root: &Path) -> io::Result<Self> {
        walk(root)?
            .into_iter()
            .map(|(path, node)| {
                let digest = match node.kind {
                    Kind::File => hash_reader(open_regular(&root.join(&path))?)?,
                    Kind::Symlink => {
                        Sha256Digest::of(fs::read_link(root.join(&path))?.as_os_str().as_bytes())
                    }
                    Kind::Dir => Sha256Digest::ZERO,
                    Kind::Fifo | Kind::Socket | Kind::CharacterDevice | Kind::BlockDevice => {
                        node.special_digest()
                    }
                };
                Ok((path, (node, digest)))
            })
            .collect::<io::Result<_>>()
            .map(Self)
    }

    /// Digest of the whole tree: paths, types, permissions and contents.
    pub fn digest(&self) -> Sha256Digest {
        let mut hasher = Sha256::new();
        for (path, (node, digest)) in &self.0 {
            let path = path.as_os_str().as_bytes();
            hasher.update((path.len() as u64).to_le_bytes());
            hasher.update(path);
            hasher.update([node.kind as u8]);
            hasher.update(node.mode.to_le_bytes());
            hasher.update(digest.0);
        }
        Sha256Digest(hasher.finalize().into())
    }

    /// Changes from `self` to `after`, ordered by path. Files are identified by
    /// the digest of their contents, symlinks by that of their target, special
    /// nodes by type and device number, and directories by the zero digest.
    /// A change of only type or permissions is a modification whose digests may be equal.
    pub fn diff(&self, after: &Self) -> Vec<DiffEntry> {
        let mut changes = BTreeMap::new();
        for (path, before) in &self.0 {
            let entry = match after.0.get(path) {
                Some(now) if now == before => continue,
                Some(now) => DiffEntry::Modified {
                    path: path.clone(),
                    before: before.1,
                    after: now.1,
                },
                None => DiffEntry::Deleted {
                    path: path.clone(),
                    before: before.1,
                },
            };
            changes.insert(path, entry);
        }
        for (path, now) in &after.0 {
            if !self.0.contains_key(path) {
                let entry = DiffEntry::Added {
                    path: path.clone(),
                    after: now.1,
                };
                changes.insert(path, entry);
            }
        }
        changes.into_values().collect()
    }
}

// Recheck the type on the open descriptor. A changed entry must never
// redirect a copy or a manifest scan, or block it on a newly created FIFO.
fn open_regular(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("workspace entry changed type"));
    }
    Ok(file)
}

/// Digest of everything `reader` yields.
pub fn hash_reader(mut reader: impl io::Read) -> io::Result<Sha256Digest> {
    let mut hasher = Sha256::new();
    io::copy(&mut reader, &mut hasher)?;
    Ok(Sha256Digest(hasher.finalize().into()))
}

/// What `root` itself is. With a slash at the end, the system would follow a symlink.
fn root_metadata(root: &Path) -> io::Result<fs::Metadata> {
    fs::symlink_metadata(root.components().as_path())
}

fn check_is_dir(root: &Path, meta: &fs::Metadata) -> io::Result<()> {
    if meta.is_dir() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::NotADirectory,
        format!("{} is not a directory", root.display()),
    ))
}

/// Fails if `root` is not a directory itself, but for example a symlink to one.
fn walk(root: &Path) -> io::Result<BTreeMap<PathBuf, Node>> {
    check_is_dir(root, &root_metadata(root)?)?;
    let mut nodes = BTreeMap::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(root.join(&dir))? {
            let entry = entry?;
            let path = dir.join(entry.file_name());
            let node = Node::from_metadata(&entry.metadata()?)?;
            if node.kind == Kind::Dir {
                pending.push(path.clone());
            }
            nodes.insert(path, node);
        }
    }
    Ok(nodes)
}

/// Copy the contents of `src` into a new directory `dst`. Files are copied
/// byte by byte, which also works where [`clone_tree`](crate::clone_tree) does
/// not, such as across volumes.
pub fn copy(src: &Path, dst: &Path) -> io::Result<()> {
    let nodes = walk(src)?;
    fs::create_dir(dst)?;
    for (path, node) in &nodes {
        let (from, to) = (src.join(path), dst.join(path));
        match node.kind {
            Kind::Dir => fs::create_dir(&to)?,
            Kind::Symlink => symlink(fs::read_link(&from)?, &to)?,
            Kind::File => {
                let mut out = File::create_new(&to)?;
                io::copy(&mut open_regular(&from)?, &mut out)?;
                out.set_permissions(Permissions::from_mode(node.mode))?;
            }
            Kind::Fifo | Kind::Socket | Kind::CharacterDevice | Kind::BlockDevice => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("cannot copy special file {}", path.display()),
                ));
            }
        }
    }
    // Children first: a directory may be about to become read-only.
    for (path, node) in nodes.iter().rev() {
        if node.kind == Kind::Dir {
            fs::set_permissions(dst.join(path), Permissions::from_mode(node.mode))?;
        }
    }
    Ok(())
}

/// Delete a tree even if directories inside it are not writable. If `root` is a
/// symlink, only the link is deleted. Anything else that is not a directory is an error, and
/// left as it is.
pub fn remove(root: &Path) -> io::Result<()> {
    let meta = root_metadata(root)?;
    if meta.is_symlink() {
        return fs::remove_file(root.components().as_path());
    }
    check_is_dir(root, &meta)?;
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    fs::remove_dir_all(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_reader_refuses_a_replaced_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("file");
        fs::write(&path, b"original").unwrap();
        assert_eq!(
            hash_reader(open_regular(&path).unwrap()).unwrap(),
            Sha256Digest::of(b"original")
        );
        fs::rename(&path, tmp.path().join("other")).unwrap();
        symlink("other", &path).unwrap();
        assert!(open_regular(&path).is_err());
    }

    fn sample(root: &Path) {
        fs::create_dir_all(root.join("d/empty")).unwrap();
        fs::write(root.join("d/f"), "one").unwrap();
        fs::write(root.join("run"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(root.join("run"), Permissions::from_mode(0o755)).unwrap();
        symlink("/nonexistent", root.join("link")).unwrap();
        fs::set_permissions(root.join("d"), Permissions::from_mode(0o555)).unwrap();
    }

    #[test]
    fn copy_is_faithful_and_independent() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        sample(&a);
        copy(&a, &b).unwrap();
        let before = Manifest::scan(&a).unwrap();
        assert_eq!(before.0.len(), 5);
        assert_eq!(Manifest::scan(&b).unwrap(), before);

        fs::write(b.join("d/f"), "two").unwrap();
        fs::remove_file(b.join("link")).unwrap();
        fs::write(b.join("new"), "").unwrap();
        assert_eq!(Manifest::scan(&a).unwrap(), before);
        let after = Manifest::scan(&b).unwrap();
        assert_ne!(after.digest(), before.digest());
        assert_eq!(
            before.diff(&after),
            [
                DiffEntry::Modified {
                    path: "d/f".into(),
                    before: Sha256Digest::of(b"one"),
                    after: Sha256Digest::of(b"two"),
                },
                DiffEntry::Deleted {
                    path: "link".into(),
                    before: Sha256Digest::of(b"/nonexistent"),
                },
                DiffEntry::Added {
                    path: "new".into(),
                    after: Sha256Digest::of(b""),
                },
            ]
        );

        // `d` is read-only, which must not stop cleanup.
        remove(&a).unwrap();
        assert!(!a.exists());
        remove(&b).unwrap();
    }

    #[test]
    fn removing_a_symlink_leaves_its_target_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let (target, link) = (tmp.path().join("target"), tmp.path().join("link"));
        sample(&target);
        fs::set_permissions(&target, Permissions::from_mode(0o755)).unwrap();
        let before = Manifest::scan(&target).unwrap();
        symlink(&target, &link).unwrap();

        remove(&link).unwrap();
        assert!(fs::symlink_metadata(&link).is_err());
        let mode = fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(Manifest::scan(&target).unwrap(), before);
        // Control: the directory itself does go.
        remove(&target).unwrap();
        assert!(!target.exists());
    }

    #[test]
    fn a_root_that_is_a_symlink_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let (target, link) = (tmp.path().join("target"), tmp.path().join("link"));
        sample(&target);
        symlink(&target, &link).unwrap();
        let copied = tmp.path().join("copy");
        for root in [link.clone(), link.join("")] {
            let error = Manifest::scan(&root).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
            let error = copy(&root, &copied).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
            assert!(!copied.exists());
        }
        // Control: the directory itself can be read, however it is written.
        let manifest = Manifest::scan(&target).unwrap();
        assert_eq!(Manifest::scan(&target.join("")).unwrap(), manifest);
        copy(&target, &copied).unwrap();
        assert_eq!(Manifest::scan(&copied).unwrap(), manifest);

        remove(&link.join("")).unwrap();
        assert!(fs::symlink_metadata(&link).is_err());
        assert_eq!(Manifest::scan(&target).unwrap(), manifest);
        // `d` is read-only, which would stop the cleanup.
        remove(&target).unwrap();
        remove(&copied).unwrap();
    }

    #[test]
    fn removing_what_is_not_a_directory_changes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("f");
        fs::write(&file, "x").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o644)).unwrap();
        let error = remove(&file).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        assert_eq!(fs::read(&file).unwrap(), b"x");
    }

    #[test]
    fn the_sticky_bit_of_a_directory_is_compared_and_copied() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, copied) = (tmp.path().join("t"), tmp.path().join("copy"));
        fs::create_dir_all(root.join("d")).unwrap();
        let set = |mode| fs::set_permissions(root.join("d"), Permissions::from_mode(mode)).unwrap();
        set(0o1777);
        let sticky = Manifest::scan(&root).unwrap();
        copy(&root, &copied).unwrap();
        let mode = fs::metadata(copied.join("d")).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o1777);
        assert_eq!(Manifest::scan(&copied).unwrap(), sticky);

        set(0o777);
        let plain = Manifest::scan(&root).unwrap();
        assert_ne!(plain.digest(), sticky.digest());
        assert_eq!(
            sticky.diff(&plain),
            [DiffEntry::Modified {
                path: "d".into(),
                before: Sha256Digest::ZERO,
                after: Sha256Digest::ZERO,
            }]
        );
        // Control: with the bit back, it is the same tree again.
        set(0o1777);
        assert_eq!(Manifest::scan(&root).unwrap(), sticky);
    }

    #[test]
    fn a_socket_replacing_a_fifo_changes_the_tree_even_with_the_same_mode() {
        use std::os::unix::net::UnixListener;
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("t");
        fs::create_dir(&root).unwrap();
        let path = root.join("p");
        let scan = || {
            fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
            let manifest = Manifest::scan(&root).unwrap();
            assert_eq!(manifest.0[Path::new("p")].0.mode, 0o600);
            assert_eq!(Manifest::scan(&root).unwrap(), manifest);
            manifest
        };
        let made = Command::new("/usr/bin/mkfifo").arg(&path).status().unwrap();
        assert!(made.success());
        let fifo = scan();
        fs::remove_file(&path).unwrap();
        let _listener = UnixListener::bind(&path).unwrap();
        let socket = scan();
        assert_ne!(fifo.digest(), socket.digest());
        assert!(matches!(fifo.diff(&socket).as_slice(),
            [DiffEntry::Modified { path, before, after }]
                if path == Path::new("p") && before != after));
        let error = copy(&root, &tmp.path().join("copy")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn device_identity_includes_the_device_number() {
        let device = |path| {
            let meta = fs::symlink_metadata(path).unwrap();
            let node = Node::from_metadata(&meta).unwrap();
            assert_eq!(node.kind, Kind::CharacterDevice);
            assert_eq!(node.device, meta.rdev());
            node.special_digest()
        };
        let null = device("/dev/null");
        assert_ne!(null, Sha256Digest::ZERO);
        assert_ne!(null, device("/dev/zero"));
    }

    #[test]
    fn metadata_only_changes_alter_the_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("t");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("f"), "x").unwrap();
        let before = Manifest::scan(&root).unwrap();
        assert!(before.diff(&Manifest::scan(&root).unwrap()).is_empty());

        fs::set_permissions(root.join("f"), Permissions::from_mode(0o700)).unwrap();
        let after = Manifest::scan(&root).unwrap();
        assert_ne!(after.digest(), before.digest());
        let digest = Sha256Digest::of(b"x");
        assert_eq!(
            before.diff(&after),
            [DiffEntry::Modified {
                path: "f".into(),
                before: digest,
                after: digest,
            }]
        );
    }
}
