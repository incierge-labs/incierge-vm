// SPDX-License-Identifier: Apache-2.0
//! PID 1 owns this seal for the lifetime of the worker, including RAM forks.
use std::fs::{self, File, Permissions};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use ivm_proto::Sha256Digest;
use sha2::{Digest, Sha256};

use crate::workspace;

const VENDOR: &str = "/vendor";

fn changed() -> io::Error {
    io::Error::other("dependency tree or read-only mount changed")
}

// Leaf hashes can only be reused on a read-only mount with a live kernel
// watch on every directory. Even then re-enumerate the whole namespace,
// modes, link targets and inode versions, and recompute the manifest digest.
#[derive(Default)]
struct Index {
    directories: Vec<PathBuf>,
    files: std::collections::HashMap<(u64, u64), Leaf>,
}

struct Leaf {
    ctime: (i64, i64),
    size: u64,
    digest: Sha256Digest,
}

enum Scan<'a> {
    Seal(&'a mut Index),
    Full,
    Watched(&'a Index),
}

fn open(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn hash_file(file: &mut File, mut size: u64) -> io::Result<Sha256Digest> {
    let mut content = Sha256::new();
    let mut buf = [0; 16 * 1024];
    while size > 0 {
        let n = buf.len().min(size as usize);
        file.read_exact(&mut buf[..n])?;
        content.update(&buf[..n]);
        size -= n as u64;
    }
    if file.read(&mut [0])? != 0 {
        return Err(changed());
    }
    Ok(Sha256Digest(content.finalize().into()))
}

// The seed is already a verified, bounded unpack. Stream the attestation
// directly from the quiescent filesystem, without a second packed archive.
// Each component is length-prefixed and each directory ends in an empty name.
fn measure(root: &Path, mut scan: Scan<'_>) -> io::Result<Sha256Digest> {
    fn visit(
        root: &Path,
        path: &Path,
        depth: usize,
        scan: &mut Scan<'_>,
        hash: &mut Sha256,
    ) -> io::Result<()> {
        let meta = fs::symlink_metadata(path)?;
        if meta.is_symlink() {
            let target = fs::read_link(path)?;
            // Vendor links must remain inside the mount even through chains.
            if target
                .components()
                .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
            {
                return Err(changed());
            }
            let bytes = target.as_os_str().as_bytes();
            hash.update(b"L");
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
            return Ok(());
        }
        if !(meta.is_dir() || meta.is_file()) || depth > 129 {
            return Err(changed());
        }
        let mode = if meta.is_dir() || meta.permissions().mode() & 0o111 != 0 {
            0o555u32
        } else {
            0o444
        };
        if let Scan::Seal(index) = scan {
            open(path)?.set_permissions(Permissions::from_mode(mode))?;
            if meta.is_dir() {
                index
                    .directories
                    .push(path.strip_prefix(root).map_err(|_| changed())?.to_owned());
            }
        } else if meta.permissions().mode() & 0o7777 != mode {
            return Err(changed());
        }
        hash.update(mode.to_be_bytes());
        if meta.is_dir() {
            hash.update(b"D");
            let mut names = fs::read_dir(path)?
                .map(|e| e.map(|e| e.file_name()))
                .collect::<io::Result<Vec<_>>>()?;
            names.sort_unstable();
            for name in names {
                hash.update((name.len() as u64).to_be_bytes());
                hash.update(name.as_bytes());
                visit(root, &path.join(name), depth + 1, scan, hash)?;
            }
            hash.update(0u64.to_be_bytes());
        } else {
            hash.update(b"F");
            hash.update(meta.len().to_be_bytes());
            let key = (meta.dev(), meta.ino());
            let digest = if let Scan::Watched(index) = scan {
                let leaf = index.files.get(&key).ok_or_else(changed)?;
                if leaf.ctime != (meta.ctime(), meta.ctime_nsec()) || leaf.size != meta.len() {
                    return Err(changed());
                }
                leaf.digest
            } else {
                let mut file = open(path)?;
                let digest = hash_file(&mut file, meta.len())?;
                if let Scan::Seal(index) = scan {
                    let sealed = file.metadata()?;
                    index.files.insert(
                        key,
                        Leaf {
                            ctime: (sealed.ctime(), sealed.ctime_nsec()),
                            size: sealed.len(),
                            digest,
                        },
                    );
                }
                digest
            };
            hash.update(digest.0);
        }
        Ok(())
    }
    let mut hash = Sha256::new();
    visit(root, root, 0, &mut scan, &mut hash)?;
    Ok(Sha256Digest(hash.finalize().into()))
}

#[cfg(target_os = "linux")]
fn watch(index: &Index) -> io::Result<OwnedFd> {
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags as W};
    let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?;
    for dir in &index.directories {
        inotify::add_watch(
            &fd,
            Path::new(VENDOR).join(dir),
            W::DONT_FOLLOW
                | W::ONLYDIR
                | W::MODIFY
                | W::ATTRIB
                | W::CLOSE_WRITE
                | W::CREATE
                | W::DELETE
                | W::DELETE_SELF
                | W::MOVE
                | W::MOVE_SELF,
        )?;
    }
    Ok(fd)
}

#[derive(Default)]
pub(crate) struct Vendor {
    expected: Option<Sha256Digest>,
    watched: Option<(OwnedFd, Index)>,
}

impl Vendor {
    fn install(&mut self, path: &Path, tree: &[u8]) -> io::Result<Index> {
        if self.expected.is_some() {
            return Err(io::Error::other("dependencies already seeded"));
        }
        let stage = workspace::stage(path, tree)?;
        let mut index = Index::default();
        let digest = measure(stage.path(), Scan::Seal(&mut index))?;
        if measure(stage.path(), Scan::Full)? != digest {
            return Err(changed());
        }
        stage.publish()?;
        self.expected = Some(digest);
        Ok(index)
    }

    pub(crate) fn seed(&mut self, tree: &[u8]) -> io::Result<Sha256Digest> {
        let path = Path::new(VENDOR);
        let index = self.install(path, tree)?;
        #[cfg(target_os = "linux")]
        {
            use rustix::mount::{MountFlags, mount_bind, mount_remount};
            use rustix::thread::{CapabilitySet, remove_capability_from_bounding_set};
            mount_bind(path, path)?;
            mount_remount(
                path,
                MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
                c"",
            )?;
            // Commands run as uid 0. Do not give them the ability to undo
            // the mount or modify PID 1's measurement through ptrace.
            for cap in [CapabilitySet::SYS_ADMIN, CapabilitySet::SYS_PTRACE] {
                remove_capability_from_bounding_set(cap)?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        drop(index);
        // Kernels without inotify, or a tree exceeding the watch quota,
        // always read and hash all file contents on export.
        #[cfg(target_os = "linux")]
        if let Ok(fd) = watch(&index) {
            self.watched = Some((fd, index));
        }
        self.verify()?;
        Ok(Sha256Digest::of(tree))
    }

    pub(crate) fn verify(&mut self) -> io::Result<()> {
        if let Some(expected) = self.expected {
            let path = Path::new(VENDOR);
            #[cfg(target_os = "linux")]
            if !rustix::fs::statvfs(path)?
                .f_flag
                .contains(rustix::fs::StatVfsMountFlags::RDONLY)
            {
                return Err(changed());
            }
            self.verify_tree(path, expected)?;
        }
        Ok(())
    }

    fn verify_tree(&mut self, path: &Path, expected: Sha256Digest) -> io::Result<()> {
        // Reading a notification consumes it. Discard the watch and its cache
        // together, so a retry after overflow or watch loss must hash all bytes.
        if let Some((fd, _)) = &self.watched
            && !matches!(
                rustix::io::read(fd, &mut [0u8; 4096]),
                Err(rustix::io::Errno::AGAIN)
            )
        {
            self.watched = None;
            return Err(changed());
        }
        let scan = match &self.watched {
            Some((_, index)) => Scan::Watched(index),
            None => Scan::Full,
        };
        if measure(path, scan)? != expected {
            return Err(changed());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn invalid_dependencies_leave_the_previous_directory_intact() {
        let temp = tempfile::tempdir().unwrap();
        let installed = temp.path().join("vendor");
        let source = temp.path().join("source");
        fs::create_dir(&installed).unwrap();
        fs::write(installed.join("previous"), "old").unwrap();
        fs::create_dir_all(source.join("lib")).unwrap();
        fs::write(source.join("lib/data"), "new").unwrap();
        symlink("../other", source.join("link")).unwrap();
        let mut vendor = Vendor::default();
        assert!(
            vendor
                .install(&installed, &workspace::pack(&source).unwrap())
                .is_err()
        );
        assert!(vendor.expected.is_none());
        assert_eq!(fs::read(installed.join("previous")).unwrap(), b"old");
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);

        fs::remove_file(source.join("link")).unwrap();
        let tree = workspace::pack(&source).unwrap();
        let index = vendor.install(&installed, &tree).unwrap();
        assert_eq!(index.directories, [Path::new(""), Path::new("lib")]);
        assert_eq!(
            vendor.expected,
            Some(measure(&installed, Scan::Full).unwrap())
        );
        assert!(vendor.install(&installed, &tree).is_err());
        for dir in [installed.join("lib"), installed] {
            fs::set_permissions(dir, Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn consumed_notification_requires_full_hash_on_every_retry() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("data");
        fs::write(&path, b"original").unwrap();
        let mut index = Index::default();
        let expected = measure(temp.path(), Scan::Seal(&mut index)).unwrap();
        let (reader, mut writer) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let mut vendor = Vendor {
            expected: Some(expected),
            watched: Some((reader.into(), index)),
        };
        vendor.verify_tree(temp.path(), expected).unwrap();
        writer.write_all(&[1]).unwrap();
        assert!(vendor.verify_tree(temp.path(), expected).is_err());
        assert!(vendor.watched.is_none());
        for data in [b"modified", b"original"] {
            fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
            fs::write(&path, data).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o444)).unwrap();
            assert_eq!(
                vendor.verify_tree(temp.path(), expected).is_ok(),
                data == b"original"
            );
        }
        fs::set_permissions(temp.path(), Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn sealed_tree_detects_replacement_and_never_chmods_link_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("vendor");
        fs::create_dir(&root).unwrap();
        let data = root.join("data");
        let exe = root.join("run");
        fs::write(&data, b"original").unwrap();
        fs::write(&exe, b"script").unwrap();
        fs::set_permissions(&exe, Permissions::from_mode(0o711)).unwrap();
        symlink("data", root.join("alias")).unwrap();
        let mut index = Index::default();
        let digest = measure(&root, Scan::Seal(&mut index)).unwrap();
        assert_eq!(measure(&root, Scan::Watched(&index)).unwrap(), digest);
        assert_eq!(measure(&root, Scan::Full).unwrap(), digest);
        for (path, mode) in [(&root, 0o555), (&data, 0o444), (&exe, 0o555)] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                mode
            );
        }
        fs::set_permissions(&data, Permissions::from_mode(0o644)).unwrap();
        assert!(measure(&root, Scan::Full).is_err());
        fs::write(&data, b"modified").unwrap();
        fs::set_permissions(&data, Permissions::from_mode(0o444)).unwrap();
        assert_ne!(measure(&root, Scan::Full).unwrap(), digest);
        fs::set_permissions(&root, Permissions::from_mode(0o755)).unwrap();
        fs::rename(&data, root.join("other")).unwrap();
        fs::write(&data, b"modified").unwrap();
        fs::set_permissions(&data, Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&root, Permissions::from_mode(0o555)).unwrap();
        assert!(measure(&root, Scan::Watched(&index)).is_err());
        assert_ne!(
            measure(&root, Scan::Seal(&mut Index::default())).unwrap(),
            digest
        );
        fs::set_permissions(&root, Permissions::from_mode(0o755)).unwrap();
        let outside = tmp.path().join("outside");
        fs::write(&outside, b"safe").unwrap();
        symlink("../outside", root.join("escape")).unwrap();
        assert!(measure(&root, Scan::Seal(&mut Index::default())).is_err());
        assert!(!fs::metadata(outside).unwrap().permissions().readonly());
        fs::set_permissions(&root, Permissions::from_mode(0o755)).unwrap();
    }
}
