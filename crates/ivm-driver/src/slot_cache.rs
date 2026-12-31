// SPDX-License-Identifier: Apache-2.0
//! Private, disposable APFS clones of a warm Cargo target directory.
//!
//! Keep the seed quiescent and read-only. Only the clone is made writable.
//! Workers must finish (including their child processes) before releasing a
//! slot. These directories separate build outputs, not host access rights.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use ivm_proto::Sha256Digest;
use tempfile::TempDir;

use crate::{Manifest, clone_tree, tree};

const MARKER: &str = ".metadata_never_index";

/// A pool owns a private directory under `parent`, on the same APFS volume
/// as the base. Slots are cloned on demand and never reused dirty.
#[derive(Debug)]
pub struct SlotCache {
    base: PathBuf,
    digest: Sha256Digest,
    base_mode: u32,
    root: TempDir,
    slots: usize,
    active: Mutex<HashSet<usize>>,
}

impl SlotCache {
    /// Record the initial manifest before creating anything. The existing
    /// parent must be outside the base, including through directory aliases.
    pub fn new(base: &Path, parent: &Path, slots: usize) -> io::Result<Self> {
        if slots == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a cache needs at least one slot",
            ));
        }
        let base = base.canonicalize()?;
        let parent = parent.canonicalize()?;
        if parent.starts_with(&base) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cache slots cannot be inside the base",
            ));
        }
        // Manifest covers descendants, but excludes the root itself.
        let base_mode = fs::symlink_metadata(&base)?.permissions().mode() & 0o1777;
        let digest = Manifest::scan(&base)?.digest();
        let root = TempDir::new_in(parent)?;
        fs::File::create_new(root.path().join(MARKER))?;
        Ok(Self {
            base,
            digest,
            base_mode,
            root,
            slots,
            active: Mutex::default(),
        })
    }

    fn active(&self) -> MutexGuard<'_, HashSet<usize>> {
        self.active
            .lock()
            .expect("only integer insertion and removal hold this lock")
    }

    /// Clone into `slot_<index>`. The reservation survives `cargo clean`,
    /// which can remove the directory while its worker still owns the slot.
    /// No lock is held across filesystem operations or builds.
    pub fn acquire(&self, index: usize) -> io::Result<CacheSlot<'_>> {
        if index >= self.slots {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cache slot out of range",
            ));
        }
        let path = self.root.path().join(format!("slot_{index}"));
        if !self.active().insert(index) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "cache slot is in use",
            ));
        }
        let mut slot = CacheSlot {
            cache: self,
            index,
            path,
            owns_tree: false,
        };
        clone_tree(&self.base, &slot.path)?;
        slot.owns_tree = true;
        // Check the actual snapshot before adjusting any permissions.
        self.verify(&slot.path)?;
        make_writable(&slot.path)?;
        fs::write(slot.path.join(MARKER), [])?;
        Ok(slot)
    }

    fn verify(&self, path: &Path) -> io::Result<()> {
        let digest = Manifest::scan(path)?.digest();
        let mode = fs::symlink_metadata(path)?.permissions().mode() & 0o1777;
        if digest != self.digest || mode != self.base_mode {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "warm cache differs from the original base",
            ));
        }
        Ok(())
    }
}

/// Exclusive use of one Cargo target directory. Drop cleans up on early
/// returns. Call [`Self::dispose`] to observe cleanup and integrity errors.
#[derive(Debug)]
#[must_use = "hold the slot until the worker exits, then call dispose to verify the base"]
pub struct CacheSlot<'a> {
    cache: &'a SlotCache,
    index: usize,
    path: PathBuf,
    owns_tree: bool,
}

impl CacheSlot<'_> {
    pub fn target_dir(&self) -> &Path {
        &self.path
    }

    /// Set both final and intermediate artifact paths on this child only.
    pub fn configure(&self, cargo: &mut Command) {
        cargo
            .env("CARGO_TARGET_DIR", &self.path)
            .env("CARGO_BUILD_BUILD_DIR", &self.path);
    }

    /// Always attempt removal and both checks, even when the first scan fails.
    pub fn dispose(mut self) -> io::Result<()> {
        let before = self.cache.verify(&self.cache.base);
        let cleanup = match tree::remove(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => match self.path.try_exists() {
                Ok(false) => Ok(()),
                _ => Err(e),
            },
            result => result,
        };
        self.owns_tree = cleanup.is_err();
        let after = self.cache.verify(&self.cache.base);
        before.and(cleanup).and(after)
    }
}

impl Drop for CacheSlot<'_> {
    fn drop(&mut self) {
        if self.owns_tree {
            let _ = tree::remove(&self.path);
        }
        self.cache.active().remove(&self.index);
    }
}

/// clonefile preserves read-only modes. Restore owner write access on the
/// private inodes only. A symlink could redirect a build back into the seed.
fn make_writable(root: &Path) -> io::Result<()> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_dir() && !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "only directories and regular files can seed a cache slot",
            ));
        }
        let mut permissions = metadata.permissions();
        let mode = permissions.mode();
        if mode & 0o200 == 0 {
            permissions.set_mode(mode | 0o200);
            fs::set_permissions(&path, permissions)?;
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        }
    }
    Ok(())
}
