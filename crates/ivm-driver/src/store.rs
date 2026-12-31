// SPDX-License-Identifier: Apache-2.0
//! Content-addressed snapshots of workspace trees.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use ivm_proto::{BackendError, DiffEntry, SnapshotId};
use tempfile::TempDir;

use crate::clone::clone_tree;
use crate::sys;
use crate::tree::{self, Manifest};

/// A directory of snapshots, each named after the [`Manifest::digest`] of its
/// tree. Workspaces must be on the same APFS volume.
///
/// A snapshot's identity covers what a [`Manifest`] covers. Trees that differ
/// only in other metadata, such as timestamps, extended attributes or the
/// permissions of the root itself, share the snapshot that was stored first.
///
/// Snapshots survive reopening the store. The first use of one that this
/// instance did not capture reads it in full to check it against its name;
/// after that its manifest is cached, and changes made to the store behind its
/// back are only noticed by [`verify`](Self::verify).
pub struct SnapshotStore {
    /// `<id>/tree` is the snapshot `<id>`. The extra level allows moving a
    /// tree into place even if its root is not writable.
    ///
    /// Both paths are absolute, so that they stay those of the store that the manifests are
    /// of if the working directory changes.
    snapshots: PathBuf,
    /// Snapshots being captured. Leftovers of a crash are harmless.
    staging: PathBuf,
    manifests: Mutex<HashMap<SnapshotId, Arc<Manifest>>>,
}

impl SnapshotStore {
    /// Open the store in the directory `root`, creating it if necessary.
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        let store = Self {
            snapshots: std::path::absolute(root.join("snapshots"))?,
            staging: std::path::absolute(root.join("staging"))?,
            manifests: Mutex::default(),
        };
        fs::create_dir_all(&store.snapshots)?;
        fs::create_dir_all(&store.staging)?;
        Ok(store)
    }

    /// Store the current state of `workspace`. Cloning it is a single system
    /// call; the clone is then read in full to compute its digest.
    pub fn capture(&self, workspace: &Path) -> Result<SnapshotId, BackendError> {
        let staging = Staging(TempDir::new_in(&self.staging)?);
        let tree = staging.0.path().join("tree");
        clone_tree(workspace, &tree)?;
        // Hash the clone: the workspace may already be changing again.
        let manifest = Manifest::scan(&tree)?;
        let id = snapshot_id(&manifest);
        match fs::rename(staging.0.path(), self.snapshots.join(id.as_str())) {
            Ok(()) => {
                self.cache().insert(id.clone(), Arc::new(manifest));
            }
            // Already stored. Make sure that it is what it claims to be.
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {
                self.manifest(&id)?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(id)
    }

    /// Remove the stored tree after its owner has established that no capture
    /// still needs it. The caller must have exclusive use of this store.
    pub fn remove_unreferenced(&mut self, id: &SnapshotId) -> Result<(), BackendError> {
        self.manifest(id)?;
        self.cache().remove(id);
        Ok(tree::remove(&self.snapshots.join(id.as_str()))?)
    }

    /// Create the new directory `dst` as a clone of snapshot `id`.
    pub fn checkout(&self, id: &SnapshotId, dst: &Path) -> Result<(), BackendError> {
        self.manifest(id)?;
        Ok(clone_tree(&self.tree(id), dst)?)
    }

    /// Changes in `workspace` since snapshot `base`, ordered by path.
    pub fn diff(
        &self,
        base: &SnapshotId,
        workspace: &Path,
    ) -> Result<Vec<DiffEntry>, BackendError> {
        let base = self.manifest(base)?;
        Ok(base.diff(&Manifest::scan(workspace)?))
    }

    /// Restore `workspace` to exactly the state in snapshot `to`.
    ///
    /// A fresh clone of the snapshot is swapped with the workspace in one
    /// atomic rename, so no file data is copied, and on error the workspace is
    /// unchanged. The clone is briefly visible next to the workspace, whose
    /// parent directory must be writable. The replaced tree is deleted; if that
    /// fails, it remains there under a name starting with `.ivm-rollback-`.
    ///
    /// The workspace becomes a different directory: a process still running in
    /// the old one no longer affects it.
    pub fn rollback(&self, workspace: &Path, to: &SnapshotId) -> Result<(), BackendError> {
        self.manifest(to)?;
        // Swapping would replace a symlink rather than the tree it points to.
        if !fs::symlink_metadata(workspace)?.is_dir() || workspace.file_name().is_none() {
            return Err(BackendError::InvalidRequest(format!(
                "workspace {} is not a named directory",
                workspace.display()
            )));
        }
        let other = rollback_path(workspace);
        clone_tree(&self.tree(to), &other)?;
        let swapped = sys::swap(&other, workspace);
        // Now the old workspace, or after an error the unused clone.
        let _ = tree::remove(&other);
        Ok(swapped?)
    }

    /// Read snapshot `id` in full and check that it still matches its name.
    pub fn verify(&self, id: &SnapshotId) -> Result<(), BackendError> {
        self.load(id).map(drop)
    }

    fn manifest(&self, id: &SnapshotId) -> Result<Arc<Manifest>, BackendError> {
        if let Some(manifest) = self.cache().get(id) {
            return Ok(Arc::clone(manifest));
        }
        let manifest = Arc::new(self.load(id)?);
        self.cache().insert(id.clone(), Arc::clone(&manifest));
        Ok(manifest)
    }

    fn load(&self, id: &SnapshotId) -> Result<Manifest, BackendError> {
        let tree = self.tree(id);
        if !tree.try_exists()? {
            return Err(BackendError::SnapshotNotFound(id.clone()));
        }
        let manifest = Manifest::scan(&tree)?;
        if snapshot_id(&manifest) != *id {
            return Err(BackendError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("snapshot {id} was altered on disk"),
            )));
        }
        Ok(manifest)
    }

    /// Read-only access for host review while the caller holds the snapshot live.
    pub fn verified_tree(&self, id: &SnapshotId) -> Result<PathBuf, BackendError> {
        self.verify(id)?;
        Ok(self.tree(id))
    }

    fn tree(&self, id: &SnapshotId) -> PathBuf {
        self.snapshots.join(id.as_str()).join("tree")
    }

    fn cache(&self) -> MutexGuard<'_, HashMap<SnapshotId, Arc<Manifest>>> {
        self.manifests
            .lock()
            .expect("no code panics while holding this lock")
    }
}

fn snapshot_id(manifest: &Manifest) -> SnapshotId {
    SnapshotId::new(format!("sha256-{}", manifest.digest()))
        .expect("prefix and hex digits form a valid id")
}

/// An unused path next to `workspace`. It must have the same parent because a
/// directory that is not writable cannot be moved to a different one. Its name does not
/// contain that of the workspace, which may be as long as a name can be.
fn rollback_path(workspace: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = workspace.with_file_name(format!(".ivm-rollback-{}-{n}", process::id()));
        // There may be one that an earlier process with the same id has left.
        if fs::symlink_metadata(&path).is_err() {
            return path;
        }
    }
}

/// Deletes its contents on drop even if some directories are not writable,
/// which `TempDir` alone does not. Does nothing once moved into place.
struct Staging(TempDir);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = tree::remove(self.0.path());
    }
}

#[test]
fn removing_a_tree_invalidates_the_cache_and_preserves_its_clones() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    fs::write(workspace.join("file"), b"data").unwrap();
    let mut store = SnapshotStore::open(root.path().join("store")).unwrap();
    let snapshot = store.capture(&workspace).unwrap();
    let cloned = root.path().join("cloned");
    store.checkout(&snapshot, &cloned).unwrap();
    store.remove_unreferenced(&snapshot).unwrap();
    assert!(
        !store
            .snapshots
            .join(snapshot.as_str())
            .try_exists()
            .unwrap()
    );
    assert!(matches!(
        store.diff(&snapshot, &workspace),
        Err(BackendError::SnapshotNotFound(_))
    ));
    assert!(matches!(
        store.remove_unreferenced(&snapshot),
        Err(BackendError::SnapshotNotFound(_))
    ));
    assert_eq!(fs::read(cloned.join("file")).unwrap(), b"data");
    assert_eq!(store.capture(&workspace).unwrap(), snapshot);
    store.verify(&snapshot).unwrap();
}
