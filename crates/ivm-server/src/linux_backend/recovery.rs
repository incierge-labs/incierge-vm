// SPDX-License-Identifier: Apache-2.0
//! Reconcile Linux state while the backend holds the exclusive root lock.
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use ivm_driver::{SnapshotStore, tree};
use ivm_proto::try_random_hex;

use super::{Hardware, Result, Worker, fault};

pub(super) fn reset_snapshots(root: &Path) -> Result<SnapshotStore> {
    // Snapshot handles and their RAM halves exist only in Hardware. Parked
    // workers own separate workspace trees, so no handle survives a restart.
    let store = root.join("snapshots");
    if store.try_exists()? || store.is_symlink() {
        tree::remove(&store)?;
    }
    Ok(SnapshotStore::open(store)?)
}

fn state_directory(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists && fs::symlink_metadata(path)?.is_dir() => {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

impl Hardware<'_> {
    pub(super) fn recover_workers(&mut self) -> Result<()> {
        let workers = self.root.join("workers");
        let quarantine = self.root.join("quarantine");
        state_directory(&workers)?;
        state_directory(&quarantine)?;
        let entries = fs::read_dir(&workers)?.collect::<std::io::Result<Vec<_>>>()?;
        for entry in entries {
            let dir = entry.path();
            if !entry.file_type()?.is_dir() {
                // Never follow a link while inspecting or removing a worker.
                fs::remove_file(dir)?;
                continue;
            }
            if matches!(fs::symlink_metadata(dir.join("suspended")), Err(e) if e.kind() == ErrorKind::NotFound)
            {
                tree::remove(&dir)?;
                continue;
            }
            if let Err(error) = self.restore_worker(&dir) {
                let target = quarantine.join(try_random_hex()?);
                fs::rename(&dir, &target)?;
                eprintln!(
                    "Linux worker {} quarantined at {}: {error}",
                    dir.display(),
                    target.display()
                );
            }
        }
        Ok(())
    }

    fn restore_worker(&mut self, dir: &Path) -> Result<()> {
        let (record, file) = self.read_parked(dir)?;
        file.verify().map_err(fault)?;
        let id = record.identity.vm().clone();
        if self.workers.contains_key(&id) {
            return Err(fault("duplicate suspended worker"));
        }
        self.logs.insert(id.clone(), record.log);
        self.workers.insert(
            id,
            Worker {
                dir: dir.to_owned(),
                dependency_tree: record
                    .dependency
                    .map(|digest| (dir.join("dependency"), digest)),
                vendor_seeded: record.dependency.is_some(),
                synced_workspace: None,
                identity: record.identity,
                epoch: record.epoch,
                machine: None,
                resumed: false,
                interrupted: false,
            },
        );
        Ok(())
    }
}
