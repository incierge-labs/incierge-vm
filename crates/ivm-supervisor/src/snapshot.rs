// SPDX-License-Identifier: Apache-2.0
//! Machines that were saved.

use std::path::{Path, PathBuf};

use ivm_devices::{BlobStore, Shelf};
use ivm_proto::{BranchIdentity, Epoch, Sha256Digest};

use crate::canon::Saved;

/// A worker as it was, with what the host has to know about it. What the host knows about
/// anything else is not in here, and so it is not put back either.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub task: String,
    /// What the guest has called the moment.
    pub label: String,
    pub path: PathBuf,
    pub id: Sha256Digest,
    pub epoch: Epoch,
    pub identity: BranchIdentity,
    /// The grant that the machine had, which may be settled since.
    pub grant: String,
    /// Which purpose of the task the machine was started for, counted from 1. It still
    /// has that one in its RAM, whatever the epoch is.
    pub purpose_version: u64,
    pub(crate) shelf: Shelf,
}

impl Snapshot {
    /// What the canonical journal has to say about it.
    pub(crate) fn record(&self) -> Saved {
        let file = self.path.file_name().unwrap_or_default();
        Saved {
            label: self.label.clone(),
            file: file.to_string_lossy().into(),
            id: self.id,
            epoch: self.epoch,
            identity: self.identity.clone(),
            grant: self.grant.clone(),
            purpose_version: self.purpose_version,
            shelf: self.shelf.entries(),
        }
    }

    pub(crate) fn recorded(task: &str, saved: &Saved, dir: &Path, store: &BlobStore) -> Self {
        Self {
            task: task.into(),
            label: saved.label.clone(),
            path: dir.join(&saved.file),
            id: saved.id,
            epoch: saved.epoch,
            identity: saved.identity.clone(),
            grant: saved.grant.clone(),
            purpose_version: saved.purpose_version,
            shelf: Shelf::with_entries(store.clone(), saved.shelf.clone()),
        }
    }
}

/// As what a machine that is put back goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Return {
    /// As what it is: an earlier state, in the current epoch, that may repeat what it has
    /// done already.
    Rewound,
    /// As if nobody had noticed: with all the rights of the original, in its epoch. No
    /// host should do that. That it does no harm must not depend on it. While the grant of
    /// the original is still open, this is refused: two machines would have it at once.
    Unnoticed,
}
