// SPDX-License-Identifier: Apache-2.0
//! Lv.2 driver: APFS copy-on-write snapshots and `Virtualization.framework`.
//!
//! * [`clone`]: `clonefile(2)` for disk images and workspace trees.
//! * [`tree`]: content-addressed manifests of trees and their differences.
//! * [`store`]: snapshots, forks and rollback built from the two.
//! * [`slot_cache`]: private warm Cargo target directories for concurrent workers.
//! * [`vz`]: virtual machines run by Apple's `Virtualization.framework`.
//!
//! Requires macOS, and everything that is cloned must stay on one APFS volume.
#![deny(unsafe_code)]

pub mod clone;
pub mod slot_cache;
pub mod store;
mod sys;
pub mod tree;
pub mod vz;

pub use clone::{clone_file, clone_tree};
pub use slot_cache::{CacheSlot, SlotCache};
pub use store::SnapshotStore;
pub use tree::Manifest;
