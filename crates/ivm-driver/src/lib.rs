// SPDX-License-Identifier: Apache-2.0
//! Lv.2 driver: APFS copy-on-write snapshots and `Virtualization.framework`.
//!
//! * [`clone`]: `clonefile(2)` for disk images and workspace trees.
//! * [`tree`]: content-addressed manifests of trees and their differences.
//! * [`store`]: snapshots, forks and rollback built from the two.
//! * [`vz`]: virtual machines run by Apple's `Virtualization.framework`.
//!
//! Requires macOS, and everything that is cloned must stay on one APFS volume.
#![deny(unsafe_code)]

pub mod clone;
pub mod store;
mod sys;
pub mod tree;
pub mod vz;

pub use clone::{clone_file, clone_tree};
pub use store::SnapshotStore;
pub use tree::Manifest;
