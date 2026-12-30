// SPDX-License-Identifier: Apache-2.0
//! Evidence that the whole stack holds, and that nobody has to take on trust:
//!
//! * [`catalog`]: the faults that are registered before anything is injected.
//! * [`harness`]: injects each of them, and compares what is observed to the catalog.
//! * [`endurance`]: the books on attempts that are repeated thousands of times, and on what
//!   the process holds meanwhile.
//! * [`transitions`]: the table of all transitions of a task, against which random sequences
//!   are checked.
//! * [`trace`]: which code and which tests each requirement has.
#![deny(unsafe_code)]

pub mod catalog;
pub mod dst;
pub mod endurance;
pub mod harness;
pub mod resources;
pub mod trace;
pub mod transitions;

use std::path::{Path, PathBuf};

/// The root of the repository.
pub fn repository() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    root.canonicalize().expect("the sources are there")
}

/// Where the last run leaves its records. They are not in the repository: what is there was
/// copied by `scripts/assurance.sh`.
pub fn evidence() -> std::io::Result<PathBuf> {
    let dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repository().join("target"))
        .join("assurance");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}
