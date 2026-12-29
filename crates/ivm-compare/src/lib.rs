// SPDX-License-Identifier: Apache-2.0
//! Four systems that run agents, compared as section 6 of the Definition of Done asks for.
//!
//! | System | Agents run on |
//! | :--- | :--- |
//! | A | Linux on Apple's Virtualization.framework |
//! | B | processes of the host in a sandbox |
//! | C | the same Linux on `ivm-vmm` |
//! | D | `ivm-guest-kernel` on `ivm-vmm`, with the devices of Lv.4 |
//! | D-ipc | the same as D, but over a serial port like A and C instead of the devices |
//!
//! Everything else is the same for all, and is the product: supervisor, controller,
//! verifiers, ledger and Done Gate, the adapters for MCP and A2A, and the source of the agent.
//!
//! * [`substrate`]: what differs.
//! * [`outside`]: the services that are called.
//! * [`trials`]: tasks with faults, and what has become of them.
//! * [`rig`]: single machines, to measure them and to attack from within.
//! * [`boundary`]: attacks, next to what is permitted.
//! * [`compat`]: work that only one of C and D can do.
//! * [`scaling`]: RAM, branches, generations and changed pages of `ivm-vmm`.
//! * [`reuse`]: what earlier jobs are good for.
//! * [`report`]: the results as JSON and Markdown.
#![deny(unsafe_code)]

pub mod boundary;
pub mod compat;
pub mod outside;
pub mod report;
pub mod reuse;
pub mod rig;
pub mod scaling;
pub mod stats;
pub mod substrate;
pub mod trials;

use std::error::Error;
use std::path::{Path, PathBuf};

use ivm_supervisor::{Format, Substrate};
use serde::{Deserialize, Serialize};

pub type Result<T, E = Box<dyn Error + Send + Sync>> = std::result::Result<T, E>;

/// What is needed to run any of the systems.
#[derive(Debug, Clone)]
pub struct Parts {
    /// `ivm-compare`, signed with `entitlements.plist`.
    pub program: PathBuf,
    /// The ELF file of `ivm-guest-kernel`.
    pub kernel: PathBuf,
    /// An uncompressed Linux kernel, for A and C.
    pub linux: PathBuf,
    /// Its only files, for A and C.
    pub initramfs: PathBuf,
    /// What the initramfs was made of: `ivm-linux-init`.
    pub init: PathBuf,
    /// The ELF file of `ivm-guest-os`, the custom kernel for programs.
    pub os: PathBuf,
    /// One of its programs, `probe` of `ivm-guest-user`.
    pub probe: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum System {
    A,
    B,
    C,
    D,
    #[serde(rename = "D-ipc")]
    DIpc,
}

impl System {
    pub const ALL: [Self; 5] = [Self::A, Self::B, Self::C, Self::D, Self::DIpc];

    pub fn name(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::DIpc => "D-ipc",
        }
    }

    pub fn what(self) -> &'static str {
        match self {
            Self::A => "Virtualization.framework + Linux",
            Self::B => "sandboxed process of the host",
            Self::C => "ivm-vmm + the same Linux",
            Self::D => "ivm-vmm + ivm-guest-kernel + Lv.4 devices",
            Self::DIpc => "D with a serial port instead of the Lv.4 devices",
        }
    }

    /// How the supervisor runs workers on it. `None` is how it does without being told.
    pub fn substrate(self, parts: &Parts) -> Option<Substrate> {
        let linux = |kind: &str| -> Vec<_> {
            let files = [&parts.linux, &parts.initramfs].map(|p| p.clone().into());
            [kind.into()].into_iter().chain(files).collect()
        };
        let (args, format) = match self {
            Self::A => (linux("vz"), Format::Opaque),
            Self::B => (vec!["process".into()], Format::Opaque),
            Self::C => (linux("linux"), Format::Checkpoint),
            Self::D => return None,
            Self::DIpc => (vec!["serial".into()], Format::Checkpoint),
        };
        let readable = match self {
            Self::A | Self::C => vec![parts.linux.clone(), parts.initramfs.clone()],
            _ => Vec::new(),
        };
        Some(Substrate {
            program: parts.program.clone(),
            uses_virtualization_framework: matches!(self, Self::A),
            args,
            readable,
            format,
        })
    }
}

/// Fail with `what` unless `condition` holds.
fn ensure(condition: bool, what: impl Into<String>) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(what.into().into())
    }
}

/// The repository that this was built from.
pub fn repository() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// The files of the Linux guest, of which `init` is the only process.
pub fn initramfs(init: &[u8]) -> Vec<u8> {
    ivm_vmm::Initramfs::new()
        .directory("dev")
        .directory("proc")
        .directory("sys")
        .file("init", 0o755, init)
        .finish()
}
