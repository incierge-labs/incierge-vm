// SPDX-License-Identifier: Apache-2.0
//! The guest OS without its hardware.
//!
//! Everything here is safe code that runs anywhere, so the tests of the workspace use
//! the same code as the kernel. Whatever depends on the machine is behind
//! [`hal::PlatformHal`], which `src/os` implements for ARM64 on `ivm-vmm`.
//!
//! * [`abi`]: the system calls, which programs are compiled against.
//! * [`frames`]: physical memory, by owner.
//! * [`arm64`]: the format of page tables and exception syndromes. It does not touch any
//!   register, so it is here to be tested.
//! * [`controller`], [`mission`]: what the monitor decides as the controller of other
//!   machines, and the work it does as one of those. [`fields`] is how it reads both.
//! * [`agent`]: what works on a mission, on this kernel and on what it is compared with.
//!   [`line`] is how it gets to the host where there is no bus.
//! * [`elf`], [`archive`]: executables, and what the host boots the OS with.
//! * [`fs`]: the file system, which survives a crash at any point. [`disk`] is what the host
//!   says about where that is.
//! * [`kernel`]: processes, scheduling, quotas, messages and system calls.
#![no_std]
#![forbid(unsafe_code)]

// Tests run on the host: `cargo test --lib` in this crate.
#[cfg(test)]
extern crate std;

pub mod abi;
pub mod agent;
pub mod archive;
pub mod arm64;
pub mod controller;
pub mod disk;
pub mod elf;
pub mod fields;
pub mod frames;
pub mod fs;
pub mod hal;
pub mod kernel;
pub mod line;
pub mod mission;
#[path = "../sha256.rs"]
pub mod sha256;
