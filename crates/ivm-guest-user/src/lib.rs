// SPDX-License-Identifier: Apache-2.0
//! What programs for the guest OS share, and the [compiler](cc) that runs there.
//!
//! `ivm_guest_core::abi` is the interface to the kernel. [`sys`] calls it, and there is no
//! other way out of a program.
#![no_std]

extern crate alloc;

pub mod cc;
pub mod host;
pub mod objective;
pub mod paths;
pub mod patience;
pub mod repair;
#[cfg(target_os = "none")]
pub mod sys;
pub mod tests;

pub use ivm_guest_core::abi;
pub use ivm_guest_core::sha256::digest;
