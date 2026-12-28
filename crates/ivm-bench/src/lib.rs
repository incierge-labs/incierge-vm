// SPDX-License-Identifier: Apache-2.0
//! Measures the stack on real hardware, and attacks it.
//!
//! * [`latency`]: how long it takes to boot, fork, rewind and clone. Every
//!   sample is checked for having done its work.
//! * [`controls`]: attacks that have to be blocked, each next to a permitted
//!   counterpart that has to work.
//! * [`report`]: the results as JSON and as a table for the README.
//!
//! The process needs the hypervisor entitlement, and no VM of its own.
#![forbid(unsafe_code)]

pub mod controls;
pub mod latency;
pub mod report;

use std::error::Error;

pub use latency::Samples;
pub use report::Report;

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Run everything with `kernel`, the ELF file of `ivm-guest-kernel`.
pub fn run(kernel: &[u8], samples: Samples) -> Result<Report> {
    Ok(Report::new(
        latency::measure(kernel, samples)?,
        controls::run(kernel)?,
    ))
}

/// Fail with `what` unless `condition` holds.
fn ensure(condition: bool, what: &str) -> Result<()> {
    if condition { Ok(()) } else { Err(what.into()) }
}
