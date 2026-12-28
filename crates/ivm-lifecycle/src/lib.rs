// SPDX-License-Identifier: Apache-2.0
//! Lv.2: the lifecycle of VMs.
#![deny(unsafe_code)]

pub mod admission;
mod drive;
pub mod fleet;
pub mod governance;
pub mod host;
pub mod journal;
pub mod migration;
pub mod model;
pub mod pool;
pub mod retention;
pub mod reuse;
pub mod routing;
pub mod rules;
pub mod spec;
pub mod store;
pub mod sys;
pub mod worker;
