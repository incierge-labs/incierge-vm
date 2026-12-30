// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
pub mod cascade;
pub mod causal;
mod contract;
pub mod contradiction;
mod graph_store;
mod metrology;
pub mod policy;
pub mod precision;
pub mod query;
mod spine;
mod store;
mod workspace;

pub use cascade::*;
pub use causal::*;
pub use contract::*;
pub use contradiction::{CanonContradictionFlag, CanonReason, CanonSpec, TopologyAck};
pub use metrology::*;
pub use policy::*;
pub use precision::{ExecutionStatus, PrecisionCounts, PrecisionEvent, PrecisionReport};
pub use query::*;
pub use spine::*;
pub use store::*;
pub use workspace::*;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
