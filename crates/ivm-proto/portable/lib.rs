// SPDX-License-Identifier: Apache-2.0
//! Windows test entry point. Each module includes its original unit tests.
#![forbid(unsafe_code)]

#[path = "../src/backend.rs"]
pub mod backend;
#[path = "../src/blob.rs"]
pub mod blob;
#[path = "../src/bus.rs"]
pub mod bus;
#[path = "../src/experience.rs"]
pub mod experience;
#[path = "../src/group.rs"]
pub mod group;
#[path = "../src/identity.rs"]
pub mod identity;
#[path = "../src/intent.rs"]
pub mod intent;
#[path = "../src/isolation.rs"]
pub mod isolation;
#[path = "../src/refusal.rs"]
pub mod refusal;
#[path = "../src/tap.rs"]
pub mod tap;
#[path = "../src/types.rs"]
pub mod types;
#[path = "../src/wag.rs"]
pub mod wag;
#[path = "../src/wire.rs"]
pub mod wire;

pub use intent::Verdict;
pub use isolation::{IsolationTier, SharedMountPolicy};
pub use types::Sha256Digest;
