// SPDX-License-Identifier: Apache-2.0
//! Oracles that judge what machines have made, by running machines. No language model is
//! asked, and nothing that a machine says about itself counts.
//!
//! * [`claims`]: compares what a machine claims to have done with what the host has seen it
//!   do.
//! * [`trial`] and [`metamorphic`]: run the original and the changed program in many copies
//!   of a machine, with inputs, orders and times that are related in a known way.
//! * [`regression`]: go on from machines that were frozen just before they failed in the
//!   past, and see whether they still do.
//! * [`isolated`]: a verifier machine without any way to the outside, which has its own
//!   opinion on what was observed.
//! * [`selfcheck`]: applies random sequences of operations to machines and budgets, and
//!   checks that nothing is gained or lost, and that equal machines remain equal.
//! * [`court`]: puts all of this together for the candidates of a Done Gate.
//! * [`programs`]: another court, for programs that were made in the guest OS.
//!
//! What cannot be found out is [`Verdict::Unmeasurable`](ivm_proto::Verdict), never a pass.
#![forbid(unsafe_code)]

pub mod claims;
pub mod court;
pub mod isolated;
pub mod metamorphic;
pub mod programs;
pub mod quarantine;
pub mod regression;
pub mod selfcheck;
pub mod trial;

pub use claims::{Claim, Claims, Witness};
pub use court::Court;
pub use isolated::VerifierVm;
pub use metamorphic::Scenario;
pub use quarantine::{ClassCReceipt, DiffClass, TestTamperGate};
pub use regression::Archive;
pub use trial::{Patch, Program};
