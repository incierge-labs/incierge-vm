// SPDX-License-Identifier: Apache-2.0
//! Signatures of the host that nobody else can make, now or later.
//!
//! * [`hybrid`]: Ed25519 and ML-DSA-65 (FIPS 204) together. Both have to be right, so
//!   that a quantum computer does not help, and neither does a flaw in the newer of
//!   the two.
//! * [`HardwareSigner`]: keys that a separate processor keeps to itself. There is one
//!   implementation, [`SecureEnclave`], for the one that this computer really has.
//! * [`bundle`]: how the keys of the first are stored: encrypted by the second.
//! * [`Attestor`]: signs with all three, see [`ivm_proto::Sealer`].
//!
//! Private keys are never written to a disk in the clear. While an [`Attestor`]
//! exists, the hybrid ones are in the memory of this process, as the enclave has no
//! room for them. The one of the enclave never is.
#![deny(unsafe_code)]

mod attestor;
pub mod bundle;
mod enclave;
mod hardware;
pub mod hybrid;

pub use attestor::{Attestor, Broken, Check, PublicKeys, SEAL_LEN};
pub use bundle::BundleError;
pub use enclave::SecureEnclave;
pub use hardware::{HardwareError, HardwareSigner, PUBLIC_KEY_LEN, verify_p256};
