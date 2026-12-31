// SPDX-License-Identifier: Apache-2.0
//! Lv.1 core contracts shared by every layer of the incierge-vm stack.
//!
//! * [`types`]: identifiers, requests, receipts and diff/tap records.
//! * [`identity`]: who acts, on what, in which attempt, VM and epoch.
//! * [`intent`]: the 12 operations that agents request, whatever protocol they
//!   speak.
//! * [`wire`]: how binary records are read and written.
//! * [`bus`]: what guests ask of virtual devices, in the frames of [`intent`].
//! * [`blob`]: references to contents that are too large or not text.
//! * [`experience`]: what one branch has shown, sealed by the host.
//! * [`refusal`]: refusals that tell an agent what it can do next.
//! * [`backend`]: the [`SandboxBackend`] trait each execution layer implements.
//! * [`tap`]: the hash chain linking [`TapEvent`]s.
//! * [`wag`]: capability grants and their error type.
//! * [`group`]: one flush for what many threads write.
//! * [`ledger`]: the append-only, file-locked budget and grant-state ledger.
#![forbid(unsafe_code)]

pub mod backend;
pub mod blob;
pub mod bus;
pub mod experience;
pub mod group;
pub mod identity;
pub mod intent;
pub mod isolation;
pub mod ledger;
pub mod refusal;
pub mod tap;
pub mod types;
pub mod wag;
pub mod wire;

pub use backend::{BackendError, EffectOutbox, HeldEffect, SandboxBackend};
pub use blob::{MediaType, TypedBlobRef};
pub use experience::{Experience, ExperienceAtom, Receipt, Seal, SealError, Sealed, Sealer};
pub use group::{GroupCommit, GroupStats, Ticket};
pub use identity::{BranchAuthority, BranchIdentity, Epoch, ExecutionIdentity, PeerIdentity};
pub use intent::{
    EffectClass, EffectReport, IntentFrame, IntentOp, IntentOutcome, InvalidFrame, Verdict,
};
pub use isolation::{IsolationTier, SharedMountPolicy};
pub use ledger::{GrantStatus, LedgerHead, SettlementReceipt, WagLedger};
pub use refusal::{ActionableRefusal, NextAction, RefusalCode};
pub use tap::{BrokenTapChain, TapChain, link_tap_event, verify_tap_events};
pub use types::{
    AgentId, CapabilityId, DiffEntry, ExecReceipt, ExecRequest, ExecutionId, ForkRequest,
    InvalidId, Minted, Sha256Digest, SnapshotId, TapEvent, TapEventKind, TaskId, VmId, VmSpec,
    random_hex, try_random_hex,
};
pub use wag::{MonotonicityReason, Reversibility, WagError, WagGrant};
