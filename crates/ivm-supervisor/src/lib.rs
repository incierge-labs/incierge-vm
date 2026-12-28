// SPDX-License-Identifier: Apache-2.0
//! The host supervisor.
//!
//! The controller that decides what agents do next is itself a program that can fail, hang,
//! or be wrong. So it runs in a virtual machine like everybody else: the management
//! machine, a *sibling* of the workers and verifiers that it asks for, and not their host.
//! Hardware of the kind this runs on cannot nest virtual machines, and there is no need to.
//!
//! ```text
//!   management VM      worker VM        verifier VM       one process each, in a sandbox
//!        |                 |                 |            calls of the bus, and nothing else
//!   =====+=================+=================+=====
//!                   Supervisor                            no VM, all state that counts
//!        canon, Done Gates, ledger, snapshots
//! ```
//!
//! The supervisor starts and kills machines, and carries out what the management machine
//! orders if that is still permitted. It guarantees, whatever that machine does:
//!
//! 1. the [kill switch](Supervisor::kill) works from outside, at once, and stays pulled;
//! 2. every order and every result has to be for the latest epoch, see [`canon`];
//! 3. only the supervisor writes the ledger and the journals, see [`sandbox`];
//! 4. a management machine that crashes or hangs is replaced by a new one, which goes on;
//! 5. the one that was replaced cannot do anything any more, even if it comes back.
//!
//! A machine can be put back to an earlier [state](Snapshot). Nothing of the above can:
//! what was spent, revoked, stopped, learned and done outside stays so.
#![forbid(unsafe_code)]

pub mod canon;
pub mod channel;
pub mod control;
pub mod domain;
pub mod machine;
mod management;
mod ports;
pub mod sandbox;
pub mod service;
mod snapshot;
mod supervisor;
pub mod task;
mod work;

pub use channel::{Ending, Stopped};
pub use domain::{Domain, Format, Killer, Launcher, Substrate};
pub use management::Console;
pub use service::{CallError, ExternalService, Lookup};
pub use snapshot::{Return, Snapshot};
pub use supervisor::{Config, DomainInfo, Limits, Supervisor, SupervisorError};
pub use task::{HoldReason, Mission, Phase, Status, TaskSpec};
pub use work::Report;
