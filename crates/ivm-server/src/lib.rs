// SPDX-License-Identifier: Apache-2.0
//! Lv.1 control-plane daemon and client.
//!
//! * [`server`]: newline-delimited JSON-RPC 2.0 over a Unix domain socket,
//!   in front of any [`SandboxBackend`](ivm_proto::SandboxBackend).
//! * [`client`]: a blocking client for it.
//! * [`engine`]: decides about tasks, VMs, effects and results.
//! * [`spine`]: where all of that is recorded.
//! * [`adapter`]: external protocols, which are not known anywhere else.
//! * [`capability`]: what the host can do outside of the VMs.
//! * [`peer`]: who is at the other end of a socket.
//! * [`upgrade`]: replacing the daemon.
//! * [`dir_backend`]: a reference backend running host processes in plain
//!   directories.
//! * [`vmm_backend`]: the backend that runs guests on the hypervisor.
//! * [`rpc`]: wire types and error codes shared by server and client.
#![deny(unsafe_code)]

pub mod adapter;
mod artifacts;
mod bridge;
pub mod capability;
pub mod cas;
pub mod client;
pub mod dir_backend;
pub mod egress_proxy;
pub mod engine;
#[cfg(test)]
#[path = "../../ivm-oracle/tests/common/hardware.rs"]
mod hardware;
pub mod jobs;
pub mod lifecycle;
pub mod linux_backend;
pub use linux_backend::LinuxVmmBackend;
pub mod peer;
mod process;
pub mod rpc;
pub mod server;
pub mod spine;
mod state;
pub mod upgrade;
pub mod vmm_backend;

pub use bridge::{Bridge, Reconnecting};
pub use client::{Client, ClientError};
pub use dir_backend::DirBackend;
pub use jobs::Jobs;
pub use server::{RunningServer, Server, Service, Stopper};
pub use vmm_backend::{HostTool, VmmBackend};
