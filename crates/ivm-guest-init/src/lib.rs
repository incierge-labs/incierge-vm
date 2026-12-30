// SPDX-License-Identifier: Apache-2.0
//! Lv.5-A guest PID 1 supervisor.
//!
//! The host sends commands over a virtio console or a pair of pipes. The
//! supervisor runs them one at a time and answers each with a structured
//! receipt.
//!
//! * [`frame`]: length-prefixed framing.
//! * [`codec`]: the binary form of messages.
//! * [`protocol`]: the messages.
//! * [`env`]: the environment commands run in.
//! * [`descriptors`]: keeping commands from inheriting open files.
//! * [`process`]: running one command with a timeout and bounded output.
//! * [`supervisor`]: the guest's side of a connection.
//! * [`client`]: the host's side.
//! * [`pid1`]: what only the first process of a system has to do.
#![deny(unsafe_code)]

pub mod client;
pub mod codec;
pub mod descriptors;
pub mod env;
pub mod frame;
pub mod pid1;
pub mod process;
pub mod protocol;
pub mod supervisor;
mod vendor;
pub mod workspace;

pub use client::Client;
pub use frame::FrameError;
pub use protocol::{ExecCommand, Exit, ExitReceipt, Request, Response};
