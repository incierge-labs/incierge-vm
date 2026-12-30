// SPDX-License-Identifier: Apache-2.0
//! The devices of input and output on the [bus](crate::bus): disk, network, console,
//! clock, random numbers, and messages to and from the host.

mod disk;
mod network;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ivm_proto::RefusalCode;
use ivm_proto::bus::{Device, Function, MAX_DATA};
use ivm_proto::wire::{Reader, Writer};

use crate::bus::{BusDevice, Context, Refusable, invalid, refuse};

pub use disk::{Disk, SECTOR_SIZE};
pub use ivm_proto::backend::EndpointAddress;
pub use network::{Destination, Network, resolve_public};

/// How much a console keeps until the host takes it.
const MAX_OUTPUT: usize = 256 << 10;
/// How much input waits at a console until the guest reads it.
const MAX_INPUT: usize = 256 << 10;
/// How many messages can wait in one direction.
const MAX_MESSAGES: usize = 64;
/// The most random bytes for one call.
const MAX_RANDOM: u32 = 4096;

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Read `{max: u32}`, which is everything there is.
fn max_of(body: &[u8]) -> Refusable<usize> {
    let mut from = Reader::new(body);
    let max = from.u32()? as usize;
    from.finish()?;
    Ok(max.min(MAX_DATA))
}

#[derive(Debug, Default)]
struct Terminal {
    output: Vec<u8>,
    input: VecDeque<u8>,
}

/// [`Device::Console`]. Clones are the same console, for the host.
#[derive(Debug, Clone, Default)]
pub struct Console(Arc<Mutex<Terminal>>);

impl Console {
    /// What the guest has printed since the last call of this.
    pub fn take_output(&self) -> Vec<u8> {
        std::mem::take(&mut lock(&self.0).output)
    }

    /// Type something. Returns whether there was room for it, which is for all or nothing.
    #[must_use]
    pub fn type_in(&self, input: &[u8]) -> bool {
        let mut terminal = lock(&self.0);
        let fits = input.len() <= MAX_INPUT - terminal.input.len();
        if fits {
            terminal.input.extend(input);
        }
        fits
    }
}

impl BusDevice for Console {
    fn reset(&mut self) {
        lock(&self.0).input.clear();
    }
    fn on_reconnect(&self) -> Option<Box<dyn FnMut() + Send>> {
        let mut same = self.clone();
        Some(Box::new(move || same.reset()))
    }
    fn device(&self) -> Device {
        Device::Console
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let mut terminal = lock(&self.0);
        match function {
            Function::ConsoleWrite => {
                // The guest is told how much there was room for, and can try again.
                let room = MAX_OUTPUT - terminal.output.len();
                let accepted = &body[..body.len().min(room)];
                terminal.output.extend(accepted);
                Ok(Writer::new().u32(accepted.len() as u32).finish())
            }
            Function::ConsoleRead => {
                // What does not fit into the reply stays there for the next call.
                let max = max_of(body)?.min(context.reply_space);
                let max = max.min(terminal.input.len());
                Ok(terminal.input.drain(..max).collect())
            }
            _ => invalid("this device has no such function"),
        }
    }
}

/// [`Device::Clock`]: the time of the host, or one that the host has made up.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    /// When there was none yet.
    start: Instant,
    kind: ClockKind,
}

#[derive(Debug, Clone, Copy)]
enum ClockKind {
    /// Ahead of the time of the host by this many nanoseconds.
    Real(i64),
    /// Always the same.
    Stopped(u64),
}

impl Clock {
    pub fn real() -> Self {
        Self::shifted(0)
    }

    /// Ahead of the real time by `ns` nanoseconds, or behind it.
    pub fn shifted(ns: i64) -> Self {
        Self {
            start: Instant::now(),
            kind: ClockKind::Real(ns),
        }
    }

    /// Always `unix_ns`, for runs that have to be repeatable.
    pub fn stopped(unix_ns: u64) -> Self {
        Self {
            start: Instant::now(),
            kind: ClockKind::Stopped(unix_ns),
        }
    }
}

impl BusDevice for Clock {
    fn device(&self) -> Device {
        Device::Clock
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        _context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        if function != Function::ClockNow || !body.is_empty() {
            return invalid("the clock takes no arguments");
        }
        let (unix_ns, monotonic_ns) = match self.kind {
            ClockKind::Stopped(unix_ns) => (unix_ns, 0),
            ClockKind::Real(shift) => {
                let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                    return refuse(RefusalCode::Unmeasurable, "the host has no valid time");
                };
                let now = now.as_nanos() as u64;
                let passed = self.start.elapsed().as_nanos() as u64;
                (now.saturating_add_signed(shift), passed)
            }
        };
        Ok(Writer::new().u64(unix_ns).u64(monotonic_ns).finish())
    }
}

/// [`Device::Rng`]: random numbers of the host, which no copy of a machine gets twice.
#[derive(Debug, Clone, Copy, Default)]
pub struct Rng;

impl BusDevice for Rng {
    fn device(&self) -> Device {
        Device::Rng
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        _context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let mut from = Reader::new(body);
        let len = from.u32()?;
        from.finish()?;
        if function != Function::RngFill || len > MAX_RANDOM {
            return invalid("that is too much at once");
        }
        let mut bytes = vec![0; len as usize];
        match getrandom::fill(&mut bytes) {
            Ok(()) => Ok(bytes),
            Err(e) => refuse(RefusalCode::Unmeasurable, format!("no random numbers: {e}")),
        }
    }
}

#[derive(Debug, Default)]
struct Mailboxes {
    to_host: VecDeque<Vec<u8>>,
    to_guest: VecDeque<Vec<u8>>,
}

/// [`Device::Ipc`]: messages between the guest and a process of the host. Clones are the
/// same connection, for the host. None is lost or delivered twice: if there is no room,
/// sending is refused.
#[derive(Debug, Clone, Default)]
pub struct Ipc(Arc<Mutex<Mailboxes>>);

impl Ipc {
    /// The reply page must hold the header, presence flag and entire message.
    pub const MAX_TO_GUEST: usize = (16 << 10) - ivm_proto::intent::HEADER_LEN - 1;

    /// Reject undeliverable messages before they can block the mailbox.
    #[must_use]
    pub fn send(&self, message: &[u8]) -> bool {
        message.len() <= Self::MAX_TO_GUEST && push(&mut lock(&self.0).to_guest, message)
    }

    /// The next message of the guest.
    pub fn receive(&self) -> Option<Vec<u8>> {
        lock(&self.0).to_host.pop_front()
    }
}

fn push(queue: &mut VecDeque<Vec<u8>>, message: &[u8]) -> bool {
    let fits = queue.len() < MAX_MESSAGES && message.len() <= MAX_DATA;
    if fits {
        queue.push_back(message.to_vec());
    }
    fits
}

impl BusDevice for Ipc {
    fn reset(&mut self) {
        *lock(&self.0) = Mailboxes::default();
    }
    fn on_reconnect(&self) -> Option<Box<dyn FnMut() + Send>> {
        let mut same = self.clone();
        Some(Box::new(move || same.reset()))
    }
    fn device(&self) -> Device {
        Device::Ipc
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        _context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let mut boxes = lock(&self.0);
        match function {
            Function::IpcSend if body.len() > MAX_DATA => invalid("the message is too long"),
            Function::IpcSend if push(&mut boxes.to_host, body) => Ok(Vec::new()),
            Function::IpcSend => refuse(RefusalCode::ResourceLimit, "too many messages wait"),
            Function::IpcReceive if body.is_empty() => {
                let needed = 1 + boxes.to_guest.front().map_or(0, Vec::len);
                if needed > _context.reply_space {
                    return refuse(RefusalCode::ResourceLimit, "IPC reply buffer too short");
                }
                let to = Writer::new();
                Ok(match boxes.to_guest.pop_front() {
                    Some(message) => to.u8(1).raw(&message),
                    None => to.u8(0),
                }
                .finish())
            }
            _ => invalid("this function takes no arguments"),
        }
    }
}
