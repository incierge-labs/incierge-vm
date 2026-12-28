// SPDX-License-Identifier: Apache-2.0
//! What there is to know about one process.

use crate::abi::{self, Ended, Error, MAX_MESSAGE, MAX_PATH, Quota};
use crate::archive;
use crate::frames::Owner;
use crate::fs::parts;
use crate::hal::{Context, PlatformHal};

pub const MAX_DESCRIPTORS: usize = 16;
/// How many messages can wait for one process.
pub const MAX_WAITING: usize = 8;

/// The owner of the frames of the process in `slot`, which is also the ID of its address
/// space.
pub fn owner(slot: usize) -> Owner {
    slot as Owner + 1
}

/// An absolute path.
#[derive(Clone, Copy)]
pub struct Path {
    bytes: [u8; MAX_PATH],
    len: usize,
}

impl Path {
    pub const ROOT: Self = {
        let mut bytes = [0; MAX_PATH];
        bytes[0] = b'/';
        Self { bytes, len: 1 }
    };

    pub fn new(path: &[u8]) -> Result<Self, Error> {
        let _ = parts(path)?;
        let mut bytes = [0; MAX_PATH];
        bytes[..path.len()].copy_from_slice(path);
        Ok(Self {
            bytes,
            len: path.len(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Whether `other` is this directory, or in it.
    pub fn contains(&self, other: &Self) -> bool {
        match other.as_bytes().strip_prefix(self.as_bytes()) {
            Some(rest) => self.len == 1 || rest.is_empty() || rest[0] == b'/',
            None => false,
        }
    }

    pub fn is_sealed(&self) -> bool {
        archive::is_sealed(self.as_bytes())
    }
}

#[derive(Clone, Copy)]
pub enum Wait {
    /// For a child, or any if `id` is zero.
    Child {
        id: u64,
        into: u64,
    },
    Until(u64),
    Message {
        into: u64,
        len: u64,
        until: u64,
    },
    /// To make the last call again, which has to be logged, but there was no room.
    Room(u64),
}

/// When somebody has waited for `wait` nanoseconds. Only [`abi::FOREVER`] has no end: any
/// other time that is too long for the clock ends with the last deadline that there is.
pub fn deadline_after(now: u64, wait: u64) -> u64 {
    match wait {
        abi::FOREVER => abi::FOREVER,
        wait => now.saturating_add(wait).min(abi::FOREVER - 1),
    }
}

impl Wait {
    pub fn deadline(&self) -> Option<u64> {
        match *self {
            Self::Child { .. } => None,
            Self::Until(until) | Self::Message { until, .. } | Self::Room(until) => {
                (until != abi::FOREVER).then_some(until)
            }
        }
    }
}

#[derive(Clone, Copy)]
pub enum State {
    /// There is no process.
    None,
    Ready,
    Waiting(Wait),
    /// The parent does not know yet.
    Ended(Ended),
}

#[derive(Clone, Copy, Default)]
pub struct Used {
    pub cpu_ns: u64,
    pub memory_bytes: u64,
    /// Files can also have become shorter.
    pub storage_bytes: i64,
}

pub struct Process<H: PlatformHal> {
    pub state: State,
    pub is_suspended: bool,
    /// Never used twice.
    pub id: u32,
    pub parent: u32,
    pub context: H::Context,
    pub space: Option<H::Space>,
    pub workspace: Path,
    pub rights: u64,
    pub limit: Quota,
    /// By this process, and by children that have ended.
    pub used: Used,
    /// What children may use that have not ended. Those that have still count as processes
    /// themselves until somebody has asked how they have ended.
    pub reserved: Quota,
    pub peak_memory_bytes: u64,
    pub preemptions: u64,
    pub calls: u64,
    /// Since when the last call has waited for room in the log.
    pub waits_since: Option<u64>,
    /// Where the next pages go.
    pub next_map: u64,
    /// Which open file each descriptor stands for.
    pub descriptors: [Option<u16>; MAX_DESCRIPTORS],
    pub program: [u8; 32],
    pub args: [u8; 32],
}

const NOTHING: Quota = Quota {
    cpu_ns: 0,
    memory_bytes: 0,
    storage_bytes: 0,
    processes: 0,
};

impl<H: PlatformHal> Process<H> {
    pub const NONE: Self = Self {
        state: State::None,
        is_suspended: false,
        id: 0,
        parent: 0,
        context: H::Context::EMPTY,
        space: None,
        workspace: Path::ROOT,
        rights: 0,
        limit: NOTHING,
        used: Used {
            cpu_ns: 0,
            memory_bytes: 0,
            storage_bytes: 0,
        },
        reserved: NOTHING,
        peak_memory_bytes: 0,
        preemptions: 0,
        calls: 0,
        waits_since: None,
        next_map: 0,
        descriptors: [None; MAX_DESCRIPTORS],
        program: [0; 32],
        args: [0; 32],
    };

    pub fn is_ready(&self) -> bool {
        matches!(self.state, State::Ready) && !self.is_suspended
    }

    pub fn is_alive(&self) -> bool {
        matches!(self.state, State::Ready | State::Waiting(_))
    }

    pub fn has(&self, right: u64) -> bool {
        self.rights & right == right
    }

    pub fn cpu_left(&self) -> u64 {
        let left = self.limit.cpu_ns.saturating_sub(self.reserved.cpu_ns);
        left.saturating_sub(self.used.cpu_ns)
    }

    pub fn memory_left(&self) -> u64 {
        let left = self.limit.memory_bytes - self.reserved.memory_bytes;
        left.saturating_sub(self.used.memory_bytes)
    }

    pub fn storage_left(&self) -> u64 {
        let left = i128::from(self.limit.storage_bytes)
            - i128::from(self.reserved.storage_bytes)
            - i128::from(self.used.storage_bytes);
        u64::try_from(left.max(0)).unwrap_or(u64::MAX)
    }

    pub fn processes_left(&self) -> u64 {
        self.limit.processes - self.reserved.processes
    }

    pub fn set_result(&mut self, result: Result<[u64; 2], Error>) {
        self.context.set_result(match result {
            Ok(result) => result,
            Err(error) => [(-(error as i64)).cast_unsigned(), 0],
        });
    }
}

/// On its way from one process to another.
pub struct Message {
    pub to: u32,
    pub from: u32,
    /// Counts all messages, so that they arrive in their order.
    pub number: u64,
    pub len: usize,
    pub contents: [u8; MAX_MESSAGE],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_wait_for_ever_has_no_deadline() {
        let deadline = |now, wait| {
            let until = deadline_after(now, wait);
            let message = Wait::Message {
                into: 0,
                len: 0,
                until,
            };
            assert_eq!(message.deadline(), Wait::Until(until).deadline());
            message.deadline()
        };
        assert_eq!(deadline(5, 7), Some(12));
        for now in [0, 1, 2, 1 << 40, u64::MAX] {
            assert_eq!(deadline(now, u64::MAX - 1), Some(u64::MAX - 1), "{now}");
            assert_eq!(deadline(now, abi::FOREVER), None, "{now}");
        }
        // Exactly the number that means something else.
        assert_eq!(deadline(2, u64::MAX - 2), Some(u64::MAX - 1));
    }
}
