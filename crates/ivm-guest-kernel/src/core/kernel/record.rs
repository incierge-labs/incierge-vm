// SPDX-License-Identifier: Apache-2.0
//! What the kernel tells the host about programs, in the log that nobody in the machine can
//! change.
//!
//! A record is `IVMX`, the version, the kind, two bytes of zero, the IDs of the process and
//! of its parent, 32 bits each, the SHA-256 of the executable and that of the arguments. If
//! the process has ended, an [`Ended`] follows. The arguments are only there as a digest, as
//! they may be secret.
//!
//! Processes cannot write to this log themselves. So who has run what, and how it has ended,
//! is not up to what they say.

use crate::abi::Ended;

pub const MAGIC: [u8; 4] = *b"IVMX";
const VERSION: u8 = 1;
const START_LEN: usize = 80;
pub const LEN: usize = START_LEN + Ended::LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Started,
    Ended(Ended),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub process: u32,
    /// Zero for the first process.
    pub parent: u32,
    pub program: [u8; 32],
    pub args: [u8; 32],
    pub event: Event,
}

pub struct Encoded {
    bytes: [u8; LEN],
    len: usize,
}

impl core::ops::Deref for Encoded {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Record {
    pub fn encode(&self) -> Encoded {
        let mut bytes = [0; LEN];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4] = VERSION;
        bytes[8..12].copy_from_slice(&self.process.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.parent.to_le_bytes());
        bytes[16..48].copy_from_slice(&self.program);
        bytes[48..80].copy_from_slice(&self.args);
        let len = match &self.event {
            Event::Started => {
                bytes[5] = 1;
                START_LEN
            }
            Event::Ended(ended) => {
                bytes[5] = 2;
                bytes[START_LEN..].copy_from_slice(&ended.encode());
                LEN
            }
        };
        Encoded { bytes, len }
    }

    /// `None` if this is something else.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (start, rest) = bytes.split_first_chunk::<START_LEN>()?;
        if start[..5] != [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION] {
            return None;
        }
        if start[6..8] != [0, 0] {
            return None;
        }
        let event = match start[5] {
            1 if rest.is_empty() => Event::Started,
            2 => Event::Ended(Ended::decode(rest.try_into().ok()?)),
            _ => return None,
        };
        Some(Self {
            process: u32::from_le_bytes(*start[8..].first_chunk()?),
            parent: u32::from_le_bytes(*start[12..].first_chunk()?),
            program: *start[16..].first_chunk()?,
            args: *start[48..].first_chunk()?,
            event,
        })
    }
}
