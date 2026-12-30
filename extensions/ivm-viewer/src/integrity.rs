// SPDX-License-Identifier: Apache-2.0
//! What can honestly be said about one recorded body.
//!
//! The signed log names every body by its SHA-256 and its size. What is on the disk
//! today is a different matter. Six answers are possible, and only one of them is
//! "there was nothing": a body of zero bytes that is really there and really hashes to
//! the digest of nothing. A body that cannot be found is never an empty one.

/// What the log says a body was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub sha256: String,
    pub bytes: Option<u64>,
    /// The signed record that let this body go, if there is one.
    pub pruned_by: Option<u64>,
}

/// What reading it has found just now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Body { sha256: String, bytes: u64 },
    Absent,
    Unreadable(String),
}

/// The conclusion that a person may rely on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// The bytes are there, and are the ones that were recorded.
    Verified { bytes: u64 },
    /// Measured, and there was nothing: zero bytes that hash to the digest of nothing.
    Empty,
    /// There are bytes, but not the ones that were recorded.
    Corrupt { sha256: String, bytes: u64 },
    /// Nothing is there, and no signed record explains why.
    Missing,
    /// Nothing is there, because a signed record let it go.
    Pruned(u64),
    /// Whether it is intact cannot be told.
    Unreadable(String),
}

pub fn classify(found: Found, expected: &Expected) -> Health {
    match found {
        Found::Absent => expected.pruned_by.map_or(Health::Missing, Health::Pruned),
        Found::Unreadable(why) => Health::Unreadable(why),
        Found::Body { sha256, bytes }
            if sha256 != expected.sha256 || expected.bytes.is_some_and(|n| n != bytes) =>
        {
            Health::Corrupt { sha256, bytes }
        }
        Found::Body { bytes: 0, .. } => Health::Empty,
        Found::Body { bytes, .. } => Health::Verified { bytes },
    }
}

impl Health {
    /// Whether the recorded bytes, or their recorded absence, were seen just now.
    pub fn is_sound(&self) -> bool {
        matches!(self, Self::Verified { .. } | Self::Empty)
    }

    /// Whether something is wrong, as opposed to put away on purpose.
    pub fn is_alarming(&self) -> bool {
        matches!(
            self,
            Self::Corrupt { .. } | Self::Missing | Self::Unreadable(_)
        )
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "verified",
            Self::Empty => "empty_measured",
            Self::Corrupt { .. } => "corrupted",
            Self::Missing => "missing",
            Self::Pruned(_) => "pruned",
            Self::Unreadable(_) => "unreadable",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "Verified",
            Self::Empty => "Empty, measured",
            Self::Corrupt { .. } => "Corrupted",
            Self::Missing => "Missing",
            Self::Pruned(_) => "Pruned",
            Self::Unreadable(_) => "Unreadable",
        }
    }
}
