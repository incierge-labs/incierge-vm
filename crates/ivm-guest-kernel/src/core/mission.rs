// SPDX-License-Identifier: Apache-2.0
//! The work that worker machines are given: iterate SHA-256, and tell others about it.
//!
//! There is more than one strategy, and the first one that comes to mind is wrong, so that
//! there is something to learn from.

use crate::fields::Fields;
use crate::sha256;

pub const MAGIC: [u8; 4] = *b"IVMO";
pub const ARTIFACT_MAGIC: [u8; 4] = *b"IVMA";
pub const ARTIFACT_LEN: usize = 68;

/// What a purpose asks for.
#[derive(Debug, Clone)]
pub struct Objective<'a> {
    pub seed: [u8; 32],
    pub rounds: u32,
    count: u16,
    effects: Fields<'a>,
}

/// A call of a tool that is part of the work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effect<'a> {
    pub tool: &'a str,
    pub payload: &'a [u8],
}

impl<'a> Objective<'a> {
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut from = Fields(bytes);
        if from.array()? != MAGIC {
            return None;
        }
        let objective = Self {
            seed: from.array()?,
            rounds: from.u32()?,
            count: from.u16()?,
            effects: from,
        };
        // All of them have to be there, and nothing else.
        let mut rest = objective.effects.clone();
        for _ in 0..objective.count {
            rest.text()?;
            rest.bytes()?;
        }
        rest.is_empty().then_some(objective)
    }

    pub fn effects(&self) -> impl Iterator<Item = Effect<'a>> + use<'a> {
        let mut from = self.effects.clone();
        (0..self.count).map_while(move |_| {
            Some(Effect {
                tool: from.text()?,
                payload: from.bytes()?,
            })
        })
    }

    /// The artifact, for the purpose `purpose`. Strategy 1 is right. Strategy 0 counts the
    /// seed as the first round, and all others hash the wrong thing.
    pub fn solve(&self, purpose: &[u8; 32], strategy: u32) -> [u8; ARTIFACT_LEN] {
        let (mut value, rounds) = match strategy {
            0 => (self.seed, self.rounds.saturating_sub(1)),
            1 => (self.seed, self.rounds),
            _ => (*purpose, self.rounds),
        };
        for _ in 0..rounds {
            value = sha256::digest(&value);
        }
        let mut artifact = [0; ARTIFACT_LEN];
        artifact[..4].copy_from_slice(&ARTIFACT_MAGIC);
        artifact[4..36].copy_from_slice(purpose);
        artifact[36..].copy_from_slice(&value);
        artifact
    }
}
