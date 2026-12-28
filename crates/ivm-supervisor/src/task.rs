// SPDX-License-Identifier: Apache-2.0
//! What tasks are, for the supervisor.

use std::collections::BTreeSet;

use ivm_devices::gate::Purpose;
use ivm_devices::verifier::{
    Case, Demand, Layer, Observation, Oracle, Relation, Rule, Status as Trial,
};
use ivm_proto::intent::InvalidFrame;
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{Epoch, Sha256Digest, Verdict};
use serde::{Deserialize, Serialize};

use crate::snapshot::Snapshot;

const OBJECTIVE_MAGIC: [u8; 4] = *b"IVMO";
const ARTIFACT_MAGIC: [u8; 4] = *b"IVMA";
/// Of an objective, which the worker has to have in its RAM.
pub const MAX_OBJECTIVE: usize = 1024;
/// Of a task. The controller gets to know by bit which of them have failed, so there is
/// nothing that could be said about any more, see [`crate::control`].
pub const MAX_STRATEGIES: u32 = u64::BITS;

/// What a task can be asked to do: iterate SHA-256, and call tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mission {
    pub seed: [u8; 32],
    pub rounds: u32,
    /// Tools to call, and what to tell them.
    pub effects: Vec<(String, Vec<u8>)>,
}

impl Mission {
    pub fn encode(&self) -> Vec<u8> {
        let to = Writer::new().raw(&OBJECTIVE_MAGIC).raw(&self.seed);
        let to = to.u32(self.rounds).u16(self.effects.len() as u16);
        let add = |to: Writer, (tool, payload): &(String, Vec<u8>)| to.text(tool).bytes(payload);
        self.effects.iter().fold(to, add).finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        if from.array()? != OBJECTIVE_MAGIC {
            return Err(InvalidFrame("this is no objective"));
        }
        let (seed, rounds, count) = (from.array()?, from.u32()?, from.u16()?);
        let effects = (0..count)
            .map(|_| {
                Ok((
                    from.text(MAX_OBJECTIVE)?.into(),
                    from.bytes(MAX_OBJECTIVE)?.into(),
                ))
            })
            .collect::<Result<_, InvalidFrame>>()?;
        from.finish()?;
        Ok(Self {
            seed,
            rounds,
            effects,
        })
    }

    /// The only right artifact, computed here and not by any machine.
    pub fn solution(&self, purpose: &Purpose) -> Vec<u8> {
        let solution = self.solution_while(purpose, || true);
        solution.expect("nobody has stopped it")
    }

    /// The same for as long as `may_go_on`, which is asked before the first round and again
    /// and again after that. A mission can have more rounds than anybody has time for.
    pub(crate) fn solution_while(
        &self,
        purpose: &Purpose,
        mut may_go_on: impl FnMut() -> bool,
    ) -> Option<Vec<u8>> {
        /// Rounds, which take a few milliseconds at most.
        const AT_ONCE: u32 = 1024;
        let mut value = Sha256Digest(self.seed);
        for round in 0..self.rounds {
            if round.is_multiple_of(AT_ONCE) && !may_go_on() {
                return None;
            }
            value = Sha256Digest::of(&value.0);
        }
        let to = Writer::new().raw(&ARTIFACT_MAGIC).digest(&purpose.id());
        Some(to.digest(&value).finish())
    }
}

/// What a verifier compares an artifact by.
pub fn oracle() -> Oracle {
    let rule = |id, layer, demand| Rule {
        id,
        layer,
        relation: Some(Relation::Boundary),
        demand,
    };
    let rules = vec![
        rule(1, Layer::Structure, Demand::Completed),
        rule(2, Layer::Domain, Demand::SameAsBase),
    ];
    Oracle::freeze(rules).expect("the rules are well-formed")
}

pub fn case(nonce: [u8; 16], artifact: &[u8], solution: &[u8]) -> Case {
    Case {
        nonce,
        artifact: Sha256Digest::of(artifact),
        observations: vec![Observation {
            relation: Relation::Boundary,
            status: Trial::Completed,
            exit: 0,
            base_exit: 0,
            output: artifact.into(),
            base: solution.into(),
        }],
    }
}

/// What a worker says about how it came to an artifact: for which purpose, and with which
/// strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claims {
    pub purpose: Sha256Digest,
    pub strategy: u32,
}

impl Claims {
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        let claims = Self {
            purpose: from.digest()?,
            strategy: from.u32()?,
        };
        from.finish()?;
        Ok(claims)
    }
}

/// A task, apart from its purpose, which can change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSpec {
    pub name: String,
    /// For all epochs together, in micro-USD.
    pub budget: u64,
    /// The most that one attempt may cost.
    pub attempt_cost: u64,
    /// In each epoch.
    pub attempts: u32,
    /// How many strategies workers know, which are at most [`MAX_STRATEGIES`].
    pub strategies: u32,
    pub tools: BTreeSet<String>,
}

impl TaskSpec {
    /// One without tools or budget.
    pub fn named(name: &str) -> Self {
        Self {
            name: name.into(),
            budget: 0,
            attempt_cost: 0,
            attempts: 4,
            strategies: 2,
            tools: BTreeSet::new(),
        }
    }
}

/// Why nobody goes on with a task in this epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum HoldReason {
    /// Something may or may not have happened outside.
    OutcomeUnknown = 1,
    /// No verifier has come to a verdict.
    Unverifiable = 2,
    /// Every strategy has failed, or there are no attempts left.
    Exhausted = 3,
    Budget = 4,
    /// The supervisor has refused too many orders in a row.
    Unmanageable = 5,
}

impl HoldReason {
    pub fn from_code(code: u8) -> Option<Self> {
        use HoldReason::*;
        [OutcomeUnknown, Unverifiable, Exhausted, Budget]
            .into_iter()
            .find(|&r| r as u8 == code)
    }

    /// What is known about the result of the epoch.
    pub fn verdict(self) -> Verdict {
        match self {
            Self::OutcomeUnknown | Self::Unverifiable | Self::Unmanageable => Verdict::Unmeasurable,
            Self::Exhausted => Verdict::Fail,
            Self::Budget => Verdict::NotRun,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Somebody works on it, or will.
    Open,
    /// It waits for the operator, with a machine that was saved.
    Parked,
    Held(HoldReason),
    Accepted(Sha256Digest),
}

/// How a task is.
#[derive(Debug, Clone)]
pub struct Status {
    pub epoch: Epoch,
    pub phase: Phase,
    /// Workers and verifiers that run for it.
    pub running: usize,
    pub attempts: u32,
    pub snapshots: Vec<Snapshot>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ivm_proto::{MediaType, TaskId, TypedBlobRef};

    #[test]
    fn a_solution_that_takes_too_long_is_given_up() {
        let mission = |rounds| Mission {
            seed: [3; 32],
            rounds,
            effects: Vec::new(),
        };
        let blob = TypedBlobRef::of(b"", MediaType::octets());
        let purpose = Purpose {
            task: TaskId::new("t").unwrap(),
            objective: blob.clone(),
            constraints: blob,
        };
        let solve = |rounds, limit: u32| {
            let mut asked = 0;
            let solution = mission(rounds).solution_while(&purpose, || {
                asked += 1;
                asked <= limit
            });
            (solution, asked)
        };
        // All of its rounds would take many minutes.
        assert_eq!(solve(u32::MAX, 3), (None, 4));
        assert_eq!(solve(1, 0), (None, 1));
        // Control: with as much time as it takes, it is the only right one.
        let right = mission(3000).solution(&purpose);
        assert_eq!(solve(3000, 3), (Some(right.clone()), 3));
        assert_ne!(mission(2999).solution(&purpose), right);
    }
}
