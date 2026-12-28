// SPDX-License-Identifier: Apache-2.0
//! What the controller in the management machine decides.
//!
//! It is a function of what the host says there is, and of nothing else. The controller
//! keeps no state from one decision to the next, so the one that comes after a crash
//! decides exactly as the last one would have. It also has no authority: the host checks
//! every order as if anybody could have given it.

use crate::fields::Fields;

/// How often a candidate is judged before its verdict counts as unobtainable.
pub const MAX_JUDGMENTS: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    NotRun,
    Pass,
    Fail,
    Unmeasurable,
}

impl Verdict {
    fn from_code(code: u8) -> Option<Self> {
        [Self::NotRun, Self::Pass, Self::Fail, Self::Unmeasurable]
            .get(usize::from(code))
            .copied()
    }
}

/// Why a task is left to a human. The numbers are part of the wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    /// Something may or may not have happened outside, and nobody can tell.
    OutcomeUnknown = 1,
    /// No verifier has come to a verdict.
    Unverifiable = 2,
    /// Every strategy has failed, or there are no attempts left.
    Exhausted = 3,
    Budget = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub ticket: [u8; 32],
    pub verdict: Verdict,
    /// How often somebody has tried to judge it.
    pub judgments: u32,
}

/// All that is known about one task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task<'a> {
    pub name: &'a str,
    pub epoch: u64,
    pub is_stopped: bool,
    pub is_accepted: bool,
    pub is_held: bool,
    /// A worker or a verifier is at work.
    pub is_running: bool,
    /// The services were asked about unknown outcomes since the last one of these.
    pub is_reconciled: bool,
    pub attempts_left: u32,
    /// How many strategies there are.
    pub strategies: u32,
    /// Those that have failed for this purpose, by bit. Nothing is known about strategies
    /// that have no bit.
    pub failed: u64,
    /// Those that have failed for an earlier purpose, which is a hint and no proof.
    pub failed_before: u64,
    pub budget: u64,
    pub attempt_cost: u64,
    /// Effects of this epoch whose outcome is unknown.
    pub unknown: u32,
    /// The one that is closest to being accepted.
    pub candidate: Option<Candidate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Situation<'a> {
    pub instance: u64,
    pub is_killed: bool,
    pub task: Option<Task<'a>>,
}

impl<'a> Situation<'a> {
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut from = Fields(bytes);
        let (instance, is_killed) = (from.u64()?, from.u8()? != 0);
        let task = match from.u8()? {
            0 => None,
            _ => Some(Task::decode(&mut from)?),
        };
        from.is_empty().then_some(Self {
            instance,
            is_killed,
            task,
        })
    }
}

impl<'a> Task<'a> {
    fn decode(from: &mut Fields<'a>) -> Option<Self> {
        let (name, epoch, flags) = (from.text()?, from.u64()?, from.u8()?);
        let flag = |n: u8| flags & (1 << n) != 0;
        Some(Self {
            name,
            epoch,
            is_stopped: flag(0),
            is_accepted: flag(1),
            is_held: flag(2),
            is_running: flag(3),
            is_reconciled: flag(4),
            attempts_left: from.u32()?,
            strategies: from.u32()?,
            failed: from.u64()?,
            failed_before: from.u64()?,
            budget: from.u64()?,
            attempt_cost: from.u64()?,
            unknown: from.u32()?,
            candidate: match from.u8()? {
                0 => None,
                _ => Some(Candidate {
                    ticket: from.array()?,
                    verdict: Verdict::from_code(from.u8()?)?,
                    judgments: from.u32()?,
                }),
            },
        })
    }

    /// The first strategy that has not failed for this purpose. One that has failed
    /// before, for another, is the last resort.
    ///
    /// Those without a bit come after all of these, and take turns: the number of attempts
    /// that are left is another one each time, and also what ends this.
    fn next_strategy(&self) -> Option<u32> {
        let known = || 0..self.strategies.min(u64::BITS);
        let is_in = |set: u64, n: u32| set & (1 << n) != 0;
        let beyond = self.strategies.saturating_sub(u64::BITS);
        known()
            .find(|&n| !is_in(self.failed | self.failed_before, n))
            .or_else(|| known().find(|&n| !is_in(self.failed, n)))
            .or_else(|| Some(u64::BITS + self.attempts_left.checked_rem(beyond)?))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// There is nothing to do.
    Wait,
    /// Somebody has pulled the kill switch: end.
    End,
    Launch {
        strategy: u32,
        cost_cap: u64,
    },
    Judge([u8; 32]),
    Reconcile,
    Commit([u8; 32]),
    Hold(Reason),
}

pub fn decide(situation: &Situation) -> Order {
    if situation.is_killed {
        return Order::End;
    }
    let Some(task) = &situation.task else {
        return Order::Wait;
    };
    if task.is_stopped || task.is_accepted || task.is_held || task.is_running {
        return Order::Wait;
    }
    // A verdict first: also a task that ends up on hold should leave behind what was
    // learned from it.
    if let Some(candidate) = &task.candidate
        && matches!(candidate.verdict, Verdict::NotRun | Verdict::Unmeasurable)
    {
        return match candidate.judgments < MAX_JUDGMENTS {
            true => Order::Judge(candidate.ticket),
            false => Order::Hold(Reason::Unverifiable),
        };
    }
    // Neither accept nor try again while nobody knows what the last attempt has done.
    if task.unknown > 0 {
        return match task.is_reconciled {
            false => Order::Reconcile,
            true => Order::Hold(Reason::OutcomeUnknown),
        };
    }
    if let Some(candidate) = &task.candidate
        && candidate.verdict == Verdict::Pass
    {
        return Order::Commit(candidate.ticket);
    }
    match task.next_strategy() {
        Some(strategy) if task.attempts_left > 0 => match task.budget >= task.attempt_cost {
            true => Order::Launch {
                strategy,
                cost_cap: task.attempt_cost,
            },
            false => Order::Hold(Reason::Budget),
        },
        _ => Order::Hold(Reason::Exhausted),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn strategies_without_a_bit_are_tried_before_a_task_is_exhausted() {
        let order = |strategies: u32, failed: u64, attempts_left: u32| {
            let mut bytes = Vec::new();
            bytes.extend(1_u64.to_le_bytes());
            bytes.extend([0, 1]);
            bytes.extend(1_u32.to_le_bytes());
            bytes.extend(b"t");
            bytes.extend(1_u64.to_le_bytes());
            bytes.push(0);
            bytes.extend(attempts_left.to_le_bytes());
            bytes.extend(strategies.to_le_bytes());
            for word in [failed, 0, 100, 40] {
                bytes.extend(word.to_le_bytes());
            }
            bytes.extend(0_u32.to_le_bytes());
            bytes.push(0);
            decide(&Situation::decode(&bytes).unwrap())
        };
        let launch = |strategy| Order::Launch {
            strategy,
            cost_cap: 40,
        };
        let exhausted = Order::Hold(Reason::Exhausted);
        assert_eq!(order(65, u64::MAX, 1), launch(64));
        // One that is known not to have failed comes first.
        assert_eq!(order(65, u64::MAX >> 1, 1), launch(63));
        let mut tried: Vec<_> = (1..=3).map(|left| order(67, u64::MAX, left)).collect();
        tried.sort_by_key(|order| match order {
            Order::Launch { strategy, .. } => *strategy,
            _ => 0,
        });
        assert_eq!(tried, [launch(64), launch(65), launch(66)]);

        assert_eq!(order(64, u64::MAX, 1), exhausted);
        assert_eq!(order(3, 0b111, 1), exhausted);
        assert_eq!(order(65, u64::MAX, 0), exhausted);
    }
}
