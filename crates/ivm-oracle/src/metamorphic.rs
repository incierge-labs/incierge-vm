// SPDX-License-Identifier: Apache-2.0
//! Compares runs of a program that are related in a known way.
//!
//! Every run is in a copy of the same machine, so that nothing is left over from the one
//! before. Nobody has to know what the right result is: it is enough that it must not
//! depend on the order of the input, on the time or on chance, that settled results stay as
//! they are, or that what worked before still does the same.

use std::time::Duration;

use ivm_devices::verifier::{Observation, Relation, Status};
use ivm_vmm::{HypervisorBackend, Vcpu};

use crate::trial::{self, Code, Outcome, Program, TrialError};

/// Two runs, or one and what must come out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scenario {
    /// Twice the same, but not at the same time, or a program that keeps the time could go
    /// unnoticed. Compares all of the RAM and the registers, not only the output.
    Repeat(Vec<u8>),
    /// The same input in two orders.
    Permute { one: Vec<u8>, other: Vec<u8> },
    /// Now, and after so many ticks of the virtual counter.
    Later { input: Vec<u8>, ticks: u64 },
    /// The output as input. That of the first run is compared to that of the second.
    Settle(Vec<u8>),
    /// The program as it was, and as it is now.
    Original(Vec<u8>),
    /// An input at the edge, and what must come out.
    Boundary { input: Vec<u8>, expected: Outcome },
}

impl Scenario {
    pub fn relation(&self) -> Relation {
        match self {
            Self::Repeat(_) => Relation::Repeated,
            Self::Permute { .. } => Relation::Permuted,
            Self::Later { .. } => Relation::ClockShifted,
            Self::Settle(_) => Relation::Settled,
            Self::Original(_) => Relation::Differential,
            Self::Boundary { .. } => Relation::Boundary,
        }
    }
}

/// `input`, taken apart into records of `size` bytes, in `count` other orders. They follow
/// from `seed`. What is left at the end and is no complete record stays there, or the others
/// would not begin where they did. There are none of records without bytes.
pub fn permutations(input: &[u8], size: usize, count: usize, seed: u64) -> Vec<Scenario> {
    if size == 0 {
        return Vec::new();
    }
    let mut random = Random(seed);
    let shuffled = |_| {
        let records = input.chunks_exact(size);
        let rest = records.remainder();
        let mut records: Vec<_> = records.collect();
        for n in (1..records.len()).rev() {
            records.swap(n, random.below(n as u64 + 1) as usize);
        }
        Scenario::Permute {
            one: input.into(),
            other: [&records.concat()[..], rest].concat(),
        }
    };
    (0..count).map(shuffled).collect()
}

/// SplitMix64. It only has to be the same every time.
pub(crate) struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Less than `limit`, which must not be zero.
    pub fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }
}

/// Compare a run to its base. If the base itself did not get to its end, there is nothing
/// to compare to.
pub(crate) fn compare(relation: Relation, seen: Outcome, base: Outcome) -> Observation {
    let status = match (seen.status, base.status) {
        (Status::Completed, Status::Completed) => Status::Completed,
        (Status::Completed, _) => Status::Unknown,
        (status, _) => status,
    };
    Observation {
        relation,
        status,
        exit: seen.exit,
        base_exit: base.exit,
        output: seen.output,
        base: base.output,
    }
}

/// Runs trials of one changed program.
pub struct Trials<'a, 'h, 'vm, B: HypervisorBackend> {
    pub host: &'h mut Vcpu<'vm, B>,
    pub program: &'a Program,
    pub original: &'a Code,
    pub changed: &'a Code,
    /// For each run.
    pub timeout: Duration,
}

impl<B: HypervisorBackend> Trials<'_, '_, '_, B> {
    fn run(&mut self, code: &Code, input: &[u8], ticks: u64) -> (Outcome, Option<Vec<u8>>) {
        let run = |host| -> Result<_, TrialError> {
            let mut machine = self.program.prepare(code, input)?;
            machine.advance_counter(ticks);
            let layout = &self.program.layout;
            let outcome = trial::run(host, &mut machine, layout, self.timeout);
            Ok((outcome, trial::state_digest(&machine)?.0.to_vec()))
        };
        match run(self.host) {
            Ok((outcome, state)) => (outcome, Some(state)),
            Err(_) => (Outcome::unknown(), None),
        }
    }

    fn output(&mut self, input: &[u8], ticks: u64) -> Outcome {
        self.run(self.changed, input, ticks).0
    }

    /// All of the machine after a run instead of its output.
    fn state(&mut self, input: &[u8], ticks: u64) -> Outcome {
        match self.run(self.changed, input, ticks) {
            (outcome, Some(state)) if outcome.status == Status::Completed => Outcome {
                output: state,
                ..outcome
            },
            (outcome, _) => outcome,
        }
    }

    pub fn observe(&mut self, scenario: &Scenario) -> Observation {
        let (seen, base) = match scenario {
            Scenario::Repeat(input) => {
                let base = self.state(input, 0);
                let later = trial::ticks_beyond(self.timeout);
                (self.state(input, later), base)
            }
            Scenario::Permute { one, other } => {
                let base = self.output(one, 0);
                (self.output(other, 0), base)
            }
            Scenario::Later { input, ticks } => {
                let base = self.output(input, 0);
                (self.output(input, *ticks), base)
            }
            Scenario::Settle(input) => {
                let base = self.output(input, 0);
                // Without an output there is no input for a second run. An empty one would be
                // made up, and whatever came of it would say nothing.
                if base.status != Status::Completed {
                    return compare(scenario.relation(), base, Outcome::unknown());
                }
                (self.output(&base.output, 0), base)
            }
            Scenario::Original(input) => {
                let base = self.run(self.original, input, 0).0;
                (self.output(input, 0), base)
            }
            Scenario::Boundary { input, expected } => (self.output(input, 0), expected.clone()),
        };
        // A changed program that fails has failed, also if it is the first of two runs.
        let is_own = !matches!(scenario, Scenario::Original(_) | Scenario::Boundary { .. });
        let failed = matches!(base.status, Status::Crashed | Status::Hung);
        if is_own && failed && seen.status == Status::Completed {
            return compare(scenario.relation(), base, seen);
        }
        compare(scenario.relation(), seen, base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permutations_have_the_same_records_in_another_order() {
        let input: Vec<u8> = (0..32).collect();
        let all = permutations(&input, 4, 10, 1);
        assert_eq!(all, permutations(&input, 4, 10, 1));
        assert_eq!(permutations(b"abcd", 0, 1, 1), []);
        assert_ne!(all, permutations(&input, 4, 10, 2));
        let mut moved = 0;
        for scenario in all {
            let Scenario::Permute { one, other } = scenario else {
                unreachable!()
            };
            assert_eq!(one, input);
            let mut records: Vec<_> = other.chunks(4).collect();
            records.sort();
            assert_eq!(records.concat(), input);
            moved += usize::from(other != input);
        }
        assert!(moved >= 9, "{moved}");
    }

    #[test]
    fn what_is_no_complete_record_stays_at_the_end() {
        let others = |input: &[u8], size| -> Vec<Vec<u8>> {
            let all = permutations(input, size, 16, 2).into_iter();
            all.map(|scenario| match scenario {
                Scenario::Permute { other, .. } => other,
                _ => unreachable!(),
            })
            .collect()
        };
        assert!(others(b"abc", 2).iter().all(|o| o == b"abc"));
        let all = others(b"aabbc", 2);
        assert!(all.iter().all(|o| o == b"aabbc" || o == b"bbaac"));
        // Control: the complete ones still change places.
        assert!(all.iter().any(|o| o == b"bbaac"));
    }

    #[test]
    fn nothing_is_compared_to_a_run_that_failed() {
        let good = Outcome::completed(0, *b"x");
        let crashed = Outcome {
            status: Status::Crashed,
            ..good.clone()
        };
        let status = |seen: &Outcome, base: &Outcome| {
            compare(Relation::Repeated, seen.clone(), base.clone()).status
        };
        assert_eq!(status(&good, &good), Status::Completed);
        assert_eq!(status(&good, &crashed), Status::Unknown);
        assert_eq!(status(&crashed, &good), Status::Crashed);
        assert_eq!(status(&crashed, &Outcome::unknown()), Status::Crashed);
    }
}
