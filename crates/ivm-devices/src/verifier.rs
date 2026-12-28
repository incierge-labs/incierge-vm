// SPDX-License-Identifier: Apache-2.0
//! What a verifier machine judges, and by what.
//!
//! The VMM maps two regions of RAM that the machine can only read, and passes their
//! addresses in `X5` and `X6` when it powers the machine on: the [`Oracle`] at [`ORACLE`],
//! and a [`Case`] at [`CASE`]. The kernel judges the case, reports a
//! [`Finding`] to the Done Gate, and powers off.
//!
//! An oracle is a set of [`Rule`]s, all of which have to hold. It starts with `IVMO`, the
//! version, the number of rules and zero, 32 bits each. Each rule is 32 bytes:
//!
//! | Offset | Size | Field                                              |
//! |-------:|-----:|----------------------------------------------------|
//! |      0 |    4 | id, not zero                                       |
//! |      4 |    1 | [`Layer`]                                          |
//! |      5 |    1 | kind, see [`Demand`]                               |
//! |      6 |    1 | [`Relation`] of the observations, or zero for all  |
//! |      7 |    1 | zero                                               |
//! |      8 |   16 | two numbers, depending on the kind                 |
//! |     24 |    8 | zero                                               |
//!
//! A case starts with 64 bytes: `IVMC`, the version, the nonce, the digest of the artifact,
//! the number of observations and zero. Each [`Observation`] is relation, status, two bytes
//! of zero, exit code, exit code of the base, length of the output, length of the output of
//! the base, and zero, 32 bits each but for the first, and then the two outputs, each
//! filled up with zeros to a multiple of 8.
//!
//! The kernel has an implementation of its own of what [`Oracle::judge`] does, so that a
//! mistake has to be made twice to go unnoticed.

use std::collections::BTreeSet;

use ivm_proto::bus::Finding;
use ivm_proto::wire::Writer;
use ivm_proto::{Sha256Digest, Verdict};

/// Guest physical address of the oracle, which `X5` has.
pub const ORACLE: u64 = 0x4900_0000;
pub const ORACLE_SIZE: usize = 0x4000;
/// Guest physical address of the case, which `X6` has.
pub const CASE: u64 = 0x4a00_0000;
pub const CASE_SIZE: usize = 0x10_0000;

const VERSION: u32 = 1;
const ORACLE_HEADER_LEN: usize = 16;
const RULE_LEN: usize = 32;
pub const MAX_RULES: usize = (ORACLE_SIZE - ORACLE_HEADER_LEN) / RULE_LEN;

/// What a rule is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Layer {
    /// Whether there is something to judge, and of the right form.
    Structure = 0,
    /// Whether it is right.
    Domain = 1,
}

/// How the trial of an observation is related to the one that it is compared to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Relation {
    /// The same once more.
    Repeated = 1,
    /// The same input in another order.
    Permuted = 2,
    /// The same at another time.
    ClockShifted = 3,
    /// An input at the edge of what is valid, compared to what must come out.
    Boundary = 4,
    /// The same input for the original and for the changed program.
    Differential = 5,
    /// Something that has failed before, compared to what must come out.
    Regression = 6,
    /// The output of an earlier trial as input, which must change nothing any more.
    Settled = 7,
}

impl Relation {
    pub const ALL: [Self; 7] = [
        Self::Repeated,
        Self::Permuted,
        Self::ClockShifted,
        Self::Boundary,
        Self::Differential,
        Self::Regression,
        Self::Settled,
    ];
}

/// What a rule demands of the observations that it is about. All but the first two say
/// something about results, and know nothing if a trial has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Demand {
    /// There are at least as many, which cannot be zero.
    Count(u64),
    /// The trial has ended by itself. A crash or a hang is a failure.
    Completed,
    /// The output is this long, in bytes.
    Length {
        min: u64,
        max: u64,
    },
    /// Output and exit code are those of the base.
    SameAsBase,
    /// The outputs are 64-bit numbers with the same sum.
    SameSumAsBase,
    /// The output is 64-bit numbers, none of which is larger.
    WordsUpTo(u64),
    ExitCode(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rule {
    /// Names the rule in a [`Finding`].
    pub id: u32,
    pub layer: Layer,
    /// `None` for all observations.
    pub relation: Option<Relation>,
    pub demand: Demand,
}

impl Rule {
    fn write(&self, to: Writer) -> Writer {
        let (kind, a, b) = match self.demand {
            Demand::Count(min) => (1, min, 0),
            Demand::Completed => (2, 0, 0),
            Demand::Length { min, max } => (3, min, max),
            Demand::SameAsBase => (4, 0, 0),
            Demand::SameSumAsBase => (5, 0, 0),
            Demand::WordsUpTo(max) => (6, max, 0),
            Demand::ExitCode(code) => (7, code.into(), 0),
        };
        let relation = self.relation.map_or(0, |r| r as u8);
        let to = to.u32(self.id).u8(self.layer as u8).u8(kind);
        to.u8(relation).u8(0).u64(a).u64(b).u64(0)
    }

    /// The verdict on all observations, and the first one that it is about.
    fn judge(&self, observations: &[Observation]) -> (Verdict, u32) {
        let meant = (1..).zip(observations);
        let meant = meant.filter(|(_, o)| self.relation.is_none_or(|r| r == o.relation));
        let meant: Vec<_> = meant.collect();
        let min = match self.demand {
            Demand::Count(min) => min,
            _ => 1,
        };
        let first = |verdict| {
            let mut all = meant.iter();
            all.find(|(_, o)| self.check(o) == verdict).map(|(n, _)| *n)
        };
        if let Some(number) = first(Verdict::Fail) {
            (Verdict::Fail, number)
        } else if let Some(number) = first(Verdict::Unmeasurable) {
            (Verdict::Unmeasurable, number)
        } else if (meant.len() as u64) < min {
            (Verdict::Unmeasurable, 0)
        } else {
            (Verdict::Pass, 0)
        }
    }

    fn check(&self, seen: &Observation) -> Verdict {
        let holds = match self.demand {
            Demand::Count(_) => true,
            Demand::Completed => match seen.status {
                Status::Completed => true,
                Status::Crashed | Status::Hung => false,
                Status::Unknown => return Verdict::Unmeasurable,
            },
            _ if seen.status != Status::Completed => return Verdict::Unmeasurable,
            Demand::Length { min, max } => (min..=max).contains(&(seen.output.len() as u64)),
            Demand::SameAsBase => (&seen.output, seen.exit) == (&seen.base, seen.base_exit),
            Demand::SameSumAsBase => {
                let sum = |bytes| words(bytes).map(|w| w.into_iter().map(u128::from).sum::<u128>());
                sum(&seen.output).is_some_and(|s| Some(s) == sum(&seen.base))
            }
            Demand::WordsUpTo(max) => {
                words(&seen.output).is_some_and(|all| all.iter().all(|&word| word <= max))
            }
            Demand::ExitCode(code) => seen.exit == code,
        };
        if holds { Verdict::Pass } else { Verdict::Fail }
    }
}

fn words(bytes: &[u8]) -> Option<Vec<u64>> {
    let (words, rest) = bytes.as_chunks();
    let words = words.iter().map(|&word| u64::from_le_bytes(word));
    rest.is_empty().then(|| words.collect())
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidOracle {
    #[error("rule {0} is there twice, or is zero")]
    Id(u32),
    #[error("rule {0} demands no observation at all, so it would pass without any")]
    Vacuous(u32),
    #[error("there are {0} rules, and only {MAX_RULES} fit")]
    TooMany(usize),
    #[error("without a rule about {0:?}, nothing can pass")]
    Layer(Layer),
}

/// Rules that are fixed before anybody has made something to judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Oracle {
    rules: Vec<Rule>,
}

impl Oracle {
    pub fn freeze(mut rules: Vec<Rule>) -> Result<Self, InvalidOracle> {
        rules.sort();
        let mut ids = BTreeSet::from([0]);
        if let Some(rule) = rules.iter().find(|r| !ids.insert(r.id)) {
            return Err(InvalidOracle::Id(rule.id));
        }
        if let Some(rule) = rules.iter().find(|r| r.demand == Demand::Count(0)) {
            return Err(InvalidOracle::Vacuous(rule.id));
        }
        if rules.len() > MAX_RULES {
            return Err(InvalidOracle::TooMany(rules.len()));
        }
        for layer in [Layer::Structure, Layer::Domain] {
            if !rules.iter().any(|r| r.layer == layer) {
                return Err(InvalidOracle::Layer(layer));
            }
        }
        Ok(Self { rules })
    }

    /// This oracle with the rules besides that whoever is to be judged has proposed. None of
    /// its own rules is lost or changed by that, so whatever fails now also fails then. Also
    /// returns the proposed rules that would have taken the place of one, and were not used.
    pub fn extended(&self, proposed: &[Rule]) -> Result<(Self, Vec<Rule>), InvalidOracle> {
        let is_taken = |rule: &Rule| self.rules.iter().any(|r| r.id == rule.id);
        let (rejected, added): (Vec<_>, Vec<_>) = proposed
            .iter()
            .filter(|rule| !self.rules.contains(rule))
            .partition(|rule| is_taken(rule));
        let rules = [self.rules.clone(), added].concat();
        Ok((Self::freeze(rules)?, rejected))
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn encode(&self) -> Vec<u8> {
        let header = Writer::new().raw(b"IVMO").u32(VERSION);
        let header = header.u32(self.rules.len() as u32).u32(0);
        let rules = self.rules.iter();
        rules.fold(header, |to, rule| rule.write(to)).finish()
    }

    pub fn digest(&self) -> Sha256Digest {
        Sha256Digest::of(&self.encode())
    }

    /// What a verifier has to find out about `case`.
    pub fn judge(&self, case: &Case) -> Finding {
        let mut finding = Finding {
            nonce: case.nonce,
            artifact: case.artifact,
            oracle: self.digest(),
            structure: Verdict::NotRun,
            domain: Verdict::NotRun,
            rule: 0,
            observation: 0,
        };
        let mut worst = Verdict::Pass;
        for rule in &self.rules {
            let (verdict, observation) = rule.judge(&case.observations);
            let layer = match rule.layer {
                Layer::Structure => &mut finding.structure,
                Layer::Domain => &mut finding.domain,
            };
            *layer = match *layer {
                Verdict::NotRun => verdict,
                earlier => earlier.and(verdict),
            };
            if worst.and(verdict) != worst {
                worst = verdict;
                (finding.rule, finding.observation) = (rule.id, observation);
            }
        }
        finding
    }
}

/// How a trial has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Status {
    Completed = 0,
    Crashed = 1,
    Hung = 2,
    /// The host could not run it, or has nothing to compare it to.
    Unknown = 3,
}

/// What has come out of a trial, and of the one that it is compared to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub relation: Relation,
    pub status: Status,
    pub exit: u32,
    pub base_exit: u32,
    pub output: Vec<u8>,
    pub base: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub nonce: [u8; 16],
    pub artifact: Sha256Digest,
    pub observations: Vec<Observation>,
}

impl Case {
    /// `None` if it does not fit into [`CASE_SIZE`].
    pub fn encode(&self) -> Option<Vec<u8>> {
        let header = Writer::new().raw(b"IVMC").u32(VERSION).raw(&self.nonce);
        let header = header.digest(&self.artifact);
        let header = header.u32(self.observations.len() as u32).u32(0);
        let all = self.observations.iter().fold(header, |to, seen| {
            let padding = |bytes: &[u8]| vec![0; bytes.len().next_multiple_of(8) - bytes.len()];
            to.u8(seen.relation as u8)
                .u8(seen.status as u8)
                .u16(0)
                .u32(seen.exit)
                .u32(seen.base_exit)
                .u32(seen.output.len() as u32)
                .u32(seen.base.len() as u32)
                .u32(0)
                .raw(&seen.output)
                .raw(&padding(&seen.output))
                .raw(&seen.base)
                .raw(&padding(&seen.base))
        });
        Some(all.finish()).filter(|bytes| bytes.len() <= CASE_SIZE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: u32, layer: Layer, demand: Demand) -> Rule {
        Rule {
            id,
            layer,
            relation: None,
            demand,
        }
    }

    fn base() -> Oracle {
        Oracle::freeze(vec![
            rule(1, Layer::Structure, Demand::Count(2)),
            rule(2, Layer::Structure, Demand::Completed),
            rule(3, Layer::Domain, Demand::SameSumAsBase),
        ])
        .unwrap()
    }

    fn seen(output: &[u64], base: &[u64]) -> Observation {
        let bytes = |words: &[u64]| words.iter().flat_map(|w| w.to_le_bytes()).collect();
        Observation {
            relation: Relation::Permuted,
            status: Status::Completed,
            exit: 0,
            base_exit: 0,
            output: bytes(output),
            base: bytes(base),
        }
    }

    fn case(observations: Vec<Observation>) -> Case {
        Case {
            nonce: [1; 16],
            artifact: Sha256Digest([2; 32]),
            observations,
        }
    }

    #[test]
    fn what_is_missing_or_unknown_never_passes() {
        let good = seen(&[u64::MAX, 2], &[2, u64::MAX]);
        let judge = |all: Vec<Observation>| {
            let finding = base().judge(&case(all));
            (finding.structure, finding.domain, finding.rule)
        };
        use Verdict::*;
        assert_eq!(judge(vec![good.clone(); 2]), (Pass, Pass, 0));
        assert_eq!(judge(vec![good.clone()]), (Unmeasurable, Pass, 1));
        assert_eq!(judge(vec![]), (Unmeasurable, Unmeasurable, 1));
        let bad = seen(&[1], &[2]);
        assert_eq!(judge(vec![good.clone(), bad.clone()]), (Pass, Fail, 3));
        // A failure is certain, though something else is not known.
        assert_eq!(judge(vec![bad]), (Unmeasurable, Fail, 3));
        for (status, verdict) in [
            (Status::Crashed, Fail),
            (Status::Hung, Fail),
            (Status::Unknown, Unmeasurable),
        ] {
            let ended = Observation {
                status,
                ..good.clone()
            };
            let all = vec![good.clone(), ended];
            assert_eq!(judge(all), (verdict, Unmeasurable, 2), "{status:?}");
        }
    }

    #[test]
    fn proposed_rules_cannot_weaken_an_oracle() {
        let weaker = [
            rule(3, Layer::Domain, Demand::WordsUpTo(u64::MAX)),
            rule(4, Layer::Domain, Demand::ExitCode(0)),
        ];
        let (extended, rejected) = base().extended(&weaker).unwrap();
        assert_eq!(rejected, weaker[..1]);
        assert_eq!(extended.rules().len(), 4);
        assert_ne!(extended.digest(), base().digest());
        assert!(base().rules().iter().all(|r| extended.rules().contains(r)));
        let bad = case(vec![seen(&[1], &[2]), seen(&[1], &[1])]);
        assert_eq!(extended.judge(&bad).domain, Verdict::Fail);
        // It can become stricter.
        let mut other = case(vec![seen(&[1], &[1]); 2]);
        other.observations[1].exit = 1;
        assert_eq!(base().judge(&other).verdict(), Verdict::Pass);
        assert_eq!(extended.judge(&other).verdict(), Verdict::Fail);
    }

    #[test]
    fn an_oracle_that_says_nothing_is_none() {
        assert!(matches!(
            Oracle::freeze(vec![]),
            Err(InvalidOracle::Layer(_))
        ));
        let one = rule(1, Layer::Domain, Demand::Completed);
        assert!(Oracle::freeze(vec![one]).is_err());
        let other = rule(1, Layer::Structure, Demand::Completed);
        assert_eq!(Oracle::freeze(vec![one, other]), Err(InvalidOracle::Id(1)));
        let count = |id, layer, min| rule(id, layer, Demand::Count(min));
        let counts = |min| {
            let rules = [(1, Layer::Structure), (2, Layer::Domain)];
            Oracle::freeze(rules.map(|(id, layer)| count(id, layer, min)).into())
        };
        assert_eq!(counts(0), Err(InvalidOracle::Vacuous(1)));
        let nothing = counts(1).unwrap().judge(&case(vec![]));
        assert_eq!(nothing.verdict(), Verdict::Unmeasurable);
        let many = (0..=MAX_RULES as u32).map(|n| rule(n + 1, Layer::Domain, Demand::Completed));
        let many = Oracle::freeze(many.collect());
        assert_eq!(many, Err(InvalidOracle::TooMany(MAX_RULES + 1)));
    }

    #[test]
    fn a_case_has_a_largest_size() {
        let half = |len| Observation {
            output: vec![0; len],
            base: Vec::new(),
            ..seen(&[], &[])
        };
        let most = CASE_SIZE - 64 - 24;
        assert_eq!(case(vec![half(most)]).encode().unwrap().len(), CASE_SIZE);
        assert_eq!(case(vec![half(most + 1)]).encode(), None);
    }
}
