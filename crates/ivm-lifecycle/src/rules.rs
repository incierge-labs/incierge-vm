// SPDX-License-Identifier: Apache-2.0
//! Rules in four levels, and which of them applies.
//!
//! A rule permits a range of values for one [`Knob`]. Rules are applied from the
//! first level to the last, each narrowing what is left. One that contradicts those
//! before it is overruled, so no lower level can get out of what a higher one permits:
//!
//! 1. [`Level::Invariant`]: compiled in, see [`INVARIANTS`]. Nothing changes them.
//! 2. [`Level::Operational`]: what the operator of the host configures.
//! 3. [`Level::Adaptive`]: what the host has learned. Such a rule ends by itself when
//!    its premise changes, or when it turns out to be of no use.
//! 4. [`Level::Experimental`]: what one branch tries out, valid for that one only.

use std::collections::BTreeMap;

use ivm_proto::{ExecutionId, Sha256Digest};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Knob {
    /// Machines that are booted before anybody needs them.
    WarmPool,
    /// Whether common beginnings of jobs are kept and used again. 0 or 1.
    ReusePrefix,
    /// The same for the results of computations.
    ReuseMemo,
    /// Every how many reuses the result is compared with a computation from scratch.
    CanaryEvery,
    /// Branches of one job at the same time.
    Fanout,
    /// Whether verifiers may use anything that is left of earlier work. 0 or 1.
    VerifierReuse,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Invariant,
    Operational,
    Adaptive,
    Experimental,
}

/// A range of values, both ends included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Range {
    pub min: u32,
    pub max: u32,
}

impl Range {
    pub const fn new(min: u32, max: u32) -> Self {
        Self { min, max }
    }

    pub const fn exactly(value: u32) -> Self {
        Self::new(value, value)
    }

    fn intersect(self, other: Self) -> Option<Self> {
        let both = Self::new(self.min.max(other.min), self.max.min(other.max));
        (both.min <= both.max).then_some(both)
    }
}

/// For every knob: what is permitted at all, and the value if no rule says anything.
pub const INVARIANTS: &[(Knob, Range, u32)] = &[
    (Knob::WarmPool, Range::new(0, 64), 2),
    (Knob::ReusePrefix, Range::new(0, 1), 1),
    (Knob::ReuseMemo, Range::new(0, 1), 1),
    // Reuse that is never checked could be wrong forever.
    (Knob::CanaryEvery, Range::new(1, 64), 16),
    (Knob::Fanout, Range::new(1, 128), 8),
    // A verifier that starts from what it is to judge is none.
    (Knob::VerifierReuse, Range::exactly(0), 0),
];

/// A rule that the host has made for itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Adaptive {
    pub value: u32,
    /// Digest of whatever it was learned under.
    pub premise: Sha256Digest,
    /// Moving average of what it saves each time, in microseconds.
    pub benefit_us: i64,
    pub samples: u32,
}

/// How much the latest sample counts, in percent.
const WEIGHT: i64 = 30;
/// A rule is not judged by fewer samples.
const MIN_SAMPLES: u32 = 3;

/// Why an adaptive rule has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Expiry {
    PremiseChanged,
    NoBenefit,
    /// It has led to a wrong result.
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Resolved {
    pub value: u32,
    /// The last level that has had a say.
    pub level: Level,
}

/// All rules but the invariants. Those of branches are not kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    operational: BTreeMap<Knob, Range>,
    adaptive: BTreeMap<Knob, Adaptive>,
    experimental: BTreeMap<ExecutionId, BTreeMap<Knob, Range>>,
}

impl Rules {
    /// Replace the rules of the operator. Fails with the first that an invariant
    /// does not permit at all.
    pub fn configure(&mut self, rules: BTreeMap<Knob, Range>) -> Result<(), Knob> {
        for (&knob, &range) in &rules {
            let permitted = invariant(knob).0;
            if range.min > range.max || permitted.intersect(range).is_none() {
                return Err(knob);
            }
        }
        self.operational = rules;
        Ok(())
    }

    pub fn adapt(&mut self, knob: Knob, rule: Adaptive) {
        self.adaptive.insert(knob, rule);
    }

    /// Permit the branch `execution` to do something else.
    pub fn experiment(&mut self, execution: ExecutionId, knob: Knob, range: Range) {
        self.experimental
            .entry(execution)
            .or_default()
            .insert(knob, range);
    }

    /// The branch is gone, and its rules with it.
    pub fn end_experiments(&mut self, execution: &ExecutionId) {
        self.experimental.remove(execution);
    }

    /// The value of `knob`, for a branch or for the host itself.
    pub fn resolve(&self, knob: Knob, branch: Option<&ExecutionId>) -> Resolved {
        let (mut range, default) = invariant(knob);
        let mut level = Level::Invariant;
        let experiments = branch.and_then(|b| self.experimental.get(b));
        let rules = [
            (Level::Operational, self.operational.get(&knob).copied()),
            (
                Level::Adaptive,
                self.adaptive.get(&knob).map(|a| Range::exactly(a.value)),
            ),
            (
                Level::Experimental,
                experiments.and_then(|e| e.get(&knob).copied()),
            ),
        ];
        for (next, rule) in rules {
            if let Some(both) = rule.and_then(|rule| range.intersect(rule)) {
                range = both;
                level = next;
            }
        }
        Resolved {
            value: default.clamp(range.min, range.max),
            level,
        }
    }

    pub fn is_on(&self, knob: Knob) -> bool {
        self.resolve(knob, None).value > 0
    }

    /// An operator can enable reuse, but a failed canary invalidates the results
    /// for this kernel even when the operational range excludes zero.
    pub(crate) fn may_reuse(&self, knob: Knob, branch: Option<&ExecutionId>) -> bool {
        self.resolve(knob, branch).value > 0
            && self.adaptive(knob).is_none_or(|rule| rule.value != 0)
    }

    pub fn adaptive(&self, knob: Knob) -> Option<&Adaptive> {
        self.adaptive.get(&knob)
    }

    /// Take into account what an adaptive rule has saved this time, or cost if that
    /// is negative. Returns why it has ended, if it has.
    pub fn observe(&mut self, knob: Knob, premise: Sha256Digest, saved_us: i64) -> Option<Expiry> {
        let rule = self.adaptive.get_mut(&knob)?;
        let expiry = if rule.premise != premise {
            Some(Expiry::PremiseChanged)
        } else {
            // Only whether there are enough matters, so it may stay at the most there is.
            rule.samples = rule.samples.saturating_add(1);
            let change = saved_us.saturating_sub(rule.benefit_us);
            let step = (i128::from(change) * i128::from(WEIGHT) / 100) as i64;
            // A small change must not be lost, or the benefit would never get to zero.
            rule.benefit_us += if step == 0 { change.signum() } else { step };
            let judged = rule.samples >= MIN_SAMPLES;
            (judged && rule.benefit_us <= 0).then_some(Expiry::NoBenefit)
        };
        if expiry.is_some() {
            self.adaptive.remove(&knob);
        }
        expiry
    }

    /// End an adaptive rule. Returns whether there was one.
    pub fn expire(&mut self, knob: Knob) -> bool {
        self.adaptive.remove(&knob).is_some()
    }
}

fn invariant(knob: Knob) -> (Range, u32) {
    let found = INVARIANTS.iter().find(|(k, ..)| *k == knob);
    let (_, range, default) = found.expect("every knob has an invariant");
    (*range, *default)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adaptive(value: u32) -> Adaptive {
        Adaptive {
            value,
            premise: Sha256Digest::of(b"kernel 1"),
            benefit_us: 100,
            samples: 0,
        }
    }

    #[test]
    fn higher_levels_win_and_lower_ones_choose_within_what_is_left() {
        let mut rules = Rules::default();
        let branch = ExecutionId::mint();
        let host = |rules: &Rules| {
            let resolved = rules.resolve(Knob::WarmPool, None);
            (resolved.value, resolved.level)
        };
        let in_branch = |rules: &Rules| rules.resolve(Knob::WarmPool, Some(&branch));
        assert_eq!(host(&rules), (2, Level::Invariant));

        // An experiment is valid in its branch, and nowhere else.
        rules.experiment(branch.clone(), Knob::WarmPool, Range::exactly(9));
        assert_eq!(host(&rules).0, 2);
        assert_eq!(in_branch(&rules).value, 9);
        let other = ExecutionId::mint();
        assert_eq!(rules.resolve(Knob::WarmPool, Some(&other)).value, 2);

        // What the host has learned wins over it.
        rules.adapt(Knob::WarmPool, adaptive(6));
        assert_eq!(host(&rules), (6, Level::Adaptive));
        let resolved = in_branch(&rules);
        assert_eq!((resolved.value, resolved.level), (6, Level::Adaptive));

        // And the operator over both.
        let limit = [(Knob::WarmPool, Range::new(3, 5))];
        rules.configure(limit.into()).unwrap();
        assert_eq!(host(&rules), (3, Level::Operational));
        rules.adapt(Knob::WarmPool, adaptive(4));
        assert_eq!(host(&rules), (4, Level::Adaptive));
        rules.end_experiments(&branch);
        assert_eq!(in_branch(&rules).value, 4);
    }

    #[test]
    fn a_failed_canary_blocks_forced_reuse_until_its_premise_changes() {
        let branch = ExecutionId::mint();
        for knob in [Knob::ReusePrefix, Knob::ReuseMemo] {
            let mut rules = Rules::default();
            rules.configure([(knob, Range::exactly(1))].into()).unwrap();
            let check = |rules: &Rules, eligible| {
                for execution in [None, Some(&branch)] {
                    assert_eq!(rules.resolve(knob, execution).value, 1);
                    assert_eq!(rules.may_reuse(knob, execution), eligible);
                }
            };
            check(&rules, true);
            rules.adapt(knob, adaptive(0));
            check(&rules, false);
            assert!(rules.expire(knob));
            check(&rules, true);
        }
    }

    #[test]
    fn nothing_gets_around_an_invariant() {
        let mut rules = Rules::default();
        let on = Range::exactly(1);
        let wanted = [(Knob::VerifierReuse, on)];
        assert_eq!(rules.configure(wanted.into()), Err(Knob::VerifierReuse));
        let wanted = [(Knob::CanaryEvery, Range::exactly(0))];
        assert_eq!(rules.configure(wanted.into()), Err(Knob::CanaryEvery));
        assert_eq!(rules, Rules::default());

        rules.adapt(Knob::VerifierReuse, adaptive(1));
        rules.adapt(Knob::CanaryEvery, adaptive(1000));
        let branch = ExecutionId::mint();
        rules.experiment(branch.clone(), Knob::VerifierReuse, on);
        let resolved = rules.resolve(Knob::VerifierReuse, Some(&branch));
        assert_eq!((resolved.value, resolved.level), (0, Level::Invariant));
        assert_eq!(rules.resolve(Knob::CanaryEvery, None).value, 16);
    }

    #[test]
    fn what_was_learned_ends_with_its_premise_or_its_benefit() {
        let premise = Sha256Digest::of(b"kernel 1");
        let mut rules = Rules::default();
        rules.adapt(Knob::WarmPool, adaptive(6));
        for _ in 0..10 {
            assert_eq!(rules.observe(Knob::WarmPool, premise, 50), None);
        }
        let changed = Sha256Digest::of(b"kernel 2");
        let expiry = rules.observe(Knob::WarmPool, changed, 50);
        assert_eq!(expiry, Some(Expiry::PremiseChanged));
        assert_eq!(rules.resolve(Knob::WarmPool, None).value, 2, "as before");

        rules.adapt(Knob::WarmPool, adaptive(6));
        let losses = (1..).find_map(|n| {
            let expiry = rules.observe(Knob::WarmPool, premise, -100);
            expiry.map(|e| (n, e))
        });
        assert_eq!(losses, Some((3, Expiry::NoBenefit)), "not at the first");
        assert_eq!(rules.observe(Knob::WarmPool, premise, -1), None);
    }

    #[test]
    fn small_losses_end_a_rule_as_well() {
        let premise = Sha256Digest::of(b"kernel 1");
        let observe = |benefit_us, saved_us| {
            let mut rules = Rules::default();
            let rule = Adaptive {
                benefit_us,
                ..adaptive(6)
            };
            rules.adapt(Knob::WarmPool, rule);
            (0..100).find_map(|_| rules.observe(Knob::WarmPool, premise, saved_us))
        };
        for benefit_us in 1..=4 {
            for saved_us in [0, -1, -2] {
                let expiry = observe(benefit_us, saved_us);
                assert_eq!(expiry, Some(Expiry::NoBenefit), "{benefit_us} {saved_us}");
            }
            // Control: a small benefit is one.
            assert_eq!(observe(benefit_us, 1), None);
        }
    }

    #[test]
    fn a_rule_is_judged_however_many_samples_it_has() {
        let premise = Sha256Digest::of(b"kernel 1");
        for (benefit_us, expected) in [(0, Some(Expiry::NoBenefit)), (100, None)] {
            let mut rules = Rules::default();
            let rule = Adaptive {
                benefit_us,
                samples: u32::MAX,
                ..adaptive(6)
            };
            rules.adapt(Knob::WarmPool, rule);
            assert_eq!(rules.observe(Knob::WarmPool, premise, 0), expected);
            let left = rules.adaptive(Knob::WarmPool).map(|rule| rule.samples);
            assert_eq!(left, expected.is_none().then_some(u32::MAX));
        }
    }
}
