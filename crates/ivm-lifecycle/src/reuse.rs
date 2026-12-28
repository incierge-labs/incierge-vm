// SPDX-License-Identifier: Apache-2.0
//! Whether to use again what an earlier job has left, or to start from scratch.
//!
//! Reuse is never implied. It takes a policy that permits it, a purpose that does not
//! rule it out, premises that still hold, and a benefit: looking it up, validating it,
//! restoring it, and the share of having recorded it have to cost less than doing it
//! again. If any of this is not known to be so, the work is done again.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What the time that the host is busy for a micro-USD, in microseconds. It makes the
/// two comparable.
pub const US_PER_MICRO_USD: u64 = 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReusePolicy {
    /// Everything from scratch, and nothing is left for others. What was tried is still
    /// recorded, but no other job goes by it.
    NoReuse,
    #[default]
    CostGated,
}

/// What a machine is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Work,
    /// To judge a result, independently of how it came about.
    Verifier,
    /// A branch that is not to be biased by what was tried before.
    FreshHypothesis,
    /// To check that reuse results in the same as doing it again.
    Canary,
}

impl ReusePolicy {
    /// What applies to a machine for `purpose`. Only work can reuse anything, whatever
    /// the policy says.
    #[must_use]
    pub fn applied_to(self, purpose: Purpose) -> Self {
        match purpose {
            Purpose::Work => self,
            Purpose::Verifier | Purpose::FreshHypothesis | Purpose::Canary => Self::NoReuse,
        }
    }
}

/// Of one reuse, in microseconds. See [`Rerun`] for what it is compared with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Costs {
    pub lookup_us: u64,
    pub validate_us: u64,
    pub restore_us: u64,
    /// Of recording it, divided by how often it is expected to be used.
    pub record_us: u64,
}

impl Costs {
    pub fn total(&self) -> u64 {
        self.lookup_us
            .saturating_add(self.validate_us)
            .saturating_add(self.restore_us)
            .saturating_add(self.record_us)
    }

    /// The same for one more use after `uses` others. What recording has cost is divided
    /// among all of them, however many there are.
    #[must_use]
    pub fn amortized(self, uses: u64) -> Self {
        Self {
            record_us: self.record_us / uses.saturating_add(1),
            ..self
        }
    }

    /// Take a measurement into account.
    pub fn observe(&mut self, measured: Self) {
        let mix = |old: u64, new: u64| {
            if old == 0 {
                new
            } else {
                ((u128::from(old) * 7 + u128::from(new) * 3) / 10) as u64
            }
        };
        self.lookup_us = mix(self.lookup_us, measured.lookup_us);
        self.validate_us = mix(self.validate_us, measured.validate_us);
        self.restore_us = mix(self.restore_us, measured.restore_us);
        if measured.record_us > 0 {
            self.record_us = mix(self.record_us, measured.record_us);
        }
    }
}

/// What it costs to do something again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rerun {
    pub time_us: u64,
    pub micro_usd: u64,
}

impl Rerun {
    pub fn total(&self) -> u64 {
        let money = self.micro_usd.saturating_mul(US_PER_MICRO_USD);
        self.time_us.saturating_add(money)
    }

    /// The same work, of `steps` commands, for a job that pays `step_micro_usd` for each.
    /// What whoever has recorded it was charged says nothing about that.
    #[must_use]
    pub fn at_price(self, steps: usize, step_micro_usd: u64) -> Self {
        Self {
            micro_usd: step_micro_usd.saturating_mul(steps as u64),
            ..self
        }
    }

    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self {
            time_us: self.time_us.saturating_add(other.time_us),
            micro_usd: self.micro_usd.saturating_add(other.micro_usd),
        }
    }
}

/// What was saved by spending `used_us` instead of doing it again, which is negative if
/// that took longer.
pub fn net_saved_us(rerun: Rerun, used_us: u64) -> i64 {
    let saved = i128::from(rerun.total()) - i128::from(used_us);
    saved.clamp(i64::MIN.into(), i64::MAX.into()) as i64
}

/// How many of the steps that a result consists of are still valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    pub valid: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Reuse,
    /// Use what is valid, and do the rest again.
    PartialRecompute,
    FullRecompute,
}

/// Decide about something of which `validity` says what still holds, where doing that
/// part again would cost `rerun`.
pub fn decide(
    policy: ReusePolicy,
    purpose: Purpose,
    validity: Validity,
    costs: &Costs,
    rerun: Rerun,
) -> Decision {
    let permitted = policy.applied_to(purpose) == ReusePolicy::CostGated;
    if !permitted
        || validity.valid == 0
        || validity.valid > validity.total
        || costs.total() >= rerun.total()
    {
        Decision::FullRecompute
    } else if validity.valid < validity.total {
        Decision::PartialRecompute
    } else {
        Decision::Reuse
    }
}

/// Whether to record something that took `rerun` to get, so that it can be reused.
pub fn is_worth_recording(policy: ReusePolicy, costs: &Costs, rerun: Rerun) -> bool {
    policy == ReusePolicy::CostGated && costs.total() < rerun.total()
}

#[cfg(test)]
mod tests {
    use super::*;

    const COSTS: Costs = Costs {
        lookup_us: 10,
        validate_us: 20,
        restore_us: 30,
        record_us: 40,
    };
    const ALL: Validity = Validity { valid: 3, total: 3 };

    fn time(time_us: u64) -> Rerun {
        Rerun {
            time_us,
            micro_usd: 0,
        }
    }

    #[test]
    fn only_what_is_strictly_cheaper_is_reused() {
        let work = |validity, rerun| {
            decide(
                ReusePolicy::CostGated,
                Purpose::Work,
                validity,
                &COSTS,
                rerun,
            )
        };
        assert_eq!(work(ALL, time(101)), Decision::Reuse);
        assert_eq!(work(ALL, time(100)), Decision::FullRecompute);
        let some = Validity { valid: 1, total: 3 };
        assert_eq!(work(some, time(101)), Decision::PartialRecompute);
        let none = Validity { valid: 0, total: 3 };
        assert_eq!(work(none, time(u64::MAX)), Decision::FullRecompute);
        // Money counts as well as time.
        let paid = Rerun {
            time_us: 0,
            micro_usd: 1,
        };
        assert_eq!(work(ALL, paid), Decision::Reuse);
        assert!(is_worth_recording(
            ReusePolicy::CostGated,
            &COSTS,
            time(101)
        ));
        assert!(!is_worth_recording(
            ReusePolicy::CostGated,
            &COSTS,
            time(100)
        ));
        assert!(!is_worth_recording(ReusePolicy::NoReuse, &COSTS, time(101)));
    }

    #[test]
    fn what_a_rerun_costs_goes_by_the_price_of_the_job_that_asks() {
        let costs = Costs {
            restore_us: 500,
            ..Costs::default()
        };
        let stored = Rerun {
            time_us: 100,
            micro_usd: 10,
        };
        let decide = |rerun| {
            let (policy, purpose) = (ReusePolicy::CostGated, Purpose::Work);
            decide(policy, purpose, ALL, &costs, rerun)
        };
        // It takes 100 to do it again for free, and 500 to reuse it.
        let free = stored.at_price(1, 0);
        assert_eq!(decide(free), Decision::FullRecompute);
        assert_eq!(net_saved_us(free, costs.total()), -400);
        // Control: for a job that is charged as much as the one before, it is worth it.
        assert_eq!(stored.at_price(1, 10), stored);
        assert_eq!(decide(stored), Decision::Reuse);
        // Each step is charged.
        assert_eq!(free.at_price(3, 10).micro_usd, 30);
        assert_eq!(free.at_price(3, u64::MAX).micro_usd, u64::MAX);
    }

    #[test]
    fn what_recording_has_cost_is_divided_among_any_number_of_uses() {
        for (uses, record_us) in [(0, 40), (1, 20), (3, 10), (40, 0), (u64::MAX, 0)] {
            let expected = Costs { record_us, ..COSTS };
            assert_eq!(COSTS.amortized(uses), expected, "{uses}");
        }
    }

    #[test]
    fn savings_keep_their_sign_however_large_they_are() {
        let huge = Rerun {
            time_us: 0,
            micro_usd: i64::MAX as u64 / 1000 + 1,
        };
        assert!(huge.total() > i64::MAX as u64);
        assert_eq!(net_saved_us(huge, 10), i64::MAX);
        assert_eq!(net_saved_us(time(0), u64::MAX), i64::MIN);
        assert_eq!(net_saved_us(time(30), 10), 20);
        assert_eq!(net_saved_us(time(10), 30), -20);
    }

    #[test]
    fn verifiers_fresh_hypotheses_and_canaries_never_reuse_anything() {
        let decide = |policy, purpose| decide(policy, purpose, ALL, &COSTS, time(u64::MAX));
        for purpose in [Purpose::Verifier, Purpose::FreshHypothesis, Purpose::Canary] {
            for policy in [ReusePolicy::CostGated, ReusePolicy::NoReuse] {
                assert_eq!(decide(policy, purpose), Decision::FullRecompute);
            }
        }
        assert_eq!(
            decide(ReusePolicy::NoReuse, Purpose::Work),
            Decision::FullRecompute
        );
        // The same with a policy and a purpose that permit it.
        assert_eq!(
            decide(ReusePolicy::CostGated, Purpose::Work),
            Decision::Reuse
        );
    }
}
