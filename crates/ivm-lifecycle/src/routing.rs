// SPDX-License-Identifier: Apache-2.0
//! Which model works on what.
//!
//! Models have quotas for a window of time. A job is only given to one that has
//! enough left, and that is reserved at once, so that jobs that start together do not
//! exceed a quota together. Try each eligible model once, then compare the upper
//! quantiles of their Beta distributions at `1 - 1 / (n + 2)`, where `n` counts
//! outcomes across the eligible models. Confidence grows even for a model that
//! has been passed over.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub name: String,
    /// Models of the same family tend to make the same mistakes.
    pub family: String,
    pub tokens_per_window: u64,
    pub window_ms: u64,
}

/// The window of a model that is not configured any more.
const UNKNOWN_WINDOW_MS: u64 = u64::MAX;

impl Model {
    /// One of which only the name is known. Nothing can be reserved with it, and what was
    /// used before counts as long as nobody knows when its window ends.
    pub(crate) fn unknown(name: String) -> Self {
        Self {
            name,
            family: String::new(),
            tokens_per_window: 0,
            window_ms: UNKNOWN_WINDOW_MS,
        }
    }
}

/// What a model has done, and what it has left.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub successes: u64,
    pub failures: u64,
    /// When the current window has started.
    window_start_ms: u64,
    used_tokens: u64,
    /// By jobs that run.
    reserved_tokens: u64,
}

impl Record {
    fn used(&self, model: &Model, now_ms: u64) -> u64 {
        let is_over = now_ms.saturating_sub(self.window_start_ms) >= model.window_ms;
        if is_over { 0 } else { self.used_tokens }
    }

    /// Tokens that can be reserved.
    pub fn available(&self, model: &Model, now_ms: u64) -> u64 {
        let taken = self
            .used(model, now_ms)
            .saturating_add(self.reserved_tokens);
        model.tokens_per_window.saturating_sub(taken)
    }

    pub fn reserve(&mut self, tokens: u64) {
        self.reserved_tokens = self.reserved_tokens.saturating_add(tokens);
    }

    /// End a reservation of `reserved` tokens, of which `used` were used.
    pub fn settle(&mut self, model: &Model, reserved: u64, used: u64, now_ms: u64) {
        self.reserved_tokens = self.reserved_tokens.saturating_sub(reserved);
        let before = self.used(model, now_ms);
        // If it is not known whether the window is over, all of it counts from now on. That
        // may be too much for a while, but never permits more than the quota.
        if before == 0 || model.window_ms == UNKNOWN_WINDOW_MS {
            self.window_start_ms = now_ms;
        }
        self.used_tokens = before.saturating_add(used);
    }

    fn promise(&self, quantile: f64) -> f64 {
        let (good, bad) = (self.successes as f64, self.failures as f64);
        beta_quantile(good + 1.0, bad + 1.0, quantile)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    To(String),
    /// All that are suitable have used up their quota for now.
    Wait,
    /// None is suitable, or has a quota that would ever be enough.
    Never,
}

/// Choose one of `models` for `tokens` tokens. If `wanted` is not empty, only those
/// in it are suitable, and none of the family `not_family` is.
pub fn route(
    models: &[Model],
    records: &BTreeMap<String, Record>,
    wanted: &[String],
    not_family: Option<&str>,
    tokens: u64,
    now_ms: u64,
) -> Route {
    let none = Record::default();
    let mut suitable = false;
    let mut eligible = Vec::new();
    let mut observations = 0.0;
    for model in models {
        let is_wanted = wanted.is_empty() || wanted.contains(&model.name);
        if !is_wanted || not_family == Some(&model.family) || tokens > model.tokens_per_window {
            continue;
        }
        suitable = true;
        let record = records.get(&model.name).unwrap_or(&none);
        if record.available(model, now_ms) < tokens {
            continue;
        }
        if record.successes == 0 && record.failures == 0 {
            return Route::To(model.name.clone());
        }
        observations += record.successes as f64 + record.failures as f64;
        eligible.push((model, record));
    }
    let quantile = 1.0 - 1.0 / (observations + 2.0);
    let mut best: Option<(f64, &Model)> = None;
    for (model, record) in eligible {
        let promise = record.promise(quantile);
        if best.is_none_or(|(p, _)| promise > p) {
            best = Some((promise, model));
        }
    }
    match best {
        Some((_, model)) => Route::To(model.name.clone()),
        None if suitable => Route::Wait,
        None => Route::Never,
    }
}

/// Logarithm of the gamma function, after Lanczos.
fn ln_gamma(x: f64) -> f64 {
    const G: f64 = 7.0;
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    debug_assert!(x >= 0.5);
    let x = x - 1.0;
    let t = x + G + 0.5;
    let sum = (1..9).fold(C[0], |sum, n| sum + C[n] / (x + n as f64));
    0.5 * std::f64::consts::TAU.ln() + (x + 0.5) * t.ln() - t + sum.ln()
}

/// Continued fraction of the incomplete beta function.
fn beta_fraction(a: f64, b: f64, x: f64) -> f64 {
    const TINY: f64 = 1e-300;
    let nonzero = |v: f64| if v.abs() < TINY { TINY } else { v };
    let mut c = 1.0;
    let mut d = 1.0 / nonzero(1.0 - (a + b) * x / (a + 1.0));
    let mut h = d;
    for m in 1..300 {
        let m = f64::from(m);
        let even = m * (b - m) * x / ((a + 2.0 * m - 1.0) * (a + 2.0 * m));
        let odd = -(a + m) * (a + b + m) * x / ((a + 2.0 * m) * (a + 2.0 * m + 1.0));
        let mut step = 1.0;
        for term in [even, odd] {
            d = 1.0 / nonzero(1.0 + term * d);
            c = nonzero(1.0 + term / c);
            step = c * d;
            h *= step;
        }
        if (step - 1.0).abs() < 3e-14 {
            break;
        }
    }
    h
}

/// Probability that a Beta(a, b) variable is below `x`.
fn beta_cdf(a: f64, b: f64, x: f64) -> f64 {
    if x <= 0.0 || x >= 1.0 {
        return x.clamp(0.0, 1.0);
    }
    let ln = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    if x < (a + 1.0) / (a + b + 2.0) {
        ln.exp() * beta_fraction(a, b, x) / a
    } else {
        1.0 - ln.exp() * beta_fraction(b, a, 1.0 - x) / b
    }
}

fn beta_quantile(a: f64, b: f64, q: f64) -> f64 {
    let (mut low, mut high) = (0.0, 1.0);
    for _ in 0..60 {
        let middle = 0.5 * (low + high);
        if beta_cdf(a, b, middle) < q {
            low = middle;
        } else {
            high = middle;
        }
    }
    0.5 * (low + high)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(name: &str, family: &str) -> Model {
        Model {
            name: name.into(),
            family: family.into(),
            tokens_per_window: 100,
            window_ms: 1000,
        }
    }

    #[test]
    fn quantiles_of_known_distributions_are_exact() {
        for q in [0.01, 0.5, 0.9] {
            // Beta(1, 1) is uniform, and Beta(a, 1) has the CDF x^a.
            assert!((beta_quantile(1.0, 1.0, q) - q).abs() < 1e-9);
            assert!((beta_quantile(5.0, 1.0, q) - q.powf(0.2)).abs() < 1e-9);
            assert!((beta_quantile(1.0, 5.0, q) - (1.0 - (1.0 - q).powf(0.2))).abs() < 1e-9);
        }
        assert!((beta_quantile(40.0, 40.0, 0.5) - 0.5).abs() < 1e-9);
    }

    #[test]
    fn jobs_that_start_together_do_not_exceed_a_quota_together() {
        let models = [model("a", "x")];
        let mut records = BTreeMap::<String, Record>::new();
        let choose = |records: &_, tokens, now| route(&models, records, &[], None, tokens, now);
        assert_eq!(choose(&records, 60, 0), Route::To("a".into()));
        records.entry("a".into()).or_default().reserve(60);
        assert_eq!(choose(&records, 60, 0), Route::Wait);
        assert_eq!(choose(&records, 40, 0), Route::To("a".into()));
        assert_eq!(choose(&records, 101, 0), Route::Never);
        // What was not used is available again at once, the rest with the next window.
        let record = records.get_mut("a").unwrap();
        record.settle(&models[0], 60, 30, 500);
        assert_eq!(choose(&records, 70, 600), Route::To("a".into()));
        assert_eq!(choose(&records, 71, 600), Route::Wait);
        assert_eq!(choose(&records, 71, 1500), Route::To("a".into()));
    }

    #[test]
    fn what_was_used_still_counts_if_the_model_is_unknown_meanwhile() {
        let known = model("a", "x");
        // The window of the first 60 is still open then, or is over.
        for now in [500, 5000] {
            let mut record = Record::default();
            record.settle(&known, 0, 60, 0);
            record.reserve(40);
            record.settle(&Model::unknown("a".into()), 40, 40, now);
            assert_eq!(record.available(&known, now + 999), 0);
            assert_eq!(record.available(&known, now + 1000), 100);
        }
        // Control: with a window that is known to be over, only the last ones count.
        let mut record = Record::default();
        record.settle(&known, 0, 60, 0);
        record.reserve(40);
        record.settle(&known, 40, 40, 5000);
        assert_eq!(record.available(&known, 5000), 60);
    }

    #[test]
    fn verifiers_are_of_another_family_and_wishes_are_respected() {
        let models = [model("a", "x"), model("b", "x"), model("c", "y")];
        let records = BTreeMap::new();
        let choose = |wanted: &[String], not| route(&models, &records, wanted, not, 1, 0);
        assert_eq!(choose(&[], Some("x")), Route::To("c".into()));
        assert_eq!(choose(&["b".into()], None), Route::To("b".into()));
        assert_eq!(choose(&["b".into()], Some("x")), Route::Never);
    }

    #[test]
    fn a_successful_start_does_not_keep_an_eligible_model_untried() {
        let models = [model("a", "x"), model("b", "y")];
        let mut records = BTreeMap::<String, Record>::new();
        let choose = |records: &_, tokens| route(&models, records, &[], None, tokens, 0);
        assert_eq!(choose(&records, 0), Route::To("a".into()));
        records.entry("a".into()).or_default().successes = 1;
        records.entry("b".into()).or_default().reserve(100);
        assert_eq!(choose(&records, 1), Route::To("a".into()));
        assert_eq!(choose(&records, 0), Route::To("b".into()));
        records.get_mut("b").unwrap().failures = 1;
        assert_eq!(choose(&records, 0), Route::To("a".into()));

        // As the incumbent alternates failures and successes, even the model
        // whose first trial failed should eventually get a second chance.
        for n in 0..64 {
            let incumbent = records.get_mut("a").unwrap();
            if n % 2 == 0 {
                incumbent.failures += 1;
            } else {
                incumbent.successes += 1;
            }
            if choose(&records, 0) == Route::To("b".into()) {
                return;
            }
        }
        panic!("the incumbent monopolized the remaining trials");
    }

    #[test]
    fn the_better_model_gets_most_of_the_work_and_no_model_is_ignored() {
        let models = [model("bad", "x"), model("good", "y")];
        let mut records = BTreeMap::<String, Record>::new();
        let mut counts = BTreeMap::<String, u32>::new();
        for n in 0..300u32 {
            let Route::To(name) = route(&models, &records, &[], None, 0, 0) else {
                panic!("there is enough");
            };
            *counts.entry(name.clone()).or_default() += 1;
            // One of ten succeeds, or nine of ten.
            let succeeds = (n % 10 == 0) == (name == "bad");
            let record = records.entry(name).or_default();
            if succeeds {
                record.successes += 1;
            } else {
                record.failures += 1;
            }
        }
        assert!(counts["good"] > 250, "{counts:?}");
        assert!(counts["bad"] >= 2, "{counts:?}");
    }
}
