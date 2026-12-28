// SPDX-License-Identifier: Apache-2.0
//! Distributions.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// In microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    pub samples: usize,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
}

impl Stats {
    /// Each percentile is the smallest sample that this many percent of all do not exceed.
    /// With less than 100 samples, p99 is the maximum. `None` if there are none.
    pub fn of(samples: impl IntoIterator<Item = Duration>) -> Option<Self> {
        let mut sorted: Vec<_> = samples.into_iter().collect();
        sorted.sort();
        let max = *sorted.last()?;
        let us = |d: Duration| d.as_nanos() as f64 / 1000.0;
        let percentile = |p: usize| us(sorted[(sorted.len() * p).div_ceil(100).max(1) - 1]);
        Some(Self {
            samples: sorted.len(),
            p50_us: percentile(50),
            p95_us: percentile(95),
            p99_us: percentile(99),
            max_us: us(max),
        })
    }
}

pub(crate) fn measured(stats: &Stats, expected: usize) -> bool {
    expected > 0
        && stats.samples == expected
        && stats.max_us.is_finite()
        && 0.0 <= stats.p50_us
        && stats.p50_us <= stats.p95_us
        && stats.p95_us <= stats.p99_us
        && stats.p99_us <= stats.max_us
        // Equal nearest ranks necessarily select the same observation.
        && (expected >= 2 || stats.p50_us == stats.p95_us)
        && (expected >= 20 || stats.p95_us == stats.p99_us)
        && (expected >= 100 || stats.p99_us == stats.max_us)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_are_samples_and_nothing_is_none() {
        let stats = Stats::of((1..=200).rev().map(Duration::from_micros)).unwrap();
        assert_eq!((stats.p50_us, stats.p95_us), (100.0, 190.0));
        assert_eq!((stats.p99_us, stats.max_us), (198.0, 200.0));
        let few = Stats::of([3, 1, 2].map(Duration::from_micros)).unwrap();
        assert_eq!((few.p50_us, few.p99_us, few.samples), (2.0, 3.0, 3));
        assert_eq!(Stats::of([]), None);
    }
}
