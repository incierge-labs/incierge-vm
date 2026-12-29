// SPDX-License-Identifier: Apache-2.0
//! The results, and how they are presented.

use std::fmt::Write;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "incierge-vm.bench.v1";

/// The lines of the README between which [`Report::update`] puts the results.
const START: &str = "<!-- ivm-bench: start -->";
const END: &str = "<!-- ivm-bench: end -->";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    pub measured_at_unix: u64,
    pub host: Host,
    pub latencies: Vec<Latency>,
    /// Of all attacks, those that were blocked and whose permitted counterpart
    /// worked.
    pub block_rate_percent: f64,
    pub controls: Vec<Control>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub chip: String,
    pub macos: String,
    /// Whether the host's side was compiled for release.
    pub release_build: bool,
}

/// The distribution of a duration, in microseconds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Latency {
    pub id: String,
    pub what: String,
    pub samples: usize,
    pub min_us: f64,
    pub median_us: f64,
    pub p95_us: f64,
    pub max_us: f64,
}

/// One attack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Control {
    pub category: String,
    pub name: String,
    /// The attack was refused, and had no effect.
    pub blocked: bool,
    /// The same action had its effect where it is permitted. Without this, the
    /// attack might have failed for any reason.
    pub counterpart_worked: bool,
    /// How it was refused, or what happened instead.
    pub evidence: String,
}

impl Control {
    pub fn passed(&self) -> bool {
        self.blocked && self.counterpart_worked
    }
}

impl Latency {
    /// # Panics
    /// If there are no samples.
    pub fn new(id: &str, what: &str, mut samples: Vec<Duration>) -> Self {
        assert!(!samples.is_empty(), "nothing was measured");
        samples.sort();
        // The smallest sample that `percent` of all samples do not exceed.
        let percentile = |percent: usize| {
            let rank = (samples.len() * percent).div_ceil(100).max(1);
            samples[rank - 1].as_nanos() as f64 / 1000.0
        };
        Self {
            id: id.into(),
            what: what.into(),
            samples: samples.len(),
            min_us: percentile(0),
            median_us: percentile(50),
            p95_us: percentile(95),
            max_us: percentile(100),
        }
    }
}

/// In percent. No attacks at all are no success.
pub fn block_rate(controls: &[Control]) -> f64 {
    if controls.is_empty() {
        return 0.0;
    }
    let passed = controls.iter().filter(|c| c.passed()).count();
    100.0 * passed as f64 / controls.len() as f64
}

impl Report {
    pub fn new(latencies: Vec<Latency>, controls: Vec<Control>) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        Self {
            schema: SCHEMA.into(),
            measured_at_unix: now.map_or(0, |d| d.as_secs()),
            host: Host {
                chip: output_of("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]),
                macos: output_of("/usr/bin/sw_vers", &["-productVersion"]),
                release_build: !cfg!(debug_assertions),
            },
            latencies,
            block_rate_percent: block_rate(&controls),
            controls,
        }
    }

    pub fn latency(&self, id: &str) -> Option<&Latency> {
        self.latencies.iter().find(|l| l.id == id)
    }

    /// The results as Markdown.
    pub fn markdown(&self) -> String {
        let mut text = format!(
            "Measured on an {}, macOS {}, {} build:\n\n\
             | | Median | p95 | Min | Max | Samples |\n\
             | :--- | ---: | ---: | ---: | ---: | ---: |\n",
            self.host.chip,
            self.host.macos,
            if self.host.release_build {
                "release"
            } else {
                "debug"
            },
        );
        for l in &self.latencies {
            let [median, p95, min, max] = [l.median_us, l.p95_us, l.min_us, l.max_us].map(duration);
            let (what, samples) = (&l.what, l.samples);
            // Writing to a string cannot fail.
            let _ = writeln!(
                text,
                "| {what} | {median} | {p95} | {min} | {max} | {samples} |"
            );
        }

        text += "\n| Negative controls | Blocked | Attacks |\n| :--- | ---: | :--- |\n";
        let mut categories: Vec<&str> = Vec::new();
        for control in &self.controls {
            if !categories.contains(&control.category.as_str()) {
                categories.push(&control.category);
            }
        }
        for category in categories {
            let of_category = self.controls.iter().filter(|c| c.category == category);
            let (all, names): (Vec<_>, Vec<_>) =
                of_category.map(|c| (c.passed(), c.name.as_str())).unzip();
            let passed = all.iter().filter(|&&passed| passed).count();
            let (total, names) = (all.len(), names.join(", "));
            let _ = writeln!(text, "| {category} | {passed}/{total} | {names} |");
        }
        let passed = self.controls.iter().filter(|c| c.passed()).count();
        let _ = writeln!(
            text,
            "| **All** | **{passed}/{} ({:.0}%)** | |",
            self.controls.len(),
            // Never round up to a success.
            self.block_rate_percent.floor(),
        );
        text
    }

    /// Replace the results in `readme`. Returns `None` if it has no place for
    /// them.
    pub fn update(&self, readme: &str) -> Option<String> {
        let (before, rest) = readme.split_once(START)?;
        let (_, after) = rest.split_once(END)?;
        let results = self.markdown();
        Some(format!("{before}{START}\n{results}{END}{after}"))
    }
}

fn duration(us: f64) -> String {
    if us < 1000.0 {
        format!("{us:.1} µs")
    } else {
        format!("{:.2} ms", us / 1000.0)
    }
}

fn output_of(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output();
    let stdout = output.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    stdout
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn control(blocked: bool, counterpart_worked: bool) -> Control {
        Control {
            category: "c".into(),
            name: "n".into(),
            blocked,
            counterpart_worked,
            evidence: String::new(),
        }
    }

    #[test]
    fn samples_within_one_counter_tick_remain_zero_and_finite() {
        let l = Latency::new(
            "clock",
            "clock",
            vec![Duration::ZERO, Duration::from_nanos(42)],
        );
        assert_eq!(
            (l.min_us, l.median_us, l.p95_us, l.max_us),
            (0.0, 0.0, 0.042, 0.042)
        );
        assert_eq!(l.samples, 2);
    }

    #[test]
    fn percentiles_are_samples_and_do_not_depend_on_the_order() {
        let samples = (1..=40).rev().map(Duration::from_micros).collect();
        let l = Latency::new("x", "X", samples);
        assert_eq!((l.min_us, l.median_us, l.p95_us), (1.0, 20.0, 38.0));
        assert_eq!((l.max_us, l.samples), (40.0, 40));
        let one = Latency::new("x", "X", vec![Duration::from_nanos(1500)]);
        assert_eq!((one.min_us, one.p95_us, one.max_us), (1.5, 1.5, 1.5));
    }

    #[test]
    fn block_rate_counts_neither_failed_blocks_nor_attacks_that_never_work() {
        let good = || control(true, true);
        assert_eq!(block_rate(&[good(), good()]), 100.0);
        assert_eq!(block_rate(&[good(), control(false, true)]), 50.0);
        assert_eq!(block_rate(&[good(), control(true, false)]), 50.0);
        assert_eq!(block_rate(&[]), 0.0);

        // One failure in a thousand does not disappear by rounding.
        let mut many = vec![good(); 999];
        many.push(control(false, true));
        let report = Report::new(Vec::new(), many);
        assert!(report.markdown().contains("**999/1000 (99%)**"));
    }

    #[test]
    fn readme_is_changed_between_the_markers_only() {
        let report = Report::new(Vec::new(), vec![control(true, true)]);
        let readme = format!("a\n{START}\nold\n{END}\nb\n");
        let updated = report.update(&readme).unwrap();
        assert!(updated.starts_with("a\n") && updated.ends_with(&format!("{END}\nb\n")));
        assert!(!updated.contains("old") && updated.contains("1/1 (100%)"));
        assert_eq!(report.update(&updated).unwrap(), updated);
        assert_eq!(report.update("a\nb\n"), None);
    }
}
