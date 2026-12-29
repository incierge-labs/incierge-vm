// SPDX-License-Identifier: Apache-2.0
//! Books on attempts that are repeated thousands of times.
//!
//! Every attempt is entered *before* it is made, and closed with how it went. One that fails,
//! or never ends, stays in the denominator: [`Campaign::report`] counts what was entered, and
//! not what has succeeded.
//!
//! What the process holds is weighed before the first attempt and after each one, and after the
//! last it must not hold more than it ever did, by not a single block. No attempt is exempt from
//! that. What the frameworks set up once for the whole process is dealt with before, by
//! [`Campaign::warm_up`], whose attempts come on top of those that were planned.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use ivm_proto::Sha256Digest;
use serde::{Deserialize, Serialize};

use crate::resources::Held;

/// Attempts of one kind.
pub struct Campaign {
    name: String,
    planned: usize,
    attempts: Vec<Attempt>,
    warm_up: Option<WarmUp>,
    /// What the process held before the first attempt, and after each. Each is one reading.
    held: Vec<Held>,
    /// The least of each kind in the readings that another one has replaced, and after how many
    /// attempts that was. There is one entry at most for each number.
    replaced: Vec<(usize, Held)>,
}

/// What came before the campaign, and is not a part of it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WarmUp {
    pub attempts: usize,
    pub held_before: Held,
    pub held_after: Held,
}

#[derive(Debug, Clone)]
struct Attempt {
    elapsed: Option<Duration>,
    error: Option<String>,
}

/// What may be set up when something is used for the first time, once for the whole process, by
/// the frameworks and by statics of this code. There is no such thing as a file for that. It only
/// counts for the warm-up: the attempts that were planned get nothing of this.
const FIRST_USE: [(&str, u64); 7] = [
    ("own blocks", 8),
    ("own bytes", 1 << 10),
    ("ports", 16),
    ("regions", 16),
    ("mapped", 256 << 10),
    ("heap blocks", 128),
    ("heap bytes", 64 << 10),
];

/// How often it is weighed once more if there is too much in the end, and how long after. A
/// thread that has just ended can have its port for a moment. What has leaked stays.
const AGAIN: (usize, Duration) = (20, Duration::from_millis(5));

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub name: String,
    pub planned: usize,
    /// All that were begun.
    pub attempts: usize,
    pub succeeded: usize,
    pub failed: usize,
    /// Of all attempts that have ended, also of those that have failed.
    pub p50: Duration,
    pub p95: Duration,
    /// Rounded values for display.
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
    pub warm_up: Option<WarmUp>,
    /// Before the first attempt.
    pub held_before: Held,
    /// The least of each kind at any time from then on, so that a leak cannot hide behind
    /// something else that was given back.
    pub held_least: Held,
    /// After half of the attempts, and after all of them.
    pub held_halfway: Held,
    pub held_after: Held,
    pub first_errors: Vec<String>,
}

/// What a campaign has to keep to. It is fixed before the first attempt.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Bounds {
    pub p50: Duration,
    pub p95: Duration,
    /// The limits below are not for leaks. For all that can leak there is no limit to set: it
    /// is counted, and none may be left, see [`Held::exact`].
    ///
    /// By how much the pages may grow that the process has written to, with those that the
    /// allocator keeps after everything in them was freed.
    pub anonymous: u64,
    /// By how much the page tables of the kernel may grow in the second half. The framework maps
    /// something at another address for each vCPU, and the kernel keeps the tables for addresses
    /// that were used once, so they grow towards a limit. A leak grows as much in the second half
    /// as in the first.
    pub page_tables: u64,
    /// By how much everything together may grow.
    pub footprint: u64,
}

impl Campaign {
    pub fn new(name: &str, planned: usize) -> Self {
        Self {
            name: name.into(),
            planned,
            attempts: written(planned, blank()),
            warm_up: None,
            held: written(planned + 1, HELD),
            replaced: written(planned + 1, (0, HELD)),
        }
    }

    /// Make one attempt. `attempt` returns how long the part took that is measured.
    fn attempt(&mut self, attempt: impl FnOnce(usize) -> Result<Duration, String>) {
        let n = self.attempts.len();
        self.attempts.push(Attempt {
            elapsed: None,
            error: Some("it has not ended".into()),
        });
        let start = Instant::now();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| attempt(n)));
        let (elapsed, error) = match caught {
            Ok(Ok(elapsed)) => (elapsed, None),
            Ok(Err(why)) => (start.elapsed(), Some(why)),
            Err(_) => (start.elapsed(), Some("it has panicked".into())),
        };
        self.attempts[n] = Attempt {
            elapsed: Some(elapsed),
            error,
        };
    }

    /// Do the same as an attempt does, `times` times, before the campaign begins. More of this adds to it.
    ///
    /// # Panics
    /// If it has begun.
    pub fn warm_up(
        &mut self,
        times: usize,
        mut attempt: impl FnMut(usize) -> Result<Duration, String>,
    ) -> io::Result<()> {
        assert!(self.held.is_empty(), "the campaign has begun");
        // What the weighing itself sets up is no concern of anybody.
        Held::now()?;
        let before = Held::now()?;
        for n in 0..times {
            attempt(n).map_err(io::Error::other)?;
        }
        self.warm_up = Some(WarmUp {
            attempts: times + self.warm_up.map_or(0, |w| w.attempts),
            held_before: self.warm_up.map_or(before, |w| w.held_before),
            held_after: Held::now()?,
        });
        Ok(())
    }

    /// Make all attempts that were planned.
    pub fn run(
        &mut self,
        attempt: impl FnMut(usize) -> Result<Duration, String>,
    ) -> io::Result<()> {
        self.run_until(self.planned, attempt)
    }

    /// Make only the first `end` attempts. The others are missing in the report.
    pub fn run_until(
        &mut self,
        end: usize,
        attempt: impl FnMut(usize) -> Result<Duration, String>,
    ) -> io::Result<()> {
        self.advance(end, attempt, Held::now)
    }

    /// [`Self::run_until`], with `weigh` to say what the process holds.
    fn advance(
        &mut self,
        end: usize,
        mut attempt: impl FnMut(usize) -> Result<Duration, String>,
        mut weigh: impl FnMut() -> io::Result<Held>,
    ) -> io::Result<()> {
        self.begin(&mut weigh)?;
        while self.attempts.len() < end {
            self.attempt(&mut attempt);
            self.held.push(weigh()?);
        }
        self.settle(|| {
            std::thread::sleep(AGAIN.1);
            weigh()
        })
    }

    /// A campaign that goes on has its first reading already. If the one after its last attempt
    /// has failed, that is made up for before there is another attempt.
    fn begin(&mut self, weigh: &mut impl FnMut() -> io::Result<Held>) -> io::Result<()> {
        if self.held.is_empty() {
            weigh()?;
            self.held.push(weigh()?);
        }
        if self.held.len() <= self.attempts.len() {
            self.held.push(weigh()?);
        }
        Ok(())
    }

    /// Weigh again until nothing has grown, or it was tried often enough. The last reading is
    /// replaced as a whole: the least of several would be a state that there never was, in which
    /// one leak hides behind another that came later.
    fn settle(&mut self, mut weigh: impl FnMut() -> io::Result<Held>) -> io::Result<()> {
        for _ in 0..AGAIN.0 {
            let last = *self.held.last().expect("it was weighed");
            if grown(&self.least(), &last).next().is_none() {
                break;
            }
            let now = weigh()?;
            let after = self.held.len() - 1;
            match self.replaced.last_mut() {
                Some((n, least)) if *n == after => *least = least.min(&last),
                _ => self.replaced.push((after, last)),
            }
            *self.held.last_mut().expect("it was weighed") = now;
        }
        Ok(())
    }

    fn least(&self) -> Held {
        let replaced = self.replaced.iter().map(|(_, least)| *least);
        let all = self.held.iter().copied().chain(replaced);
        all.reduce(|a, b| a.min(&b)).expect("it was weighed")
    }

    /// What was wrong with an attempt. What it has left is not known without the reading after
    /// it, so without that it does not count as one that was good.
    fn error(&self, n: usize) -> Option<&str> {
        match &self.attempts[n].error {
            Some(why) => Some(why),
            None if n + 1 < self.held.len() => None,
            None => Some("nothing was weighed after it"),
        }
    }

    /// # Panics
    /// If nothing was attempted or weighed.
    pub fn report(&self) -> Report {
        let mut times: Vec<Duration> = self.attempts.iter().filter_map(|a| a.elapsed).collect();
        times.sort_unstable();
        let errors =
            (0..self.attempts.len()).filter_map(|n| self.error(n).map(|why| format!("{n}: {why}")));
        let errors: Vec<String> = errors.collect();
        let [p50, p95, p99, max] = [0.5, 0.95, 0.99, 1.0].map(|q| percentile(&times, q));
        Report {
            name: self.name.clone(),
            planned: self.planned,
            attempts: self.attempts.len(),
            succeeded: self.attempts.len() - errors.len(),
            failed: errors.len(),
            p50,
            p95,
            p50_us: micros(p50),
            p95_us: micros(p95),
            p99_us: micros(p99),
            max_us: micros(max),
            warm_up: self.warm_up,
            held_before: *self.held.first().expect("it was weighed"),
            held_least: self.least(),
            held_halfway: self.held[self.held.len() / 2],
            held_after: *self.held.last().expect("it was weighed"),
            first_errors: errors.into_iter().take(10).collect(),
        }
    }

    /// Write one record for each attempt: its number, how long it took in nanoseconds, and `ok`
    /// or what went wrong, in quotes. Returns the digest of the file.
    pub fn write_log(&self, path: &Path) -> io::Result<Sha256Digest> {
        let mut out = BufWriter::new(File::create(path)?);
        writeln!(out, "attempt,nanoseconds,outcome")?;
        for (n, attempt) in self.attempts.iter().enumerate() {
            let ns = attempt.elapsed.map_or(0, |e| e.as_nanos());
            let outcome = match self.error(n) {
                None => "ok".to_owned(),
                Some(why) => quoted(why),
            };
            writeln!(out, "{n},{ns},{outcome}")?;
        }
        finish(out, path)
    }

    /// Write one line for each number of attempts after which the process was weighed: what it
    /// held, and at last the least of each kind that it held at that point in any reading, also
    /// in those that were replaced. The least in those columns is [`Report::held_least`].
    /// Returns the digest of the file.
    pub fn write_held(&self, path: &Path) -> io::Result<Sha256Digest> {
        let mut out = BufWriter::new(File::create(path)?);
        write!(out, "attempts")?;
        for (name, _) in HELD.exact() {
            write!(out, ",{name}")?;
        }
        write!(
            out,
            ",anonymous,page tables,footprint,system_compressor_bytes,vm_compressor_mode"
        )?;
        for (name, _) in HELD.exact() {
            write!(out, ",least {name}")?;
        }
        writeln!(out)?;
        let mut replaced = self.replaced.iter().peekable();
        for (n, h) in self.held.iter().enumerate() {
            write!(out, "{n}")?;
            for (_, is) in h.exact() {
                write!(out, ",{is}")?;
            }
            write!(
                out,
                ",{},{},{},{},{}",
                h.anonymous,
                h.page_tables,
                h.footprint,
                h.system_compressor_bytes,
                h.vm_compressor_mode
            )?;
            let least = replaced.next_if(|(after, _)| *after == n);
            let least = least.map_or(*h, |(_, least)| least.min(h));
            for (_, is) in least.exact() {
                write!(out, ",{is}")?;
            }
            writeln!(out)?;
        }
        finish(out, path)
    }
}

/// `text` as a field of a CSV file, whatever is in it. There, a quote is escaped by another one.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('"', "\"\""))
}

/// What there is more of now than there was, with both numbers.
fn grown(was: &Held, is: &Held) -> impl Iterator<Item = (&'static str, u64, u64)> {
    let both = was.exact().into_iter().zip(is.exact());
    let both = both.map(|((name, was), (_, is))| (name, was, is));
    both.filter(|(_, was, is)| is > was)
}

/// Microseconds for display only.
fn micros(time: Duration) -> f64 {
    time.as_nanos() as f64 / 1000.0
}

fn finish(out: BufWriter<File>, path: &Path) -> io::Result<Sha256Digest> {
    out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    Ok(Sha256Digest::of(&std::fs::read(path)?))
}

const HELD: Held = Held {
    descriptors: 1,
    ports: 1,
    regions: 1,
    mapped: 1,
    own_blocks: 1,
    own_bytes: 1,
    heap_blocks: 1,
    heap_bytes: 1,
    anonymous: 1,
    page_tables: 1,
    footprint: 1,
    system_compressor_bytes: 1,
    vm_compressor_mode: 4,
};

fn blank() -> Attempt {
    Attempt {
        elapsed: Some(Duration::MAX),
        error: None,
    }
}

/// Room for `count` entries, all of which was written to. Otherwise these books would take up
/// another page every few hundred attempts, as if something leaked.
fn written<T: Clone>(count: usize, blank: T) -> Vec<T> {
    let mut entries = std::hint::black_box(vec![blank; count]);
    entries.clear();
    entries
}

/// The smallest sample that is not less than a part `q` of all.
///
/// # Panics
/// If there are none.
pub fn percentile(sorted: &[Duration], q: f64) -> Duration {
    let rank = (q * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

impl Report {
    /// Everything about this that is not as it has to be.
    pub fn violations(&self, bounds: &Bounds) -> Vec<String> {
        let mut found = Vec::new();
        let mut check = |is_fine: bool, what: String| {
            if !is_fine {
                found.push(what);
            }
        };
        check(self.attempts > 0, "no attempts were measured".into());
        check(
            self.attempts == self.planned,
            format!("{} of {} were attempted", self.attempts, self.planned),
        );
        check(
            self.succeeded.checked_add(self.failed) == Some(self.attempts),
            "attempts are missing from the count".into(),
        );
        check(self.failed == 0, format!("{} have failed", self.failed));
        for (name, is, limit) in [("p50", self.p50, bounds.p50), ("p95", self.p95, bounds.p95)] {
            check(
                is <= limit,
                format!("{name} is {is:?}, exceeding {limit:?}"),
            );
        }
        // The least is not more than any reading that is known. If it is said to be, that must
        // not hide what has grown.
        let known = [self.held_before, self.held_halfway, self.held_after];
        let least = known.iter().fold(self.held_least, |a, b| a.min(b));
        check(
            least == self.held_least,
            "the least that was held is more than what was held".into(),
        );
        // Nothing may be left of any attempt, from the first to the last.
        for (name, least, after) in grown(&least, &self.held_after) {
            check(false, format!("{name} went from {least} to {after}"));
        }
        if let Some(warm_up) = &self.warm_up {
            for (name, before, after) in grown(&warm_up.held_before, &warm_up.held_after) {
                let allowed = FIRST_USE.iter().find(|(n, _)| *n == name);
                let is_fine = after - before <= allowed.map_or(0, |(_, limit)| *limit);
                let what = format!("the first use took {name} from {before} to {after}");
                check(is_fine, what);
            }
        }
        let (before, halfway) = (self.held_before, self.held_halfway);
        let after = self.held_after;
        for (name, before, after, limit) in [
            (
                "anonymous",
                before.anonymous,
                after.anonymous,
                bounds.anonymous,
            ),
            (
                "page tables",
                halfway.page_tables,
                after.page_tables,
                bounds.page_tables,
            ),
            (
                "footprint",
                before.footprint,
                after.footprint,
                bounds.footprint,
            ),
        ] {
            let what = format!("{name} went from {before} to {after}, by more than {limit}");
            check(after <= before.saturating_add(limit), what);
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weighed(readings: &[Held]) -> Campaign {
        let mut campaign = Campaign::new("control", readings.len() - 1);
        campaign.held.extend(readings);
        campaign.attempts.resize(readings.len() - 1, blank());
        campaign
    }

    fn left(campaign: &Campaign) -> Vec<&'static str> {
        let report = campaign.report();
        let grown = grown(&report.held_least, &report.held_after);
        grown.map(|(name, ..)| name).collect()
    }

    #[test]
    fn the_last_weighing_is_one_reading_and_not_the_least_of_several() {
        let port = Held { ports: 2, ..HELD };
        let block = Held {
            own_blocks: 2,
            ..HELD
        };
        // There is always one or the other. The least of both would be nothing.
        let mut campaign = weighed(&[HELD, port]);
        let mut readings = [block, port].into_iter().cycle();
        let mut times = 0;
        campaign
            .settle(|| {
                times += 1;
                Ok(readings.next().unwrap())
            })
            .unwrap();
        assert_eq!(times, AGAIN.0);
        assert_eq!(campaign.report().held_after, port);
        assert_eq!(left(&campaign), ["ports"]);

        // Control: what is only late is waited for, and no longer than that.
        let mut campaign = weighed(&[HELD, port]);
        let mut readings = [block, HELD].into_iter();
        campaign.settle(|| Ok(readings.next().unwrap())).unwrap();
        assert_eq!(campaign.report().held_after, HELD);
        assert_eq!(left(&campaign), [""; 0]);
    }

    #[test]
    fn a_campaign_that_goes_on_is_weighed_once_for_each_attempt() {
        let mut campaign = Campaign::new("control", 4);
        let attempt = |_| Ok(Duration::from_micros(1));
        campaign.run_until(2, attempt).unwrap();
        assert_eq!(campaign.held.len(), 1 + 2);
        campaign.run(attempt).unwrap();
        assert_eq!(campaign.held.len(), 1 + 4);
        assert_eq!(campaign.report().held_halfway, campaign.held[2]);
    }

    #[test]
    fn a_reading_that_has_failed_is_made_up_for_before_the_campaign_goes_on() {
        let mut campaign = Campaign::new("control", 1);
        let attempt = |_| Ok(Duration::from_micros(1));
        let mut times = 0;
        let weigh = || {
            times += 1;
            // The third one is that after the attempt.
            match times {
                3 => Err(io::Error::other("there are no descriptors left")),
                _ => Ok(HELD),
            }
        };
        assert!(campaign.advance(1, attempt, weigh).is_err());
        // Until then the attempt does not count as one that was good, in the log neither.
        assert_eq!(campaign.report().failed, 1);
        let dir = tempfile::tempdir().unwrap();
        let logged = |campaign: &Campaign| {
            let path = dir.path().join("log");
            campaign.write_log(&path).unwrap();
            std::fs::read_to_string(path).unwrap()
        };
        assert!(logged(&campaign).contains("nothing was weighed after it"));

        // No attempt is left to make, and what the first one has left is noticed.
        let more = Held { ports: 2, ..HELD };
        campaign.advance(1, attempt, || Ok(more)).unwrap();
        assert_eq!((campaign.attempts.len(), campaign.held.len()), (1, 2));
        assert_eq!(campaign.report().failed, 0);
        assert!(logged(&campaign).ends_with(",ok\n"));
        assert_eq!(left(&campaign), ["ports"]);
    }

    #[test]
    fn what_went_wrong_is_one_field_of_the_log_whatever_is_in_it() {
        let mut campaign = weighed(&[HELD, HELD]);
        let dir = tempfile::tempdir().unwrap();
        let mut logged = |why: Option<&str>| {
            campaign.attempts[0].error = why.map(Into::into);
            let path = dir.path().join("log");
            campaign.write_log(&path).unwrap();
            let text = std::fs::read_to_string(path).unwrap();
            let (_, record) = text.split_once('\n').unwrap();
            record.splitn(3, ',').nth(2).unwrap().to_owned()
        };
        let why = "missing \"proof\", retry \\ later";
        let field = "\"missing \"\"proof\"\", retry \\ later\"\n";
        assert_eq!(logged(Some(why)), field);
        // Control: what is no error is no text either.
        assert_eq!(logged(None), "ok\n");
    }

    #[test]
    fn a_least_that_is_none_hides_no_leak() {
        let bounds = Bounds {
            p50: Duration::MAX,
            p95: Duration::MAX,
            anonymous: 0,
            page_tables: 0,
            footprint: 0,
        };
        let two = Held {
            descriptors: 2,
            ..HELD
        };
        let mut report = weighed(&[HELD, two]).report();
        let leak = "descriptors went from 1 to 2";
        assert_eq!(report.violations(&bounds), [leak]);
        report.held_least.descriptors = 2;
        let wrong = "the least that was held is more than what was held";
        assert_eq!(report.violations(&bounds), [wrong, leak]);
    }

    #[test]
    fn percentiles_require_at_least_one_attempt() {
        let bounds = Bounds {
            p50: Duration::ZERO,
            p95: Duration::ZERO,
            anonymous: 0,
            page_tables: 0,
            footprint: 0,
        };
        let mut campaign = weighed(&[HELD, HELD]);
        campaign.attempts[0].elapsed = Some(Duration::ZERO);
        let mut report = campaign.report();
        assert!(report.violations(&bounds).is_empty());
        report.planned = 0;
        report.attempts = 0;
        report.succeeded = 0;
        assert_eq!(report.violations(&bounds), ["no attempts were measured"]);
    }

    #[test]
    fn counts_that_cannot_be_added_are_a_violation() {
        let mut report = weighed(&[HELD, HELD]).report();
        report.succeeded = usize::MAX;
        report.failed = 1;
        let bounds = Bounds {
            p50: Duration::MAX,
            p95: Duration::MAX,
            anonymous: 0,
            page_tables: 0,
            footprint: 0,
        };
        let found = report.violations(&bounds);
        let expected = ["attempts are missing from the count", "1 have failed"];
        assert_eq!(found, expected);
    }

    #[test]
    fn a_bound_may_be_as_large_as_it_can() {
        let mut report = weighed(&[HELD, HELD]).report();
        let mut bounds = Bounds {
            p50: Duration::MAX,
            p95: Duration::MAX,
            anonymous: u64::MAX,
            page_tables: u64::MAX,
            footprint: u64::MAX,
        };
        assert_eq!(report.violations(&bounds), [""; 0]);
        // Control: one that is exceeded is still noticed.
        bounds.anonymous = 1;
        report.held_after.anonymous = 3;
        assert_eq!(report.violations(&bounds).len(), 1);
    }

    #[test]
    fn a_reading_that_was_replaced_still_counts_for_the_least() {
        let before = Held {
            ports: 2,
            own_blocks: 2,
            ..HELD
        };
        // The first of these has fewer ports than ever, and the next ones do not.
        let fewer_ports = Held {
            ports: 1,
            own_blocks: 3,
            ..HELD
        };
        let mut campaign = weighed(&[before, fewer_ports]);
        campaign.settle(|| Ok(before)).unwrap();
        assert_eq!(campaign.report().held_after, before);
        assert_eq!(left(&campaign), ["ports"]);

        // What is written says so, too: the reading that is left, and the least of all.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held");
        campaign.write_held(&path).unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        let mut rows = text.lines().map(|line| line.split(',').collect::<Vec<_>>());
        let header = rows.next().unwrap();
        let rows: Vec<_> = rows.collect();
        assert!(rows.iter().all(|row| row.len() == header.len()));
        let column = |name: &str| -> Vec<&str> {
            let at = header.iter().position(|n| *n == name).unwrap();
            rows.iter().map(|row| row[at]).collect()
        };
        assert_eq!(column("attempts"), ["0", "1"]);
        assert_eq!(column("ports"), ["2", "2"]);
        assert_eq!(column("vm_compressor_mode"), ["4", "4"]);
        assert_eq!(column("system_compressor_bytes"), ["1", "1"]);
        assert_eq!(column("least ports"), ["2", "1"]);
        assert_eq!(column("least own blocks"), ["2", "2"]);
    }

    #[test]
    fn large_percentile_bounds_retain_single_nanosecond_resolution() {
        let limit = Duration::from_nanos(1 << 53);
        let bounds = Bounds {
            p50: limit,
            p95: limit,
            anonymous: 0,
            page_tables: 0,
            footprint: 0,
        };
        let mut campaign = weighed(&[HELD, HELD]);
        campaign.attempts[0].elapsed = Some(limit);
        assert!(campaign.report().violations(&bounds).is_empty());
        campaign.attempts[0].elapsed = Some(limit + Duration::from_nanos(1));
        assert_eq!(campaign.report().violations(&bounds).len(), 2);
    }

    #[test]
    fn a_time_that_is_equal_to_its_limit_is_within_it() {
        let limit = Duration::from_micros(249);
        let bounds = Bounds {
            p50: limit,
            p95: limit,
            anonymous: 0,
            page_tables: 0,
            footprint: 0,
        };
        let mut campaign = weighed(&[HELD, HELD]);
        campaign.attempts[0].elapsed = Some(limit);
        assert_eq!(campaign.report().violations(&bounds), [""; 0]);
        // Control: a nanosecond more is too much, for both.
        campaign.attempts[0].elapsed = Some(limit + Duration::from_nanos(1));
        assert_eq!(campaign.report().violations(&bounds).len(), 2);
    }
}
