// SPDX-License-Identifier: Apache-2.0
//! What it is worth to use again what earlier jobs have left, and whether it is right.
//!
//! The same jobs are done three times, by fleets that know nothing of each other: one that
//! reuses nothing, which is the clean room; one that reuses what is worth it; and one that
//! also does everything again that it has reused, and compares.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use ivm_lifecycle::fleet::{Config, Fleet, SCOPE};
use ivm_lifecycle::model::{Counters, Event, Node, Phase, Verdict};
use ivm_lifecycle::reuse::ReusePolicy;
use ivm_lifecycle::rules::{Knob, Range};
use ivm_lifecycle::spec::{Argv, Branch, JobSpec, Step, Verify};
use ivm_proto::{Reversibility, TaskId, WagGrant, WagLedger};
use serde::{Deserialize, Serialize};

use crate::trials::HOST_SECOND_MICRO_USD;
use crate::{Parts, Result, ensure};

/// For each step that a guest executes, in micro-USD.
const STEP_COST: u64 = 5_000;
const FAMILIES: usize = 3;
/// Every how many reuses a fleet repeats one from scratch, unless it is told otherwise.
const CHECKED_BY_DEFAULT: f64 = 16.0;
/// To keep a GiB for a month, which is as long as everything that was recorded is assumed to
/// be kept. About what cloud storage costs.
const STORAGE_GIB_MICRO_USD: f64 = 100_000.0;
/// The most that the rules permit. No arm has that many reuses of anything.
const RARELY: u32 = 64;
const PLENTY: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Arm {
    pub name: String,
    pub jobs: usize,
    /// Times to the verified result of each job, in the order of the jobs.
    pub job_ms: Vec<f64>,
    pub total_ms: f64,
    pub spent_micro_usd: u64,
    /// Digests of what the jobs have made.
    pub results: Vec<String>,
    /// Setups that were reused, wholly or in part, of all setups.
    pub state_reuse_rate: f64,
    pub computation_reuse_rate: f64,
    /// Branches that did again what had failed before, of all that were bound to.
    pub repeated_failure_rate: f64,
    /// Reuses that a repetition from scratch has led to something else, of all that were
    /// repeated. `None` if none were.
    pub invalid_reuse_rate: Option<f64>,
    pub canaries: u64,
    /// By the fleet's own estimate.
    pub net_saved_us: i64,
    /// How long recording for later reuse has taken, which is a part of `total_ms`.
    pub recording_us: u64,
    /// How long looking for what can be reused, checking and restoring it has taken. The same.
    pub reusing_us: u64,
    /// What the files of the fleet take up on the disk after the last job: checkpoints,
    /// results, and the journal.
    pub stored_bytes: u64,
}

/// What reuse has saved, and everything that is to be deducted from it, in micro-USD.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Net {
    /// Less spent on steps.
    pub steps_saved: f64,
    /// Less time of the host for the same jobs, all in all. This is negative if reuse takes
    /// longer than it saves. What it takes to record, look up, check and restore is in it.
    pub host_saved: f64,
    /// Of the host time of the fleet that reuses, for information: already deducted above.
    pub recording: f64,
    pub looking_up_and_restoring: f64,
    /// To keep what was recorded for a month, beyond what the clean room keeps.
    pub storage: f64,
    /// To repeat one of 16 reuses from scratch, in steps and time of the host. Taken from the
    /// fleet that repeats all of them.
    pub checking: f64,
    pub net: f64,
    /// Steps and time of the host in the clean room.
    pub clean_room: f64,
    /// Of what the clean room costs.
    pub net_rate: f64,
}

fn host(ms: f64) -> f64 {
    ms / 1000.0 * HOST_SECOND_MICRO_USD
}

impl Net {
    pub fn of(clean: &Arm, reusing: &Arm, checked: &Arm) -> Self {
        let cost = |arm: &Arm| arm.spent_micro_usd as f64 + host(arm.total_ms);
        let steps_saved = clean.spent_micro_usd as f64 - reusing.spent_micro_usd as f64;
        let host_saved = host(clean.total_ms) - host(reusing.total_ms);
        let more = reusing.stored_bytes.saturating_sub(clean.stored_bytes);
        let storage = more as f64 / f64::from(1 << 30) * STORAGE_GIB_MICRO_USD;
        let checking = (cost(checked) - cost(reusing)).max(0.0) / CHECKED_BY_DEFAULT;
        let net = steps_saved + host_saved - storage - checking;
        Self {
            steps_saved,
            host_saved,
            recording: host(reusing.recording_us as f64 / 1000.0),
            looking_up_and_restoring: host(reusing.reusing_us as f64 / 1000.0),
            storage,
            checking,
            net,
            clean_room: cost(clean),
            net_rate: net / cost(clean).max(1.0),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reuse {
    pub clean_room: Arm,
    pub reusing: Arm,
    pub checked: Arm,
    /// Whether all three have come to the same results.
    pub agrees_with_clean_room: bool,
    pub net_cost_savings: Net,
    /// Medians, without the first job of each family, which has nothing to reuse.
    pub time_to_verified_clean_ms: f64,
    pub time_to_verified_reusing_ms: f64,
}

/// Whether all of them have come to the same results, by the results themselves. There has to be
/// one of each job.
fn have_same_results(clean: &Arm, reusing: &Arm, checked: &Arm) -> bool {
    let is_complete = |arm: &Arm| {
        arm.jobs > 0 && arm.results.len() == arm.jobs && arm.results.iter().all(|r| !r.is_empty())
    };
    [clean, reusing, checked].into_iter().all(is_complete)
        && clean.results == reusing.results
        && clean.results == checked.results
}

impl Reuse {
    pub(crate) fn timings_match(&self, repetitions: usize) -> bool {
        let complete = |arm: &Arm| {
            arm.jobs == repetitions * FAMILIES
                && arm.job_ms.len() == arm.jobs
                && arm.total_ms.is_finite()
                && arm.job_ms.iter().all(|ms| ms.is_finite() && *ms >= 0.0)
                && arm.job_ms.iter().sum::<f64>() <= arm.total_ms
        };
        repetitions > 1
            && [&self.clean_room, &self.reusing, &self.checked]
                .into_iter()
                .all(complete)
            && self.time_to_verified_clean_ms == median(&self.clean_room.job_ms[FAMILIES..])
            && self.time_to_verified_reusing_ms == median(&self.reusing.job_ms[FAMILIES..])
    }

    /// Whether all three have come to the same results, and it was also noted so.
    pub fn is_same_as_clean_room(&self) -> bool {
        self.agrees_with_clean_room
            && have_same_results(&self.clean_room, &self.reusing, &self.checked)
    }
}

fn argv(line: &str) -> Argv {
    line.split(' ').map(Into::into).collect()
}

fn step(line: &str, pure: bool) -> Step {
    Step {
        argv: argv(line),
        pure,
    }
}

/// The job `n` of a family: the same setup, a computation, and a branch that cannot succeed.
fn job(family: usize, n: usize, source: &Path, reuse: ReusePolicy) -> Result<JobSpec> {
    let verify = Verify {
        argv: argv("cat out"),
        output: format!("result-{family}"),
    };
    let id = TaskId::new(format!("family-{family}-{n}"))?;
    let mut spec = JobSpec::new(id, "out", verify);
    spec.step_cost_micro_usd = STEP_COST;
    spec.cost_cap_micro_usd = STEP_COST * 40;
    spec.source = Some(source.into());
    spec.lockfile = Some("lock".into());
    spec.setup = [
        format!("keep installed-{family}"),
        "write deps 1".into(),
        "echo built".into(),
    ]
    .map(|line| argv(&line))
    .into();
    spec.work = vec![step("recall", false)];
    let good = vec![
        step("cat code", true),
        step(&format!("write out result-{family}"), true),
    ];
    let bad = vec![step("cat missing", false)];
    spec.branches = [bad, good]
        .map(|steps| Branch {
            steps,
            ..Branch::default()
        })
        .into();
    // What has failed is remembered by what it was for.
    spec.subject = Some(format!("family-{family}"));
    spec.reuse = reuse;
    Ok(spec)
}

fn rate(part: u64, whole: u64) -> f64 {
    part as f64 / whole.max(1) as f64
}

fn arm(
    parts: &Parts,
    name: &str,
    reuse: ReusePolicy,
    canary_every: u32,
    repetitions: usize,
) -> Result<Arm> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    std::fs::create_dir(&source)?;
    std::fs::write(source.join("lock"), "1")?;
    std::fs::write(source.join("code"), "a")?;
    let ledger = WagLedger::create(dir.path().join("wag.jsonl"))?;
    let grant = WagGrant {
        jti: "fleet".into(),
        parent_jti: None,
        tool_scopes: [SCOPE.to_owned()].into(),
        reversibility: Reversibility::Reversible,
        exp_unix: 4_000_000_000,
        cost_cap_micro_usd: 1_000_000_000,
    };
    ledger.issue_root(grant, 0)?;
    let mut config = Config::new(
        dir.path().join("fleet"),
        ledger.clone(),
        "fleet",
        std::fs::read(&parts.kernel)?,
        vec![parts.program.clone(), "worker".into()],
    );
    config.limits.headroom_bytes = 64 << 20;
    config.rules = [
        (Knob::CanaryEvery, Range::exactly(canary_every)),
        // One branch after the other, so what is known decides which one comes first.
        (Knob::Fanout, Range::exactly(1)),
    ]
    .into();
    let fleet = Fleet::open(config)?;
    let (mut job_ms, mut results) = (Vec::new(), Vec::new());
    let started = Instant::now();
    for n in 0..repetitions {
        for family in 0..FAMILIES {
            let spec = job(family, n, &source, reuse)?;
            let id = spec.id.clone();
            let submitted = Instant::now();
            fleet.submit(spec)?;
            let is_in_time = fleet.wait(PLENTY, |state| {
                state
                    .jobs
                    .get(&id)
                    .is_some_and(|job| matches!(job.phase, Phase::Done | Phase::Held))
            });
            // It may be done by now, but then it was too late.
            ensure(is_in_time, format!("{name} {id}: it was not done in time"))?;
            job_ms.push(submitted.elapsed().as_secs_f64() * 1000.0);
            let done = fleet.job(&id).ok_or("the job is gone")?;
            ensure(
                done.phase == Phase::Done,
                format!("{name} {id}: {:?}: {}", done.phase, done.reason),
            )?;
            let result = done.result.ok_or("there is no result")?;
            results.push(result.to_string());
        }
    }
    let total_ms = started.elapsed().as_secs_f64() * 1000.0;
    // What was reserved for the last job may still be on its way back.
    let is_settled = |_: &_| {
        ledger
            .status("fleet")
            .is_ok_and(|status| status.reserved_micro_usd == 0)
    };
    ensure(fleet.wait(PLENTY, is_settled), "a job was not settled")?;
    let spent = ledger.status("fleet")?.spent_micro_usd;
    let Counters {
        state_reuses,
        state_partial,
        computations,
        computations_reused,
        canaries,
        invalid_reuses,
        net_saved_us,
        ..
    } = fleet.status().counters;
    let (mut recording_us, mut reusing_us) = (0, 0);
    for event in fleet.history()? {
        match event {
            Event::Costed { measured, .. } => recording_us += measured.record_us,
            Event::Reused {
                measured: Some(costs),
                ..
            } => reusing_us += costs.lookup_us + costs.validate_us + costs.restore_us,
            _ => {}
        }
    }
    let jobs = results.len();
    // The fleet only counts what it remembers, so the clean room would look perfect. These
    // are the branches that have really run and failed, but for the first in each family.
    let failed = fleet.state().nodes.values().filter(is_failed).count();
    let repeated = failed.saturating_sub(FAMILIES) as u64;
    Ok(Arm {
        name: name.into(),
        jobs,
        job_ms,
        total_ms,
        spent_micro_usd: spent,
        results,
        state_reuse_rate: rate(state_reuses + state_partial, jobs as u64),
        computation_reuse_rate: rate(computations_reused, computations),
        repeated_failure_rate: rate(repeated, (jobs - FAMILIES) as u64),
        invalid_reuse_rate: (canaries > 0).then(|| rate(invalid_reuses, canaries)),
        canaries,
        net_saved_us,
        recording_us,
        reusing_us,
        stored_bytes: stored(fleet.root())?,
    })
}

/// What all files below `dir` take up on the disk.
fn stored(dir: &Path) -> io::Result<u64> {
    let mut sum = 0;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let size = path
            .symlink_metadata()
            .and_then(|meta| match meta.is_dir() {
                true => stored(&path),
                false => Ok(meta.blocks() * 512),
            });
        match size {
            Ok(size) => sum += size,
            // Workers come and go meanwhile, with their files. Anything else that cannot be
            // measured is not free.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(sum)
}

fn is_failed(node: &&Node) -> bool {
    node.verdict == Verdict::Failed
}

fn median(times: &[f64]) -> f64 {
    let mut sorted = times.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted.get(sorted.len() / 2).copied().unwrap_or(f64::NAN)
}

pub fn measure(parts: &Parts, repetitions: usize) -> Result<Reuse> {
    ensure(repetitions > 1, "nothing can be reused by the first jobs")?;
    let run = |name, reuse, every| arm(parts, name, reuse, every, repetitions);
    let clean_room = run("no reuse", ReusePolicy::NoReuse, RARELY)?;
    let reusing = run("reuse", ReusePolicy::CostGated, RARELY)?;
    let checked = run("reuse, all repeated", ReusePolicy::CostGated, 1)?;
    Ok(Reuse {
        agrees_with_clean_room: have_same_results(&clean_room, &reusing, &checked),
        net_cost_savings: Net::of(&clean_room, &reusing, &checked),
        time_to_verified_clean_ms: median(&clean_room.job_ms[FAMILIES..]),
        time_to_verified_reusing_ms: median(&reusing.job_ms[FAMILIES..]),
        clean_room,
        reusing,
        checked,
    })
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn files_that_cannot_be_measured_are_not_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let inner = dir.path().join("inner");
        fs::create_dir(&inner).unwrap();
        fs::write(inner.join("checkpoint"), [7; 5000]).unwrap();
        assert!(stored(dir.path()).unwrap() >= 5000);
        // Its files can be listed, but nothing can be said about them.
        fs::set_permissions(&inner, Permissions::from_mode(0o400)).unwrap();
        let error = stored(dir.path()).map_err(|e| e.kind());
        fs::set_permissions(&inner, Permissions::from_mode(0o700)).unwrap();
        assert_eq!(error, Err(io::ErrorKind::PermissionDenied));
    }
}
