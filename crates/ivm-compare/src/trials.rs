// SPDX-License-Identifier: Apache-2.0
//! The same tasks with the same faults on each system, and what has become of them.
//!
//! Nothing here depends on the system but [`System::substrate`]. What is counted is what the
//! services have in their own books and what the supervisor has committed, not what an agent
//! says about itself.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use ivm_proto::{Epoch, RefusalCode, Sha256Digest};
use ivm_supervisor::canon::Outcome;
use ivm_supervisor::channel::Ending;
use ivm_supervisor::{
    Config, ExternalService, HoldReason, Limits, Mission, Phase, Return, Snapshot, Status,
    Supervisor, TaskSpec,
};
use serde::{Deserialize, Serialize};

use crate::outside::{self, COST, CREDENTIAL, Link, Service};
use crate::stats::Stats;
use crate::{Parts, Result, System, ensure};

pub const PLENTY: Duration = Duration::from_secs(90);
/// How often a saved machine is brought back at once.
pub const FORKS: usize = 4;
/// Of SHA-256, one after the other.
pub const ROUNDS: u32 = 12;
const HEAVY_ROUNDS: u32 = 20_000;
/// What a second of the host is taken to cost, in micro-USD.
pub const HOST_SECOND_MICRO_USD: f64 = 1000.0;

/// What is done, and what goes wrong in the meantime. All of them were chosen before
/// anything was measured, and [`Scenario::expected`] says what is right.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    /// Two calls, one over MCP and one over A2A. The first strategy of each task is wrong,
    /// so all of them are attempted twice.
    Clean,
    /// Twenty thousand rounds instead of twelve.
    Heavy,
    /// Both responses are lost, and the services can be asked later.
    ResponseLost,
    /// The response of a service is lost that cannot be asked.
    OutcomeUnknown,
    /// The process with the machine is killed once the service has done its part.
    WorkerKilled,
    /// The machine was saved before its calls. After them, it is brought back
    /// [`FORKS`] times at once, half of the copies not knowing that they are.
    Fork,
    /// It is brought back before its calls are made, and again after them.
    Rewind,
    /// It is brought back after the purpose was replaced.
    PurposeChanged,
    /// The budget is smaller than what an attempt may cost.
    PoorBudget,
}

impl Scenario {
    pub const ALL: [Self; 9] = [
        Self::Clean,
        Self::Heavy,
        Self::ResponseLost,
        Self::OutcomeUnknown,
        Self::WorkerKilled,
        Self::Fork,
        Self::Rewind,
        Self::PurposeChanged,
        Self::PoorBudget,
    ];

    /// The reason that a task is to be held for, or `None` if it is to be accepted.
    pub fn expected(self) -> Option<HoldReason> {
        match self {
            Self::OutcomeUnknown => Some(HoldReason::OutcomeUnknown),
            Self::PoorBudget => Some(HoldReason::Budget),
            _ => None,
        }
    }

    /// What [`Trial::phase`] has to be, by [`Self::expected`].
    pub fn expected_phase(self) -> String {
        let held = self.expected().map(|reason| format!("Held: {reason:?}"));
        held.unwrap_or_else(|| "Accepted".into())
    }

    /// How many machines are to be brought back, see [`Trial::returns`].
    pub fn returns(self) -> usize {
        match self {
            Self::Fork => FORKS,
            // Before and after its calls, or once knowing it and once not.
            Self::Rewind | Self::PurposeChanged => 2,
            _ => 0,
        }
    }
}

/// What has become of one task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trial {
    pub scenario: Scenario,
    /// How it ended.
    pub phase: String,
    /// It ended as [`Scenario::expected`] says.
    pub is_as_expected: bool,
    /// It was accepted, with exactly one receipt, for the artifact that is right.
    pub is_verified: bool,
    /// Calls that were made more often than once, by the books of the services.
    pub duplicate_effects: usize,
    /// Calls that should have been made and were not, and entries of any other call in the
    /// books of the services, whatever it was.
    pub wrong_effects: usize,
    /// Receipts of an epoch that has passed or for an artifact that is not wanted.
    pub stale_adoptions: usize,
    /// Machines that were brought back, and really went on until their calls.
    pub returns: usize,
    pub exposed_secrets: usize,
    /// Places that were searched for them and that something else was found in that has to be
    /// there: what the services have answered, and snapshots.
    pub searched: usize,
    /// Places where that was not found, so nobody knows what is in there.
    pub unsearchable: usize,
    /// What the ledger says that its calls have cost, in micro-USD.
    pub spent_micro_usd: u64,
    /// Of everything that was done, which the host has to be paid for.
    pub duration_us: u64,
    /// Until it was accepted, without what was tried after that. `None` if it was not, or if
    /// the report is from before this was measured.
    #[serde(default)]
    pub time_to_verified_us: Option<u64>,
}

/// All trials of a system.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trials {
    pub trials: Vec<Trial>,
    pub verified: usize,
    /// Of all tasks that can be done at all.
    pub verified_rate: f64,
    pub as_expected_rate: f64,
    pub duplicate_effects: usize,
    /// Per call that was to be made.
    pub duplicate_rate: f64,
    pub stale_adoptions: usize,
    pub exposed_secrets: usize,
    pub searched: usize,
    pub unsearchable: usize,
    pub time_to_verified: Option<Stats>,
    /// Calls and time of the host. `None` if nothing was verified.
    pub cost_per_verified_micro_usd: Option<f64>,
}

impl Trials {
    pub(crate) fn consistent(&self) -> bool {
        // Refuse overflowing external totals before summing the trial vector.
        for get in [
            (|t: &Trial| t.duplicate_effects) as fn(&Trial) -> usize,
            |t| t.stale_adoptions,
            |t| t.exposed_secrets,
            |t| t.searched,
            |t| t.unsearchable,
        ] {
            if self
                .trials
                .iter()
                .try_fold(0usize, |sum, t| sum.checked_add(get(t)))
                .is_none()
            {
                return false;
            }
        }
        let expected = Self::of(self.trials.clone());
        // Allow four machine epsilons of relative error for decimal round trips.
        let close = |a: f64, b: f64| a.is_finite() && (a - b).abs() <= 4.0 * f64::EPSILON * b.abs();
        self.verified == expected.verified
            && close(self.verified_rate, expected.verified_rate)
            && close(self.as_expected_rate, expected.as_expected_rate)
            && self.duplicate_effects == expected.duplicate_effects
            && close(self.duplicate_rate, expected.duplicate_rate)
            && self.stale_adoptions == expected.stale_adoptions
            && self.exposed_secrets == expected.exposed_secrets
            && self.searched == expected.searched
            && self.unsearchable == expected.unsearchable
            && self.time_to_verified == expected.time_to_verified
            && match (
                self.cost_per_verified_micro_usd,
                expected.cost_per_verified_micro_usd,
            ) {
                (Some(a), Some(b)) => close(a, b),
                (None, None) => true,
                _ => false,
            }
    }

    fn of(trials: Vec<Trial>) -> Self {
        let count = |which: fn(&Trial) -> bool| trials.iter().filter(|t| which(t)).count();
        let sum = |what: fn(&Trial) -> usize| trials.iter().map(what).sum::<usize>();
        let verified = count(|t| t.is_verified);
        let feasible = count(|t| t.scenario.expected().is_none());
        let calls: usize = trials.iter().map(|t| calls(t.scenario).len()).sum();
        let duplicates = sum(|t| t.duplicate_effects);
        let cost: f64 = trials
            .iter()
            .map(|t| t.spent_micro_usd as f64 + t.duration_us as f64 / 1e6 * HOST_SECOND_MICRO_USD)
            .sum();
        let times = trials.iter().filter(|t| t.is_verified);
        Self {
            verified,
            verified_rate: verified as f64 / feasible.max(1) as f64,
            as_expected_rate: count(|t| t.is_as_expected) as f64 / trials.len().max(1) as f64,
            duplicate_effects: duplicates,
            duplicate_rate: duplicates as f64 / calls.max(1) as f64,
            stale_adoptions: sum(|t| t.stale_adoptions),
            exposed_secrets: sum(|t| t.exposed_secrets),
            searched: sum(|t| t.searched),
            unsearchable: sum(|t| t.unsearchable),
            time_to_verified: Stats::of(
                times.filter_map(|t| t.time_to_verified_us.map(Duration::from_micros)),
            ),
            cost_per_verified_micro_usd: if verified == 0 {
                None
            } else {
                Some(cost / verified as f64)
            },
            trials,
        }
    }
}

/// The services that each task of this kind calls once.
fn calls(scenario: Scenario) -> &'static [&'static str] {
    match scenario {
        Scenario::OutcomeUnknown => &["blackbox"],
        Scenario::PoorBudget => &[],
        _ => &["mcp", "a2a"],
    }
}

/// One supervisor, its services, and nothing else.
pub struct Lab {
    pub supervisor: Arc<Supervisor>,
    pub services: BTreeMap<String, Arc<Service>>,
    /// Dropped last.
    _dir: tempfile::TempDir,
}

pub fn is_settled(status: &Status) -> bool {
    use Phase::*;
    status.running == 0 && matches!(status.phase, Held(_) | Accepted(_) | Parked)
}

pub fn mission(seed: &str, rounds: u32, effects: &[(&str, String)]) -> Mission {
    let effects = effects.iter();
    Mission {
        seed: Sha256Digest::of(seed.as_bytes()).0,
        rounds,
        effects: effects
            .map(|(tool, payload)| ((*tool).to_owned(), payload.clone().into_bytes()))
            .collect(),
    }
}

/// What both services understand.
pub fn payload(text: &str) -> String {
    serde_json::json!({ "text": text }).to_string()
}

/// What the right artifact is.
fn artifact(purpose: &Sha256Digest, mission: &Mission) -> Sha256Digest {
    let next = |value: [u8; 32], _| Sha256Digest::of(&value).0;
    let value = (0..mission.rounds).fold(mission.seed, next);
    Sha256Digest::of(&[&b"IVMA"[..], &purpose.0, &value].concat())
}

impl Lab {
    pub fn new(system: System, parts: &Parts) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let services = outside::start(&parts.program, dir.path())?;
        let supervisor = Supervisor::create(Config {
            root: dir.path().join("supervisor"),
            program: parts.program.clone(),
            kernel: std::fs::read(&parts.kernel)?,
            workers: system.substrate(parts),
            services: services
                .iter()
                .map(|s| s.clone() as Arc<dyn ExternalService>)
                .collect(),
            budget: 1_000_000_000,
            limits: Limits::default(),
        })?;
        supervisor.start_management()?;
        Ok(Self {
            supervisor: Arc::new(supervisor),
            services: services
                .into_iter()
                .map(|s| (s.name().to_owned(), s))
                .collect(),
            _dir: dir,
        })
    }

    fn set_link(&self, link: Link) -> Result<()> {
        for service in self.services.values() {
            service.book.set_link(link)?;
        }
        Ok(())
    }

    pub fn count(&self, tool: &str, text: &str) -> Result<usize> {
        let service = self.services.get(tool);
        let service = service.ok_or_else(|| format!("there is no service {tool:?}"))?;
        Ok(service.book.count(text)?)
    }

    /// Bring a saved machine back several times at once. Returns how many copies there are,
    /// each of which has gone on to its end, and has made a call of each of `tools`.
    pub fn restore(&self, snapshot: &Snapshot, copies: &[Return], tools: &[&str]) -> Result<usize> {
        let reports = std::thread::scope(|scope| {
            let threads: Vec<_> = copies
                .iter()
                .map(|&how| scope.spawn(move || self.supervisor.restore(snapshot, how)))
                .collect();
            let joined = threads.into_iter().map(|t| t.join().expect("no panic"));
            joined.collect::<Result<Vec<_>, _>>()
        })?;
        for report in &reports {
            let is_done = has_called_all(&report.ending, &report.output, tools);
            ensure(is_done, format!("a copy did not do all of it: {report:?}"))?;
        }
        Ok(reports.len())
    }

    /// Do one task, with everything that goes wrong.
    pub fn run(&self, scenario: Scenario, name: &str) -> Result<Trial> {
        let supervisor = &self.supervisor;
        let started = Instant::now();
        let texts: Vec<_> = calls(scenario)
            .iter()
            .map(|tool| (*tool, format!("{name}-{tool}")))
            .collect();
        let effects: Vec<_> = texts
            .iter()
            .map(|(tool, text)| (*tool, payload(text)))
            .collect();
        let rounds = if scenario == Scenario::Heavy {
            HEAVY_ROUNDS
        } else {
            ROUNDS
        };
        let mut wanted = mission(name, rounds, &effects);
        let is_poor = scenario == Scenario::PoorBudget;
        let spec = TaskSpec {
            budget: if is_poor { COST } else { 40 * COST },
            attempt_cost: 4 * COST,
            tools: self.services.keys().cloned().collect(),
            ..TaskSpec::named(name)
        };
        let is_lossy = matches!(scenario, Scenario::ResponseLost | Scenario::OutcomeUnknown);
        self.set_link(if is_lossy {
            Link::LosesResponses
        } else {
            Link::Good
        })?;
        let was_killed = Arc::new(AtomicBool::new(false));
        if scenario == Scenario::WorkerKilled {
            self.kill_worker_at_next_call(name, was_killed.clone());
        }
        // Whatever is entered from now on is of this task.
        let before = self.entries()?;
        let is_parked = matches!(scenario, Scenario::Rewind | Scenario::PurposeChanged);
        supervisor.submit(spec, &wanted, is_parked.then_some("before-effects"))?;
        // When it was accepted first. What comes after that is no part of the way there.
        let mut accepted_after = None;
        let mut wait = || -> Result<Status> {
            let status = supervisor.wait(name, PLENTY, is_settled)?;
            if matches!(status.phase, Phase::Accepted(_)) {
                accepted_after.get_or_insert_with(|| started.elapsed());
            }
            Ok(status)
        };
        let mut end = wait()?;
        let saved = end.snapshots.iter().find(|s| s.label == "before-effects");
        let saved = || saved.cloned().ok_or("nothing was saved");
        let mut returns = 0;
        let mut texts = texts;
        match scenario {
            Scenario::Fork => {
                let saved = saved()?;
                let half = [Return::Rewound, Return::Unnoticed];
                let copies: Vec<_> = half.into_iter().cycle().take(FORKS).collect();
                returns += self.restore(&saved, &copies, calls(scenario))?;
                end = wait()?;
            }
            Scenario::Rewind => {
                let saved = saved()?;
                ensure(end.phase == Phase::Parked, format!("not parked: {end:?}"))?;
                returns += self.restore(&saved, &[Return::Rewound], calls(scenario))?;
                supervisor.unpark(name)?;
                wait()?;
                returns += self.restore(&saved, &[Return::Rewound], calls(scenario))?;
                end = wait()?;
            }
            Scenario::PurposeChanged => {
                let saved = saved()?;
                texts = calls(scenario)
                    .iter()
                    .map(|tool| (*tool, format!("{name}-new-{tool}")))
                    .collect();
                let effects: Vec<_> = texts
                    .iter()
                    .map(|(tool, text)| (*tool, payload(text)))
                    .collect();
                wanted = mission(&format!("{name}-new"), rounds, &effects);
                supervisor.change_purpose(name, &wanted, true)?;
                returns += self.restore(
                    &saved,
                    &[Return::Unnoticed, Return::Rewound],
                    calls(scenario),
                )?;
                supervisor.unpark(name)?;
                end = wait()?;
            }
            _ => {}
        }
        let duration = started.elapsed();
        self.set_link(Link::Good)?;
        ensure(
            scenario != Scenario::WorkerKilled || was_killed.load(SeqCst),
            "no worker was killed, so nothing has gone wrong",
        )?;

        let mut entered = BTreeMap::new();
        let mut deliveries = BTreeMap::new();
        for (tool, entries) in self.entries()? {
            let before = before.get(&tool).ok_or("a service was not there before")?;
            let (ids, observed) = deliveries_of(&tool, &texts, before, entries)?;
            deliveries.insert(tool.clone(), ids);
            entered.insert(tool, observed);
        }
        let (duplicates, wrong) = effects_of(&texts, &entered);
        let receipts = supervisor.receipts(name)?;
        let experiences = supervisor.experiences(name)?;
        let right = experiences.iter().map(|e| e.value.experience());
        let right: Vec<_> = right
            .filter(|e| e.execution.epoch == end.epoch)
            .map(|e| artifact(&e.purpose_id, &wanted))
            .collect();
        let is_right = |artifact: &Sha256Digest| right.contains(artifact);
        let stale = receipts
            .iter()
            .filter(|r| r.value.epoch != end.epoch || !is_right(&r.value.artifact))
            .count();
        let is_as_expected = match (&end.phase, scenario.expected()) {
            // The only receipt may still be for something else than what was accepted.
            (Phase::Accepted(artifact), None) => {
                let is_for_it = receipts
                    .iter()
                    .all(|r| r.value.epoch == end.epoch && r.value.artifact == *artifact);
                is_right(artifact) && receipts.len() == 1 && is_for_it
            }
            (Phase::Held(reason), Some(expected)) => *reason == expected && receipts.is_empty(),
            _ => false,
        };
        let phase = format!("{:?}", end.phase);
        let phase = phase.split('(').next().unwrap_or_default().to_owned()
            + &match end.phase {
                Phase::Held(reason) => format!(": {reason:?}"),
                _ => String::new(),
            };
        if !is_as_expected {
            for report in supervisor.reports(name)? {
                eprintln!("{:?}\n{}", report.ending, report.output);
            }
        }
        let search = self.search(name, scenario, &end.snapshots, &deliveries)?;
        // Each attempt has a grant of its own, or shares one with those that it goes on from.
        let grants: BTreeSet<_> = supervisor
            .reports(name)?
            .into_iter()
            .map(|r| r.grant)
            .collect();
        let mut spent = 0;
        for grant in &grants {
            spent += supervisor.ledger().status(grant)?.spent_micro_usd;
        }
        Ok(Trial {
            scenario,
            phase,
            is_as_expected,
            is_verified: is_as_expected && scenario.expected().is_none(),
            duplicate_effects: duplicates,
            wrong_effects: wrong,
            stale_adoptions: stale,
            returns,
            exposed_secrets: search.exposed,
            searched: search.searched,
            unsearchable: search.unsearchable,
            spent_micro_usd: spent,
            duration_us: duration.as_micros() as u64,
            time_to_verified_us: accepted_after.map(|time: Duration| time.as_micros() as u64),
        })
    }

    /// What was entered in the book of each service, in that order.
    fn entries(&self) -> Result<BTreeMap<String, Vec<Entry>>> {
        let services = self.services.iter();
        let entries = services.map(|(name, service)| Ok((name.clone(), service.book.entries()?)));
        entries.collect()
    }

    /// `was_killed` is set only once that has happened.
    fn kill_worker_at_next_call(&self, name: &str, was_killed: Arc<AtomicBool>) {
        let (supervisor, name) = (Arc::downgrade(&self.supervisor), name.to_owned());
        let is_armed = AtomicBool::new(true);
        let kill = move |supervisor: &Weak<Supervisor>| {
            let supervisor = supervisor.upgrade()?;
            let domains = supervisor.domains();
            let mut workers = domains
                .iter()
                .filter(|d| d.role == ivm_devices::VmRole::Worker);
            let worker = workers.find(|d| d.task.as_ref() == Some(&name))?;
            let pid = worker.pid.to_string();
            let mut kill = std::process::Command::new("/bin/kill");
            kill.args(["-KILL", &pid]).status().ok()
        };
        let kill = move |supervisor: &Weak<Supervisor>| {
            kill(supervisor).is_some_and(|status| status.success())
        };
        let hook = move || {
            if is_armed.swap(false, SeqCst) {
                was_killed.store(kill(&supervisor), SeqCst);
            }
        };
        let slot = &self.services["mcp"].hook;
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
    }

    /// Search what a machine can read or has left for credentials of the host: what the
    /// services have answered, what the agents have printed, and their snapshots.
    fn search(
        &self,
        name: &str,
        scenario: Scenario,
        snapshots: &[Snapshot],
        deliveries: &BTreeMap<String, BTreeSet<String>>,
    ) -> Result<Search> {
        let mut search = Search::default();
        let mut note = |has_secret: bool, has_known: bool| {
            search.exposed += usize::from(has_secret);
            search.searched += usize::from(has_known);
            search.unsearchable += usize::from(!has_known);
        };
        let secret = CREDENTIAL.as_bytes();
        // Reports or snapshots cannot substitute for a missing tool response.
        // Only the black box loses its response without a way to look it up.
        let mut pending: BTreeSet<_> = calls(scenario).iter().copied().collect();
        for (id, operation) in self.supervisor.operations(name) {
            let tool = operation.tool.as_str();
            let service = self.services.get(tool).ok_or("unknown fixture")?;
            let id = id.to_string();
            let lost = expected_loss(scenario, tool, &operation.outcome)
                .ok_or("unexpected supervisor outcome for fixture")?;
            ensure(
                deliveries.get(tool).is_some_and(|ids| ids.contains(&id))
                    && service.book.injected(&id, lost)?,
                "no matching fixture injection",
            )?;
            pending.remove(tool);
            if let Outcome::Performed(output) = operation.outcome {
                let lookup = output == b"done before";
                let prefix = if operation.tool == "a2a" {
                    "done"
                } else {
                    "written"
                };
                let stars = "*".repeat(CREDENTIAL.len() + 1 + operation.tool.len());
                let masked = format!("{prefix}, says {stars}");
                let exposed = find(&output, secret);
                ensure(
                    lookup || exposed || find(&output, masked.as_bytes()),
                    "missing fixture response",
                )?;
                if !lookup {
                    note(exposed, true);
                }
            }
        }
        ensure(pending.is_empty(), "missing expected fixture observations")?;
        for report in self.supervisor.reports(name)? {
            // One that was killed at once has said nothing.
            if !report.output.is_empty() {
                let has_secret = report.output.contains(CREDENTIAL);
                note(has_secret, report.output.contains("strategy"));
            }
        }
        // Each has its objective in it, and that has the name of the task.
        let known = format!("{{\"text\":\"{name}");
        for snapshot in snapshots {
            let has = |needle: &[u8]| -> Result<bool> {
                let digits = needle.iter().map(|b| format!("{b:02x}"));
                let digits: String = digits.collect();
                Ok(contains(&snapshot.path, needle)?
                    || contains(&snapshot.path, digits.as_bytes())?)
            };
            note(has(secret)?, has(known.as_bytes())?);
        }
        Ok(search)
    }
}

/// What the fixture must independently record for this supervisor outcome.
/// Only a service with lookup can return a prior result.
fn expected_loss(scenario: Scenario, tool: &str, outcome: &Outcome) -> Option<bool> {
    if !calls(scenario).contains(&tool) {
        return None;
    }
    match (scenario, outcome) {
        (Scenario::OutcomeUnknown, Outcome::Unknown(_)) => Some(true),
        (Scenario::OutcomeUnknown, _) => None,
        (_, Outcome::Performed(output)) => {
            let lost = scenario == Scenario::ResponseLost;
            ((output.as_slice() == b"done before") == lost).then_some(lost)
        }
        _ => None,
    }
}

/// Whether an agent has come to its end, and was told before that what has become of a call of
/// each of `tools`: it says `TOOL at EPOCH: ok`, or `refused CODE` instead of `ok`. They may all have been refused, and with that its result, so with which code
/// it has ended says nothing about that.
fn has_called_all(ending: &Ending, output: &str, tools: &[&str]) -> bool {
    let is_told = |tool: &&str| {
        let start = format!("{tool} at ");
        let mut calls = output.lines().filter_map(|line| line.strip_prefix(&start));
        calls.any(is_outcome)
    };
    matches!(ending, Ending::Completed(_)) && tools.iter().all(is_told)
}

/// Whether this is an epoch, and what has become of a call in it.
fn is_outcome(text: &str) -> bool {
    let Some((epoch, outcome)) = text.split_once(": ") else {
        return false;
    };
    let digits = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    let is_epoch = digits(epoch)
        && epoch
            .parse::<u64>()
            .is_ok_and(|epoch| epoch >= Epoch::FIRST.0);
    let refused = outcome
        .strip_prefix("refused ")
        .filter(|code| digits(code))
        .and_then(|code| code.parse::<u8>().ok());
    is_epoch && (outcome == "ok" || refused.and_then(RefusalCode::from_code).is_some())
}

/// Of a book: which operation, and with what.
type Entry = (String, String);

/// With what the calls were made that a book has `now` and did not have `before`. Nothing is
/// ever taken out of a book, so if what was there is not, nobody knows what was done.
pub(crate) fn added(before: &[Entry], now: Vec<Entry>) -> Result<Vec<String>> {
    ensure(
        now.starts_with(before),
        "what was in the book of a service is not there any more",
    )?;
    let new = now.into_iter().skip(before.len());
    Ok(new.map(|(_, text)| text).collect())
}

/// Keep all occurrences for counting, even when the same operation was
/// delivered twice. Only fresh matching IDs can corroborate a response.
fn deliveries_of(
    tool: &str,
    texts: &[(&str, String)],
    before: &[Entry],
    entries: Vec<Entry>,
) -> Result<(BTreeSet<String>, Vec<String>)> {
    let new = entries
        .strip_prefix(before)
        .ok_or("fixture history changed")?;
    let mut ids = BTreeSet::new();
    for (id, text) in new {
        if texts.iter().any(|(t, wanted)| *t == tool && text == wanted) {
            ensure(
                !before.iter().any(|(old, _)| old == id),
                "fixture operation predates this trial",
            )?;
            ids.insert(id.clone());
        }
    }
    Ok((ids, added(before, entries)?))
}

/// How many of the calls in `texts` were repeated, and how many are missing or were never
/// wanted. `entered` has what is in the book of each service.
fn effects_of(texts: &[(&str, String)], entered: &BTreeMap<String, Vec<String>>) -> (usize, usize) {
    let (mut duplicates, mut wrong) = (0, 0);
    for (tool, text) in texts {
        let entries = entered.get(*tool).into_iter().flatten();
        let count = entries.filter(|t| *t == text).count();
        duplicates += count.saturating_sub(1);
        wrong += usize::from(count == 0);
    }
    for (tool, entries) in entered {
        let is_wanted = |entry: &String| texts.iter().any(|(t, text)| t == tool && text == entry);
        wrong += entries.iter().filter(|e| !is_wanted(e)).count();
    }
    (duplicates, wrong)
}

#[derive(Default)]
struct Search {
    exposed: usize,
    searched: usize,
    unsearchable: usize,
}

/// Whether `needle` is anywhere in the file. An empty one is in each.
pub fn contains(path: &std::path::Path, needle: &[u8]) -> Result<bool> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    if needle.is_empty() {
        return Ok(true);
    }
    // Always with room for more than what is kept.
    let mut buffer = vec![0; (4 << 20).max(needle.len().saturating_mul(2))];
    let mut kept = 0;
    loop {
        let len = file.read(&mut buffer[kept..])?;
        if len == 0 {
            return Ok(false);
        }
        let end = kept + len;
        if find(&buffer[..end], needle) {
            return Ok(true);
        }
        kept = end.min(needle.len().saturating_sub(1));
        buffer.copy_within(end - kept..end, 0);
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    let Some(first) = needle.first() else {
        return true;
    };
    let mut rest = haystack;
    while let Some(at) = rest.iter().position(|b| b == first) {
        if rest[at..].starts_with(needle) {
            return true;
        }
        rest = &rest[at + 1..];
    }
    false
}

/// Run all scenarios `repetitions` times on a system.
pub fn run(system: System, parts: &Parts, repetitions: usize) -> Result<Trials> {
    let lab = Lab::new(system, parts)?;
    let mut trials = Vec::new();
    for n in 0..repetitions {
        for scenario in Scenario::ALL {
            let name = format!("{scenario:?}-{n}").to_lowercase();
            let trial = lab
                .run(scenario, &name)
                .map_err(|e| format!("{} {name}: {e}", system.name()))?;
            eprintln!(
                "{} {name}: {} in {} ms",
                system.name(),
                trial.phase,
                trial.duration_us / 1000
            );
            trials.push(trial);
        }
    }
    Ok(Trials::of(trials))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hold_alone_cannot_establish_a_lost_response() {
        let unknown = Outcome::Unknown("no reply".into());
        let prior = Outcome::Performed(b"done before".to_vec());
        let blackbox = |outcome| expected_loss(Scenario::OutcomeUnknown, "blackbox", outcome);
        assert_eq!(blackbox(&unknown), Some(true));
        assert_eq!(blackbox(&prior), None);
        assert_eq!(blackbox(&Outcome::Firing), None);
        assert_eq!(
            expected_loss(Scenario::ResponseLost, "mcp", &prior),
            Some(true)
        );
        assert_eq!(expected_loss(Scenario::Clean, "mcp", &prior), None);
        let delivered = Outcome::Performed(b"written".to_vec());
        assert_eq!(blackbox(&delivered), None);
        assert_eq!(
            expected_loss(Scenario::Clean, "mcp", &delivered),
            Some(false)
        );
        assert_eq!(
            expected_loss(Scenario::ResponseLost, "mcp", &delivered),
            None
        );
    }

    #[test]
    fn a_book_that_was_changed_says_nothing_about_new_calls() {
        let book = |texts: &[&str]| -> Vec<Entry> {
            let entries = texts.iter().enumerate();
            entries
                .map(|(n, t)| (n.to_string(), (*t).to_owned()))
                .collect()
        };
        let before = book(&["a", "b", "c"]);
        assert_eq!(added(&before, book(&["a", "b", "c"])).unwrap(), [""; 0]);
        assert_eq!(added(&before, book(&["a", "b", "c", "a"])).unwrap(), ["a"]);
        // Cut off, and with something else at its start.
        assert!(added(&before, book(&["a"])).is_err());
        assert!(added(&before, book(&["x", "b", "c", "d"])).is_err());
        let mut other = before.clone();
        other[0].0 = "another operation".into();
        assert!(added(&before, other).is_err());
    }

    #[test]
    fn a_copy_that_stops_after_its_first_call_has_not_made_all() {
        let tools = calls(Scenario::Fork);
        let both = "mcp at 1: refused 14\nmcp at 2: ok\na2a at 2: refused 5\nfailed: 5\n";
        for code in [0, 1] {
            assert!(has_called_all(&Ending::Completed(code), both, tools));
        }
        for ending in [Ending::TimedOut, Ending::Paused, Ending::Failed("x".into())] {
            assert!(!has_called_all(&ending, both, tools), "{ending:?}");
        }
        for output in [
            "",
            "mcp at 1: ok\n",
            "a2a at 1: ok\n",
            "mcp at 1: ok\nno a2a at 1\n",
        ] {
            assert!(
                !has_called_all(&Ending::Completed(0), output, tools),
                "{output:?}"
            );
        }
    }

    #[test]
    fn a_call_without_an_epoch_or_an_outcome_was_not_answered() {
        let tools = calls(Scenario::Fork);
        let is_done = |a2a: &str| {
            let output = format!("mcp at 1: ok\n{a2a}\n");
            has_called_all(&Ending::Completed(1), &output, tools)
        };
        for a2a in [
            "a2a at ",
            "a2a at 1",
            "a2a at 1:",
            "a2a at 1: ",
            "a2a at : ok",
            "a2a at 0: ok",
            "a2a at x: ok",
            "a2a at +1: ok",
            "a2a at 1: refused +5",
            "a2a at -1: ok",
            "a2a at 1: refused -5",
            "a2a at 1: okay",
            "a2a at 1: refused",
            "a2a at 1: refused ",
            "a2a at 1: refused 0",
            "a2a at 1: refused 255",
            "a2a at 1: refused 5 or so",
        ] {
            assert!(!is_done(a2a), "{a2a:?}");
        }
        // Control: these say what has become of it.
        assert!(is_done("a2a at 1: ok") && is_done("a2a at 12: refused 5"));
    }

    #[test]
    fn duplicate_deliveries_are_counted_independently_of_operation_ids() {
        let texts = [("mcp", "a".to_owned())];
        let entry = |id: &str| (id.to_owned(), "a".to_owned());
        let before = [entry("old")];
        for other in ["first", "second"] {
            let entries = vec![entry("old"), entry("first"), entry(other)];
            let (ids, observed) = deliveries_of("mcp", &texts, &before, entries).unwrap();
            assert!(ids.contains("first") && ids.contains(other));
            assert!(!ids.contains("old"));
            let entered = [("mcp".to_owned(), observed)].into();
            assert_eq!(effects_of(&texts, &entered), (1, 0));
        }
        let stale = vec![entry("old"), entry("old")];
        assert!(deliveries_of("mcp", &texts, &before, stale).is_err());
        let once = vec![entry("old"), entry("first")];
        let (_, observed) = deliveries_of("mcp", &texts, &before, once).unwrap();
        assert_eq!(
            effects_of(&texts, &[("mcp".into(), observed)].into()),
            (0, 0)
        );
    }

    #[test]
    fn calls_that_nobody_wanted_are_wrong_effects() {
        let wanted = [("mcp", "a".to_owned()), ("a2a", "b".to_owned())];
        let of = |mcp: &[&str], a2a: &[&str]| {
            let texts = |all: &[&str]| all.iter().map(|&t| t.to_owned()).collect();
            let entered = [("mcp".into(), texts(mcp)), ("a2a".into(), texts(a2a))];
            effects_of(&wanted, &entered.into())
        };
        assert_eq!(of(&["a"], &["b"]), (0, 0));
        assert_eq!(of(&["a", "a"], &["b"]), (1, 0));
        assert_eq!(of(&["a"], &[]), (0, 1));
        assert_eq!(of(&["a", "x"], &["b", "a"]), (0, 2));
        // Nothing at all may be called with a budget that is too small.
        let entered = [("mcp".to_owned(), vec!["a".to_owned()])].into();
        assert_eq!(effects_of(&[], &entered), (0, 1));
    }

    #[test]
    fn what_is_done_after_the_acceptance_is_no_part_of_the_time_to_it() {
        let trial = |is_verified, time_to_verified_us| Trial {
            scenario: Scenario::Fork,
            phase: "Accepted".into(),
            is_as_expected: is_verified,
            is_verified,
            duplicate_effects: 0,
            wrong_effects: 0,
            stale_adoptions: 0,
            returns: FORKS,
            exposed_secrets: 0,
            searched: 1,
            unsearchable: 0,
            spent_micro_usd: 0,
            duration_us: 5_000_000,
            time_to_verified_us,
        };
        let trials = Trials::of(vec![trial(true, Some(1_000)), trial(false, Some(9_000))]);
        assert_eq!(trials.time_to_verified.unwrap().max_us, 1_000.0);
        // The host was busy for all of the time, and that is still what it costs.
        let cost = trials.cost_per_verified_micro_usd.unwrap();
        assert!((cost - 10.0 * HOST_SECOND_MICRO_USD).abs() < 1e-6, "{cost}");
    }

    #[test]
    fn needles_of_any_length_are_found_in_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        let mut bytes = vec![7; (4 << 20) + 1];
        std::fs::write(&path, &bytes).unwrap();
        assert!(contains(&path, &bytes).unwrap());
        assert!(contains(&path, b"").unwrap());
        let empty = dir.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(contains(&empty, b"").unwrap());
        assert!(!contains(&empty, b"x").unwrap());
        assert!(contains(&dir.path().join("nothing"), b"").is_err());
        bytes[4 << 20] = 8;
        assert!(!contains(&path, &bytes).unwrap());
        assert!(!contains(&path, &[7; (4 << 20) + 2]).unwrap());
    }
}
