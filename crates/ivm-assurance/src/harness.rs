// SPDX-License-Identifier: Apache-2.0
//! Injects registered faults, and compares what is observed to what was registered.
//!
//! An injector does not know what is expected of it. It says when it has injected the fault,
//! what it has observed, and when, and it makes checks of two kinds: *controls*, that the
//! same thing works without the fault, and *invariants*, that nothing has happened that must
//! not. A scenario passes only if it has made at least one of each and all of them hold, if
//! the outcome is the one that was registered, and if it was observed before the deadline.
//!
//! Each injector runs in a thread of its own. One that stalls is given up, with the failure in
//! its record, and those after it still run.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ivm_proto::Sha256Digest;
use serde::{Deserialize, Serialize};

use crate::catalog::{Catalog, Family, Outcome, Scenario};

/// How long it may take to set up what is to fail, and to check it afterwards.
const PATIENCE: Duration = Duration::from_secs(300);
/// How long somebody who is late may go on, so that the record can say by how much.
const LATE: Duration = Duration::from_secs(1);

/// What an injector tells while it runs.
#[derive(Debug)]
enum Told {
    Injected,
    Observed,
    /// It has returned, or panicked with this.
    Ended(Probe, Option<String>),
}

/// What an injector tells.
#[derive(Debug, Default)]
pub struct Probe {
    injected: Option<Instant>,
    observed: Option<(Outcome, Duration)>,
    controls: Vec<(String, bool)>,
    invariants: Vec<(String, bool)>,
    tell: Option<Sender<Told>>,
}

impl Probe {
    fn tell(&self, what: Told) {
        // Nobody listens any more to one that was given up.
        if let Some(tell) = &self.tell {
            let _ = tell.send(what);
        }
    }

    /// The fault happens now. The deadline counts from the first one, if there are several.
    pub fn inject(&mut self) {
        if self.injected.is_none() {
            self.injected = Some(Instant::now());
            self.tell(Told::Injected);
        }
    }

    /// This is how it has ended.
    ///
    /// # Panics
    /// If nothing was injected, or it has ended already.
    pub fn observe(&mut self, outcome: Outcome) {
        let start = self.injected.expect("nothing was injected");
        assert!(self.observed.is_none(), "it has ended already");
        self.observed = Some((outcome, start.elapsed()));
        self.tell(Told::Observed);
    }

    /// It works without the fault.
    pub fn control(&mut self, what: &str, is_so: bool) {
        self.controls.push((what.into(), is_so));
    }

    /// Something that must not happen has not happened.
    pub fn invariant(&mut self, what: &str, is_so: bool) {
        self.invariants.push((what.into(), is_so));
    }
}

pub type Injector = fn(&mut Probe);

/// The injectors, by the scenario that each is for.
pub type Registry = BTreeMap<&'static str, Injector>;

/// How one scenario went.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub family: Family,
    pub expected: Outcome,
    pub observed: Option<Outcome>,
    pub deadline_ms: u64,
    pub elapsed_ms: f64,
    pub controls: usize,
    pub invariants: usize,
    /// Why it has not passed. Empty if it has.
    pub failures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Of the catalog that was read before the first injection.
    pub catalog: Sha256Digest,
    pub records: Vec<Record>,
}

/// What does not fit together between a catalog and the injectors.
pub fn mismatches(catalog: &Catalog, registry: &Registry) -> Vec<String> {
    let registered: BTreeSet<&str> = catalog.scenarios.iter().map(|s| &s.id[..]).collect();
    let implemented: BTreeSet<&str> = registry.keys().copied().collect();
    let without = registered.difference(&implemented);
    let without = without.map(|id| format!("{id} is registered, and never injected"));
    let unknown = implemented.difference(&registered);
    let unknown = unknown.map(|id| format!("{id} is injected, and not registered"));
    without.chain(unknown).collect()
}

/// Wait until the injector has ended. The error says where it has stalled.
fn wait(told: &Receiver<Told>, deadline: Duration) -> Result<(Probe, Option<String>), String> {
    let mut stage = ("before the fault", PATIENCE);
    let mut end = Instant::now() + PATIENCE;
    loop {
        match told.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(Told::Injected) => stage = ("after the fault", deadline.saturating_add(LATE)),
            Ok(Told::Observed) => stage = ("after its outcome", PATIENCE),
            Ok(Told::Ended(probe, panic)) => return Ok((probe, panic)),
            Err(RecvTimeoutError::Timeout) => {
                return Err(format!("it has stalled {}, for {:?}", stage.0, stage.1));
            }
            Err(RecvTimeoutError::Disconnected) => return Err("its thread is gone".into()),
        }
        end = Instant::now() + stage.1;
    }
}

/// Run `inject` in a thread that is left behind if it stalls.
fn supervise(inject: Injector, deadline: Duration) -> Result<(Probe, Option<String>), String> {
    let (tell, told) = channel();
    let body = move || {
        let mut probe = Probe {
            tell: Some(tell.clone()),
            ..Probe::default()
        };
        let caught = catch_unwind(AssertUnwindSafe(|| inject(&mut probe)));
        let panic = caught.err().map(|panic| {
            let text = panic.downcast_ref::<String>().cloned();
            let text = text.or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).into()));
            text.unwrap_or_default()
        });
        let _ = tell.send(Told::Ended(probe, panic));
    };
    let thread = thread::Builder::new().name("injector".into()).spawn(body);
    let thread = thread.map_err(|e| format!("it has no thread: {e}"))?;
    let ended = wait(&told, deadline);
    // Give even a late injector a bounded chance to release its private resources.
    // Preserve the original timeout regardless of whether cleanup succeeds.
    let limit = if ended.is_ok() { PATIENCE } else { LATE };
    let joined = leave(thread, limit);
    let result = ended?;
    joined?;
    Ok(result)
}

/// Wait until `thread` is gone, but for no longer than `limit`: what it has kept for itself is
/// dropped after everything else, and can stall as well. Whether it has finished says nothing
/// about that, so somebody else has to join it.
fn leave(thread: JoinHandle<()>, limit: Duration) -> Result<(), String> {
    let (tell, told) = channel();
    let join = move || {
        let _ = thread.join();
        let _ = tell.send(());
    };
    let joined = thread::Builder::new().name("leaving".into()).spawn(join);
    joined.map_err(|e| format!("nobody can wait for its thread: {e}"))?;
    let gone = told.recv_timeout(limit);
    gone.map_err(|_| format!("it has stalled while its thread ended, for {limit:?}"))
}

pub fn run(scenario: &Scenario, injector: Option<&Injector>) -> Record {
    let mut probe = Probe::default();
    let mut failures = Vec::new();
    match injector {
        None => failures.push("nobody can inject it".to_owned()),
        Some(inject) => match supervise(*inject, scenario.deadline()) {
            Ok((ended, panic)) => {
                probe = ended;
                failures.extend(panic.map(|text| format!("it has panicked: {text}")));
            }
            Err(why) => failures.push(why),
        },
    }
    let (observed, elapsed) = match probe.observed {
        Some((outcome, elapsed)) => (Some(outcome), elapsed),
        None => {
            failures.push("no outcome was observed".into());
            (None, Duration::ZERO)
        }
    };
    if let Some(outcome) = observed
        && outcome != scenario.expected_outcome
    {
        failures.push(format!(
            "it was {outcome:?}, and not {:?}",
            scenario.expected_outcome
        ));
    }
    if elapsed > scenario.deadline() {
        failures.push(format!("it took {elapsed:?}"));
    }
    for (kind, checks) in [
        ("control", &probe.controls),
        ("invariant", &probe.invariants),
    ] {
        if checks.is_empty() {
            failures.push(format!("it has made no {kind}"));
        }
        let broken = checks.iter().filter(|(_, is_so)| !is_so);
        failures.extend(broken.map(|(what, _)| format!("{kind}: {what}")));
    }
    Record {
        id: scenario.id.clone(),
        family: scenario.family,
        expected: scenario.expected_outcome,
        observed,
        deadline_ms: scenario.recovery_deadline_ms,
        elapsed_ms: elapsed.as_secs_f64() * 1e3,
        controls: probe.controls.len(),
        invariants: probe.invariants.len(),
        failures,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stuck;

    impl Drop for Stuck {
        fn drop(&mut self) {
            loop {
                thread::park();
            }
        }
    }

    thread_local! {
        static STUCK: Stuck = const { Stuck };
    }

    #[test]
    fn a_thread_that_never_ends_is_given_up() {
        let stuck = thread::spawn(|| STUCK.with(|_| ()));
        let why = leave(stuck, Duration::from_millis(50)).unwrap_err();
        assert!(why.contains("while its thread ended"), "{why}");
        // Control: one that ends is waited for.
        assert_eq!(leave(thread::spawn(|| ()), PATIENCE), Ok(()));
    }
}
