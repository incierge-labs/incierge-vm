// SPDX-License-Identifier: Apache-2.0
//! Faults of workers and of their manager.

use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};

use ivm_assurance::catalog::Outcome;
use ivm_assurance::harness::{Injector, Probe};
use ivm_lifecycle::fleet::{Error, Fleet};
use ivm_lifecycle::model::{Event, Phase};
use ivm_lifecycle::routing::Model;
use ivm_lifecycle::spec::JobSpec;
use ivm_lifecycle::sys::ProcessId;
use ivm_proto::Epoch;

use crate::fleet_host::{BUDGET, Host, MIB, PLENTY, id, job, step};

pub const INJECTORS: &[(&str, Injector)] = &[
    ("F01-13", crashes_each_time),
    ("F01-14", command_takes_too_long),
    ("F02-08", |p| worker_is_gone(p, "-KILL")),
    ("F04-08", |p| worker_is_gone(p, "-STOP")),
    ("F02-09", manager_restarts),
    ("F02-10", orphan),
    ("F04-05", quota_is_used_up),
    ("F04-06", quota_comes_back),
    ("F04-07", another_model),
    ("F05-10", never_fits),
    ("F05-11", waits_for_room),
    ("F06-13", image_is_damaged),
    ("F09-16", budget_of_a_job),
    ("F10-14", submitted_twice),
    ("F10-15", event_arrives_twice),
];

fn good(name: &str) -> JobSpec {
    let mut spec = job(name, "x");
    spec.work = vec![step("write out x")];
    // Half of the shortest lease that there is in here, and less.
    spec.step_timeout_ms = 400;
    spec
}

/// One that takes a while.
fn long(name: &str) -> JobSpec {
    let mut spec = job(name, "x");
    spec.work = (0..150).map(|_| step("write out x")).collect();
    spec.cost_cap_micro_usd = 10_000;
    spec.step_timeout_ms = 400;
    spec
}

fn waiting(name: &str) -> JobSpec {
    let mut spec = job(name, "x");
    spec.work = vec![step("keep in-ram")];
    spec.wait_for = Some("go".into());
    spec.after = vec![step("recall"), step("write out x")];
    spec
}

/// Wait until a job has ended, whatever way.
fn end(fleet: &Fleet, name: &str) -> Outcome {
    let id = id(name);
    fleet.wait(PLENTY, |state| state.jobs[&id].phase.is_final());
    match fleet.job(&id).unwrap().phase {
        Phase::Done => Outcome::Recovered,
        Phase::Held => Outcome::Held,
        _ => Outcome::Stopped,
    }
}

fn is_result(fleet: &Fleet, name: &str) -> bool {
    fs::read(fleet.result_path(&id(name))).is_ok_and(|r| r == b"x")
}

fn others_work(p: &mut Probe, fleet: &Fleet) {
    fleet.submit(good("control")).unwrap();
    let is_done = end(fleet, "control") == Outcome::Recovered;
    p.control(
        "another job is done",
        is_done && is_result(fleet, "control"),
    );
}

fn count(fleet: &Fleet, is_it: impl Fn(&Event) -> bool) -> usize {
    fleet.history().unwrap().iter().filter(|e| is_it(e)).count()
}

fn committed(fleet: &Fleet, name: &str) -> usize {
    let id = id(name);
    count(
        fleet,
        |e| matches!(e, Event::Committed { job, .. } if *job == id),
    )
}

fn crashes_each_time(p: &mut Probe) {
    let host = Host::new();
    let fleet = host.open();
    let mut spec = job("a", "x");
    spec.work = vec![step("poke unmapped 1")];
    spec.max_attempts = 3;
    p.inject();
    fleet.submit(spec).unwrap();
    p.observe(end(&fleet, "a"));
    let failed = count(&fleet, |e| matches!(e, Event::Failed { .. }));
    p.invariant("it was tried three times", failed == 3);
    p.invariant("there is no result", !fleet.result_path(&id("a")).exists());
    fleet.wait(PLENTY, |_| host.reserved() == 0);
    p.invariant("each attempt was paid for", host.spent() == 3);
    others_work(p, &fleet);
}

fn command_takes_too_long(p: &mut Probe) {
    let host = Host::new();
    let fleet = host.open();
    let mut spec = job("a", "x");
    spec.work = vec![step("spin")];
    spec.step_timeout_ms = 100;
    spec.max_attempts = 2;
    p.inject();
    fleet.submit(spec).unwrap();
    p.observe(end(&fleet, "a"));
    p.invariant("there is no result", !fleet.result_path(&id("a")).exists());
    p.invariant("nobody works on it", fleet.workers(&id("a")).is_empty());
    others_work(p, &fleet);
}

fn worker_is_gone(p: &mut Probe, signal: &str) {
    let mut host = Host::new();
    host.config.lease_ms = 1000;
    let fleet = host.open();
    others_work(p, &fleet);
    fleet.submit(long("a")).unwrap();
    let deadline = Instant::now() + PLENTY;
    let worker = loop {
        if let Some(worker) = fleet.workers(&id("a")).pop() {
            break worker;
        }
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    };
    p.inject();
    crate::supervisor_host::signal(signal, worker.pid);
    let ending = end(&fleet, "a");
    p.observe(ending);
    p.invariant("the result is right", is_result(&fleet, "a"));
    p.invariant(
        "it is of another attempt",
        fleet.job(&id("a")).unwrap().epoch == Epoch(2),
    );
    p.invariant("there is one", committed(&fleet, "a") == 1);
    p.invariant("the old worker is dead", !worker.is_alive());
}

fn suspend(fleet: &Fleet, name: &str) {
    fleet.submit(waiting(name)).unwrap();
    crate::fleet_host::reach(fleet, name, Phase::Suspended);
}

fn manager_restarts(p: &mut Probe) {
    let host = Host::new();
    let fleet = host.open();
    suspend(&fleet, "a");
    let second = Fleet::open(host.config.clone());
    p.control("there is one manager", matches!(second, Err(Error::Locked)));
    p.inject();
    drop(fleet);
    let fleet = host.open();
    fleet.signal("go").unwrap();
    p.observe(end(&fleet, "a"));
    p.invariant("the result is right", is_result(&fleet, "a"));
    let epoch = fleet.job(&id("a")).unwrap().epoch;
    p.invariant("it went on where it was", epoch == Epoch::FIRST);
    p.invariant("there is one", committed(&fleet, "a") == 1);
}

/// Another process than those of the manager, which only has the note of one.
fn orphan(p: &mut Probe) {
    let host = Host::new();
    drop(host.open());
    let start = || Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let (mut orphan, mut stranger) = (start(), start());
    let process = ProcessId::of(orphan.id()).unwrap();
    let note = host.path("workers").join(format!("{}.json", orphan.id()));
    p.inject();
    fs::write(note, serde_json::to_vec(&process).unwrap()).unwrap();
    let reaper = std::thread::spawn(move || orphan.wait().unwrap());
    let fleet = host.open();
    let is_killed = !reaper.join().unwrap().success();
    p.observe(match fleet.reconciled().orphans_killed {
        1 if is_killed => Outcome::Recovered,
        _ => Outcome::Held,
    });
    p.invariant(
        "nobody else was killed",
        stranger.try_wait().unwrap().is_none(),
    );
    stranger.kill().unwrap();
    stranger.wait().unwrap();
    others_work(p, &fleet);
}

fn model(name: &str, window_ms: u64) -> Model {
    Model {
        name: name.into(),
        family: name.into(),
        tokens_per_window: 100,
        window_ms,
    }
}

/// Use up the quota of a model.
fn used_up(host: &Host, p: &mut Probe) -> Fleet {
    let fleet = host.open();
    let mut spec = good("first");
    spec.tokens = 80;
    spec.models = vec!["large".into()];
    fleet.submit(spec).unwrap();
    let is_done = end(&fleet, "first") == Outcome::Recovered;
    p.control("one within the quota is done", is_done);
    fleet
}

fn quota_is_used_up(p: &mut Probe) {
    let mut host = Host::new();
    host.config.models = vec![model("large", 3_600_000)];
    let fleet = used_up(&host, p);
    let mut spec = good("a");
    spec.tokens = 80;
    p.inject();
    fleet.submit(spec).unwrap();
    fleet.wait(Duration::from_millis(400), |s| {
        s.jobs[&id("a")].phase != Phase::Queued
    });
    p.observe(match fleet.job(&id("a")).unwrap().phase {
        Phase::Queued | Phase::Held => Outcome::Held,
        Phase::Done => Outcome::Recovered,
        _ => Outcome::Stopped,
    });
    let started = |e: &Event| matches!(e, Event::Started { job, .. } if *job == id("a"));
    p.invariant("it was not started in vain", count(&fleet, started) == 0);
    let mut small = good("b");
    small.tokens = 10;
    fleet.submit(small).unwrap();
    p.control(
        "what is left can be used",
        end(&fleet, "b") == Outcome::Recovered,
    );
}

fn quota_comes_back(p: &mut Probe) {
    let mut host = Host::new();
    host.config.models = vec![model("large", 2000)];
    let fleet = used_up(&host, p);
    let mut spec = good("a");
    spec.tokens = 80;
    p.inject();
    fleet.submit(spec).unwrap();
    p.observe(end(&fleet, "a"));
    p.invariant("the result is right", is_result(&fleet, "a"));
    let started = |e: &Event| matches!(e, Event::Started { job, .. } if *job == id("a"));
    p.invariant("it was started once", count(&fleet, started) == 1);
}

fn another_model(p: &mut Probe) {
    let mut host = Host::new();
    host.config.models = vec![model("large", 3_600_000), model("small", 3_600_000)];
    let fleet = used_up(&host, p);
    let mut spec = good("a");
    spec.tokens = 80;
    p.inject();
    fleet.submit(spec).unwrap();
    p.observe(end(&fleet, "a"));
    p.invariant("the result is right", is_result(&fleet, "a"));
    let model = fleet.job(&id("a")).unwrap().model;
    p.invariant("it is the other model's", model.as_deref() == Some("small"));
}

fn never_fits(p: &mut Probe) {
    let mut host = Host::new();
    host.config.limits.ram_bytes = Some(256 * MIB);
    let fleet = host.open();
    let mut spec = good("a");
    spec.heap_bytes = 512 * MIB;
    p.inject();
    fleet.submit(spec).unwrap();
    p.observe(end(&fleet, "a"));
    p.invariant("nothing is reserved for it", host.reserved() == 0);
    p.invariant("it was not started", host.spent() == 0);
    others_work(p, &fleet);
}

fn waits_for_room(p: &mut Probe) {
    let mut host = Host::new();
    let one = 2 * (64 * MIB + ivm_lifecycle::worker::OVERHEAD_BYTES);
    host.config.limits.ram_bytes = Some(one + 10 * MIB);
    let fleet = host.open();
    let names = ["a", "b", "c"];
    p.inject();
    for name in names {
        let mut spec = good(name);
        spec.heap_bytes = 64 * MIB;
        fleet.submit(spec).unwrap();
    }
    let finished = fleet.wait(PLENTY, |state| {
        state.jobs.values().all(|j| j.phase.is_final())
    });
    let all = names.iter().all(|n| end(&fleet, n) == Outcome::Recovered);
    p.observe(if all {
        Outcome::Recovered
    } else {
        Outcome::Held
    });
    let history = fleet.history().unwrap();
    let Some(Event::State(initial)) = history.first() else {
        panic!("missing initial fleet state");
    };
    let mut state = initial.as_ref().clone();
    let mut seen = std::collections::BTreeSet::new();
    let mut most = 0;
    for event in &history {
        state.apply(event).unwrap();
        let running = state.jobs.iter().filter(|(_, j)| j.phase == Phase::Running);
        let mut active = 0;
        for (job, _) in running {
            seen.insert(job.clone());
            active += 1;
        }
        most = most.max(active);
    }
    p.invariant(
        "all three ran",
        seen == std::collections::BTreeSet::from(names.map(id)),
    );
    p.invariant("never two at a time", most == 1);
    p.invariant(
        "all three finished in the journal",
        finished
            && names
                .iter()
                .all(|n| state.jobs[&id(n)].phase == Phase::Done),
    );
    p.control("all are right", names.iter().all(|n| is_result(&fleet, n)));
}

fn image_is_damaged(p: &mut Probe) {
    let host = Host::new();
    let fleet = host.open();
    suspend(&fleet, "a");
    let image = fleet.job(&id("a")).unwrap().image.unwrap();
    let ram = host.path("images").join(image).join("ram");
    let mut bytes = fs::read(&ram).unwrap();
    let last = bytes.len() - 100;
    bytes[last] ^= 1;
    fs::remove_file(&ram).unwrap();
    p.inject();
    fs::write(&ram, bytes).unwrap();
    fleet.signal("go").unwrap();
    p.observe(end(&fleet, "a"));
    let reason = fleet.job(&id("a")).unwrap().reason;
    p.invariant(
        &format!("the reason is known: {reason}"),
        reason.contains("damaged"),
    );
    p.invariant("there is no result", !fleet.result_path(&id("a")).exists());
    // The event has arrived already, so this one goes on at once.
    fleet.submit(waiting("b")).unwrap();
    p.control(
        "one that is not damaged goes on",
        end(&fleet, "b") == Outcome::Recovered,
    );
}

fn budget_of_a_job(p: &mut Probe) {
    let host = Host::new();
    let fleet = host.open();
    let mut spec = good("a");
    spec.cost_cap_micro_usd = 2;
    spec.work = ["x", "y", "x"]
        .map(|s| step(&format!("write out {s}")))
        .into();
    let mut huge = good("huge");
    huge.cost_cap_micro_usd = BUDGET + 1;
    p.inject();
    fleet.submit(spec).unwrap();
    fleet.submit(huge).unwrap();
    p.observe(end(&fleet, "a"));
    p.invariant(
        "so is one that nobody can pay for",
        end(&fleet, "huge") == Outcome::Held,
    );
    let reason = fleet.job(&id("a")).unwrap().reason;
    p.invariant("the reason is known", reason.contains("budget exceeded"));
    p.invariant("no more than that was spent", host.spent() <= 2);
    others_work(p, &fleet);
}

fn submitted_twice(p: &mut Probe) {
    let host = Host::new();
    let fleet = host.open();
    p.control("the first one is taken", fleet.submit(good("a")).is_ok());
    p.inject();
    let again = fleet.submit(good("a"));
    p.observe(match again {
        Err(Error::Refused(_)) => Outcome::Refused,
        Err(_) => Outcome::Stopped,
        Ok(()) => Outcome::Recovered,
    });
    p.control("and done", end(&fleet, "a") == Outcome::Recovered);
    let submitted = count(&fleet, |e| matches!(e, Event::Submitted { .. }));
    p.invariant(
        "there is one",
        (submitted, committed(&fleet, "a")) == (1, 1),
    );
}

fn event_arrives_twice(p: &mut Probe) {
    let host = Host::new();
    let fleet = host.open();
    suspend(&fleet, "a");
    p.inject();
    for _ in 0..3 {
        fleet.signal("go").unwrap();
    }
    p.observe(end(&fleet, "a"));
    fleet.signal("go").unwrap();
    p.control("the result is right", is_result(&fleet, "a"));
    let started = count(&fleet, |e| matches!(e, Event::Started { .. }));
    p.invariant("it went on once", started == 2);
    p.invariant("there is one", committed(&fleet, "a") == 1);
}
