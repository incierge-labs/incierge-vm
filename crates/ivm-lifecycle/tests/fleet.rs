// SPDX-License-Identifier: Apache-2.0
//! The lifecycle manager with real workers on the hypervisor.

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use common::{Host, MIB, PLENTY, argv, id, job, reach, step};
use ivm_lifecycle::fleet::{Error, Fleet, Settings};
use ivm_lifecycle::host::{Order, Plan, Report};
use ivm_lifecycle::journal::Journal;
use ivm_lifecycle::model::{Claim, Event, Fenced, Phase, Verdict};
use ivm_lifecycle::routing::Model;
use ivm_lifecycle::rules::{Knob, Range};
use ivm_lifecycle::spec::{Branch, JobSpec};
use ivm_lifecycle::sys;
use ivm_proto::{Epoch, Sha256Digest};

fn branch(lines: &[&str]) -> Branch {
    Branch {
        steps: lines.iter().map(|l| step(l)).collect(),
        ..Branch::default()
    }
}

/// A job that has 64 MiB in RAM and something in its files when it waits for `event`,
/// and needs both afterwards.
fn waiting(name: &str, event: &str) -> JobSpec {
    let mut spec = job(name, "x");
    spec.heap_bytes = 64 * MIB;
    spec.work = vec![
        step("fill 4096 7"),
        step("keep in-ram"),
        step("write in on-disk"),
    ];
    spec.wait_for = Some(event.into());
    spec.after = vec![
        step("check 4096 7"),
        step("recall"),
        step("cat in"),
        step("write out x"),
    ];
    spec
}

/// How often an event has happened to a job.
fn count(fleet: &Fleet, is_it: impl Fn(&Event) -> bool) -> usize {
    fleet.history().unwrap().iter().filter(|e| is_it(e)).count()
}

fn is_free(host: &Host, fleet: &Fleet) {
    let done = fleet.wait(PLENTY, |_| {
        host.reserved() == 0 && host.count("work") == 0 && only_the_pool_is_left(host)
    });
    assert!(done, "{:?}", fleet.status());
}

fn only_the_pool_is_left(host: &Host) -> bool {
    host.count("workers") <= 8
}

/// Nothing is reserved on the host.
#[track_caller]
fn is_idle(fleet: &Fleet) {
    let deadline = Instant::now() + PLENTY;
    while fleet.status().reserved.ram_bytes > 0 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(fleet.status().workers, 0);
}

fn find(dir: &Path, needle: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(find(&path, needle));
        } else if let Ok(bytes) = fs::read(&path)
            && bytes.windows(needle.len()).any(|w| w == needle)
        {
            found.push(path.display().to_string());
        }
    }
    found
}

#[test]
fn a_job_is_done_verified_and_leaves_nothing_behind() {
    let host = Host::new();
    let fleet = host.open();
    let mut good = job("good", "x");
    good.work = vec![step("write out x")];
    fleet.submit(good.clone()).unwrap();
    assert!(matches!(fleet.submit(good), Err(Error::Refused(_))));
    // The same, but it is not what it should be.
    let mut bad = job("bad", "y");
    bad.work = vec![step("write out x")];
    fleet.submit(bad).unwrap();
    reach(&fleet, "good", Phase::Done);
    let held = reach(&fleet, "bad", Phase::Held);
    assert!(held.reason.contains("another output"), "{}", held.reason);
    assert_eq!(fs::read(fleet.result_path(&id("good"))).unwrap(), b"x");
    assert!(!fleet.result_path(&id("bad")).exists());
    is_free(&host, &fleet);
    assert_eq!(host.spent(), 4);
    fleet.collect_garbage().unwrap();
    drop(fleet);
    for dir in ["workers", "work", "images", "artifacts", "devices"] {
        assert_eq!(host.count(dir), 0, "{dir}");
    }
    // Workers of a manager that was killed leave theirs to the next one.
    let left = host.path("devices/1-1");
    fs::create_dir(&left).unwrap();
    fs::write(left.join("1.checkpoint"), "RAM").unwrap();
    drop(host.open());
    assert!(!left.exists());
}

#[test]
fn budgets_are_reserved_before_a_job_starts_and_never_exceeded() {
    let host = Host::new();
    let fleet = host.open();
    let mut long = waiting("long", "go");
    long.cost_cap_micro_usd = 600_000;
    fleet.submit(long).unwrap();
    reach(&fleet, "long", Phase::Suspended);
    assert_eq!(host.reserved(), 600_000, "also while it waits");
    // This would fit alone, and has to wait. The other never fits.
    let mut second = job("second", "x");
    second.work = vec![step("write out x")];
    second.cost_cap_micro_usd = 500_000;
    fleet.submit(second).unwrap();
    let mut huge = job("huge", "x");
    huge.cost_cap_micro_usd = common::BUDGET + 1;
    fleet.submit(huge).unwrap();
    reach(&fleet, "huge", Phase::Held);
    assert_eq!(fleet.job(&id("second")).unwrap().phase, Phase::Queued);
    fleet.signal("go").unwrap();
    reach(&fleet, "second", Phase::Done);
    // A job gets no more than its own cap.
    let mut poor = job("poor", "x");
    poor.cost_cap_micro_usd = 2;
    poor.work = vec![
        step("write out x"),
        step("write out y"),
        step("write out x"),
    ];
    fleet.submit(poor).unwrap();
    let poor = reach(&fleet, "poor", Phase::Held);
    assert!(poor.reason.contains("budget exceeded"), "{}", poor.reason);
    is_free(&host, &fleet);
    let poor = fleet.job(&id("poor")).unwrap();
    assert_eq!(poor.budget_left(), 0);
}

#[test]
fn a_job_that_waits_uses_no_ram_and_goes_on_where_it_was() {
    const HEAP: u64 = 512 * MIB;
    let mut last = (0, 0, 0);
    for window in 1..=7 {
        let (before, most, after, reclaimed) = waiting_window(HEAP);
        if most > before + HEAP / 2 && after + HEAP / 2 < most {
            return;
        }
        eprintln!(
            "window {window}: before {before}, most {most}, after {after}, worker {reclaimed}"
        );
        last = (before, most, after);
    }
    let (before, most, after) = last;
    assert!(most > before + HEAP / 2, "{before} {most}");
    assert!(after + HEAP / 2 < most, "{most} {after}");
}

fn waiting_window(heap: u64) -> (u64, u64, u64, u64) {
    /// The kernel repeats old numbers to those who ask too often.
    const MEASURE_INTERVAL: Duration = Duration::from_millis(250);
    let host = Host::new();
    let fleet = host.open();
    fleet.wait_for_pool();
    let mut spec = waiting("a", "go");
    spec.heap_bytes = heap;
    spec.work.insert(1, step("fill 32768 7"));
    spec.after.insert(0, step("check 32768 7"));
    // Lets the test look at the host while the RAM is in use.
    spec.work.extend((0..400).map(|_| step("echo x")));
    spec.cost_cap_micro_usd = 1000;
    let before = sys::anonymous_memory().unwrap();
    fleet.submit(spec).unwrap();
    let mut most = 0;
    while fleet.job(&id("a")).unwrap().phase != Phase::Suspended {
        most = most.max(sys::anonymous_memory().unwrap());
        assert!(!fleet.job(&id("a")).unwrap().phase.is_final());
        std::thread::sleep(MEASURE_INTERVAL);
    }
    let suspended = fleet.job(&id("a")).unwrap();
    std::thread::sleep(MEASURE_INTERVAL * 5);
    let after = sys::anonymous_memory().unwrap();
    // What the worker says, which is.
    let reclaimed = fleet.history().unwrap().into_iter().find_map(|e| match e {
        Event::Suspended {
            reclaimed_bytes, ..
        } => Some(reclaimed_bytes),
        _ => None,
    });
    let reclaimed = reclaimed.unwrap();
    assert!((heap..heap + 32 * MIB).contains(&reclaimed), "{reclaimed}");
    assert!(fleet.workers(&id("a")).is_empty());
    is_idle(&fleet);
    let image = host.path("images").join(suspended.image.unwrap());
    assert!(fs::metadata(image.join("ram")).unwrap().len() >= heap);

    fleet.signal("other").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(fleet.job(&id("a")).unwrap().phase, Phase::Suspended);
    fleet.signal("go").unwrap();
    let done = reach(&fleet, "a", Phase::Done);
    assert_eq!(done.epoch, Epoch::FIRST, "it was moved, and not repeated");
    assert_eq!(count(&fleet, |e| matches!(e, Event::Started { .. })), 2);
    drop(fleet);
    assert_eq!(host.count("workers"), 0);
    (before, most, after, reclaimed)
}

#[test]
fn events_that_come_early_are_not_lost() {
    let host = Host::new();
    let fleet = host.open();
    fleet.signal("go").unwrap();
    fleet.submit(waiting("a", "go")).unwrap();
    reach(&fleet, "a", Phase::Done);
}

#[test]
fn branches_share_the_ram_of_the_root_and_not_what_they_change() {
    let host = Host::new();
    let fleet = host.open();
    let mut spec = job("a", "3");
    spec.heap_bytes = 64 * MIB;
    spec.work = vec![step("fill 4096 1"), step("write out root")];
    // Each overwrites RAM and a file, and fails if it sees another's. The first does
    // not pass the check, and the second crashes its machine.
    spec.branches = vec![
        branch(&["check 4096 1", "rm out"]),
        branch(&["check 4096 1", "poke unmapped 1"]),
        branch(&["check 4096 1", "fill 100 3", "check 100 3", "write out 3"]),
        branch(&["check 4096 1", "fill 100 4", "check 100 4", "write out 3"]),
    ];
    spec.check = vec![argv("cat out")];
    fleet.submit(spec).unwrap();
    reach(&fleet, "a", Phase::Done);
    let fork = fleet.status().last_fork.unwrap();
    assert_eq!(fork.branches, 4);
    assert_eq!(fork.private_bytes, 0, "no page was copied");
    let state = fleet.state();
    let verdicts: Vec<_> = state.nodes.values().map(|n| n.verdict).collect();
    assert_eq!(
        verdicts,
        [
            Verdict::Failed,
            Verdict::Undecided,
            Verdict::Accepted,
            Verdict::Passed
        ],
        "{:#?}",
        state.nodes
    );
    // What it was tried from is kept for the failures only.
    let kept: Vec<_> = state.nodes.values().map(|n| n.image.is_some()).collect();
    assert_eq!(kept, [true, true, false, false]);
    let hypotheses = count(&fleet, |e| match e {
        Event::Branched { branches, .. } => branches.iter().all(|b| !b.may_commit()),
        _ => false,
    });
    assert!(hypotheses >= 2, "branches, and the verifier");
}

#[test]
fn a_worker_that_hangs_loses_its_lease_and_whatever_it_does_later() {
    let mut host = Host::new();
    host.config.lease_ms = 2000;
    let fleet = host.open();
    let mut spec = job("a", "x");
    spec.step_timeout_ms = 900;
    spec.work = (0..200).map(|_| step("write out x")).collect();
    spec.cost_cap_micro_usd = 10_000;
    let mut slow = spec.clone();
    slow.id = id("slow");
    slow.step_timeout_ms = 1001;
    assert!(matches!(fleet.submit(slow), Err(Error::Refused(_))));
    fleet.submit(spec).unwrap();
    assert!(fleet.wait(PLENTY, |_| true));
    let deadline = Instant::now() + PLENTY;
    let worker = loop {
        if let Some(worker) = fleet.workers(&id("a")).pop() {
            break worker;
        }
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    };
    let tenure = fleet.job(&id("a")).unwrap().tenure.unwrap();
    let claim = Claim {
        job: id("a"),
        epoch: Epoch::FIRST,
        execution: tenure.root.execution().clone(),
    };
    fleet.check(&claim).unwrap();
    // It is still there, but does nothing, not even end.
    let pid = worker.pid.to_string();
    let stopped = Command::new("/bin/kill").args(["-STOP", &pid]).status();
    assert!(stopped.unwrap().success());
    let done = reach(&fleet, "a", Phase::Done);
    assert_eq!(done.epoch, Epoch(2));
    let old = fleet.check(&claim);
    assert!(matches!(old, Err(Error::Fenced(Fenced::Epoch(Epoch(1))))));
    assert!(!worker.is_alive());
    let expired = |e: &Event| matches!(e, Event::Failed { reason, .. } if reason.contains("lease"));
    assert_eq!(count(&fleet, expired), 1);
    // Whoever still believes in the first epoch is stopped by the sink as well.
    let results = host.path("results");
    let sink = ivm_lifecycle::store::Sink::open(results).unwrap();
    assert!(sink.publish(&id("a"), Epoch::FIRST, b"old").is_err());
    is_free(&host, &fleet);
}

#[test]
fn a_job_is_tried_again_after_a_crash_but_not_forever() {
    let host = Host::new();
    let fleet = host.open();
    let mut spec = job("a", "x");
    // Beyond all RAM and devices, so the machine stops.
    spec.work = vec![step("poke unmapped 1")];
    spec.max_attempts = 3;
    fleet.submit(spec).unwrap();
    let held = reach(&fleet, "a", Phase::Held);
    assert!(held.reason.contains("too often"), "{}", held.reason);
    let failed = |e: &Event| matches!(e, Event::Failed { .. });
    assert_eq!(count(&fleet, failed), 3);
    is_free(&host, &fleet);
    assert_eq!(host.spent(), 3, "each attempt was paid for");
    // A command that merely fails would do so again.
    let mut spec = job("b", "x");
    spec.work = vec![step("cat missing")];
    fleet.submit(spec).unwrap();
    reach(&fleet, "b", Phase::Held);
    assert_eq!(count(&fleet, failed), 3);
    // Somebody has looked at it.
    fleet.release(&id("a")).unwrap();
    assert!(fleet.release(&id("a")).is_err());
    reach(&fleet, "a", Phase::Held);
    assert_eq!(count(&fleet, failed), 6);
}

#[test]
fn a_job_that_runs_is_not_released() {
    let host = Host::new();
    let fleet = host.open();
    let mut spec = job("a", "x");
    spec.work = (0..200).map(|_| step("write out x")).collect();
    spec.cost_cap_micro_usd = 10_000;
    fleet.submit(spec).unwrap();
    let running = reach(&fleet, "a", Phase::Running);
    let refused = fleet.release(&id("a"));
    assert!(matches!(&refused, Err(Error::Refused(why)) if why.contains("not held")));
    // So this attempt goes on, and is the only one.
    let done = reach(&fleet, "a", Phase::Done);
    assert_eq!((running.epoch, done.epoch), (Epoch::FIRST, Epoch::FIRST));
    let started = |e: &Event| matches!(e, Event::Started { .. });
    assert_eq!(count(&fleet, started), 1);
    assert!(fleet.release(&id("nobody")).is_err());
}

#[test]
fn jobs_run_together_only_as_far_as_there_is_room() {
    let mut host = Host::new();
    // Room for one job with its verifier, not for two.
    let one = 2 * (64 * MIB + ivm_lifecycle::worker::OVERHEAD_BYTES);
    host.config.limits.ram_bytes = Some(one + 10 * MIB);
    let fleet = host.open();
    let mut too_large = job("large", "x");
    too_large.heap_bytes = 256 * MIB;
    fleet.submit(too_large).unwrap();
    let held = reach(&fleet, "large", Phase::Held);
    assert!(held.reason.contains("it needs"), "{}", held.reason);
    for n in 0..4 {
        let mut spec = job(&format!("j{n}"), "x");
        spec.heap_bytes = 64 * MIB;
        spec.work = vec![step("fill 4096 1"), step("write out x")];
        spec.priority = n;
        fleet.submit(spec).unwrap();
    }
    let most = Cell::new(0);
    let all_done = fleet.wait(PLENTY, |state| {
        let phases = state.jobs.values().map(|j| j.phase);
        let running = phases.clone().filter(|p| *p == Phase::Running).count();
        most.set(most.get().max(running));
        phases.filter(|p| *p == Phase::Done).count() == 4
    });
    assert!(all_done);
    assert_eq!(most.get(), 1);
    // The first may have started before the others were there.
    let started: Vec<_> = fleet
        .history()
        .unwrap()
        .into_iter()
        .filter_map(|e| match e {
            Event::Started { job, .. } => Some(job.as_str().to_string()),
            _ => None,
        })
        .collect();
    let rest: Vec<_> = started.iter().filter(|j| *j != &started[0]).collect();
    assert!(rest.is_sorted_by(|a, b| a >= b), "{started:?}");
}

#[test]
fn workers_of_the_pool_save_the_start_and_are_used_once() {
    let mut host = Host::new();
    host.config.rules = [(Knob::WarmPool, Range::exactly(3))].into();
    let fleet = host.open();
    fleet.wait_for_pool();
    let ready: Vec<_> = fs::read_dir(host.path("workers"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(ready.len(), 3);
    let mut spec = job("a", "x");
    spec.work = vec![step("write out x")];
    fleet.submit(spec).unwrap();
    reach(&fleet, "a", Phase::Done);
    let pool = fleet.status().pool;
    assert_eq!(
        (pool.hits, pool.misses),
        (2, 0),
        "the root and the verifier"
    );
    is_free(&host, &fleet);
    fleet.wait_for_pool();
    let left = ready
        .iter()
        .filter(|n| host.path("workers").join(n).exists());
    assert_eq!(left.count(), 1);
    // Without one, everything is started when it is needed.
    fleet
        .configure([(Knob::WarmPool, Range::exactly(0))].into())
        .unwrap();
    let is_empty = |_: &_| host.count("workers") == 0;
    assert!(fleet.wait(PLENTY, is_empty));
    let mut spec = job("b", "x");
    spec.work = vec![step("write out x")];
    fleet.submit(spec).unwrap();
    reach(&fleet, "b", Phase::Done);
    assert_eq!(fleet.status().pool.misses, 2);
}

#[test]
fn a_dead_idle_vm_is_replaced_before_the_next_job() {
    let mut host = Host::new();
    host.config.rules = [(Knob::WarmPool, Range::exactly(1))].into();
    let fleet = host.open();
    fleet.wait_for_pool();
    let worker = || {
        let note = fs::read_dir(host.path("workers")).unwrap().next()?.ok()?;
        serde_json::from_slice::<sys::ProcessId>(&fs::read(note.path()).ok()?).ok()
    };
    let first = worker().unwrap();
    assert!(first.is_alive());
    assert!(first.kill());
    assert!(fleet.wait(PLENTY, |_| {
        worker().is_some_and(|next| next.pid != first.pid && next.is_alive())
    }));
    fleet.wait_for_pool();
    let next = worker().unwrap();
    assert_ne!(first.pid, next.pid);
    assert!(next.is_alive());
    let pool = fleet.status().pool;
    assert_eq!((pool.ready, pool.hits, pool.misses), (1, 0, 0));
    drop(fleet);
    assert!(!next.is_alive());
    assert_eq!(host.count("workers"), 0);
}

#[test]
fn models_are_chosen_within_their_quota_and_verifiers_from_another_family() {
    let mut host = Host::new();
    let model = |name: &str, family: &str, tokens| Model {
        name: name.into(),
        family: family.into(),
        tokens_per_window: tokens,
        window_ms: 3_600_000,
    };
    host.config.models = vec![model("large", "x", 100), model("small", "y", 10)];
    let fleet = host.open();
    let mut spec = job("a", "x");
    spec.tokens = 60;
    // Commands know who they work for.
    spec.work = vec![step("env"), step("write out x")];
    fleet.submit(spec.clone()).unwrap();
    let done = reach(&fleet, "a", Phase::Done);
    assert_eq!(done.model.as_deref(), Some("large"));
    assert_eq!(done.verifier.as_deref(), Some("small"));
    // The quota is used up, and nothing else is suitable.
    spec.id = id("b");
    fleet.submit(spec.clone()).unwrap();
    spec.id = id("c");
    spec.tokens = 101;
    fleet.submit(spec.clone()).unwrap();
    spec.id = id("d");
    spec.tokens = 5;
    fleet.submit(spec).unwrap();
    reach(&fleet, "c", Phase::Held);
    reach(&fleet, "d", Phase::Done);
    assert_eq!(fleet.job(&id("b")).unwrap().phase, Phase::Queued);
}

#[test]
fn there_is_one_manager_and_the_next_goes_on_with_what_is_there() {
    let host = Host::new();
    let fleet = host.open();
    fleet.submit(waiting("a", "go")).unwrap();
    reach(&fleet, "a", Phase::Suspended);
    let second = Fleet::open(host.config.clone());
    assert!(matches!(second, Err(Error::Locked)));
    drop(fleet);
    // What a crash can leave behind.
    fs::create_dir(host.path("work").join("99")).unwrap();
    fs::create_dir(host.path("images").join("img-unknown")).unwrap();
    fs::write(host.path("artifacts").join("tmp-1"), "x").unwrap();
    let mut orphan = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let process = sys::ProcessId::of(orphan.id()).unwrap();
    let note = host.path("workers").join(format!("{}.json", orphan.id()));
    fs::write(note, serde_json::to_vec(&process).unwrap()).unwrap();
    let reaper = std::thread::spawn(move || orphan.wait().unwrap());

    let fleet = host.open();
    let found = fleet.reconciled();
    assert_eq!((found.adopted, found.orphans_killed), (1, 1), "{found:?}");
    assert_eq!(found.files_removed, 2, "{found:?}");
    assert_eq!(host.count("artifacts"), 0);
    assert!(!reaper.join().unwrap().success());
    fleet.signal("go").unwrap();
    let done = reach(&fleet, "a", Phase::Done);
    assert_eq!(done.epoch, Epoch::FIRST);
}

#[test]
fn a_damaged_image_or_log_is_noticed() {
    let host = Host::new();
    let fleet = host.open();
    fleet.submit(waiting("a", "go")).unwrap();
    let job = reach(&fleet, "a", Phase::Suspended);
    let ram = host.path("images").join(job.image.unwrap()).join("ram");
    let mut bytes = fs::read(&ram).unwrap();
    let last = bytes.len() - 100;
    bytes[last] ^= 1;
    fs::remove_file(&ram).unwrap();
    fs::write(&ram, bytes).unwrap();
    fleet.signal("go").unwrap();
    let held = reach(&fleet, "a", Phase::Held);
    assert!(held.reason.contains("damaged"), "{}", held.reason);
    drop(fleet);

    let log = host.path("journal").join("000001.jsonl");
    let good = fs::read_to_string(&log).unwrap();
    let marker = log.with_file_name("last");
    let before = fs::read(&marker).unwrap();
    fs::write(&log, good.replacen("\"go\"", "\"no\"", 1)).unwrap();
    let opened = Fleet::open(host.config.clone());
    assert!(matches!(opened, Err(Error::Unmeasurable(_))));
    // The chain is right, but no manager can have written this.
    fs::write(&log, &good).unwrap();
    let journal = Journal::open::<Event>(&host.path("journal"))
        .unwrap()
        .journal;
    let committed = Event::Committed {
        job: id("a"),
        epoch: Epoch(1),
    };
    journal.wait(journal.enqueue(&committed).unwrap()).unwrap();
    drop(journal);
    let opened = Fleet::open(host.config.clone());
    assert!(matches!(opened, Err(Error::Unmeasurable(_))));
    fs::write(&log, &good).unwrap();
    fs::write(marker, before).unwrap();
    host.open();
}

#[test]
fn secrets_are_in_no_file_of_the_manager() {
    let host = Host::new();
    let fleet = host.open();
    let secret = "mock_sentinel_a7f3c9d1e5b80246";
    let file = host.dir.path().join("token");
    fs::write(&file, format!("{secret}\n")).unwrap();
    let mut spec = waiting("a", "go");
    spec.secrets = [("TOKEN".to_string(), file)].into();
    spec.work.push(step("env"));
    fleet.submit(spec).unwrap();
    reach(&fleet, "a", Phase::Suspended);
    assert_eq!(find(&host.path(""), secret.as_bytes()), [""; 0]);
    // This would find it: other RAM is there.
    assert_eq!(find(&host.path("images"), b"on-disk").len(), 1);
    assert!(!find(&host.path("images"), b"in-ram").is_empty());

    // A guest that keeps something in RAM on purpose has it there until it is done.
    let mut spec = job("b", "x");
    spec.work = vec![step("keep sentinel-of-the-guest"), step("write out x")];
    spec.wait_for = Some("go".into());
    fleet.submit(spec).unwrap();
    reach(&fleet, "b", Phase::Suspended);
    assert_eq!(
        find(&host.path("images"), b"sentinel-of-the-guest").len(),
        1
    );
    fleet.signal("go").unwrap();
    reach(&fleet, "a", Phase::Done);
    reach(&fleet, "b", Phase::Done);
    fleet.collect_garbage().unwrap();
    assert_eq!(host.count("images"), 0);
    assert_eq!(find(&host.path(""), secret.as_bytes()), [""; 0]);
    for dir in ["work", "results", "artifacts"] {
        assert_eq!(
            find(&host.path(dir), b"sentinel-of-the-guest"),
            [""; 0],
            "{dir}"
        );
    }
}

#[test]
fn a_suspended_job_moves_to_another_host_and_runs_there_only() {
    let (here, there, elsewhere) = (Host::new(), Host::new(), Host::new());
    let (source, target, other) = (here.open(), there.open(), elsewhere.open());
    let bundle = here.dir.path().join("bundle");
    let mut spec = waiting("a", "go");
    spec.cost_cap_micro_usd = 10;
    source.submit(spec).unwrap();
    reach(&source, "a", Phase::Suspended);
    let waybill = source.export(&id("a"), &target.host(), &bundle).unwrap();
    assert!(here.reserved() == 0, "its budget is free again");
    assert_eq!(here.spent(), 3);

    // From now on, this host cannot do anything with it.
    source.signal("go").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(source.job(&id("a")).unwrap().phase, Phase::Exported);
    let again = here.dir.path().join("again");
    assert!(source.export(&id("a"), &other.host(), &again).is_err());
    // If the bundle got lost, it can be made again, for the same host.
    let copy = source.export(&id("a"), &target.host(), &again).unwrap();
    assert_eq!(copy.epoch, waybill.epoch);

    assert!(matches!(
        other.import(&bundle, &waybill),
        Err(Error::Refused(_))
    ));
    for file in ["ram", "tree/in", "manifest.json"] {
        let path = again.join(file);
        let good = fs::read(&path).unwrap();
        let mut bad = good.clone();
        let last = bad.len() - 2;
        bad[last] ^= 1;
        fs::remove_file(&path).unwrap();
        fs::write(&path, bad).unwrap();
        assert!(target.import(&again, &copy).is_err(), "{file}");
        fs::remove_file(&path).unwrap();
        fs::write(&path, good).unwrap();
    }
    assert!(target.job(&id("a")).is_none());
    assert_eq!(there.count("images"), 0);
    target.import(&bundle, &waybill).unwrap();
    assert!(target.import(&bundle, &waybill).is_err(), "only once");
    assert!(target.import(&again, &copy).is_err(), "whichever bundle");
    source.confirm_export(&waybill).unwrap();
    source.collect_garbage().unwrap();
    assert_eq!(here.count("images"), 0);
    fs::remove_dir_all(&bundle).unwrap();

    // All the RAM and files are there, and what is left of the budget.
    let job = target.job(&id("a")).unwrap();
    assert_eq!((job.epoch, job.budget_left()), (Epoch(2), 7));
    target.signal("go").unwrap();
    reach(&target, "a", Phase::Done);
    assert!(target.result_path(&id("a")).exists());
    assert!(!source.result_path(&id("a")).exists());
    drop(source);
    assert_eq!(
        here.open().job(&id("a")).unwrap().phase,
        Phase::Exported,
        "also after a restart"
    );
}

#[test]
fn rules_of_a_branch_are_valid_in_that_branch_only() {
    let mut host = Host::new();
    host.config.rules = BTreeMap::from([(Knob::CanaryEvery, Range::exactly(64))]);
    let fleet = host.open();
    let mut first = job("first", "x");
    first.step_cost_micro_usd = 1000;
    first.cost_cap_micro_usd = 100_000;
    first.branches = vec![Branch {
        steps: vec![common::pure("write out x")],
        ..Branch::default()
    }];
    fleet.submit(first.clone()).unwrap();
    reach(&fleet, "first", Phase::Done);
    let mut second = first;
    second.id = id("second");
    let without = Branch {
        rules: [(Knob::ReuseMemo, Range::exactly(0))].into(),
        ..second.branches[0].clone()
    };
    second.branches.push(without);
    let before = fleet.status().counters;
    fleet.submit(second).unwrap();
    reach(&fleet, "second", Phase::Done);
    let after = fleet.status().counters;
    assert_eq!(after.computations - before.computations, 2);
    assert_eq!(after.computations_reused - before.computations_reused, 1);
    assert_eq!(fleet.state().rules, {
        let mut rules = ivm_lifecycle::rules::Rules::default();
        rules.configure(host.config.rules.clone()).unwrap();
        let learned = fleet.state().rules.adaptive(Knob::WarmPool).cloned();
        if let Some(rule) = learned {
            rules.adapt(Knob::WarmPool, rule);
        }
        rules
    });
}

#[test]
fn targeted_resume_revokes_the_old_execution_and_does_not_broadcast() {
    let host = Host::new();
    let fleet = host.open();
    for name in ["one", "two"] {
        fleet.submit(waiting(name, "shared")).unwrap();
        reach(&fleet, name, Phase::Suspended);
    }
    let task = id("one");
    let old = fleet.job(&task).unwrap().tenure.unwrap().root;
    assert!(fleet.resume(&task, Epoch(2)).is_err());
    fleet.resume(&task, Epoch::FIRST).unwrap();
    assert!(fleet.resume(&task, Epoch::FIRST).is_err());
    reach(&fleet, "one", Phase::Done);
    let mut state = ivm_lifecycle::model::State::new(String::new(), ivm_proto::Sha256Digest::ZERO);
    let mut checked = false;
    for event in fleet.history().unwrap() {
        state.apply(&event).unwrap();
        if let Event::Started {
            job, root, epoch, ..
        } = event
            && job == task
            && root.execution() != old.execution()
        {
            let claim = |execution| Claim {
                job: task.clone(),
                epoch,
                execution,
            };
            assert_eq!(
                state.check(&claim(old.execution().clone()), 0),
                Err(Fenced::Execution)
            );
            assert_eq!(state.check(&claim(root.execution().clone()), 0), Ok(()));
            checked = true;
        }
    }
    assert!(checked);
    assert_eq!(fleet.job(&id("two")).unwrap().phase, Phase::Suspended);
    fleet.signal("shared").unwrap();
    reach(&fleet, "two", Phase::Done);
}

#[test]
fn a_worker_that_was_not_used_leaves_no_note() {
    use std::io::Write;
    use std::process::Stdio;
    let host = Host::new();
    let registry = host.dir.path().join("workers");
    fs::create_dir(&registry).unwrap();
    let kernel = host.dir.path().join("kernel");
    fs::write(&kernel, &host.config.kernel).unwrap();
    // The next manager may look for notes before this process has written its own.
    for (kernel, input, notes) in [
        (kernel.as_path(), "", 0),
        (Path::new("/no/kernel"), "", 0),
        // This one may have written to files, so the manager has to know of it.
        (kernel.as_path(), "{}\n", 1),
    ] {
        let mut worker = Command::new(&host.config.worker[0])
            .arg("worker")
            .args([kernel, Path::new("0"), &registry])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = worker.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        worker.wait().unwrap();
        let left = fs::read_dir(&registry).unwrap().count();
        assert_eq!(left, notes, "{} {input:?}", kernel.display());
    }
}

#[test]
fn a_bound_worker_checks_job_execution_epoch_and_deadline() {
    use ivm_lifecycle::fleet::now_unix_ms;
    use ivm_lifecycle::worker::{Launcher, Lease, Request, Worker, WorkerError};
    use ivm_proto::{BranchIdentity, VmId};
    let host = Host::new();
    let registry = host.dir.path().join("workers");
    fs::create_dir(&registry).unwrap();
    let kernel = host.dir.path().join("kernel");
    fs::write(&kernel, &host.config.kernel).unwrap();
    let launcher = Launcher {
        command: host.config.worker.clone(),
        kernel,
        registry,
    };
    let mut worker = Worker::spawn(&launcher, 0).unwrap();
    let lease = Lease {
        job: id("one"),
        epoch: Epoch(2),
        identity: BranchIdentity::root(VmId::mint()),
        expires_unix_ms: now_unix_ms() + 30_000,
    };
    let expired = Lease {
        expires_unix_ms: now_unix_ms(),
        ..lease.clone()
    };
    assert!(matches!(
        worker.bind(&Request::Bind(expired.clone())),
        Err(WorkerError::Fenced { .. })
    ));
    worker.bind(&Request::Bind(lease.clone())).unwrap();
    let path = host.dir.path().join("checkpoint");
    for stale in [
        expired,
        Lease {
            job: id("other"),
            ..lease.clone()
        },
        Lease {
            epoch: Epoch(1),
            ..lease.clone()
        },
        Lease {
            identity: lease.identity.rewind(),
            ..lease.clone()
        },
    ] {
        assert!(matches!(
            worker.call(&Request::PrefixState {
                lease: stale.clone(),
                after_setup: true
            }),
            Err(WorkerError::Fenced { .. })
        ));
        assert!(matches!(
            worker.save(stale, &path),
            Err(WorkerError::Fenced { .. })
        ));
        assert!(!path.exists());
    }
    // The guest itself knows as well for which epoch and execution it works.
    let workspace = host.dir.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    use ivm_proto::bus::{Device, Function, Reply, payload};
    let mut bus = |device: Device, f: Function, body: &[u8]| {
        let cap = if f.op().needs_capability() {
            device.name()
        } else {
            ""
        };
        let ran = worker
            .exec(&Request::Exec {
                ledger: host.config.ledger.path().to_owned(),
                grant_jti: host.config.grant_jti.clone(),
                lease: lease.clone(),
                workspace: workspace.clone(),
                argv: vec![
                    "bus".into(),
                    (f.op() as u8).to_string(),
                    (f.class() as u8).to_string(),
                    cap.into(),
                    String::from_utf8(payload(device, f, body)).unwrap(),
                ],
                env: vec![],
                timeout_ms: 5000,
            })
            .unwrap();
        Reply::decode(&ran.output).unwrap().result
    };
    let purpose = bus(Device::Purpose, Function::PurposeGet, &[]).unwrap();
    assert_eq!(&purpose[40..48], &lease.epoch.0.to_le_bytes());
    let budget = bus(Device::Budget, Function::BudgetGet, &[]).unwrap();
    let grant = host.config.ledger.status(&host.config.grant_jti).unwrap();
    assert_eq!(&budget[..8], &grant.grant.cost_cap_micro_usd.to_le_bytes());
    assert!(bus(Device::Network, Function::Attach, &[]).is_err());
    let pause = ivm_proto::wire::Writer::new().text("fleet").finish();
    assert_eq!(
        bus(Device::Checkpoint, Function::CheckpointRequest, &pause).unwrap(),
        1u64.to_le_bytes()
    );
    // Its files are there for as long as the worker is.
    let devices = host.dir.path().join("devices");
    let checkpoints = || {
        let files = Command::new("/usr/bin/find").arg(&devices).output();
        let files = String::from_utf8(files.unwrap().stdout).unwrap();
        files.lines().filter(|l| l.ends_with(".checkpoint")).count()
    };
    assert_eq!(checkpoints(), 1);
    let ran = worker
        .exec(&Request::Exec {
            ledger: host.config.ledger.path().to_owned(),
            grant_jti: host.config.grant_jti.clone(),
            lease: lease.clone(),
            workspace,
            argv: vec!["generation".into()],
            env: Vec::new(),
            timeout_ms: 5000,
        })
        .unwrap();
    let told = String::from_utf8(ran.output).unwrap();
    let execution = format!("execution {}", lease.identity.execution().as_str());
    for expected in ["epoch 2", &execution] {
        assert!(told.lines().any(|line| line == expected), "{told}");
    }
    let saved = worker.save(lease.clone(), &path).unwrap();
    drop(worker);
    assert_eq!(fs::read_dir(&devices).unwrap().count(), 0);

    // Nobody else has to look at the file for a worker to notice that it is damaged, or
    // another one than was asked for.
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let damaged = host.dir.path().join("damaged");
    fs::write(&damaged, bytes).unwrap();
    let later = Lease {
        epoch: Epoch(3),
        identity: lease.identity.rewind(),
        ..lease.clone()
    };
    let load = |lease: &Lease, path: &Path, id| Request::Load {
        lease: lease.clone(),
        path: path.into(),
        id,
    };
    let mut worker = Worker::spawn(&launcher, 0).unwrap();
    for (path, id) in [(&damaged, saved), (&path, Sha256Digest::of(b"other"))] {
        let refused = worker.bind(&load(&later, path, id));
        assert!(matches!(refused, Err(WorkerError::Damaged(_))));
    }
    // Nor can it go on as the execution that was saved, or in an earlier epoch.
    for stale in [
        &lease,
        &Lease {
            epoch: Epoch(1),
            ..later.clone()
        },
        &Lease {
            identity: lease.identity.clone(),
            ..later.clone()
        },
    ] {
        let refused = worker.bind(&load(stale, &path, saved));
        assert!(matches!(refused, Err(WorkerError::Failed(_))));
    }
    // Control: the file itself is fine.
    worker.bind(&load(&later, &path, saved)).unwrap();
    worker.resident_bytes(later).unwrap();
}

#[test]
fn a_worker_that_has_verified_something_accepts_only_later_epochs() {
    use ivm_lifecycle::fleet::now_unix_ms;
    use ivm_lifecycle::worker::{Launcher, Lease, Request, Response, Worker, WorkerError};
    use ivm_proto::{BranchIdentity, VmId};
    let host = Host::new();
    let registry = host.dir.path().join("workers");
    fs::create_dir(&registry).unwrap();
    let kernel = host.dir.path().join("kernel");
    fs::write(&kernel, &host.config.kernel).unwrap();
    let launcher = Launcher {
        command: host.config.worker.clone(),
        kernel,
        registry,
    };
    let root = BranchIdentity::root(VmId::mint());
    let lease = |epoch, identity| Lease {
        job: id("one"),
        epoch: Epoch(epoch),
        identity,
        expires_unix_ms: now_unix_ms() + 30_000,
    };
    let path = host.dir.path().join("checkpoint");
    let mut worker = Worker::spawn(&launcher, 0).unwrap();
    let first = lease(2, root.clone());
    worker.bind(&Request::Bind(first.clone())).unwrap();
    let saved = worker.save(first, &path).unwrap();
    drop(worker);

    let load = |epoch| Request::Load {
        lease: lease(epoch, root.rewind()),
        path: path.clone(),
        id: saved,
    };
    let mut worker = Worker::spawn(&launcher, 0).unwrap();
    let verify = Request::Verify {
        lease: lease(5, root.fork()),
        artifact: b"x".to_vec(),
        expected: b"x".to_vec(),
        directory: host.dir.path().join("verifier"),
        timeout_ms: 5000,
        kernel: Sha256Digest::of(&host.config.kernel),
    };
    let verified = worker.call(&verify).unwrap();
    assert!(matches!(verified, Response::Verified { passed: true, .. }));
    for epoch in [4, 5] {
        let refused = worker.bind(&load(epoch));
        assert!(matches!(
            refused,
            Err(WorkerError::Fenced {
                current: Some(Epoch(5))
            })
        ));
    }
    // Control: a later one is accepted, and so is the earlier one by a worker that has
    // verified nothing.
    worker.bind(&load(6)).unwrap();
    drop(worker);
    let mut worker = Worker::spawn(&launcher, 0).unwrap();
    worker.bind(&load(4)).unwrap();
}

#[test]
fn restart_requires_the_original_journal_and_committed_artifact() {
    let host = Host::new();
    let fleet = host.open();
    let mut spec = job("accepted", "result");
    spec.work.push(step("write out result"));
    fleet.submit(spec).unwrap();
    reach(&fleet, "accepted", Phase::Done);
    let path = fleet.result_path(&id("accepted"));
    drop(fleet);
    let journal = host.path("journal");
    let saved = host.path("saved");
    fs::rename(&journal, &saved).unwrap();
    assert!(matches!(
        Fleet::open(host.config.clone()),
        Err(Error::Unmeasurable(_))
    ));
    fs::rename(&saved, &journal).unwrap();
    fs::write(&path, "substitution").unwrap();
    assert!(matches!(
        Fleet::open(host.config.clone()),
        Err(Error::Unmeasurable(_))
    ));
    fs::write(&path, "result").unwrap();
    let fleet = host.open();
    assert_eq!(fleet.job(&id("accepted")).unwrap().phase, Phase::Done);
    assert_eq!(count(&fleet, |e| matches!(e, Event::Committed { .. })), 1);
}

#[test]
fn expired_grant_collects_a_suspended_job_without_an_event() {
    let mut host = Host::new();
    let ledger = &host.config.ledger;
    let mut grant = ledger.status("fleet").unwrap().grant;
    grant.jti = "short".into();
    grant.exp_unix = ivm_lifecycle::fleet::now_unix_ms() / 1000 + 3;
    ledger.issue_root(grant, 0).unwrap();
    host.config.grant_jti = "short".into();
    let fleet = host.open();
    fleet.submit(waiting("waiting", "never")).unwrap();
    reach(&fleet, "waiting", Phase::Suspended);
    assert!(ledger.status("short").unwrap().reserved_micro_usd > 0);
    let held = reach(&fleet, "waiting", Phase::Held);
    assert!(held.reason.contains("expired"), "{}", held.reason);
    assert!(fleet.wait(
        PLENTY,
        |_| ledger.status("short").unwrap().reserved_micro_usd == 0
    ));
    fleet.collect_garbage().unwrap();
    assert_eq!(host.count("images"), 0);
    assert!(fleet.resume(&held.spec.id, held.epoch).is_err());
    assert!(!fleet.result_path(&held.spec.id).exists());
}

#[test]
fn simultaneous_wakes_cannot_bypass_the_last_model_reservation() {
    let mut host = Host::new();
    host.config.models = vec![Model {
        name: "limited".into(),
        family: "local".into(),
        tokens_per_window: 9,
        window_ms: 3_600_000,
    }];
    let fleet = host.open();
    for n in 0..8 {
        let mut spec = job(&format!("task-{n}"), "ok");
        spec.tokens = 1;
        spec.wait_for = Some("all".into());
        spec.after.push(step("write out ok"));
        fleet.submit(spec).unwrap();
    }
    assert!(fleet.wait(PLENTY, |s| {
        s.jobs.values().all(|j| j.phase == Phase::Suspended)
    }));
    fleet.signal("all").unwrap();
    assert!(fleet.wait(PLENTY, |s| s.jobs.values().any(|j| j.phase == Phase::Done)));
    drop(fleet);
    let fleet = host.open();
    let started: Vec<_> = fleet
        .history()
        .unwrap()
        .into_iter()
        .filter_map(|e| match e {
            Event::Started { model, .. } => Some(model),
            _ => None,
        })
        .collect();
    assert_eq!(started, vec![Some("limited".into()); 9]);
    let state = fleet.state();
    assert_eq!(
        state
            .jobs
            .values()
            .filter(|j| j.phase == Phase::Suspended)
            .count(),
        7
    );
    assert_eq!(
        state
            .jobs
            .values()
            .filter(|j| j.phase == Phase::Done)
            .count(),
        1
    );
}

/// A job that fails after it has branched, with 64 MiB of heap, so that the machine
/// it has branched from is kept as `failed-1-0`.
fn failing() -> JobSpec {
    let mut spec = job("failed", "x");
    spec.heap_bytes = 64 * MIB;
    spec.subject = Some("bug".into());
    spec.work = vec![step("fill 4096 7"), step("keep in-ram")];
    spec.branches = vec![branch(&["echo x"])];
    spec.check = vec![argv("cat out")];
    spec
}

fn has_started(fleet: &Fleet, name: &str) -> bool {
    count(
        fleet,
        |e| matches!(e, Event::Started { job, .. } if *job == id(name)),
    ) > 0
}

#[test]
fn a_kept_machine_does_not_run_in_less_ram_than_it_has() {
    let host = Host::new();
    let fleet = host.open();
    fleet.submit(failing()).unwrap();
    reach(&fleet, "failed", Phase::Held);
    let node = fleet.state().nodes["failed-1-0"].clone();
    let state = fleet.state();
    assert_eq!(state.images[&node.image.unwrap()].heap_bytes, 64 * MIB);

    // Whoever declares less, or more, is refused before anything is reserved.
    for (name, heap) in [("none", 0), ("less", 32 * MIB), ("more", 128 * MIB)] {
        let mut spec = job(name, "x");
        spec.from = Some("failed-1-0".into());
        spec.heap_bytes = heap;
        spec.work = vec![step("write out x")];
        fleet.submit(spec).unwrap();
        let held = reach(&fleet, name, Phase::Held);
        assert!(held.reason.contains("declared"), "{}", held.reason);
        assert!(!has_started(&fleet, name));
    }
    let mut same = job("same", "x");
    same.from = Some("failed-1-0".into());
    same.heap_bytes = 64 * MIB;
    same.work = vec![step("check 4096 7"), step("recall"), step("write out x")];
    fleet.submit(same).unwrap();
    reach(&fleet, "same", Phase::Done);

    // The same goes for trying a result there.
    for (name, heap, phase) in [
        ("tries-none", 0, Phase::Held),
        ("tries-same", 64 * MIB, Phase::Done),
        ("tries-more", 128 * MIB, Phase::Done),
    ] {
        let mut spec = job(name, "x");
        spec.subject = Some("bug".into());
        spec.heap_bytes = heap;
        spec.work = vec![step("write out x")];
        fleet.submit(spec).unwrap();
        let job = reach(&fleet, name, phase);
        assert_eq!(phase == Phase::Held, job.reason.contains("declared"));
    }
    is_free(&host, &fleet);
}

#[test]
fn a_machine_does_not_run_on_a_host_with_another_kernel() {
    let host = Host::new();
    let fleet = host.open();
    fleet.submit(failing()).unwrap();
    reach(&fleet, "failed", Phase::Held);
    for name in ["old", "back"] {
        fleet.submit(waiting(name, name)).unwrap();
        reach(&fleet, name, Phase::Suspended);
    }
    let before = fleet.job(&id("back")).unwrap();
    drop(fleet);

    // It does the same, but nobody can know that.
    let mut upgraded = host.config.clone();
    upgraded.kernel.push(0);
    let fleet = Fleet::open(upgraded).unwrap();
    assert_eq!(fleet.reconciled().adopted, 2);
    fleet.signal("old").unwrap();
    let held = reach(&fleet, "old", Phase::Held);
    assert!(held.reason.contains("kernel"), "{}", held.reason);
    let starts = |e: &Event| matches!(e, Event::Started { job, .. } if *job == id("old"));
    assert_eq!(count(&fleet, starts), 1, "only before");
    let mut from = job("from", "x");
    from.from = Some("failed-1-0".into());
    from.heap_bytes = 64 * MIB;
    fleet.submit(from).unwrap();
    let held = reach(&fleet, "from", Phase::Held);
    assert!(held.reason.contains("kernel"), "{}", held.reason);
    assert!(!has_started(&fleet, "from"));
    // What has failed with the old kernel is no evidence. This would not fit there.
    let mut tries = job("tries", "x");
    tries.subject = Some("bug".into());
    tries.work = vec![step("write out x")];
    fleet.submit(tries).unwrap();
    reach(&fleet, "tries", Phase::Done);
    // Whoever is released starts over, with a machine of the new kernel.
    fleet.release(&id("old")).unwrap();
    let done = reach(&fleet, "old", Phase::Done);
    assert_eq!(done.epoch, Epoch(2));
    // What nobody has tried to continue is as it was.
    assert_eq!(fleet.job(&id("back")).unwrap(), before);
    drop(fleet);
    let fleet = host.open();
    fleet.signal("back").unwrap();
    let done = reach(&fleet, "back", Phase::Done);
    assert_eq!(done.epoch, Epoch::FIRST);
}

#[test]
fn an_event_that_has_reached_the_other_host_first_wakes_what_moves_there() {
    let (here, there) = (Host::new(), Host::new());
    let (source, target) = (here.open(), there.open());
    for (name, event) in [("a", "go"), ("b", "never")] {
        source.submit(waiting(name, event)).unwrap();
        reach(&source, name, Phase::Suspended);
    }
    target.signal("go").unwrap();
    for name in ["a", "b"] {
        let bundle = here.dir.path().join(name);
        let waybill = source.export(&id(name), &target.host(), &bundle).unwrap();
        target.import(&bundle, &waybill).unwrap();
        source.confirm_export(&waybill).unwrap();
    }
    assert!(!source.state().signals.contains("go"));
    reach(&target, "a", Phase::Done);
    // Only what waits for this event.
    let other = target.job(&id("b")).unwrap();
    assert_eq!((other.phase, other.is_woken), (Phase::Suspended, false));
}

#[test]
fn an_import_that_fails_can_be_repeated_and_a_late_confirmation_does_no_harm() {
    use std::os::unix::fs::PermissionsExt;
    let (here, there) = (Host::new(), Host::new());
    let (source, target) = (here.open(), there.open());
    source.submit(waiting("a", "go")).unwrap();
    reach(&source, "a", Phase::Suspended);
    let bundle = here.dir.path().join("bundle");
    let first = source.export(&id("a"), &target.host(), &bundle).unwrap();

    let fences = there.path("results").join("fences");
    let permit = |mode| fs::set_permissions(&fences, fs::Permissions::from_mode(mode));
    permit(0o500).unwrap();
    let refused = target.import(&bundle, &first);
    permit(0o700).unwrap();
    assert!(matches!(refused, Err(Error::Io(_))), "{refused:?}");
    assert!(target.job(&id("a")).is_none(), "nobody has it yet");
    assert_eq!(there.count("images"), 0);
    target.import(&bundle, &first).unwrap();

    // It comes back, and is to leave again, before the first host hears that it was there.
    let back = there.dir.path().join("back");
    let second = target.export(&id("a"), &source.host(), &back).unwrap();
    source.import(&back, &second).unwrap();
    assert!(source.confirm_export(&first).is_err(), "it is here");
    let again = here.dir.path().join("again");
    let third = source.export(&id("a"), &target.host(), &again).unwrap();
    assert_eq!(third.epoch, Epoch(4));
    assert!(source.confirm_export(&first).is_err());
    assert!(source.job(&id("a")).unwrap().image.is_some());
    // So it can be exported once more, until it is confirmed that this one has arrived.
    let copy = here.dir.path().join("copy");
    source.export(&id("a"), &target.host(), &copy).unwrap();
    target.import(&again, &third).unwrap();
    source.confirm_export(&third).unwrap();
    assert!(source.job(&id("a")).unwrap().image.is_none());
    target.signal("go").unwrap();
    reach(&target, "a", Phase::Done);
}

#[test]
fn a_result_is_not_settled_with_a_ledger_from_before_it_was_paid_for() {
    let host = Host::new();
    let fleet = host.open();
    let marker = host.path("journal").join("last");
    let initial = fs::read(&marker).unwrap();
    let mut spec = job("a", "x");
    spec.work = vec![step("write out x")];
    fleet.submit(spec).unwrap();
    reach(&fleet, "a", Phase::Done);
    assert!(fleet.wait(PLENTY, |s| {
        s.jobs[&id("a")].grants.values().all(Option::is_some)
    }));
    let events = fleet.history().unwrap();
    drop(fleet);
    let spent = host.spent();
    assert_eq!(spent, 2, "the command and the verifier");
    let accepted = events
        .iter()
        .position(|e| matches!(e, Event::Accepted { .. }))
        .unwrap();
    // The first is from the allocation, and each charge is noted after that.
    let seen = events[..accepted].iter().find_map(|e| match e {
        Event::LedgerSeen(head) => Some(head.seq),
        _ => None,
    });
    let allocated = seen.unwrap() as usize;

    // The manager was killed when the result was accepted, and not settled yet.
    let log = host.path("journal").join("000001.jsonl");
    let text = fs::read_to_string(&log).unwrap();
    let lines: Vec<_> = text.split_inclusive('\n').collect();
    let last = lines.iter().position(|l| l.contains("\"accepted\":{"));
    fs::write(&log, lines[..=last.unwrap()].concat()).unwrap();
    assert!(Journal::open::<Event>(&host.path("journal")).is_err());
    // Recover the complete prefix as of the crash, before later acknowledgements.
    fs::write(marker, initial).unwrap();
    let recovered = Journal::open::<Event>(&host.path("journal")).unwrap();
    assert!(recovered.events.starts_with(&events[..=accepted]));
    assert!(
        !recovered
            .events
            .iter()
            .any(|e| matches!(e, Event::Committed { .. }))
    );
    drop(recovered);
    // The ledger is as it was when the grant was allocated.
    let ledger = host.config.ledger.path();
    let full = fs::read_to_string(ledger).unwrap();
    let before: Vec<_> = full.split_inclusive('\n').take(allocated + 1).collect();
    fs::write(ledger, before.concat()).unwrap();
    let opened = Fleet::open(host.config.clone());
    assert!(matches!(opened, Err(Error::Unmeasurable(_))));

    // Control: with all that was spent.
    fs::write(ledger, full).unwrap();
    let fleet = host.open();
    assert_eq!(fleet.reconciled().commits_finished, 1);
    let grants = fleet.job(&id("a")).unwrap().grants;
    assert_eq!(grants[&Epoch::FIRST], Some(spent));
}

#[test]
fn an_artifact_that_is_too_large_is_only_the_fault_of_its_branch() {
    let host = Host::new();
    let fleet = host.open();
    let source = host.dir.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("out"), vec![b'x'; 3 * MIB as usize / 2]).unwrap();
    let mut spec = job("a", "x");
    spec.source = Some(source.clone());
    spec.branches = vec![branch(&["echo x"]), branch(&["rm out", "write out x"])];
    fleet.submit(spec).unwrap();
    let done = reach(&fleet, "a", Phase::Done);
    assert_eq!(done.epoch, Epoch::FIRST, "at the first attempt");
    let node = fleet.state().nodes["a-1-0"].clone();
    assert_eq!(node.verdict, Verdict::Failed);
    assert!(node.why.contains("no room"), "{}", node.why);

    // Alone, it fails for good, and nobody pays for a verifier.
    is_free(&host, &fleet);
    let before = host.spent();
    let mut spec = job("b", "x");
    spec.source = Some(source);
    fleet.submit(spec).unwrap();
    let held = reach(&fleet, "b", Phase::Held);
    assert!(held.reason.contains("no room"), "{}", held.reason);
    is_free(&host, &fleet);
    assert_eq!(host.spent(), before);
}

/// Give a manager two jobs, an event for the first of them, and then `rest`. Returns what it
/// has reported, and why it has failed, if it has.
fn serve(rest: impl FnOnce(&Order) -> Vec<u8>) -> (Vec<Report>, Option<String>) {
    let host = Host::new();
    let kernel = host.dir.path().join("kernel");
    fs::write(&kernel, &host.config.kernel).unwrap();
    let open = Order::Open(Box::new(Plan {
        root: host.config.root.clone(),
        ledger: host.config.ledger.path().into(),
        kernel,
        settings: Settings {
            grant_jti: "fleet".into(),
            limits: host.config.limits,
            models: Vec::new(),
            rules: BTreeMap::new(),
            pool_heap: 0,
            lease_ms: None,
        },
        jobs: vec![waiting("a", "go"), waiting("b", "never")],
    }));
    let mut orders = Vec::new();
    open.write(&mut orders).unwrap();
    Order::Signal("go".into()).write(&mut orders).unwrap();
    orders.extend(rest(&open));
    let mut out = Vec::new();
    let input = std::io::Cursor::new(orders);
    let served = ivm_lifecycle::host::serve(input, &mut out, host.config.worker.clone());
    let mut out = &out[..];
    let reports = std::iter::from_fn(|| Report::read(&mut out).ok()).collect();
    (reports, served.err().map(|e| e.to_string()))
}

#[test]
fn a_manager_does_not_wait_for_events_that_nobody_can_tell_it_of() {
    let (reports, failure) = serve(|_| Vec::new());
    assert_eq!(failure, None);
    assert!(matches!(reports.last(), Some(Report::Ended(_))));
    let phases = reports.iter().rev().find_map(|r| match r {
        Report::Phases(phases) => Some(phases),
        _ => None,
    });
    // What has arrived before the end was still done.
    let expected = [(id("a"), Phase::Done), (id("b"), Phase::Suspended)];
    assert_eq!(*phases.unwrap(), BTreeMap::from(expected));

    let (reports, failure) = serve(|_| b"this is no order".to_vec());
    assert!(failure.unwrap().contains("not readable"));
    assert!(!matches!(reports.last(), Some(Report::Ended(_))));
    let twice = |open: &Order| {
        let mut bytes = Vec::new();
        open.write(&mut bytes).unwrap();
        bytes
    };
    let (_, failure) = serve(twice);
    assert!(failure.unwrap().contains("open already"));
    // An order that was cut off is not the end of them.
    let cut = |_: &Order| {
        let mut bytes = Vec::new();
        Order::Signal("never".into()).write(&mut bytes).unwrap();
        bytes.pop();
        bytes
    };
    let (reports, failure) = serve(cut);
    assert!(failure.unwrap().contains("not readable"));
    assert!(!matches!(reports.last(), Some(Report::Ended(_))));
}
