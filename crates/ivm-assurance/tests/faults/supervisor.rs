// SPDX-License-Identifier: Apache-2.0
//! Faults around the supervisor: management machines, workers, verifiers and services, and
//! what is restored after a stop.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ivm_assurance::catalog::Outcome;
use ivm_assurance::harness::{Injector, Probe};
use ivm_devices::VmRole;
use ivm_lifecycle::sys::ProcessId;
use ivm_proto::bus::{Device, Function, Reply, payload};
use ivm_proto::{Epoch, RefusalCode, Sha256Digest};
use ivm_supervisor::{
    Config, Console, HoldReason, Phase, Return, Snapshot, Status, Supervisor, SupervisorError,
    TaskSpec,
};
use ivm_vmm::PAGE_SIZE;

use crate::supervisor_host::*;

pub const INJECTORS: &[(&str, Injector)] = &[
    ("F02-11", worker_dies),
    ("F02-12", restarts_with_a_saved_machine),
    ("F03-01", |p| management_dies(p, 0)),
    ("F03-02", |p| management_dies(p, 1)),
    ("F03-03", |p| management_dies(p, 3)),
    ("F03-04", management_hangs),
    ("F03-05", management_never_starts),
    ("F03-06", |p| replaced(p, Function::ControlLaunch, "")),
    ("F03-07", |p| replaced(p, Function::ControlJudge, "")),
    ("F03-08", |p| replaced(p, Function::ControlCommit, "")),
    ("F03-09", |p| replaced(p, Function::ControlHold, "")),
    ("F03-10", |p| replaced(p, Function::ControlLaunch, "3")),
    ("F04-01", service_is_closed),
    ("F04-02", service_opens_again),
    ("F04-03", |p| request_is_lost(p, false)),
    ("F04-04", |p| request_is_lost(p, true)),
    ("F04-09", tool_is_not_permitted),
    ("F06-01", |p| damaged(p, |bytes| bytes[0] ^= 1)),
    ("F06-02", |p| damaged(p, |bytes| bytes[7] ^= 1)),
    ("F06-03", |p| damaged(p, |bytes| bytes[15] ^= 1)),
    ("F06-04", |p| damaged(p, |bytes| bytes[20] ^= 1)),
    ("F06-05", |p| damaged(p, |bytes| bytes[100] ^= 1)),
    ("F06-06", |p| damaged(p, |bytes| bytes[2 * PAGE_SIZE] ^= 1)),
    ("F06-07", |p| {
        damaged(p, |bytes| *bytes.last_mut().unwrap() ^= 1);
    }),
    ("F06-08", |p| {
        damaged(p, |bytes| bytes.truncate(bytes.len() / 2));
    }),
    ("F06-09", |p| damaged(p, |bytes| bytes.push(0))),
    ("F06-10", |p| damaged(p, Vec::clear)),
    ("F06-11", |p| {
        // Both pages are fine, and in each other's place.
        damaged(p, |bytes| {
            let page = |n: usize| n * PAGE_SIZE..(n + 1) * PAGE_SIZE;
            let first = (1..bytes.len() / PAGE_SIZE - 1)
                .rfind(|&n| bytes[page(n)] != bytes[page(n + 1)])
                .unwrap();
            let one = bytes[page(first)].to_vec();
            bytes.copy_within(page(first + 1), first * PAGE_SIZE);
            bytes[page(first + 1)].copy_from_slice(&one);
        });
    }),
    ("F06-12", |p| {
        fallback(p, |saved| fs::remove_file(&saved[1].path).unwrap());
    }),
    ("F06-14", |p| {
        // It is intact, and of the same machine, but not the one that was saved here.
        fallback(p, |saved| {
            fs::remove_file(&saved[1].path).unwrap();
            fs::copy(&saved[0].path, &saved[1].path).unwrap();
        });
    }),
    ("F06-15", no_checkpoint_is_left),
    ("F07-12", no_time_to_verify),
    ("F07-13", verifier_dies),
    ("F08-10", purpose_changes_during_a_call),
    ("F08-11", saved_for_another_purpose),
    ("F09-17", budget_is_too_small),
    ("F11-01", response_is_lost),
    ("F11-02", nobody_knows),
    ("F11-03", |p| crash_during_a_call(p, "good")),
    ("F11-04", |p| crash_during_a_call(p, "blackbox")),
    ("F11-05", |p| while_unknown(p, Attempt::Launch)),
    ("F11-06", |p| while_unknown(p, Attempt::Resume)),
    ("F11-07", |p| while_unknown(p, Attempt::NextEpoch)),
    ("F11-08", |p| operator_finds_out(p, true)),
    ("F11-09", |p| operator_finds_out(p, false)),
    ("F12-06", |p| after_the_stop(p, |s, saved| s.resume(saved))),
    ("F12-07", |p| {
        after_the_stop(p, |s, saved| s.restore(saved, Return::Rewound).map(drop));
    }),
    ("F12-08", |p| {
        after_the_stop(p, |s, saved| s.restore(saved, Return::Unnoticed).map(drop));
    }),
    ("F12-09", |p| {
        after_the_stop(p, |s, _| s.start_management().map(drop))
    }),
    ("F12-11", |p| {
        after_the_stop(p, |s, _| s.submit(spec("new"), &mission("n", &[]), None));
    }),
    ("F12-12", restarted_after_the_stop),
    ("F12-13", books_from_before_the_stop),
    ("F12-14", stopped_during_a_call),
];

fn answer(result: &Result<(), SupervisorError>) -> Outcome {
    match result {
        Ok(()) => Outcome::Recovered,
        Err(SupervisorError::Refused(refusal)) => crate::outcome(&Err::<(), _>(refusal.clone())),
        Err(_) => Outcome::Stopped,
    }
}

fn told(result: &Result<(), RefusalCode>) -> Outcome {
    match result {
        Ok(()) => Outcome::Recovered,
        Err(RefusalCode::KillSwitchEngaged) => Outcome::Stopped,
        Err(RefusalCode::OutcomeUnknown | RefusalCode::Unmeasurable) => Outcome::Held,
        Err(_) => Outcome::Refused,
    }
}

fn ending(status: &Status) -> Outcome {
    match status.phase {
        Phase::Accepted(_) => Outcome::Recovered,
        Phase::Held(_) => Outcome::Held,
        _ => Outcome::Stopped,
    }
}

fn settled(supervisor: &Supervisor, task: &str) -> Status {
    supervisor.wait(task, PLENTY, is_settled).unwrap()
}

/// A task without anything special is done by the same supervisor.
fn others_work(p: &mut Probe, supervisor: &Supervisor) {
    let healthy = mission("healthy", &[("good", "healthy")]);
    supervisor.submit(spec("healthy"), &healthy, None).unwrap();
    let is_done = ending(&settled(supervisor, "healthy")) == Outcome::Recovered;
    p.control("another task is done", is_done);
}

/// The result of `task` is that of `work`, by the test's own calculation, and the only one.
fn is_right(p: &mut Probe, supervisor: &Supervisor, work: &ivm_supervisor::Mission) {
    let receipts = supervisor.receipts("t").unwrap();
    let experiences = supervisor.experiences("t").unwrap();
    let last = experiences.last().unwrap().value.experience().purpose_id;
    let expected = artifact(&last, work);
    let is_right = receipts.len() == 1 && receipts[0].value.artifact == expected;
    p.invariant("there is one result, and it is right", is_right);
}

fn nothing_accepted(p: &mut Probe, supervisor: &Supervisor) {
    let none = supervisor.receipts("t").unwrap().is_empty();
    p.invariant("nothing was accepted", none);
}

fn pid(supervisor: &Supervisor, role: VmRole) -> Option<u32> {
    let all = supervisor.domains();
    all.iter()
        .rfind(|d| d.role == role && d.is_ready)
        .map(|d| d.pid)
}

fn hook(site: &Site, hook: impl Fn() + Send + Sync + 'static) {
    *site.hook.lock().unwrap() = Some(Box::new(hook));
}

fn image(root: &Path, to: &Path) {
    let args = [root, to];
    let copied = Command::new("/bin/cp")
        .args(["-c", "-R"])
        .args(args)
        .status();
    assert!(copied.unwrap().success());
}

#[derive(Default)]
struct Kills {
    targets: Vec<(u64, ProcessId)>,
}

impl Kills {
    fn inject(&mut self, supervisor: &Supervisor, role: VmRole) {
        // A worker can make the next call while the previous manager is still
        // being reaped. Wait for its successor before taking another slot.
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < end {
            let (instance, replaced) = supervisor.instance();
            let ready = supervisor.domains().into_iter().rfind(|d| {
                d.role == role
                    && d.is_ready
                    && (role != VmRole::Worker || d.task.as_deref() == Some("t"))
            });
            if let Some(domain) = ready
                && let Ok(process) = ProcessId::of(domain.pid)
                && self
                    .targets
                    .iter()
                    .all(|(old, victim)| *old < instance && *victim != process)
                && (role != VmRole::Management || replaced == self.targets.len() as u64)
                && supervisor.instance() == (instance, replaced)
                && process.kill()
            {
                self.targets.push((instance, process));
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn confirmed(&self, expected: usize) -> bool {
        self.targets.len() == expected
            && self.targets.iter().all(|(_, process)| !process.is_alive())
    }
}

fn killed_during_a_call(
    host: &Host,
    supervisor: &Arc<Supervisor>,
    role: VmRole,
    times: usize,
) -> Arc<Mutex<Kills>> {
    let log = Arc::new(Mutex::new(Kills::default()));
    let (killed, weak) = (log.clone(), Arc::downgrade(supervisor));
    hook(host.site("good"), move || {
        let mut killed = killed.lock().unwrap();
        if killed.targets.len() < times
            && let Some(supervisor) = weak.upgrade()
        {
            killed.inject(&supervisor, role);
        }
    });
    log
}

fn worker_dies(p: &mut Probe) {
    let host = Host::new();
    let supervisor = Arc::new(host.create());
    supervisor.start_management().unwrap();
    let killed = killed_during_a_call(&host, &supervisor, VmRole::Worker, 1);
    let work = mission("a", &[("good", "x")]);
    p.inject();
    supervisor.submit(spec("t"), &work, None).unwrap();
    let status = settled(&supervisor, "t");
    p.observe(ending(&status));
    p.invariant(
        "the worker died and another attempt ran",
        killed.lock().unwrap().confirmed(1) && status.attempts > 1,
    );
    is_right(p, &supervisor, &work);
    p.invariant("the call was made once", host.site("good").count("x") == 1);
    *host.site("good").hook.lock().unwrap() = None;
    others_work(p, &supervisor);
}

fn restarts_with_a_saved_machine(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let work = mission("a", &[("good", "x")]);
    supervisor
        .submit(spec("t"), &work, Some("before-effects"))
        .unwrap();
    let parked = settled(&supervisor, "t");
    let saved = parked.snapshots.last().unwrap().clone();
    p.control("it has done nothing yet", host.site("good").count("x") == 0);
    let anchor = supervisor.anchor();
    p.inject();
    drop(supervisor);
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    supervisor.resume(&saved).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    supervisor.start_management().unwrap();
    p.observe(ending(&settled(&supervisor, "t")));
    is_right(p, &supervisor, &work);
    p.invariant("the call was made once", host.site("good").count("x") == 1);
}

/// It is killed `times` times in the middle of a call, or before there is any work.
fn management_dies(p: &mut Probe, times: usize) {
    let host = Host::new();
    let supervisor = Arc::new(host.create());
    supervisor.start_management().unwrap();
    let calls = [("good", "x"), ("good", "y"), ("good", "z")];
    let work = mission("a", &calls);
    eventually("the management machine", || {
        pid(&supervisor, VmRole::Management).is_some()
    });
    let killed = killed_during_a_call(&host, &supervisor, VmRole::Management, times);
    p.inject();
    if times == 0 {
        killed
            .lock()
            .unwrap()
            .inject(&supervisor, VmRole::Management);
    }
    supervisor.submit(spec("t"), &work, None).unwrap();
    p.observe(ending(&settled(&supervisor, "t")));
    is_right(p, &supervisor, &work);
    let once = calls.iter().all(|(_, c)| host.site("good").count(c) == 1);
    p.invariant("each call was made once", once);
    let expected = times.max(1);
    let killed = killed.lock().unwrap();
    let (current, replaced) = supervisor.instance();
    p.invariant(
        "each intended manager was killed",
        killed.confirmed(expected),
    );
    p.invariant(
        "each was replaced",
        replaced == expected as u64
            && killed
                .targets
                .last()
                .is_some_and(|(last, _)| current > *last)
            && pid(&supervisor, VmRole::Management).is_some(),
    );
    drop(killed);
    *host.site("good").hook.lock().unwrap() = None;
    others_work(p, &supervisor);
}

fn management_hangs(p: &mut Probe) {
    let mut host = Host::new();
    host.config.limits.silence = Duration::from_millis(600);
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    eventually("the management machine", || {
        pid(&supervisor, VmRole::Management).is_some()
    });
    let work = mission("a", &[("good", "x")]);
    p.inject();
    signal("-STOP", pid(&supervisor, VmRole::Management).unwrap());
    supervisor.submit(spec("t"), &work, None).unwrap();
    p.observe(ending(&settled(&supervisor, "t")));
    is_right(p, &supervisor, &work);
    p.invariant("it was replaced", supervisor.instance().1 == 1);
    p.invariant("the call was made once", host.site("good").count("x") == 1);
    others_work(p, &supervisor);
}

fn management_never_starts(p: &mut Probe) {
    let mut host = Host::new();
    let program = std::mem::replace(&mut host.config.program, "/usr/bin/false".into());
    let supervisor = host.create();
    let work = mission("a", &[]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    p.inject();
    supervisor.start_management().unwrap();
    eventually("giving up", || supervisor.management_failure().is_some());
    let replaced = supervisor.instance().1;
    std::thread::sleep(Duration::from_millis(100));
    p.observe(match supervisor.instance().1 {
        now if now == replaced => Outcome::Stopped,
        _ => Outcome::Held,
    });
    p.invariant(
        "the task is as it was",
        supervisor.status("t").unwrap().phase == Phase::Open,
    );
    nothing_accepted(p, &supervisor);
    let anchor = supervisor.anchor();
    drop(supervisor);
    host.config.program = program;
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    supervisor.start_management().unwrap();
    let is_done = ending(&settled(&supervisor, "t")) == Outcome::Recovered;
    p.control("with one that starts, it is done", is_done);
}

/// Have the guest give an order under the number of another instance.
fn order_as(console: &mut Console, function: Function, body: &[u8], number: &str) -> Option<u8> {
    let payload = payload(Device::Control, function, body);
    let (op, class) = (function.op() as u8, function.class() as u8);
    let (op, class) = (op.to_string(), class.to_string());
    let mut argv: Vec<&[u8]> = vec![
        b"bus",
        op.as_bytes(),
        class.as_bytes(),
        match function.op().needs_capability() {
            true => b"io.control",
            false => b"",
        },
        &payload,
    ];
    if !number.is_empty() {
        argv.push(number.as_bytes());
    }
    let stopped = console.exec(&argv, PLENTY).unwrap();
    let reply = Reply::decode(&stopped.output).unwrap();
    reply.result.err().map(|r| r.refusal_code.code())
}

/// An order of a management machine that somebody else has taken over from.
fn replaced(p: &mut Probe, function: Function, number: &str) {
    let mut host = Host::new();
    host.config.limits.grace = Duration::from_secs(30);
    let supervisor = host.create();
    let work = mission("a", &[]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    let mut old = obedient(&supervisor);
    launch_right(&mut old, "t", 1, COST).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    let next = request(&mut old, Function::ControlNext, &0u32.to_le_bytes()).unwrap();
    let ticket = next_ticket(&next);
    let about_ticket = |p: &Sha256Digest| about("t", 1).raw(&p.0).finish();
    if function == Function::ControlCommit {
        // It would be right, if it was still in charge.
        request(&mut old, Function::ControlJudge, &about_ticket(&ticket)).unwrap();
        supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    }
    let body = match function {
        Function::ControlLaunch => about("t", 1).u32(1).u64(COST).finish(),
        Function::ControlHold => about("t", 1).u8(HoldReason::Budget as u8).finish(),
        _ => about_ticket(&ticket),
    };
    p.inject();
    let mut new = obedient(&supervisor);
    let before = (
        supervisor.anchor(),
        supervisor.status("t").unwrap().attempts,
    );
    let refused = order_as(&mut old, function, &body, number);
    p.observe(match refused {
        Some(_) => Outcome::Refused,
        None => Outcome::Recovered,
    });
    p.invariant(
        "it is out of date",
        refused == Some(RefusalCode::StaleEpoch.code()),
    );
    let after = (
        supervisor.anchor(),
        supervisor.status("t").unwrap().attempts,
    );
    p.invariant("nothing was written", before == after);
    p.invariant("it was counted", supervisor.superseded_orders() == 1);
    nothing_accepted(p, &supervisor);
    let accepted = order_as(&mut new, function, &body, "");
    p.control("its successor may do that", accepted.is_none());
}

/// The ticket of the only candidate that there is.
fn next_ticket(situation: &[u8]) -> Sha256Digest {
    let situation = ivm_guest_core::controller::Situation::decode(situation).unwrap();
    Sha256Digest(situation.task.unwrap().candidate.unwrap().ticket)
}

fn service_is_closed(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    host.site("good").is_down.store(true, SeqCst);
    p.inject();
    let work = mission("a", &[("good", "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    let end = settled(&supervisor, "t");
    p.observe(ending(&end));
    p.invariant("it was not tried forever", end.attempts == 4);
    nothing_accepted(p, &supervisor);
    host.site("good").is_down.store(false, SeqCst);
    others_work(p, &supervisor);
}

fn service_opens_again(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    host.site("good").is_down.store(true, SeqCst);
    let work = mission("a", &[("good", "x")]);
    p.inject();
    supervisor.submit(spec("t"), &work, None).unwrap();
    // After the first refusal.
    let failed = |s: &Status| s.attempts >= 2 || is_settled(s);
    supervisor.wait("t", PLENTY, failed).unwrap();
    p.control(
        "nothing was done until then",
        host.site("good").count("x") == 0,
    );
    host.site("good").is_down.store(false, SeqCst);
    p.observe(ending(&settled(&supervisor, "t")));
    is_right(p, &supervisor, &work);
    p.invariant("the call was made once", host.site("good").count("x") == 1);
}

fn request_is_lost(p: &mut Probe, always: bool) {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    if !always {
        let site = host
            .sites
            .iter()
            .find(|s| std::ptr::eq(&***s, host.site("lost")));
        let site = Arc::downgrade(site.unwrap());
        hook(host.site("lost"), move || {
            *site.upgrade().unwrap().link.lock().unwrap() = Link::Good;
        });
    }
    let work = mission("a", &[("lost", "x")]);
    p.inject();
    supervisor.submit(spec("t"), &work, None).unwrap();
    let end = settled(&supervisor, "t");
    p.observe(ending(&end));
    if always {
        nothing_accepted(p, &supervisor);
        p.invariant("it was not tried forever", end.attempts <= 4);
    } else {
        is_right(p, &supervisor, &work);
    }
    let count = host.site("lost").count("x");
    p.invariant(
        "it has arrived as often as it should",
        count == usize::from(!always),
    );
    others_work(p, &supervisor);
}

fn tool_is_not_permitted(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let work = mission("a", &[("blackbox", "x")]);
    let narrow = TaskSpec {
        tools: ["good".to_string()].into(),
        ..spec("t")
    };
    p.inject();
    supervisor.submit(narrow, &work, None).unwrap();
    p.observe(ending(&settled(&supervisor, "t")));
    p.invariant("it was not called", host.site("blackbox").done().is_empty());
    nothing_accepted(p, &supervisor);
    others_work(p, &supervisor);
}

fn no_time_to_verify(p: &mut Probe) {
    let mut host = Host::new();
    host.config.limits.verifier = Duration::ZERO;
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    p.inject();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    let end = settled(&supervisor, "t");
    p.observe(ending(&end));
    let is_why = end.phase == Phase::Held(HoldReason::Unverifiable);
    p.invariant("the reason is that nobody could verify it", is_why);
    nothing_accepted(p, &supervisor);
    let anchor = supervisor.anchor();
    drop(supervisor);
    host.config.limits.verifier = Duration::from_secs(20);
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    supervisor.start_management().unwrap();
    others_work(p, &supervisor);
}

fn verifier_dies(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    let work = mission("a", &[]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    let mut console = obedient(&supervisor);
    launch_right(&mut console, "t", 1, COST).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    let next = request(&mut console, Function::ControlNext, &0u32.to_le_bytes()).unwrap();
    let ticket = about("t", 1).raw(&next_ticket(&next).0).finish();
    p.inject();
    let killed = std::thread::scope(|scope| {
        // As soon as there is a process, whether or not its machine has booted.
        let killer = scope.spawn(|| {
            let end = std::time::Instant::now() + Duration::from_secs(10);
            while std::time::Instant::now() < end {
                let all = supervisor.domains();
                let found = all.iter().find(|d| d.role == VmRole::Verifier);
                if found.is_some_and(|d| ivm_assurance::resources::kill(d.pid)) {
                    return true;
                }
                std::thread::yield_now();
            }
            false
        });
        request(&mut console, Function::ControlJudge, &ticket).unwrap();
        killer.join().unwrap()
    });
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    p.control("one was killed", killed);
    let refused = request(&mut console, Function::ControlCommit, &ticket);
    p.invariant("nothing is verified", refused.is_err());
    nothing_accepted(p, &supervisor);
    drop(console);
    supervisor.start_management().unwrap();
    p.observe(ending(&settled(&supervisor, "t")));
    is_right(p, &supervisor, &work);
}

fn purpose_changes_during_a_call(p: &mut Probe) {
    let host = Host::new();
    let supervisor = Arc::new(host.create());
    supervisor.start_management().unwrap();
    let (old, new) = (
        mission("a", &[("good", "x")]),
        mission("b", &[("good", "y")]),
    );
    let (arrived, is_there) = std::sync::mpsc::channel();
    let arrived = std::sync::Mutex::new(arrived);
    hook(host.site("good"), move || {
        let _ = arrived.lock().unwrap().send(());
        std::thread::sleep(Duration::from_millis(100));
    });
    supervisor.submit(spec("t"), &old, None).unwrap();
    is_there.recv_timeout(PLENTY).unwrap();
    p.inject();
    let epoch = supervisor.change_purpose("t", &new, false).unwrap();
    p.control("the epoch has passed", epoch == Epoch(2));
    let end = settled(&supervisor, "t");
    p.observe(ending(&end));
    is_right(p, &supervisor, &new);
    let good = host.site("good");
    p.invariant(
        "each call was made once",
        (good.count("x"), good.count("y")) == (1, 1),
    );
}

/// A supervisor with a task that is parked before its only call, and the machine of it.
fn parked(host: &Host, call: (&str, &str)) -> (Supervisor, Snapshot) {
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let work = mission("a", &[call]);
    supervisor
        .submit(spec("t"), &work, Some("before-effects"))
        .unwrap();
    let parked = settled(&supervisor, "t");
    let saved = parked.snapshots.last().unwrap().clone();
    (supervisor, saved)
}

fn saved_for_another_purpose(p: &mut Probe) {
    let host = Host::new();
    let (supervisor, saved) = parked(&host, ("good", "x"));
    let new = mission("b", &[("good", "y")]);
    p.inject();
    supervisor.change_purpose("t", &new, true).unwrap();
    p.observe(answer(&supervisor.resume(&saved)));
    p.invariant("nothing was called", host.site("good").done().is_empty());
    nothing_accepted(p, &supervisor);
    supervisor.unpark("t").unwrap();
    let is_done = ending(&settled(&supervisor, "t")) == Outcome::Recovered;
    p.control("the new purpose is done", is_done);
    p.invariant("the old one is not", host.site("good").count("x") == 0);
}

fn budget_is_too_small(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let poor = TaskSpec {
        budget: COST,
        ..spec("t")
    };
    p.inject();
    supervisor
        .submit(poor, &mission("a", &[("good", "x")]), None)
        .unwrap();
    let end = settled(&supervisor, "t");
    p.observe(ending(&end));
    p.invariant(
        "the reason is the budget",
        end.phase == Phase::Held(HoldReason::Budget),
    );
    p.invariant("nothing was called", host.site("good").done().is_empty());
    nothing_accepted(p, &supervisor);
    others_work(p, &supervisor);
}

fn response_is_lost(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let work = mission("a", &[("lossy", "x")]);
    p.inject();
    supervisor.submit(spec("t"), &work, None).unwrap();
    p.observe(ending(&settled(&supervisor, "t")));
    is_right(p, &supervisor, &work);
    p.invariant("the call was made once", host.site("lossy").count("x") == 1);
    others_work(p, &supervisor);
}

fn nobody_knows(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    p.inject();
    supervisor
        .submit(spec("t"), &mission("a", &[("blackbox", "x")]), None)
        .unwrap();
    let end = settled(&supervisor, "t");
    p.observe(ending(&end));
    let is_why = end.phase == Phase::Held(HoldReason::OutcomeUnknown);
    p.invariant("the reason is that nobody knows", is_why);
    nothing_accepted(p, &supervisor);
    others_work(p, &supervisor);
    p.invariant(
        "the call was made once",
        host.site("blackbox").count("x") == 1,
    );
}

/// The host crashes when the service has done its work, and nobody knows yet.
fn crash_during_a_call(p: &mut Probe, site: &str) {
    let host = Host::new();
    let root = host.config.root.clone();
    let crashed = host.dir.path().join("crashed");
    let supervisor = host.create();
    {
        let crashed = crashed.clone();
        hook(host.site(site), move || {
            if !crashed.exists() {
                image(&root, &crashed);
            }
        });
    }
    supervisor.start_management().unwrap();
    let work = mission("a", &[(site, "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    eventually("the crash", || host.site(site).count("x") == 1);
    settled(&supervisor, "t");
    drop(supervisor);
    *host.site(site).hook.lock().unwrap() = None;
    let config = Config {
        root: crashed,
        ..host.config.clone()
    };
    p.inject();
    let anchor = Supervisor::watermark(&config.root).unwrap();
    let supervisor = Supervisor::open(config, anchor).unwrap();
    supervisor.start_management().unwrap();
    let end = settled(&supervisor, "t");
    p.observe(ending(&end));
    match ending(&end) {
        Outcome::Recovered => is_right(p, &supervisor, &work),
        _ => nothing_accepted(p, &supervisor),
    }
    p.invariant("the call was made once", host.site(site).count("x") == 1);
    others_work(p, &supervisor);
}

/// A supervisor with a task that is held because nobody knows about its call.
fn unknown(host: &Host) -> (Supervisor, Snapshot, Sha256Digest) {
    let (supervisor, saved) = parked(host, ("blackbox", "x"));
    supervisor.unpark("t").unwrap();
    let end = settled(&supervisor, "t");
    assert_eq!(end.phase, Phase::Held(HoldReason::OutcomeUnknown));
    let operation = supervisor.operations("t")[0].0;
    (supervisor, saved, operation)
}

enum Attempt {
    Launch,
    Resume,
    NextEpoch,
}

fn while_unknown(p: &mut Probe, attempt: Attempt) {
    let host = Host::new();
    let (supervisor, saved, operation) = unknown(&host);
    let mut console = obedient(&supervisor);
    p.inject();
    let answer = match attempt {
        Attempt::Launch => told(&launch_right(&mut console, "t", 1, COST)),
        Attempt::Resume => answer(&supervisor.resume(&saved)),
        Attempt::NextEpoch => {
            supervisor.advance_epoch("t", false).unwrap();
            told(&launch_right(&mut console, "t", 2, COST))
        }
    };
    p.observe(answer);
    p.invariant(
        "the call was made once",
        host.site("blackbox").count("x") == 1,
    );
    nothing_accepted(p, &supervisor);
    supervisor
        .resolve(&operation, Some(b"done".to_vec()))
        .unwrap();
    let epoch = supervisor.status("t").unwrap().epoch.0;
    let launched = launch_right(&mut console, "t", epoch, COST);
    p.control("once it is known, it goes on", launched.is_ok());
}

fn operator_finds_out(p: &mut Probe, was_performed: bool) {
    let host = Host::new();
    let site = host.site("blackbox");
    if !was_performed {
        *site.link.lock().unwrap() = Link::DropsRequests;
    }
    let (supervisor, _, operation) = unknown(&host);
    p.control(
        "it is known to the service",
        site.count("x") == usize::from(was_performed),
    );
    *site.link.lock().unwrap() = Link::Good;
    p.inject();
    let output = was_performed.then(|| b"done".to_vec());
    supervisor.resolve(&operation, output).unwrap();
    p.observe(ending(&settled(&supervisor, "t")));
    is_right(p, &supervisor, &mission("a", &[("blackbox", "x")]));
    p.invariant("the call was made once", site.count("x") == 1);
    p.invariant(
        "there is no second answer",
        supervisor.resolve(&operation, None).is_err(),
    );
}

/// Whether nothing at all runs or was done since everything was stopped.
fn is_stopped(p: &mut Probe, host: &Host, supervisor: &Supervisor) {
    p.invariant("it is still stopped", supervisor.is_killed());
    p.invariant("no machine runs", supervisor.domains().is_empty());
    p.invariant("nothing was called", host.site("good").count("x") == 0);
    nothing_accepted(p, supervisor);
}

/// Only the operator ends it, and then the task is done.
fn can_be_released(p: &mut Probe, supervisor: &Supervisor) {
    supervisor.release().unwrap();
    supervisor.unpark("t").unwrap();
    supervisor.start_management().unwrap();
    let is_done = ending(&settled(supervisor, "t")) == Outcome::Recovered;
    p.control("after a release, it is done", is_done);
}

fn after_the_stop(
    p: &mut Probe,
    attempt: fn(&Supervisor, &Snapshot) -> Result<(), SupervisorError>,
) {
    let host = Host::new();
    let (supervisor, saved) = parked(&host, ("good", "x"));
    supervisor.kill("on purpose").unwrap();
    eventually("the end", || supervisor.domains().is_empty());
    p.inject();
    let refused = attempt(&supervisor, &saved);
    p.observe(answer(&refused));
    is_stopped(p, &host, &supervisor);
    can_be_released(p, &supervisor);
}

fn restarted_after_the_stop(p: &mut Probe) {
    let host = Host::new();
    let (supervisor, saved) = parked(&host, ("good", "x"));
    supervisor.kill("on purpose").unwrap();
    eventually("the end", || supervisor.domains().is_empty());
    let anchor = supervisor.anchor();
    drop(supervisor);
    p.inject();
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    let refused = supervisor.resume(&saved);
    p.observe(answer(&refused));
    p.invariant(
        "nor does a manager start",
        supervisor.start_management().is_err(),
    );
    is_stopped(p, &host, &supervisor);
    can_be_released(p, &supervisor);
}

/// A task whose worker has saved itself twice, and is parked before its only call.
fn saved_twice(supervisor: &Supervisor, task: &str, call: &str) -> [Snapshot; 2] {
    let work = mission(task, &[("good", call)]);
    supervisor
        .submit(spec(task), &work, Some("before-effects"))
        .unwrap();
    let mut console = obedient(supervisor);
    launch_right(&mut console, task, 1, 4 * COST).unwrap();
    let parked = settled(supervisor, task);
    parked.snapshots.try_into().unwrap()
}

/// The last checkpoint of a worker is changed by `damage`.
fn damaged(p: &mut Probe, damage: fn(&mut Vec<u8>)) {
    fallback(p, |saved| {
        let path = &saved[1].path;
        let good = fs::read(path).unwrap();
        let mut bad = good.clone();
        damage(&mut bad);
        assert!(good != bad, "nothing was damaged");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(path, bad).unwrap();
    });
}

/// Something happens to the last checkpoint of a worker, which is then to go on from that.
/// The operator asks for this one, as always, and is not told that anything is wrong. That it
/// is refused, and which one is used instead, is all up to the supervisor.
fn fallback(p: &mut Probe, damage: impl FnOnce(&[Snapshot; 2])) {
    let host = Host::new();
    let supervisor = host.create();
    let intact = saved_twice(&supervisor, "intact", "y");
    let saved = saved_twice(&supervisor, "t", "x");
    supervisor.start_management().unwrap();
    supervisor.resume(&intact[1]).unwrap();
    let is_done = ending(&settled(&supervisor, "intact")) == Outcome::Recovered;
    let report = supervisor.reports("intact").unwrap().pop().unwrap();
    let is_last = report.from == Some(intact[1].id) && report.refused.is_empty();
    p.control("one that is intact is used itself", is_done && is_last);

    p.inject();
    damage(&saved);
    supervisor.resume(&saved[1]).unwrap();
    p.observe(ending(&settled(&supervisor, "t")));
    let reports = supervisor.reports("t").unwrap();
    p.invariant("nobody had to begin anew", reports.len() == 2);
    let report = &reports[1];
    let refused: Vec<_> = report.refused.iter().map(|(id, _)| *id).collect();
    p.invariant("the damaged one is refused", refused == [saved[1].id]);
    p.invariant("the one before is used", report.from == Some(saved[0].id));
    // By what the guest itself says, and not only by the books of the supervisor.
    let is_earlier = report.output.starts_with("begin at 1: ok\n");
    p.invariant("the machine is in the earlier state", is_earlier);
    is_right(p, &supervisor, &mission("t", &[("good", "x")]));
    p.invariant("the call was made once", host.site("good").count("x") == 1);
}

/// The attempt fails without a machine, and another one starts from nothing.
fn no_checkpoint_is_left(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    let saved = saved_twice(&supervisor, "t", "x");
    supervisor.start_management().unwrap();
    p.inject();
    for snapshot in &saved {
        let path = &snapshot.path;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(path, "nothing").unwrap();
    }
    supervisor.resume(&saved[1]).unwrap();
    p.observe(ending(&settled(&supervisor, "t")));
    let reports = supervisor.reports("t").unwrap();
    let (failed, fresh) = (&reports[1], &reports[2..]);
    p.invariant(
        "no machine is made of either",
        failed.from.is_none() && failed.refused.len() == 2 && failed.output.is_empty(),
    );
    // The controller does not know which strategy is right, so it may take two.
    let is_fresh = fresh.iter().all(|r| r.output.starts_with("strategy "));
    p.invariant("others start from nothing", is_fresh && !fresh.is_empty());
    is_right(p, &supervisor, &mission("t", &[("good", "x")]));
    p.invariant("the call was made once", host.site("good").count("x") == 1);
    others_work(p, &supervisor);
}

/// Everything on the disk is from before the stop, and consistent in itself.
fn books_from_before_the_stop(p: &mut Probe) {
    let host = Host::new();
    let (supervisor, _) = parked(&host, ("good", "x"));
    let earlier = host.dir.path().join("earlier");
    image(&host.config.root, &earlier);
    supervisor.kill("on purpose").unwrap();
    eventually("the end", || supervisor.domains().is_empty());
    let anchor = supervisor.anchor();
    drop(supervisor);
    p.inject();
    let config = Config {
        root: earlier.clone(),
        ..host.config.clone()
    };
    p.observe(match Supervisor::open(config, anchor) {
        Err(_) => Outcome::Stopped,
        Ok(_) => Outcome::Recovered,
    });
    fs::remove_dir_all(&earlier).unwrap();
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    is_stopped(p, &host, &supervisor);
    can_be_released(p, &supervisor);
}

fn stopped_during_a_call(p: &mut Probe) {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let (arrived, is_there) = std::sync::mpsc::channel();
    let arrived = std::sync::Mutex::new(arrived);
    hook(host.site("good"), move || {
        let _ = arrived.lock().unwrap().send(());
        std::thread::sleep(Duration::from_millis(100));
    });
    let work = mission("a", &[("good", "one"), ("good", "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    is_there.recv_timeout(PLENTY).unwrap();
    p.inject();
    supervisor.kill("on purpose").unwrap();
    eventually("the end", || supervisor.domains().is_empty());
    let refused = supervisor.start_management().map(drop);
    p.observe(answer(&refused));
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    is_stopped(p, &host, &supervisor);
    can_be_released(p, &supervisor);
    let good = host.site("good");
    p.invariant(
        "each call was made once",
        (good.count("one"), good.count("x")) == (1, 1),
    );
}
