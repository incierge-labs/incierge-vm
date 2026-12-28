// SPDX-License-Identifier: Apache-2.0
//! What happens when something is gone: the management machine (L0-4, L0-5), a response, a
//! verifier, or the supervisor itself.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

use common::*;
use ivm_devices::VmRole;
use ivm_proto::bus::{Device, Function, Reply, payload};
use ivm_proto::wire::Writer;
use ivm_proto::{Epoch, RefusalCode, Reversibility, Verdict, WagGrant, WagLedger};
use ivm_supervisor::canon::{Canon, Outcome, Record};
use ivm_supervisor::{
    Config, Console, Ending, HoldReason, Lookup, Mission, Phase, Report, Return, Snapshot,
    Supervisor, SupervisorError, TaskSpec,
};

fn manager(supervisor: &Supervisor) -> u32 {
    let all = supervisor.domains();
    let mut managers = all.iter().filter(|d| d.role == VmRole::Management);
    managers.next_back().expect("there is one").pid
}

fn is_accepted(phase: &Phase) -> bool {
    matches!(phase, Phase::Accepted(_))
}

/// Copy everything of the supervisor as it is at this moment, like a power failure would
/// leave it.
fn image(root: &Path, to: &Path) {
    let copied = Command::new("/bin/cp")
        .args(["-c", "-R"])
        .args([root, to])
        .status()
        .unwrap();
    assert!(copied.success());
}

fn at(config: &Config, root: PathBuf) -> Config {
    Config {
        root,
        ..config.clone()
    }
}

#[test]
fn a_management_machine_that_crashes_is_replaced_and_its_task_goes_on() {
    let host = Host::new();
    let supervisor = Arc::new(host.create());
    supervisor.start_management().unwrap();
    // It dies while its worker is in the middle of a call.
    let killed = Arc::new(AtomicBool::new(false));
    let seen = {
        let (killed, supervisor) = (killed.clone(), Arc::downgrade(&supervisor));
        move || {
            if !killed.swap(true, SeqCst) {
                signal("-KILL", manager(&supervisor.upgrade().unwrap()));
            }
        }
    };
    *host.site("good").hook.lock().unwrap() = Some(Box::new(seen));
    let work = mission("a", &[("good", "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert!(killed.load(SeqCst));
    // Its successor has not started anything anew that was going on.
    assert_eq!((done.attempts, supervisor.instance()), (2, (3, 1)));
    assert_eq!(host.site("good").count("x"), 1);
    assert_eq!(supervisor.receipts("t").unwrap().len(), 1);
    *host.site("good").hook.lock().unwrap() = None;
}

#[test]
fn a_management_machine_that_hangs_is_replaced_and_ignored_when_it_comes_back() {
    let mut host = Host::new();
    host.config.limits.silence = Duration::from_millis(600);
    host.config.limits.grace = Duration::from_secs(30);
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    eventually("the management machine", || {
        supervisor.domains().iter().any(|d| d.is_ready)
    });
    let hung = manager(&supervisor);
    // Wait until it asks what there is to do, stop it, and then give it something. It has
    // the answer when it comes back, and knows nothing of what has happened since.
    std::thread::sleep(Duration::from_millis(400));
    signal("-STOP", hung);
    supervisor
        .submit(spec("t"), &mission("a", &[("good", "x")]), None)
        .unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    let (current, replaced) = supervisor.instance();
    assert_eq!((current, replaced), (3, 1));
    assert_eq!(supervisor.superseded_orders(), 0);

    signal("-CONT", hung);
    eventually("the old one", || supervisor.management_output(2).is_some());
    let output = supervisor.management_output(2).unwrap();
    let stale = RefusalCode::StaleEpoch.code();
    assert!(
        output.contains(&format!("control: launch t 1: refused {stale}")),
        "{output}"
    );
    assert!(
        output.ends_with(&format!("control: dismissed {stale}\n")),
        "{output}"
    );
    assert_eq!(supervisor.superseded_orders(), 1);
    // The one in charge is still the same, and nothing was done twice.
    assert_eq!(supervisor.instance(), (current, replaced));
    let status = supervisor.status("t").unwrap();
    assert_eq!((status.attempts, status.phase), (done.attempts, done.phase));
    assert_eq!(host.site("good").count("x"), 1);
}

#[test]
fn a_management_machine_that_is_replaced_while_it_boots_ends_before_it_is_in_charge() {
    let mut host = Host::new();
    // Nobody else ends it within the time that this test takes.
    host.config.limits.grace = 10 * PLENTY;
    let supervisor = host.create();
    // Stop one before it has booted, which it may have been too fast for.
    let (number, pid) = (0..50)
        .find_map(|_| {
            let number = supervisor.start_management().unwrap();
            let is_booting = |d: &ivm_supervisor::DomainInfo| !d.is_ready;
            let find = || supervisor.domains().into_iter().next_back();
            eventually("the process", || find().is_some());
            let pid = find().unwrap().pid;
            signal("-STOP", pid);
            // What it has said before that has been heard by then.
            std::thread::sleep(Duration::from_millis(50));
            if find().is_some_and(|d| d.pid == pid && is_booting(&d)) {
                return Some((number, pid));
            }
            supervisor.kill("too late").unwrap();
            eventually("the end", || supervisor.domains().is_empty());
            supervisor.release().unwrap();
            None
        })
        .expect("one is stopped in time");
    let next = supervisor.replace_management().unwrap();
    assert!(next > number);
    signal("-CONT", pid);
    eventually("the old one", || {
        supervisor.management_output(number).is_some()
    });
    let output = supervisor.management_output(number).unwrap();
    assert!(output.contains("was replaced by"), "{output}");
    eventually("its end", || {
        supervisor.domains().iter().all(|d| d.pid != pid)
    });
    // Control: the other one is in charge, and works.
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(supervisor.instance().0, next);
}

fn order(console: &mut Console, epoch: &str, strategy: u32) -> Result<(), RefusalCode> {
    let body = Writer::new().text("t").u64(1).u32(strategy).u64(COST);
    let payload = payload(Device::Control, Function::ControlLaunch, &body.finish());
    let argv: [&[u8]; 6] = [
        b"bus",
        b"2",
        b"1",
        b"io.control",
        &payload,
        epoch.as_bytes(),
    ];
    let stopped = console.exec(&argv, PLENTY).unwrap();
    let reply = Reply::decode(&stopped.output).unwrap();
    reply.result.map(drop).map_err(|r| r.refusal_code)
}

#[test]
fn a_management_machine_that_was_replaced_has_no_rights_whatever_it_claims() {
    let mut host = Host::new();
    host.config.limits.grace = Duration::from_secs(30);
    let supervisor = host.create();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    let mut old = obedient(&supervisor);
    // Control: it is in charge, and is only told that there is no such strategy.
    assert_eq!(order(&mut old, "", 99), Err(RefusalCode::InvalidRequest));

    let mut new = obedient(&supervisor);
    assert_eq!((old.instance(), new.instance()), (2, 3));
    // Under its own number, and under that of its successor.
    for number in ["", "2", "3", "4"] {
        let refused = order(&mut old, number, 1);
        assert_eq!(refused, Err(RefusalCode::StaleEpoch), "{number:?}");
    }
    assert_eq!(supervisor.superseded_orders(), 4);
    assert_eq!(supervisor.status("t").unwrap().attempts, 0);
    order(&mut new, "", 1).unwrap();
    assert_eq!(supervisor.status("t").unwrap().attempts, 1);

    // It stays so after a restart: the next one gets a number that nobody has had.
    drop((old, new));
    // The books change until its worker has ended.
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    let anchor = supervisor.anchor();
    drop(supervisor);
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    assert_eq!(supervisor.console().unwrap().instance(), 4);
}

#[test]
fn the_supervisor_gives_up_if_no_management_machine_ever_starts() {
    let mut host = Host::new();
    host.config.program = "/usr/bin/false".into();
    let supervisor = host.create();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    supervisor.start_management().unwrap();
    eventually("giving up", || supervisor.management_failure().is_some());
    let (_, replaced) = supervisor.instance();
    assert_eq!(replaced, 5);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(supervisor.instance().1, replaced);
    // The task has not suffered from it.
    assert_eq!(supervisor.status("t").unwrap().phase, Phase::Open);
}

#[test]
fn a_response_that_is_lost_is_looked_up_and_what_nobody_knows_is_held() {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    // Both have done what they were asked to, and have not said so. One can be asked.
    let known = mission("a", &[("lossy", "a")]);
    let unknown = mission("b", &[("blackbox", "b")]);
    supervisor.submit(spec("known"), &known, None).unwrap();
    supervisor.submit(spec("unknown"), &unknown, None).unwrap();
    // This one never got the first request, which it can tell.
    let lost = host.site("lost");
    let name = "t";
    let repaired = {
        let sites = host.sites.clone();
        move || {
            let lost = sites
                .iter()
                .find(|s| ivm_supervisor::ExternalService::name(&***s) == "lost");
            *lost.unwrap().link.lock().unwrap() = Link::Good;
        }
    };
    *lost.hook.lock().unwrap() = Some(Box::new(repaired));
    supervisor
        .submit(spec(name), &mission("c", &[("lost", "c")]), None)
        .unwrap();

    let done = supervisor.wait("known", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(host.site("lossy").count("a"), 1);

    // It was certainly not done, so it is done again.
    let done = supervisor.wait(name, PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(lost.count("c"), 1);
    assert_eq!(spent(&supervisor, "root"), 0);
    supervisor.advance_epoch(name, true).unwrap();
    assert_eq!(
        spent(&supervisor, name),
        2 * COST,
        "both requests were paid for"
    );

    let held = supervisor.wait("unknown", PLENTY, is_settled).unwrap();
    assert_eq!(held.phase, Phase::Held(HoldReason::OutcomeUnknown));
    assert_eq!(HoldReason::OutcomeUnknown.verdict(), Verdict::Unmeasurable);
    assert!(supervisor.receipts("unknown").unwrap().is_empty());
    let operations = supervisor.operations("unknown");
    let [(id, operation)] = &operations[..] else {
        panic!("{operations:?}");
    };
    assert!(matches!(operation.outcome, Outcome::Unknown(_)));
    assert_eq!(host.site("blackbox").count("b"), 1);
    // It stays held, until somebody has found out.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(supervisor.status("unknown").unwrap().phase, held.phase);
    supervisor
        .resolve(id, Some(b"I have looked".to_vec()))
        .unwrap();
    assert!(supervisor.resolve(id, None).is_err());
    let done = supervisor.wait("unknown", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(host.site("blackbox").count("b"), 1);
    *lost.hook.lock().unwrap() = None;
}

/// Work on task `t` without a controller, with the strategy that is right, up to the point
/// at which it is parked or has ended.
fn work_once(supervisor: &Supervisor) {
    let mut console = obedient(supervisor);
    let epoch = supervisor.status("t").unwrap().epoch.0;
    launch_right(&mut console, "t", epoch, 4 * COST).unwrap();
}

fn refusal(result: Result<(), SupervisorError>) -> RefusalCode {
    match result.unwrap_err() {
        SupervisorError::Refused(refusal) => refusal.refusal_code,
        other => panic!("{other}"),
    }
}

#[test]
fn a_saved_machine_gets_new_rights_only_for_what_is_still_wanted() {
    let host = Host::new();
    let supervisor = host.create();
    let old = mission("a", &[("good", "old")]);
    let park = Some("before-effects");
    supervisor.submit(spec("t"), &old, park).unwrap();
    work_once(&supervisor);
    let parked = supervisor.wait("t", PLENTY, is_settled).unwrap();
    // Everything that it was going to do outside is still ahead of it.
    let saved = parked.snapshots.last().unwrap();
    assert_eq!(
        (&saved.label[..], saved.epoch),
        ("before-effects", Epoch(1))
    );
    assert_eq!(host.site("good").done(), []);

    // Control: in another epoch, but for the same purpose, it does it.
    supervisor.advance_epoch("t", true).unwrap();
    supervisor.resume(saved).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    assert_eq!(host.site("good").count("old"), 1);

    // The same again, but nobody wants it any more by the time that it goes on.
    let old = mission("b", &[("good", "obsolete")]);
    supervisor.change_purpose("t", &old, true).unwrap();
    supervisor.unpark("t").unwrap();
    // It is not parked now, so it is held up in its call instead of before it.
    let (arrived, is_there) = std::sync::mpsc::channel();
    let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Mutex::new((arrived, may_go_on));
    *host.site("good").hook.lock().unwrap() = Some(Box::new(move || {
        let (arrived, may_go_on) = &*gate.lock().unwrap();
        arrived.send(()).unwrap();
        let _ = may_go_on.recv_timeout(PLENTY);
    }));
    work_once(&supervisor);
    is_there.recv_timeout(PLENTY).unwrap();
    let running = supervisor.status("t").unwrap();
    let saved = running.snapshots.last().unwrap();
    assert_eq!(
        (&saved.label[..], saved.epoch),
        ("before-effects", Epoch(3))
    );
    // The original is in the middle of it.
    let head = supervisor.ledger().head().unwrap();
    assert_eq!(refusal(supervisor.resume(saved)), RefusalCode::WrongState);
    assert_eq!(supervisor.ledger().head().unwrap(), head);
    go_on.send(()).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    *host.site("good").hook.lock().unwrap() = None;

    // A call that was never made, for a purpose that is replaced before it could be.
    let unmade = mission("c", &[("good", "never")]);
    supervisor.submit(spec("u"), &unmade, park).unwrap();
    supervisor.start_management().unwrap();
    let parked = supervisor.wait("u", PLENTY, is_settled).unwrap();
    assert_eq!(parked.phase, Phase::Parked);
    let saved = parked.snapshots.last().unwrap();
    let new = mission("d", &[("good", "new")]);
    supervisor.change_purpose("u", &new, true).unwrap();
    let head = supervisor.ledger().head().unwrap();
    // Not in the next epoch, nor in later ones, nor if the old purpose is back: that is a
    // new decision, and what the machine knows is from before it.
    let refused = |supervisor: &Supervisor| {
        assert_eq!(refusal(supervisor.resume(saved)), RefusalCode::StaleEpoch);
        let status = supervisor.status("u").unwrap();
        assert_eq!((status.attempts, status.phase), (0, Phase::Parked));
    };
    refused(&supervisor);
    assert_eq!(supervisor.ledger().head().unwrap(), head, "it got a grant");
    supervisor.advance_epoch("u", true).unwrap();
    refused(&supervisor);
    supervisor.change_purpose("u", &unmade, true).unwrap();
    refused(&supervisor);
    // Also not by a supervisor that was not there.
    let anchor = supervisor.anchor();
    drop(supervisor);
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    assert_eq!(refusal(supervisor.resume(saved)), RefusalCode::StaleEpoch);
    assert_eq!(host.site("good").count("never"), 0);
    // Control: the purpose itself is as good as any.
    supervisor.change_purpose("u", &new, false).unwrap();
    supervisor.start_management().unwrap();
    // Its workers are still made to park before their effects, also after the restart.
    let parked = supervisor.wait("u", PLENTY, is_settled).unwrap();
    assert_eq!((parked.phase, parked.attempts), (Phase::Parked, 1));
    assert_eq!(host.site("good").count("new"), 0);
    supervisor.unpark("u").unwrap();
    let done = supervisor.wait("u", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(host.site("good").count("new"), 1);
    assert_eq!(host.site("good").count("never"), 0);
    // What is done is done.
    let last = done.snapshots.last().unwrap();
    let code = refusal(supervisor.resume(last));
    assert_eq!(code, RefusalCode::AlreadyCommitted);
}

#[test]
fn a_ledger_that_was_put_back_within_an_epoch_is_noticed() {
    let host = Host::new();
    let root = host.dir.path().join("supervisor");
    let supervisor = host.create();
    // While the call is made, which was charged for in the epoch that is still going on.
    let during = host.dir.path().join("during");
    let hook = {
        let (root, during) = (root.clone(), during.clone());
        move || image(&root, &during)
    };
    *host.site("good").hook.lock().unwrap() = Some(Box::new(hook));
    let work = mission("a", &[("good", "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    work_once(&supervisor);
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    assert_eq!(supervisor.status("t").unwrap().epoch, Epoch(1));
    let grant = "t/1/1";
    assert_eq!(spent(&supervisor, grant), COST);
    let anchor = supervisor.anchor();
    drop(supervisor);

    for (name, root, anchor) in [
        ("after", &root, anchor),
        ("during", &during, Supervisor::watermark(&during).unwrap()),
    ] {
        let ledger = fs::read_to_string(root.join("canon/wag.jsonl")).unwrap();
        let lines: Vec<_> = ledger.split_inclusive('\n').collect();
        assert!(lines.len() > 5 && lines.iter().any(|l| l.contains("charge")));
        // Each of these is a ledger that was valid once, and that opens on its own.
        for len in 1..=lines.len() {
            let copy = host.dir.path().join(format!("{name}-{len}"));
            image(root, &copy);
            let path = copy.join("canon/wag.jsonl");
            fs::write(&path, lines[..len].concat()).unwrap();
            ivm_proto::WagLedger::open(&path).unwrap();
            let opened = Supervisor::open(at(&host.config, copy), anchor);
            assert_eq!(opened.is_ok(), len == lines.len(), "{name}: {len} records");
            if let Ok(supervisor) = opened {
                // Control: with all of it, both the call and what it has cost are there.
                assert_eq!(spent(&supervisor, grant), COST);
                assert_eq!(supervisor.operations("t").len(), 1);
            }
        }
    }
}

/// The worker's lines about one tool.
fn lines<'a>(report: &'a Report, tool: &str) -> Vec<&'a str> {
    let prefix = format!("{tool} at ");
    report
        .output
        .lines()
        .filter(|l| l.starts_with(&prefix))
        .collect()
}

#[test]
fn a_worker_that_is_put_back_in_the_same_epoch_repeats_nothing_outside() {
    let host = Host::new();
    let supervisor = host.create();
    let work = mission("a", &[("good", "g"), ("lossy", "l"), ("blackbox", "b")]);
    supervisor
        .submit(spec("t"), &work, Some("before-effects"))
        .unwrap();
    work_once(&supervisor);
    let parked = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert_eq!(parked.phase, Phase::Parked);
    let snapshot = parked.snapshots.last().unwrap();
    let count = |name: &str, payload: &str| host.site(name).count(payload);
    assert_eq!(
        (
            count("good", "g"),
            count("lossy", "l"),
            count("blackbox", "b")
        ),
        (0, 0, 0)
    );

    // It goes on from there three times, each time with a grant that is good, and as the
    // original. Only the books of the supervisor keep it from doing everything again.
    for time in 1..=3 {
        supervisor.resume(snapshot).unwrap();
        let end = supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
        let reports = supervisor.reports("t").unwrap();
        let report = reports.last().unwrap();
        assert_eq!(reports.len(), time + 1);
        // The first time, two responses are lost.
        let answer = match time {
            1 => format!("refused {}", RefusalCode::OutcomeUnknown.code()),
            _ => "ok".into(),
        };
        assert_eq!(lines(report, "good"), ["good at 1: ok"], "{time}");
        assert_eq!(lines(report, "lossy"), [format!("lossy at 1: {answer}")]);
        assert_eq!(
            lines(report, "blackbox"),
            [format!("blackbox at 1: {answer}")]
        );
        let grant = supervisor.ledger().status(&report.grant).unwrap();
        let expected = if time == 1 { 3 * COST } else { 0 };
        assert_eq!(grant.spent_micro_usd, expected, "{time}");
        let once = || {
            assert_eq!(
                (
                    count("good", "g"),
                    count("lossy", "l"),
                    count("blackbox", "b")
                ),
                (1, 1, 1)
            );
        };
        once();
        if time > 1 {
            assert_eq!(end.phase, Phase::Open);
            continue;
        }
        // One of them nobody can find out about, so it does not go on a second time until
        // somebody has. That is up to neither a controller nor whoever has the snapshot.
        assert_eq!(end.phase, Phase::Held(HoldReason::OutcomeUnknown));
        let head = supervisor.ledger().head().unwrap();
        let refused = refusal(supervisor.resume(snapshot));
        assert_eq!(refused, RefusalCode::OutcomeUnknown);
        assert_eq!(supervisor.ledger().head().unwrap(), head, "it got a grant");
        assert_eq!(supervisor.reports("t").unwrap().len(), reports.len());
        once();
        let operations = supervisor.operations("t");
        let mut open = operations.iter().filter(|(_, o)| o.outcome.is_open());
        let (id, operation) = open.next().unwrap();
        assert_eq!((&operation.tool[..], open.count()), ("blackbox", 0));
        supervisor.resolve(id, Some(b"done".to_vec())).unwrap();
    }
    // Even a grant that is still good does not help one that knows that it was put back.
    let again = supervisor.restore(snapshot, Return::Rewound).unwrap();
    let settled = format!("good at 1: refused {}", RefusalCode::GrantSettled.code());
    assert_eq!(lines(&again, "good"), [settled]);

    // Control: a service that is called without the supervisor does do it again. So the
    // counts above say something.
    use ivm_supervisor::ExternalService;
    let site = host.site("good");
    let id = site.done()[0].0.clone();
    site.perform(&id, b"g").unwrap();
    assert_eq!(site.count("g"), 2);
}

/// Nobody in here ever orders a hold, and what is ordered is wrong.
#[test]
fn what_nobody_knows_is_held_by_the_supervisor_and_no_order_gets_past_that() {
    let host = Host::new();
    let supervisor = host.create();
    let work = mission("a", &[("blackbox", "x"), ("blackbox", "y"), ("lossy", "z")]);
    let park = Some("before-effects");
    supervisor.submit(spec("t"), &work, park).unwrap();
    // Another one, which has nothing to do with it.
    supervisor
        .submit(spec("u"), &mission("b", &[]), None)
        .unwrap();
    work_once(&supervisor);
    let parked = supervisor.wait("t", PLENTY, is_settled).unwrap();
    let saved = parked.snapshots.last().unwrap().clone();
    let mut console = obedient(&supervisor);
    // Control: nothing is unknown yet, so it goes on.
    supervisor.resume(&saved).unwrap();
    let held = supervisor.wait("t", PLENTY, is_settled).unwrap();
    let is_held = Phase::Held(HoldReason::OutcomeUnknown);
    assert_eq!(held.phase, is_held);
    // What it has handed in was judged all the same.
    let verdicts = |supervisor: &Supervisor| -> Vec<_> {
        let all = supervisor.experiences("t").unwrap();
        all.iter().map(|a| a.value.verdict()).collect()
    };
    assert_eq!(verdicts(&supervisor), [Verdict::Pass]);

    let calls = || ["x", "y", "z"].map(|p| host.sites.iter().map(|s| s.count(p)).sum::<usize>());
    let refuse_all = |supervisor: &Supervisor, console: &mut Console, epoch: u64| {
        let head = supervisor.ledger().head().unwrap();
        let before = supervisor.status("t").unwrap();
        // More often than what makes a task unmanageable, which is not the reason here.
        for _ in 0..10 {
            let refused = launch_right(console, "t", epoch, COST);
            assert_eq!(refused, Err(RefusalCode::OutcomeUnknown));
        }
        let hold = about("t", epoch).u8(HoldReason::Budget as u8).finish();
        assert!(request(console, Function::ControlHold, &hold).is_err());
        let ask = about("t", epoch).finish();
        assert!(request(console, Function::ControlReconcile, &ask).is_err());
        let refused = refusal(supervisor.resume(&saved));
        assert_eq!(refused, RefusalCode::OutcomeUnknown);
        let after = supervisor.status("t").unwrap();
        assert_eq!(
            (after.phase, after.attempts),
            (is_held.clone(), before.attempts)
        );
        assert_eq!(
            supervisor.ledger().head().unwrap(),
            head,
            "there is a grant"
        );
        assert_eq!(calls(), [1; 3]);
    };
    refuse_all(&supervisor, &mut console, 1);
    // The next epoch needs the same, and so does the one after a restart.
    supervisor.advance_epoch("t", false).unwrap();
    refuse_all(&supervisor, &mut console, 2);
    // Control: the other task is not held for that.
    launch_right(&mut console, "u", 1, COST).unwrap();
    supervisor.wait("u", PLENTY, |s| s.running == 0).unwrap();
    assert_eq!(supervisor.reports("u").unwrap().len(), 1);
    drop(console);
    let anchor = supervisor.anchor();
    drop(supervisor);
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    let mut console = obedient(&supervisor);
    refuse_all(&supervisor, &mut console, 2);

    // One of two answers is not enough.
    let operations = supervisor.operations("t");
    let open = operations.iter().filter(|(_, o)| o.outcome.is_open());
    let open: Vec<_> = open.map(|(id, _)| *id).collect();
    assert_eq!(open.len(), 2);
    supervisor.resolve(&open[0], Some(b"yes".to_vec())).unwrap();
    refuse_all(&supervisor, &mut console, 2);
    supervisor.resolve(&open[1], Some(b"yes".to_vec())).unwrap();
    // Control: now it goes on, and repeats nothing.
    assert_eq!(supervisor.status("t").unwrap().phase, Phase::Open);
    supervisor.resume(&saved).unwrap();
    let end = supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    assert_eq!((end.phase, end.attempts), (Phase::Open, 1));
    drop(console);
    supervisor.start_management().unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(calls(), [1; 3]);
}

#[test]
fn a_lookup_that_ends_after_its_machine_was_replaced_changes_nothing() {
    let mut host = Host::new();
    host.config.limits.grace = Duration::from_secs(30);
    let supervisor = host.create();
    let work = mission("a", &[("blackbox", "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    work_once(&supervisor);
    let held = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert_eq!(held.phase, Phase::Held(HoldReason::OutcomeUnknown));
    // The next purpose does not need it, so a controller may ask about it at leisure.
    supervisor
        .change_purpose("t", &mission("b", &[]), false)
        .unwrap();
    let outcome = || supervisor.operations("t")[0].1.outcome.clone();
    assert!(matches!(outcome(), Outcome::Unknown(_)));

    let site = host.site("blackbox");
    site.can_look_up.store(true, SeqCst);
    let (arrived, is_there) = std::sync::mpsc::channel();
    let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Mutex::new((arrived, may_go_on));
    *site.on_lookup.lock().unwrap() = Some(Box::new(move || {
        let (arrived, may_go_on) = &*gate.lock().unwrap();
        arrived.send(()).unwrap();
        let _ = may_go_on.recv_timeout(PLENTY);
    }));
    let ask = about("t", 2).finish();
    let (refused, ask) = (&std::sync::OnceLock::new(), &ask);
    let mut new = std::thread::scope(|scope| {
        let supervisor = &supervisor;
        let (attached, is_attached) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let mut old = obedient(supervisor);
            attached.send(old.instance()).unwrap();
            let answer = request(&mut old, Function::ControlReconcile, ask);
            refused.set(answer).unwrap();
        });
        let old = is_attached.recv_timeout(PLENTY).unwrap();
        // It was in charge when it gave the order, and is not when there is an answer.
        is_there.recv_timeout(PLENTY).unwrap();
        let new = obedient(supervisor);
        assert_eq!(new.instance(), old + 1);
        let anchor = supervisor.anchor();
        go_on.send(()).unwrap();
        eventually("the old one", || refused.get().is_some());
        assert_eq!(supervisor.anchor(), anchor, "it has written something");
        new
    });
    assert_eq!(refused.get(), Some(&Err(RefusalCode::StaleEpoch)));
    assert!(matches!(outcome(), Outcome::Unknown(_)));
    assert_eq!(supervisor.superseded_orders(), 1);

    // Control: the same order by the one that is in charge.
    *site.on_lookup.lock().unwrap() = None;
    let counts = request(&mut new, Function::ControlReconcile, ask).unwrap();
    assert_eq!(counts[..4], 1u32.to_le_bytes());
    assert_eq!(outcome(), Outcome::Performed(b"done".to_vec()));
}

#[test]
fn a_commit_is_either_complete_before_its_machine_is_replaced_or_refused() {
    const ROUNDS: usize = 24;
    let mut host = Host::new();
    host.config.limits.grace = Duration::from_secs(30);
    let supervisor = &host.create();
    let mut seen = [0, 0];
    // How much later the replacement starts than the order, in microseconds. It moves
    // towards where either can come first, and stays around there.
    let mut lead = 0i64;
    let mut console = obedient(supervisor);
    for n in 0..ROUNDS {
        let name = &format!("t-{n}");
        supervisor
            .submit(spec(name), &mission(name, &[]), None)
            .unwrap();
        launch_right(&mut console, name, 1, COST).unwrap();
        supervisor.wait(name, PLENTY, |s| s.running == 0).unwrap();
        let next = request(&mut console, Function::ControlNext, &0u32.to_le_bytes()).unwrap();
        let situation = ivm_guest_core::controller::Situation::decode(&next).unwrap();
        let task = situation.task.unwrap();
        assert_eq!(task.name, name);
        let ticket = about(name, 1).raw(&task.candidate.unwrap().ticket).finish();
        request(&mut console, Function::ControlJudge, &ticket).unwrap();
        supervisor.wait(name, PLENTY, |s| s.running == 0).unwrap();

        let old = console.instance();
        let receipts = || supervisor.receipts(name).unwrap().len();
        let start = std::sync::Barrier::new(2);
        let (committed, at_once) = std::thread::scope(|scope| {
            let replacing = scope.spawn(|| {
                start.wait();
                std::thread::sleep(Duration::from_micros(lead.max(0) as u64));
                drop(supervisor.console().unwrap());
            });
            // The first moment at which somebody else is in charge. That one gives no
            // orders, so nothing may be written any more.
            let watching = scope.spawn(|| {
                while supervisor.instance().0 == old {
                    std::thread::yield_now();
                }
                (supervisor.anchor(), receipts())
            });
            start.wait();
            std::thread::sleep(Duration::from_micros((-lead).max(0) as u64));
            let committed = request(&mut console, Function::ControlCommit, &ticket);
            replacing.join().unwrap();
            (committed, watching.join().unwrap())
        });
        assert_eq!((supervisor.anchor(), receipts()), at_once, "round {n}");
        match committed {
            Ok(_) => {
                assert_eq!(at_once.1, 1);
                seen[0] += 1;
                lead -= 400;
            }
            Err(code) => {
                assert_eq!((code, at_once.1), (RefusalCode::StaleEpoch, 0));
                seen[1] += 1;
                lead += 400;
            }
        }
        // Nobody is shown this one any more.
        supervisor.advance_epoch(name, true).unwrap();
        console = obedient(supervisor);
    }
    println!("{} were in time, {} were too late", seen[0], seen[1]);
    assert!(seen[0] > 2 && seen[1] > 2, "there was no race: {seen:?}");
}

#[test]
fn a_crash_in_the_middle_of_a_call_leaves_a_question_and_no_second_call() {
    let host = Host::new();
    let root = host.dir.path().join("supervisor");
    let crashed = host.dir.path().join("crashed");
    let supervisor = host.create();
    // The disk as it is when both services have done their work, and nobody knows yet.
    for name in ["good", "blackbox"] {
        let (root, crashed) = (root.clone(), crashed.with_extension(name));
        let hook = move || {
            if !crashed.exists() {
                image(&root, &crashed);
            }
        };
        *host.site(name).hook.lock().unwrap() = Some(Box::new(hook));
    }
    supervisor.start_management().unwrap();
    let missions = [("good", "g"), ("blackbox", "b")];
    for (name, payload) in missions {
        let work = mission(name, &[(name, payload)]);
        supervisor.submit(spec(name), &work, None).unwrap();
        supervisor.wait(name, PLENTY, is_settled).unwrap();
    }
    drop(supervisor);

    for (name, payload) in missions {
        let config = at(&host.config, crashed.with_extension(name));
        let anchor = Supervisor::watermark(&config.root).unwrap();
        let supervisor = Supervisor::open(config, anchor).unwrap();
        let [(_, operation)] = &supervisor.operations(name)[..] else {
            panic!("there is one");
        };
        // There is no management machine yet. The supervisor has asked the services itself,
        // and what they cannot tell is held already.
        let phase = supervisor.status(name).unwrap().phase;
        match name {
            "good" => {
                assert_eq!(operation.outcome, Outcome::Performed(b"done".to_vec()));
                assert_eq!(phase, Phase::Open);
            }
            _ => {
                assert!(
                    matches!(operation.outcome, Outcome::Unknown(_)),
                    "{operation:?}"
                );
                assert_eq!(phase, Phase::Held(HoldReason::OutcomeUnknown));
            }
        }
        // What the worker had left is back, and what it has spent is not.
        let grants = supervisor.ledger().grants().unwrap();
        let of_worker = grants.iter().find(|g| g.grant.jti == format!("{name}/1/1"));
        let of_worker = of_worker.unwrap();
        assert!(of_worker.settled);
        assert_eq!(of_worker.spent_micro_usd, COST);

        supervisor.start_management().unwrap();
        let end = supervisor.wait(name, PLENTY, is_settled).unwrap();
        match name {
            "good" => assert!(is_accepted(&end.phase), "{end:?}"),
            _ => assert_eq!(end.phase, Phase::Held(HoldReason::OutcomeUnknown)),
        }
        assert_eq!(host.site(name).count(payload), 1, "{name}");
    }
}

#[test]
fn tasks_that_cannot_be_done_are_held_with_what_is_known() {
    let mut host = Host::new();
    // A service that refuses, a budget that is too small, and nothing that is ever right.
    host.site("good").is_down.store(true, SeqCst);
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let refused = mission("a", &[("good", "x")]);
    supervisor.submit(spec("refused"), &refused, None).unwrap();
    let poor = TaskSpec {
        budget: COST,
        ..spec("poor")
    };
    supervisor.submit(poor, &mission("b", &[]), None).unwrap();
    let hopeless = TaskSpec {
        strategies: 1,
        ..spec("hopeless")
    };
    supervisor
        .submit(hopeless, &mission("c", &[]), None)
        .unwrap();
    for (task, reason, verdict, attempts) in [
        ("refused", HoldReason::Exhausted, Verdict::Fail, 4),
        ("poor", HoldReason::Budget, Verdict::NotRun, 0),
        ("hopeless", HoldReason::Exhausted, Verdict::Fail, 1),
    ] {
        let end = supervisor.wait(task, PLENTY, is_settled).unwrap();
        assert_eq!(
            (end.phase, end.attempts),
            (Phase::Held(reason), attempts),
            "{task}"
        );
        assert_eq!(reason.verdict(), verdict);
        assert!(supervisor.receipts(task).unwrap().is_empty());
    }
    assert!(host.site("good").done().is_empty());
    drop(supervisor);

    // No verifier has the time to come to a verdict: that is not a failure of the work.
    let root = host.dir.path().join("impatient");
    host.config = at(&host.config, root);
    host.config.limits.verifier = Duration::ZERO;
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let one = TaskSpec {
        strategies: 1,
        ..spec("t")
    };
    supervisor.submit(one, &mission("d", &[]), None).unwrap();
    let end = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert_eq!(end.phase, Phase::Held(HoldReason::Unverifiable));
    let verdicts = supervisor.experiences("t").unwrap();
    let verdicts: Vec<_> = verdicts.iter().map(|a| a.value.verdict()).collect();
    assert_eq!(verdicts, [Verdict::Unmeasurable; 3]);
}

#[test]
fn books_that_were_changed_or_put_back_are_not_opened() {
    let host = Host::new();
    let root = host.dir.path().join("supervisor");
    let supervisor = host.create();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    // An earlier state of everything, consistent in itself.
    let earlier = host.dir.path().join("earlier");
    image(&root, &earlier);
    let early_anchor = supervisor.anchor();
    assert_eq!(supervisor.advance_epoch("t", true).unwrap(), Epoch(2));
    let anchor = supervisor.anchor();
    drop(supervisor);

    type Damage<'a> = &'a dyn Fn(&Path);
    let flip = |file: &str| {
        let file = file.to_owned();
        move |root: &Path| {
            let path = root.join("canon").join(&file);
            let mut bytes = fs::read(&path).unwrap();
            let middle = bytes.len() / 2;
            bytes[middle] ^= 1;
            fs::write(path, bytes).unwrap();
        }
    };
    let put_back = |files: &'static [&'static str]| {
        let earlier = earlier.clone();
        move |root: &Path| {
            for file in files {
                let file = Path::new("canon").join(file);
                fs::copy(earlier.join(&file), root.join(&file)).unwrap();
            }
        }
    };
    let gone = |root: &Path| fs::remove_file(root.join("canon/wag.jsonl")).unwrap();
    let damages: [(&str, Damage<'_>); 8] = [
        ("canon changed", &flip("canon.log")),
        ("ledger changed", &flip("wag.jsonl")),
        ("gate changed", &flip("gates/t")),
        ("management changed", &flip("management.log")),
        // With its watermark, so that each file is fine on its own.
        ("gate put back", &put_back(&["gates/t", "gates/t.head"])),
        ("ledger put back", &put_back(&["wag.jsonl"])),
        (
            "canon put back",
            &put_back(&["canon.log", "canon.log.head"]),
        ),
        ("ledger gone", &gone),
    ];
    for (n, (what, damage)) in damages.iter().enumerate() {
        let copy = host.dir.path().join(format!("damaged-{n}"));
        image(&root, &copy);
        damage(&copy);
        let opened = Supervisor::open(at(&host.config, copy), anchor);
        assert!(opened.is_err(), "{what}");
    }
    // All files put back together are only noticed by whoever has noted the anchor.
    let complete = Supervisor::open(at(&host.config, earlier.clone()), anchor);
    assert!(complete.is_err());

    // Controls: what nobody has touched can be opened, also the earlier state by its anchor.
    let copy = host.dir.path().join("fine");
    image(&root, &copy);
    let opened = Supervisor::open(at(&host.config, copy), anchor).unwrap();
    assert_eq!(opened.status("t").unwrap().epoch, Epoch(2));
    let opened = Supervisor::open(at(&host.config, earlier), early_anchor).unwrap();
    assert_eq!(opened.status("t").unwrap().epoch, Epoch(1));
    assert_eq!(
        Lookup::Unknown,
        ivm_supervisor::ExternalService::lookup(host.site("blackbox"), "x")
    );
}

#[test]
fn a_crash_at_any_point_of_a_submission_leaves_the_others_and_their_budget_alone() {
    let host = Host::new();
    let root = host.config.root.clone();
    let supervisor = host.create();
    let work = mission("a", &[]);
    supervisor.submit(spec("other"), &work, None).unwrap();
    drop(supervisor);
    let reserved = |ledger: &WagLedger| ledger.status("root").unwrap().reserved_micro_usd;

    // How many grants there are when it crashes, before the first epoch is noted.
    for grants in 0..=2 {
        let copy = host.dir.path().join(format!("crashed-{grants}"));
        image(&root, &copy);
        let canon = copy.join("canon");
        let ledger = WagLedger::open(canon.join("wag.jsonl")).unwrap();
        let before = reserved(&ledger);
        for (jti, parent) in [("t", "root"), ("t/1", "t")].into_iter().take(grants) {
            let grant = WagGrant {
                jti: jti.into(),
                parent_jti: Some(parent.into()),
                tool_scopes: spec("t").tools,
                reversibility: Reversibility::Irreversible,
                exp_unix: 4_000_000_000,
                cost_cap_micro_usd: spec("t").budget,
            };
            ledger.allocate_child(grant, 0).unwrap();
        }
        let bundle = fs::read(canon.join("signing.sealed")).unwrap();
        let sealer = Arc::new(ivm_attest::Attestor::open(&bundle).unwrap());
        let anchor = Supervisor::watermark(&copy).unwrap();
        let mut book = Canon::open(&canon.join("canon.log"), sealer, anchor).unwrap();
        book.write(Record::Task(spec("t"))).unwrap();
        drop(book);

        // Not only once.
        for _ in 0..2 {
            let anchor = Supervisor::watermark(&copy).unwrap();
            let opened = Supervisor::open(at(&host.config, copy.clone()), anchor).unwrap();
            assert_eq!(opened.status("other").unwrap().epoch, Epoch(1));
            assert!(opened.status("t").is_err());
            assert_eq!(reserved(opened.ledger()), before, "{grants} grants");
        }
    }
}

/// The grant of a task has the name of the task, unless there is one of this name already,
/// and that of the supervisor is there from the start.
#[test]
fn a_crash_while_a_task_is_submitted_that_is_named_like_the_root_leaves_the_root_alone() {
    let host = Host::new();
    let root = host.config.root.clone();
    drop(host.create());
    let canon = root.join("canon");
    let bundle = fs::read(canon.join("signing.sealed")).unwrap();
    let sealer = Arc::new(ivm_attest::Attestor::open(&bundle).unwrap());
    let anchor = Supervisor::watermark(&root).unwrap();
    let mut book = Canon::open(&canon.join("canon.log"), sealer, anchor).unwrap();
    // It has crashed before it could note that the task has another one.
    book.write(Record::Task(spec("root"))).unwrap();
    drop(book);

    for _ in 0..2 {
        let anchor = Supervisor::watermark(&root).unwrap();
        let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
        assert!(!supervisor.ledger().status("root").unwrap().settled);
        assert!(supervisor.status("root").is_err());
    }
    // Control: there is still something to give to tasks, also to one of this name.
    let anchor = Supervisor::watermark(&root).unwrap();
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    for name in ["root", "t"] {
        supervisor
            .submit(spec(name), &mission("a", &[]), None)
            .unwrap();
        assert_eq!(supervisor.status(name).unwrap().epoch, Epoch(1));
    }
}

/// Change one byte of the RAM in a checkpoint.
fn damage(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut bytes = fs::read(path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(path, bytes).unwrap();
}

/// Park `t` with a worker that has saved itself twice, and has done nothing outside.
fn saved_twice(supervisor: &Supervisor, work: &Mission) -> [Snapshot; 2] {
    let park = Some("before-effects");
    supervisor.submit(spec("t"), work, park).unwrap();
    work_once(supervisor);
    let parked = supervisor.wait("t", PLENTY, is_settled).unwrap();
    let saved = <[Snapshot; 2]>::try_from(parked.snapshots).unwrap();
    assert_eq!(
        [&saved[0].label[..], &saved[1].label],
        ["begin", "before-effects"]
    );
    saved
}

fn last_report(supervisor: &Supervisor) -> Report {
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    supervisor.reports("t").unwrap().pop().unwrap()
}

#[test]
fn a_worker_whose_checkpoint_is_damaged_goes_on_from_the_one_before() {
    let host = Host::new();
    let supervisor = host.create();
    let work = mission("a", &[("good", "x")]);
    let [begin, last] = saved_twice(&supervisor, &work);
    // Control: as long as nothing is wrong with it, the one that was asked for is used.
    // The machine is of a grant with nothing left to do, so this has no effect outside.
    let report = supervisor.restore(&last, Return::Rewound).unwrap();
    assert_eq!((report.from, &report.refused[..]), (Some(last.id), &[][..]));
    let next = |report: &Report| report.output.lines().next().unwrap().to_owned();
    assert_eq!(next(&report), "before-effects at 1: ok");
    assert_eq!(host.site("good").done(), []);

    damage(&last.path);
    // A machine that is put back with what it had then.
    let report = supervisor.restore(&last, Return::Rewound).unwrap();
    assert_eq!(report.from, Some(begin.id), "{report:?}");
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.refused[0].0, last.id);
    // It really is the earlier one: it does again what the other one had done.
    assert_eq!(next(&report), "begin at 1: ok");
    // It is still one that was put back, and may not do anything for good.
    assert_eq!(host.site("good").done(), []);

    // And one that gets new rights.
    supervisor.resume(&last).unwrap();
    let report = last_report(&supervisor);
    assert_eq!(report.from, Some(begin.id), "{report:?}");
    assert_eq!(report.refused[0].0, last.id);
    assert_eq!(next(&report), "begin at 1: ok");
    assert_eq!(host.site("good").count("x"), 1);
    supervisor.start_management().unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(supervisor.receipts("t").unwrap().len(), 1);
    assert_eq!(host.site("good").count("x"), 1);
}

#[test]
fn a_damaged_checkpoint_is_not_replaced_by_one_of_another_worker_or_purpose() {
    let host = Host::new();
    let supervisor = host.create();
    let work = mission("a", &[("good", "x")]);
    // One of the same task, for a purpose that was replaced since.
    let [other, _] = saved_twice(&supervisor, &mission("old", &[("good", "old")]));
    supervisor.change_purpose("t", &work, true).unwrap();
    supervisor.unpark("t").unwrap();
    host.site("good").is_down.store(true, SeqCst);
    work_once(&supervisor);
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    // And one of another worker for this one.
    work_once(&supervisor);
    let status = supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    let [.., first, _, begin, last] = &status.snapshots[..] else {
        panic!("{status:?}");
    };
    assert_ne!(first.identity.vm(), last.identity.vm());
    assert_eq!(begin.identity.vm(), last.identity.vm());
    host.site("good").is_down.store(false, SeqCst);
    damage(&last.path);
    fs::remove_file(&begin.path).unwrap();
    for intact in [&other, first] {
        let file = ivm_vmm::CheckpointFile::open(&intact.path).unwrap();
        assert_eq!(file.id(), intact.id);
        file.verify().unwrap();
    }
    // Neither of its own is left. The others are intact, and not its own.
    supervisor.resume(last).unwrap();
    let report = last_report(&supervisor);
    assert!(matches!(report.ending, Ending::Failed(_)), "{report:?}");
    let refused: Vec<_> = report.refused.iter().map(|(id, _)| *id).collect();
    assert_eq!((report.from, refused), (None, vec![last.id, begin.id]));
    assert_eq!((&report.output[..], report.events.len()), ("", 0));
    assert_eq!(host.site("good").done(), []);
    assert!(supervisor.receipts("t").unwrap().is_empty());
    // Control: the other worker can go on from its own.
    supervisor.resume(first).unwrap();
    let report = last_report(&supervisor);
    assert_eq!((report.from, report.refused.len()), (Some(first.id), 0));
    assert_eq!(host.site("good").count("x"), 1);
}

/// The checkpoint that a worker makes before its first call outside, if it is made to park
/// there.
fn parked(supervisor: &Supervisor, work: &Mission) -> Snapshot {
    supervisor
        .submit(spec("t"), work, Some("before-effects"))
        .unwrap();
    work_once(supervisor);
    let status = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert_eq!(status.phase, Phase::Parked);
    status.snapshots.last().unwrap().clone()
}

fn reopen(host: &Host, supervisor: Supervisor) -> Supervisor {
    let anchor = supervisor.anchor();
    drop(supervisor);
    Supervisor::open(host.config.clone(), anchor).unwrap()
}

#[test]
fn a_second_supervisor_cannot_start_and_does_not_disturb_the_first() {
    let host = Host::new();
    let supervisor = host.create();
    let mut console = obedient(&supervisor);
    let root = &host.config.root;
    let state = || {
        let domains = fs::read_dir(root.join("domains")).unwrap();
        let mut domains: Vec<_> = domains.map(|d| d.unwrap().file_name()).collect();
        domains.sort();
        (domains, fs::read(root.join("kernel.elf")).unwrap())
    };
    let before = state();
    assert_eq!(before.0.len(), 1);
    let other = Config {
        kernel: b"another kernel".to_vec(),
        ..host.config.clone()
    };
    assert!(Supervisor::open(other, supervisor.anchor()).is_err());
    assert!(state() == before, "the first one has lost its files");
    // Control: it goes on.
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    launch_right(&mut console, "t", 1, COST).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    assert_eq!(supervisor.reports("t").unwrap().len(), 1);
}

#[test]
fn a_task_that_is_parked_stays_so_after_a_restart_with_its_checkpoints() {
    let host = Host::new();
    let supervisor = host.create();
    let saved = parked(&supervisor, &mission("a", &[("good", "x")]));
    let ids = |supervisor: &Supervisor| -> Vec<_> {
        let status = supervisor.status("t").unwrap();
        status.snapshots.iter().map(|s| s.id).collect()
    };
    let before = ids(&supervisor);
    let supervisor = reopen(&host, supervisor);
    assert_eq!(ids(&supervisor), before);
    supervisor.start_management().unwrap();
    // There is a controller, but nothing for it to decide.
    std::thread::sleep(Duration::from_millis(300));
    let status = supervisor.status("t").unwrap();
    assert_eq!((status.phase, status.attempts), (Phase::Parked, 1));
    assert_eq!(host.site("good").done(), []);
    // Control: the operator can have the same machine go on.
    supervisor.resume(&saved).unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(host.site("good").count("x"), 1);
}

#[test]
fn a_snapshot_of_another_supervisor_gets_no_rights_whatever_its_names_are() {
    let (host, elsewhere) = (Host::new(), Host::new());
    let (supervisor, other) = (host.create(), elsewhere.create());
    let own = parked(&supervisor, &mission("a", &[("good", "own")]));
    let foreign = parked(&other, &mission("b", &[("good", "foreign")]));
    assert_eq!(
        (&own.task, own.purpose_version, own.epoch),
        (&foreign.task, foreign.purpose_version, foreign.epoch)
    );
    let head = supervisor.ledger().head().unwrap();
    let refused = refusal(supervisor.resume(&foreign));
    assert_eq!(refused, RefusalCode::IdentityMismatch);
    for how in [Return::Rewound, Return::Unnoticed] {
        let refused = refusal(supervisor.restore(&foreign, how).map(drop));
        assert_eq!(refused, RefusalCode::IdentityMismatch, "{how:?}");
    }
    // Nor does one of its own that says something else than what was saved.
    let mut changed = own.clone();
    changed.grant = "root".into();
    let refused = refusal(supervisor.resume(&changed));
    assert_eq!(refused, RefusalCode::IdentityMismatch);
    // Files of tasks may not differ in case only.
    let refused = refusal(supervisor.submit(spec("T"), &mission("c", &[]), None));
    assert_eq!(refused, RefusalCode::AlreadyExists);
    assert_eq!(supervisor.ledger().head().unwrap(), head, "it got a grant");
    // Control: its own goes on.
    supervisor.resume(&own).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    assert_eq!(host.site("good").count("own"), 1);
    assert_eq!(host.site("good").count("foreign"), 0);
}

#[test]
fn no_machine_gets_the_rights_of_an_original_that_still_has_them() {
    let host = Host::new();
    let supervisor = host.create();
    let (arrived, is_there) = std::sync::mpsc::channel();
    let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Mutex::new((arrived, may_go_on));
    *host.site("good").hook.lock().unwrap() = Some(Box::new(move || {
        let (arrived, may_go_on) = &*gate.lock().unwrap();
        arrived.send(()).unwrap();
        let _ = may_go_on.recv_timeout(PLENTY);
    }));
    let work = mission("a", &[("good", "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    work_once(&supervisor);
    is_there.recv_timeout(PLENTY).unwrap();
    // The original is in the middle of its call.
    let running = supervisor.status("t").unwrap();
    let saved = running.snapshots.last().unwrap();
    let restored = supervisor.restore(saved, Return::Unnoticed).map(drop);
    assert_eq!(refusal(restored), RefusalCode::WrongState);
    go_on.send(()).unwrap();
    // The condition may look at more than the status.
    let has_ended =
        |s: &ivm_supervisor::Status| s.running == 0 && supervisor.reports("t").unwrap().len() == 1;
    let end = supervisor.wait("t", PLENTY, has_ended).unwrap();
    assert!(has_ended(&end));
    // Control: once its grant is settled, there is nothing left to have twice.
    supervisor.restore(saved, Return::Unnoticed).unwrap();
    assert_eq!(host.site("good").count("x"), 1);
    *host.site("good").hook.lock().unwrap() = None;
}

#[test]
fn a_crash_between_an_answer_and_the_end_of_its_hold_does_not_hold_the_task_forever() {
    let host = Host::new();
    let supervisor = host.create();
    let work = mission("a", &[("blackbox", "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    work_once(&supervisor);
    let is_held = Phase::Held(HoldReason::OutcomeUnknown);
    let held = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert_eq!(held.phase, is_held);
    // Control: a restart alone answers nothing.
    let supervisor = reopen(&host, supervisor);
    assert_eq!(supervisor.status("t").unwrap().phase, is_held);
    let anchor = supervisor.anchor();
    drop(supervisor);

    // The answer of the operator is noted, and then it crashes.
    let dir = host.config.root.join("canon");
    let bundle = fs::read(dir.join("signing.sealed")).unwrap();
    let sealer = Arc::new(ivm_attest::Attestor::open(&bundle).unwrap());
    let mut canon = Canon::open(&dir.join("canon.log"), sealer, anchor).unwrap();
    let (&id, operation) = canon.state().operations.first_key_value().unwrap();
    let mut operation = operation.clone();
    assert!(operation.outcome.is_open());
    operation.outcome = Outcome::Performed(b"I have looked".to_vec());
    let ledger = canon.state().ledger.unwrap();
    let answer = Record::Operation {
        id,
        operation,
        ledger,
    };
    canon.write(answer).unwrap();
    let anchor = canon.head();
    drop(canon);

    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    assert_eq!(supervisor.status("t").unwrap().phase, Phase::Open);
    supervisor.start_management().unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(host.site("blackbox").count("x"), 1);
}

#[test]
fn a_crash_before_the_next_epoch_begins_leaves_no_epoch_without_rights() {
    let host = Host::new();
    let supervisor = host.create();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    // Control: a restart alone does not change the epoch.
    let supervisor = reopen(&host, supervisor);
    assert_eq!(supervisor.status("t").unwrap().epoch, Epoch(1));
    let anchor = supervisor.anchor();
    drop(supervisor);
    // The rights of the epoch are gone, and its gate does not know yet.
    let ledger = WagLedger::open(host.config.root.join("canon/wag.jsonl")).unwrap();
    ledger.settle("t/1").unwrap();
    drop(ledger);
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    assert_eq!(supervisor.status("t").unwrap().epoch, Epoch(2));
    work_once(&supervisor);
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    let report = last_report(&supervisor);
    assert_eq!((report.epoch, &report.grant[..]), (Epoch(2), "t/2/1"));
}

#[test]
fn how_often_a_candidate_was_judged_is_not_forgotten_by_a_restart() {
    let mut host = Host::new();
    // No verifier has the time to come to a verdict.
    host.config.limits.verifier = Duration::ZERO;
    let mut supervisor = host.create();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    work_once(&supervisor);
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    for judgments in 0..3 {
        let mut console = obedient(&supervisor);
        let next = request(&mut console, Function::ControlNext, &0u32.to_le_bytes()).unwrap();
        let situation = ivm_guest_core::controller::Situation::decode(&next).unwrap();
        let candidate = situation.task.unwrap().candidate.unwrap();
        assert_eq!(candidate.judgments, judgments);
        let ticket = about("t", 1).raw(&candidate.ticket).finish();
        request(&mut console, Function::ControlJudge, &ticket).unwrap();
        supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
        drop(console);
        supervisor = reopen(&host, supervisor);
    }
    let verdicts = supervisor.experiences("t").unwrap();
    let verdicts: Vec<_> = verdicts.iter().map(|a| a.value.verdict()).collect();
    assert_eq!(verdicts, [Verdict::Unmeasurable; 3]);
}

#[test]
fn the_kill_switch_is_what_the_journal_says_whoever_uses_it_at_the_same_time() {
    let host = Host::new();
    let mut supervisor = host.create();
    for round in 0..5 {
        std::thread::scope(|scope| {
            scope.spawn(|| (0..8).for_each(|_| supervisor.kill("test").unwrap()));
            scope.spawn(|| (0..8).for_each(|_| supervisor.release().unwrap()));
        });
        let is_killed = supervisor.is_killed();
        supervisor = reopen(&host, supervisor);
        assert_eq!(supervisor.is_killed(), is_killed, "round {round}");
    }
    // Controls: each of them alone does what it says.
    supervisor.kill("test").unwrap();
    assert!(supervisor.is_killed());
    supervisor.release().unwrap();
    assert!(!supervisor.is_killed());
}

#[test]
fn a_task_whose_mission_cannot_be_read_is_held_and_the_others_go_on() {
    let host = Host::new();
    let supervisor = host.create();
    let lost = mission("a", &[]);
    supervisor.submit(spec("lost"), &lost, None).unwrap();
    let objects = host.config.root.join("canon/objects");
    let objects = ivm_devices::BlobStore::open(objects).unwrap();
    fs::remove_file(objects.path(&ivm_proto::Sha256Digest::of(&lost.encode()))).unwrap();
    supervisor.start_management().unwrap();
    let held = supervisor.wait("lost", PLENTY, is_settled).unwrap();
    assert_eq!(held.phase, Phase::Held(HoldReason::OutcomeUnknown));
    assert_eq!(held.attempts, 0);
    // Control: the same machine is still in charge, and does its work.
    supervisor
        .submit(spec("t"), &mission("b", &[]), None)
        .unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(supervisor.instance().1, 0);
    assert_eq!(supervisor.management_failure(), None);
}

#[test]
fn a_controller_that_gets_no_answer_is_replaced_until_the_supervisor_gives_up() {
    let host = Host::new();
    let supervisor = host.create();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    let path = host.config.root.join("canon/wag.jsonl");
    let ledger = fs::read(&path).unwrap();
    fs::write(&path, "").unwrap();
    supervisor.start_management().unwrap();
    // Each of them ends in order, although nobody has told it to.
    eventually("giving up", || supervisor.management_failure().is_some());
    let (last, replaced) = supervisor.instance();
    assert_eq!(replaced, 5);
    let output = supervisor.management_output(last).unwrap();
    let code = RefusalCode::Unmeasurable.code();
    assert!(
        output.ends_with(&format!("control: dismissed {code}\n")),
        "{output}"
    );
    assert_eq!(supervisor.status("t").unwrap().phase, Phase::Open);
    // Control: once the ledger can be read, the next one goes on.
    fs::write(&path, ledger).unwrap();
    supervisor.start_management().unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(is_accepted(&done.phase), "{done:?}");
    assert_eq!(supervisor.management_failure(), None);
}

#[test]
fn what_an_attempt_has_cost_is_known_after_a_restart_or_nothing_is_sealed() {
    let host = Host::new();
    let supervisor = host.create();
    let work = mission("a", &[("good", "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    work_once(&supervisor);
    let report = last_report(&supervisor);
    assert_eq!(spent(&supervisor, &report.grant), COST);
    let supervisor = reopen(&host, supervisor);
    assert!(supervisor.reports("t").unwrap().is_empty());

    let mut console = obedient(&supervisor);
    let next = request(&mut console, Function::ControlNext, &0u32.to_le_bytes()).unwrap();
    let situation = ivm_guest_core::controller::Situation::decode(&next).unwrap();
    let candidate = situation.task.unwrap().candidate.unwrap();
    let ticket = about("t", 1).raw(&candidate.ticket).finish();
    // Nobody can say what it has cost, so nobody says that it was free.
    let path = host.config.root.join("canon/wag.jsonl");
    let ledger = fs::read(&path).unwrap();
    fs::write(&path, "").unwrap();
    request(&mut console, Function::ControlJudge, &ticket).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    assert!(supervisor.experiences("t").unwrap().is_empty());

    // Control: with the ledger, it is what was spent, and the time that the worker took.
    fs::write(&path, ledger).unwrap();
    request(&mut console, Function::ControlJudge, &ticket).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    let experiences = supervisor.experiences("t").unwrap();
    let [atom] = &experiences[..] else {
        panic!("{experiences:?}");
    };
    assert_eq!(atom.value.verdict(), Verdict::Pass);
    let execution = &atom.value.experience().execution;
    assert_eq!(execution.branch_id.as_str(), report.execution);
    assert_eq!(execution.cost_micro_usd, COST);
    assert_eq!(execution.duration_us, report.duration.as_micros() as u64);
}
