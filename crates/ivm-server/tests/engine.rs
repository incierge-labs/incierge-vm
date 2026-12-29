// SPDX-License-Identifier: Apache-2.0
//! What the control plane decides, asked over a real socket, with real processes
//! in the VMs.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::*;
use ivm_attest::Attestor;
use ivm_proto::{
    BackendError, BranchIdentity, DiffEntry, ExecReceipt, ExecRequest, ForkRequest, SandboxBackend,
    SnapshotId, TapEvent, VmSpec,
};
use ivm_proto::{
    BranchAuthority, EffectClass, Epoch, IntentFrame, IntentOp, IntentOutcome, NextAction, Receipt,
    RefusalCode, Sealed, Sha256Digest, TapEventKind, TaskId, Verdict, VmId, WagLedger, experience,
};
use ivm_server::capability::News;
use ivm_server::engine::model::{
    Execution, ExperienceRow, Operation, OperationState, Origin, Schedule, Settlement, Submission,
    Task, TaskState, stream,
};
use ivm_server::engine::{Caller, Config, Engine, Layout, RegisterTask, check_grants, restore};
use ivm_server::spine::backup::Keys;
use ivm_server::{Client, DirBackend, spine};
use serde_json::{Value, json};

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap().as_secs()
}

#[test]
fn forks_get_identities_of_their_own_and_cannot_commit() {
    let mut h = Host::new();
    let mut root = h.create("root");
    let mut child = h.fork(&root, "child");
    // Without a name, one is made up.
    let minted = h.ok("vm.fork", json!({"parent": "root", "grant_jti": "root"}));
    let (a, b) = (&root.created.identity, &child.created.identity);
    assert_eq!((&a.agent, &a.task, a.epoch), (&b.agent, &b.task, b.epoch));
    assert_eq!(a.branch.authority(), BranchAuthority::Root);
    assert_eq!(b.branch.authority(), BranchAuthority::Hypothesis);
    let minted_branch = &minted["identity"]["branch"];
    assert_eq!(minted_branch["authority"], "hypothesis");
    assert_eq!(minted_branch["vm"], minted["vm"]);
    let executions = std::collections::BTreeSet::from([
        a.branch.execution().as_str(),
        b.branch.execution().as_str(),
        minted_branch["execution"].as_str().unwrap(),
    ]);
    assert_eq!(executions.len(), 3);
    assert_ne!(minted["vm"], "child");

    let result = child.submit(&mut h, "good");
    assert_eq!(child.verify(&mut h, &result), Verdict::Pass);
    refused(
        child.commit(&mut h, &result),
        RefusalCode::UncommittedBranch,
    );
    // Neither directly, in the VM.
    let mut act = sh(&child.vm, "root", "true");
    act.reversibility = ivm_proto::Reversibility::Irreversible;
    refused(h.client.exec(&act), RefusalCode::UncommittedBranch);
    // Whoever has the authority can accept the very same result.
    assert!(matches!(
        root.commit(&mut h, &result).unwrap(),
        IntentOutcome::Committed { .. }
    ));
}

#[test]
fn repeated_calls_have_one_effect_and_stale_ones_none() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let first = a.invoke(&mut h, "notes.put", "x").unwrap();
    assert_eq!(
        first,
        IntentOutcome::Completed {
            output: b"did x".to_vec()
        }
    );
    let frame = a.frame(IntentOp::Invoke, Some("notes.put"), b"x");
    assert_eq!(h.client.intent(&frame).unwrap(), first);
    assert_eq!(h.upstream.done(), ["x"]);
    assert_eq!(h.wag("task-grant:t").spent_micro_usd, 10);
    // The number belongs to that request, and numbers do not go back.
    let other = a.frame(IntentOp::Invoke, Some("notes.put"), b"y");
    refused(h.client.intent(&other), RefusalCode::SequenceConflict);
    let mut old = other.clone();
    old.call_seq = 0;
    refused(h.client.intent(&old), RefusalCode::SequenceConflict);

    // Also after a restart, the answer is the same.
    let mut task = h.task("t");
    assert_eq!(task["state"], "running");
    task = h.ok(
        "task.update",
        json!({"task": "t", "objective": "something else"}),
    );
    assert_eq!(
        (&task["epoch"], &task["state"]),
        (&json!(2), &json!("queued"))
    );
    let error = a.invoke(&mut h, "notes.put", "z").unwrap_err();
    let refusal = error.refusal().unwrap();
    assert_eq!(refusal.refusal_code, RefusalCode::StaleEpoch);
    assert_eq!(refusal.current_epoch.unwrap().0, 2);
    assert_eq!(refusal.remaining_budget_micro_usd, Some(990));
    assert_eq!(refusal.allowed_next_actions, [NextAction::Observe]);
    let exec = h.client.exec(&sh(&a.vm, "task-grant:t", "true"));
    refused(exec, RefusalCode::StaleEpoch);
    assert_eq!(h.upstream.done(), ["x"]);
    // Looking is still possible, which is what the refusal advises.
    assert_eq!(a.observe(&mut h, json!({"of": "task"}))["epoch"], 2);
}

#[test]
fn outcomes_survive_a_restart_of_the_daemon() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let result = a.submit(&mut h, "good");
    let frame = a.frame(IntentOp::Submit, None, b"good");
    let before = h.client.intent(&frame).unwrap();
    h.restart().unwrap();
    assert_eq!(h.client.intent(&frame).unwrap(), before);
    // The VM is lost, but the result is not. Whoever claims the task goes on
    // from there, in the same epoch and without another attempt.
    let task = h.ok("task.claim", json!({}));
    assert_eq!(
        (&task["epoch"], &task["failed_attempts"]),
        (&json!(1), &json!(0))
    );
    let mut b = h.create_for("t", "b");
    assert_eq!(b.verify(&mut h, &result), Verdict::Pass);
    b.commit(&mut h, &result).unwrap();
    assert_eq!(h.task("t")["state"], "done");
}

#[test]
fn a_commit_that_a_crash_has_interrupted_can_be_repeated() {
    use ivm_server::engine::model::{Call, Execution};
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    a.stage(&mut h, "mail");
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);
    let outcome = a.commit(&mut h, &result).unwrap();
    let frame = a.frame(IntentOp::Commit, None, json!(result).to_string().as_bytes());
    h.stop();
    // As if the host had gone down before the second transaction of the call.
    let spine = spine::Spine::open(Layout::beside(h.ledger.path()).spine()).unwrap();
    let key = format!("{}/{:020}", a.execution, a.seq);
    let mut call: Call = spine.get(stream::CALL, &key).unwrap().unwrap();
    assert!(call.outcome.take().is_some());
    let id = a.execution.as_str();
    let mut execution: Execution = spine.get(stream::EXECUTION, id).unwrap().unwrap();
    execution.last_seq = a.seq - 1;
    let written: Result<(), spine::Unmeasurable> = spine.transact(|tx| {
        tx.put(stream::CALL, &key, &call)?;
        tx.put(stream::EXECUTION, id, &execution)
    });
    written.unwrap();
    drop(spine);
    h.restart().unwrap();

    // The number still belongs to that request only.
    let mut other = frame.clone();
    other.payload_bytes.push(b' ');
    refused(h.client.intent(&other), RefusalCode::SequenceConflict);
    // Once it has its outcome, that is what is repeated.
    for _ in 0..2 {
        assert_eq!(h.client.intent(&frame).unwrap(), outcome);
    }
    assert_eq!(h.upstream.done(), ["mail"]);
    // Control: a new call of an execution that has ended is refused.
    refused(a.commit(&mut h, &result), RefusalCode::WrongState);
}

#[test]
fn a_commit_that_could_not_be_reported_on_can_be_repeated() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let result = a.submit(&mut h, "good");
    assert_eq!(a.verify(&mut h, &result), Verdict::Pass);
    a.seq += 1;
    let frame = a.frame(IntentOp::Commit, None, json!(result).to_string().as_bytes());
    // The result is accepted without the ledger, but not what follows.
    let (path, away) = (h.ledger.path().to_path_buf(), h.path("away"));
    fs::rename(&path, &away).unwrap();
    refused(h.client.intent(&frame), RefusalCode::Unmeasurable);
    fs::rename(&away, &path).unwrap();

    // The number still belongs to that request only.
    let mut other = frame.clone();
    other.payload_bytes.push(b' ');
    refused(h.client.intent(&other), RefusalCode::SequenceConflict);
    for _ in 0..2 {
        let outcome = h.client.intent(&frame).unwrap();
        assert!(
            matches!(outcome, IntentOutcome::Committed { .. }),
            "{outcome:?}"
        );
    }
    assert_eq!(h.task("t")["state"], "done");
    // Control: a new call of an execution that has ended is refused.
    refused(a.commit(&mut h, &result), RefusalCode::WrongState);
}

#[test]
fn a_log_that_was_repaired_can_be_reloaded_by_the_operator() {
    let mut h = Host::new();
    h.create("a");
    // Control: nothing is wrong with it yet.
    h.operator("admin.reload", json!({})).unwrap();
    let log = Layout::beside(h.ledger.path())
        .spine()
        .join("cold/000001.jsonl");
    let good = fs::read(&log).unwrap();
    let mut bad = good.clone();
    let middle = bad.len() / 2;
    bad[middle] ^= 1;
    fs::write(&log, bad).unwrap();
    refused(
        h.operator("admin.reload", json!({})),
        RefusalCode::Unmeasurable,
    );
    refused(h.call("status", json!({})), RefusalCode::Unmeasurable);
    fs::write(&log, good).unwrap();
    // Nobody else can, with or without a token.
    refused(
        h.call("admin.reload", json!({})),
        RefusalCode::OperatorRequired,
    );
    let guess = json!({"operator_token": "guess"});
    refused(h.call("admin.reload", guess), RefusalCode::OperatorRequired);
    refused(h.call("status", json!({})), RefusalCode::Unmeasurable);
    h.operator("admin.reload", json!({})).unwrap();
    h.ok("status", json!({}));
}

#[test]
fn irreversible_effects_of_the_accepted_branch_happen_once_and_all_others_never() {
    let mut h = Host::new();
    let mut root = h.work("t", "root");
    let shared = root.stage(&mut h, "before the fork");
    let mut left = h.fork(&root, "left");
    let mut right = h.fork(&root, "right");
    let ours = left.stage(&mut h, "left");
    let theirs = right.stage(&mut h, "right");
    let late = root.stage(&mut h, "root after the fork");
    // Held, however long it takes. What can be repeated is done at once.
    assert_eq!(h.upstream.done(), [""; 0]);
    left.invoke(&mut h, "notes.read", "read").unwrap();
    right.invoke(&mut h, "notes.put", "put").unwrap();
    assert_eq!(h.upstream.done(), ["read", "put"]);
    // The money for what is held cannot be spent twice.
    assert_eq!(h.wag("task-grant:t").reserved_micro_usd, 40);

    // Declaring an effect as harmless does not make it so.
    left.seq += 1;
    let mut sly = left.frame(IntentOp::Invoke, Some("mail.send"), b"sly");
    sly.reversibility = EffectClass::Idempotent;
    refused(h.client.intent(&sly), RefusalCode::EffectUnderstated);

    let result = left.submit(&mut h, "good left");
    refused(root.commit(&mut h, &result), RefusalCode::NotVerified);
    assert_eq!(left.verify(&mut h, &result), Verdict::Pass);
    assert_eq!(h.upstream.done().len(), 2);
    let outcome = root.commit(&mut h, &result).unwrap();
    let again = root.frame(IntentOp::Commit, None, json!(result).to_string().as_bytes());
    let IntentOutcome::Committed { effects, .. } = &outcome else {
        panic!("{outcome:?}");
    };
    let mut performed = effects.performed.clone();
    performed.sort();
    let mut expected = vec![shared, ours];
    expected.sort();
    assert_eq!(performed, expected);
    assert!(effects.failed.is_empty() && effects.unresolved.is_empty());
    let mut sent = h.upstream.done()[2..].to_vec();
    sent.sort();
    assert_eq!(sent, ["before the fork", "left"]);
    for lost in [theirs, late] {
        assert_eq!(root.op_state(&mut h, &lost), "discarded");
        assert!(h.wag(&lost).settled);
    }

    // Asking again changes nothing, and neither does the loser.
    assert_eq!(h.client.intent(&again).unwrap(), outcome);
    refused(right.commit(&mut h, &result), RefusalCode::WrongState);
    h.restart().unwrap();
    assert_eq!(h.upstream.done().len(), 4);
    let status = h.wag("task-grant:t");
    assert!(status.settled);
    assert_eq!(status.spent_micro_usd, 40);
}

#[test]
fn only_a_pass_of_the_verifier_permits_a_commit() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    a.stage(&mut h, "mail");
    for (artifact, verdict) in [("bad", Verdict::Fail), ("unclear", Verdict::Unmeasurable)] {
        let result = a.submit(&mut h, artifact);
        assert_eq!(h.task("t")["state"], "verifying");
        refused(a.commit(&mut h, &result), RefusalCode::NotVerified);
        assert_eq!(a.verify(&mut h, &result), verdict);
        refused(a.commit(&mut h, &result), RefusalCode::NotVerified);
        // Submitting it again does not make anybody forget.
        assert_eq!(a.submit(&mut h, artifact), result);
        refused(a.commit(&mut h, &result), RefusalCode::NotVerified);
        // The operator cannot replace the verdict either.
        let forced = h.operator("gate.commit", json!({"task": "t", "result": result}));
        refused(forced, RefusalCode::NotVerified);
    }
    assert!(h.upstream.done().is_empty());
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);
    a.commit(&mut h, &result).unwrap();
    assert_eq!(h.upstream.done(), ["mail"]);
}

#[test]
fn kill_switch_stops_everything_and_only_the_operator_releases_it() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let base = a.created.snapshot.clone();
    a.stage(&mut h, "mail");
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);

    let socket = h.server.as_ref().unwrap().path().to_path_buf();
    let sleep = sh(&a.vm, "task-grant:t", "echo started > f; sleep 15");
    let start = Instant::now();
    let running = std::thread::spawn(move || Client::connect(socket).unwrap().exec(&sleep));
    let started = h.path("state0/vms/0/f");
    while !started.exists() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(5));
    }
    h.ok("kill.engage", json!({"reason": "test"}));
    let interrupted = running.join().unwrap().unwrap();
    assert_eq!(
        (interrupted.exit_code, interrupted.timed_out),
        (None, false)
    );
    assert!(start.elapsed() < Duration::from_secs(10));

    let killed = |h: &mut Host, a: &mut Agent| {
        let exec = h.client.exec(&sh(&a.vm, "task-grant:t", "true"));
        refused(exec, RefusalCode::KillSwitchEngaged);
        refused(h.client.create(&spec("b")), RefusalCode::KillSwitchEngaged);
        let read = a.invoke(h, "notes.read", "x");
        refused(read, RefusalCode::KillSwitchEngaged);
        refused(a.commit(h, &result), RefusalCode::KillSwitchEngaged);
        let claim = h.call("task.claim", json!({}));
        refused(claim, RefusalCode::KillSwitchEngaged);
        a.observe(h, json!({"of": "task"}));
    };
    killed(&mut h, &mut a);
    // Neither going back in time nor asking nicely helps.
    h.client.rollback(&a.vm, &base).unwrap();
    refused(h.client.create(&spec("b")), RefusalCode::KillSwitchEngaged);
    let release = h.call("kill.release", json!({"reason": "please"}));
    refused(release, RefusalCode::OperatorRequired);
    let guess = json!({"reason": "please", "operator_token": "0".repeat(64)});
    refused(h.call("kill.release", guess), RefusalCode::OperatorRequired);
    h.restart().unwrap();
    refused(h.client.create(&spec("b")), RefusalCode::KillSwitchEngaged);
    assert!(h.upstream.done().is_empty());

    h.operator("kill.release", json!({"reason": "it was a test"}))
        .unwrap();
    h.client.create(&spec("b")).unwrap();
    // The machine was put back, and what it has asked for was dropped. So is its result.
    let old = h.operator("gate.commit", json!({"task": "t", "result": result}));
    refused(old, RefusalCode::StaleEpoch);
    // Control: work goes on.
    assert_eq!(h.ok("task.claim", json!({}))["id"], "t");
    let mut c = h.create_for("t", "c");
    let result = c.submit(&mut h, "good");
    c.verify(&mut h, &result);
    h.operator("gate.commit", json!({"task": "t", "result": result}))
        .unwrap();
    assert!(h.upstream.done().is_empty());
}

/// Send news as an adapter would.
fn news(
    h: &Host,
    token: &str,
    external_ref: &str,
    news: News,
) -> ivm_server::engine::Refusable<String> {
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    engine.receive_message(token, Some(external_ref), Some(news))
}

/// What has happened to the machine, according to its log.
fn lifecycle(h: &mut Host, a: &Agent) -> Vec<String> {
    let log = h.client.tap_read(&a.vm, 0).unwrap();
    let events = log.iter().filter(|e| e.kind == TapEventKind::Lifecycle);
    let name = |e: &ivm_proto::TapEvent| {
        let payload: Value = serde_json::from_slice(&e.payload).unwrap();
        payload["event"].as_str().unwrap().to_owned()
    };
    events.map(name).collect()
}

#[test]
fn a_result_of_another_agent_wakes_the_execution_and_is_not_trusted() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.delegate(&mut h, "do it");
    let suspend = json!({"wake_on": op_id, "reason": "waiting for b"});
    let suspended = a.json(&mut h, IntentOp::Suspend, suspend.clone()).unwrap();
    assert!(matches!(suspended, IntentOutcome::Suspended { .. }));
    assert_eq!(h.task("t")["state"], "waiting");
    // The machine stops as well, and not only what is said about it.
    assert_eq!(lifecycle(&mut h, &a).last().unwrap(), "suspended");
    let exec = h.client.exec(&sh(&a.vm, "task-grant:t", "true"));
    refused(exec, RefusalCode::Suspended);
    let read = a.invoke(&mut h, "notes.read", "x");
    refused(read, RefusalCode::Suspended);

    let artifact = || News::Artifact(b"good, honestly".to_vec());
    let token = h.upstream.token();
    let forged = news(&h, "guess", "remote-1", artifact()).unwrap_err();
    assert_eq!(forged.refusal_code, RefusalCode::IdentityMismatch);
    let mixed_up = news(&h, &token, "remote-2", artifact()).unwrap_err();
    assert_eq!(mixed_up.refusal_code, RefusalCode::IdentityMismatch);
    news(&h, &token, "remote-1", News::Progress("50 %".into())).unwrap();
    assert_eq!(h.task("t")["state"], "waiting");
    assert_eq!(lifecycle(&mut h, &a).last().unwrap(), "suspended");

    // Somebody who waits for changes is told, without asking again and again.
    let seq = h.ok("status", json!({}))["spine_head"]["seq"].clone();
    let socket = h.server.as_ref().unwrap().path().to_path_buf();
    let waiting = std::thread::spawn(move || {
        let params = json!({"after_seq": seq, "timeout_ms": 20_000});
        Client::connect(socket).unwrap().call("event.wait", params)
    });
    news(&h, &token, "remote-1", artifact()).unwrap();
    let changes = waiting.join().unwrap().unwrap();
    let rows = changes["rows"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r["key"] == op_id && r["body"]["state"] == "artifact_received")
    );

    // It goes on, but nothing is done yet. Nobody had to ask for the machine.
    assert_eq!(lifecycle(&mut h, &a).last().unwrap(), "resumed");
    assert_eq!(
        h.client
            .exec(&sh(&a.vm, "task-grant:t", "true"))
            .unwrap()
            .exit_code,
        Some(0)
    );
    let state = a.observe(&mut h, json!({"of": "operation", "op_id": op_id}));
    assert_eq!(state["operation"]["state"], "artifact_received");
    assert_eq!(state["verdict"], "not_run");
    assert_eq!(h.task("t")["state"], "verifying");
    let submissions = a.observe(&mut h, json!({"of": "submissions"}));
    assert_eq!(submissions[0]["source"]["from"], "external");
    let digest = &submissions[0]["artifact"];
    let contents = a.observe(&mut h, json!({"of": "artifact", "artifact": digest}));
    assert_eq!(contents, json!(b"good, honestly"));
    let result = ivm_proto::intent::ArtifactPayload {
        execution: a.execution.clone(),
        artifact: serde_json::from_value(digest.clone()).unwrap(),
    };
    refused(a.commit(&mut h, &result), RefusalCode::NotVerified);

    // It can come twice, but not be replaced.
    news(&h, &token, "remote-1", artifact()).unwrap();
    let other = news(&h, &token, "remote-1", News::Artifact(b"good 2".to_vec())).unwrap_err();
    assert_eq!(other.refusal_code, RefusalCode::WrongState);
    // Waiting for what has arrived already does not take forever.
    let resumed = a.json(&mut h, IntentOp::Suspend, suspend).unwrap();
    assert_eq!(resumed, IntentOutcome::Resumed);

    assert_eq!(a.verify(&mut h, &result), Verdict::Pass);
    a.commit(&mut h, &result).unwrap();
}

#[test]
fn another_agent_cannot_fill_the_disk_with_what_it_says() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.delegate(&mut h, "do it");
    let token = h.upstream.token();
    let operation = |h: &mut Host, a: &mut Agent| {
        a.observe(h, json!({"of": "operation", "op_id": op_id}))["operation"].clone()
    };
    let long = "é".repeat(1 << 20);
    for _ in 0..100 {
        news(&h, &token, "remote-1", News::Progress(long.clone())).unwrap();
    }
    let kept = operation(&mut h, &mut a)["note"]
        .as_str()
        .unwrap()
        .chars()
        .count();
    assert_eq!(kept, 1001);
    for more in [News::Progress("x".into()), News::NeedsInput("x".into())] {
        let refused = news(&h, &token, "remote-1", more).unwrap_err();
        assert_eq!(refused.refusal_code, RefusalCode::ResourceLimit);
    }
    // Control: the result itself is still welcome, once.
    let artifact = |contents: &[u8]| News::Artifact(contents.to_vec());
    news(&h, &token, "remote-1", artifact(b"good")).unwrap();
    assert_eq!(operation(&mut h, &mut a)["state"], "artifact_received");
    let is_stored = |h: &Host, contents: &[u8]| {
        let artifacts = Layout::beside(h.ledger.path()).artifacts();
        artifacts
            .join(Sha256Digest::of(contents).to_string())
            .exists()
    };
    assert!(is_stored(&h, b"good"));
    let late = news(&h, &token, "remote-1", artifact(b"another")).unwrap_err();
    assert_eq!(late.refusal_code, RefusalCode::WrongState);
    assert!(
        !is_stored(&h, b"another"),
        "what is refused takes up no space"
    );
}

#[test]
fn an_agent_that_wants_to_be_asked_and_does_not_answer_keeps_nobody_waiting() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let first = a.delegate(&mut h, "do it");
    let token = h.upstream.token();
    let upstream = h.upstream.clone();
    let polls = || upstream.polls.load(Ordering::SeqCst);
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let ask = |token: &str, name: &str| engine.receive_message(token, Some(name), None);
    let wait_for = |what: &str, is_so: &mut dyn FnMut() -> bool| {
        let start = Instant::now();
        while !is_so() {
            assert!(start.elapsed() < Duration::from_secs(10), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };

    // All of these return although it does not answer the first question, which is the only
    // one. If they waited for it, this would never end.
    let silence = upstream.silence.lock().unwrap();
    for _ in 0..100 {
        ask(&token, "remote-1").unwrap();
    }
    let refused = ask(&token, "remote-1").unwrap_err();
    assert_eq!(refused.refusal_code, RefusalCode::ResourceLimit);
    wait_for("the question", &mut || polls() == 1);

    news(&h, &token, "remote-1", News::Failed("gave up".into())).unwrap();
    // It is over, so nobody is asked any more.
    let refused = ask(&token, "remote-1").unwrap_err();
    assert_eq!(refused.refusal_code, RefusalCode::WrongState);
    drop(silence);
    // What came while it was asked leads to one more question, and not to 99.
    wait_for("the second question", &mut || polls() == 2);

    // Control: whoever answers is listened to.
    let second = a.delegate(&mut h, "do it again");
    let token = upstream.token();
    *upstream.news.lock().unwrap() = Some(News::Artifact(b"good".to_vec()));
    ask(&token, "remote-2").unwrap();
    wait_for("the result", &mut || {
        let state = a.observe(&mut h, json!({"of": "operation", "op_id": second}));
        state["operation"]["state"] == "artifact_received"
    });
    assert_eq!(polls(), 3);
    // It can say so twice, and is not asked twice.
    ask(&token, "remote-2").unwrap();
    let state = a.observe(&mut h, json!({"of": "operation", "op_id": first}));
    assert_eq!(state["operation"]["state"], "failed");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(polls(), 3);
}

#[test]
fn what_another_agent_answers_at_once_is_not_kept_without_a_limit() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let cases = [
        (Mode::Rambles, RefusalCode::ExternalFailure),
        (Mode::NamesLong, RefusalCode::OutcomeUnknown),
    ];
    let spine = Layout::beside(h.ledger.path()).spine();
    for (mode, code) in cases {
        h.upstream.set(mode);
        let answer = a.call(&mut h, IntentOp::Delegate, Some("agent.b"), b"do it");
        refused(answer, code);
        let reader = spine::hot::Reader::open(&spine).unwrap();
        for row in reader.list("operation").unwrap() {
            let len = row.body.to_string().len();
            assert!(len < 4096, "{mode:?}: {len}");
        }
    }
    // Control: with a short name, it is accepted, and nothing is missing from that.
    h.upstream.set(Mode::Works);
    a.delegate(&mut h, "do it again");
}

#[test]
fn news_after_a_change_of_goal_or_a_restart_goes_where_it_belongs() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    a.delegate(&mut h, "old goal");
    let old = h.upstream.token();
    h.ok("task.update", json!({"task": "t", "objective": "new goal"}));
    let late = news(&h, &old, "remote-1", News::Artifact(b"good".to_vec())).unwrap_err();
    assert_eq!(late.refusal_code, RefusalCode::StaleEpoch);
    assert_eq!(late.current_epoch.unwrap().0, 2);
    assert_eq!(h.task("t")["state"], "queued");

    h.ok("task.claim", json!({}));
    let mut b = h.create_for("t", "b");
    let op_id = b.delegate(&mut h, "new goal");
    let suspend = json!({"wake_on": op_id, "reason": "waiting"});
    b.json(&mut h, IntentOp::Suspend, suspend).unwrap();
    h.restart().unwrap();
    // The other agent does not care that this host was restarted.
    assert_eq!(h.task("t")["state"], "waiting");
    let token = h.upstream.token();
    news(&h, &token, "remote-2", News::Artifact(b"good".to_vec())).unwrap();
    let task = h.ok("task.claim", json!({}));
    assert_eq!((&task["id"], &task["epoch"]), (&json!("t"), &json!(2)));
}

#[test]
fn an_obsolete_result_cannot_take_a_recovered_task_out_of_waiting() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    a.delegate(&mut h, "first");
    let old = h.upstream.token();
    h.ok("task.update", json!({"task": "t", "objective": "second"}));
    h.ok("task.claim", json!({}));
    let mut b = h.create_for("t", "b");
    let op = b.delegate(&mut h, "second");
    let token = h.upstream.token();
    b.json(
        &mut h,
        IntentOp::Suspend,
        json!({"wake_on":op,"reason":"waiting"}),
    )
    .unwrap();
    h.restart().unwrap();
    let waiting = h.task("t");
    assert_eq!(waiting["state"], "waiting");
    let stale = news(&h, &old, "remote-1", News::Failed("late".into())).unwrap_err();
    assert_eq!(stale.refusal_code, RefusalCode::StaleEpoch);
    assert_eq!(h.task("t"), waiting);
    news(&h, &token, "remote-2", News::Artifact(b"good".to_vec())).unwrap();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let claimed = engine.claim_task(&stranger("next")).unwrap().unwrap();
    assert_eq!((claimed.id.as_str(), claimed.epoch), ("t", Epoch(2)));
}

#[test]
fn effects_with_unknown_outcome_are_never_simply_repeated() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.stage(&mut h, "pay");
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);
    h.upstream.set(Mode::LosesResponses);
    let IntentOutcome::Committed { effects, .. } = a.commit(&mut h, &result).unwrap() else {
        panic!()
    };
    assert_eq!(effects.unresolved, std::slice::from_ref(&op_id));
    assert_eq!(h.task("t")["state"], "held");

    h.upstream.set(Mode::Works);
    a.json(&mut h, IntentOp::Reconcile, json!({})).unwrap();
    h.restart().unwrap();
    a.json(&mut h, IntentOp::Reconcile, json!({})).unwrap();
    assert_eq!(h.upstream.done(), ["pay"]);
    assert_eq!(a.op_state(&mut h, &op_id), "unknown");

    // The service knows. It is asked, and not told to do it again.
    *h.upstream.remembers.lock().unwrap() = true;
    let IntentOutcome::Reconciled { effects } =
        a.json(&mut h, IntentOp::Reconcile, json!({})).unwrap()
    else {
        panic!()
    };
    assert_eq!(effects.performed, [op_id]);
    assert_eq!(h.upstream.done(), ["pay"]);
    assert_eq!(h.task("t")["state"], "done");
}

#[test]
fn the_operator_decides_what_no_service_can_tell() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.stage(&mut h, "pay");
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);
    h.upstream.set(Mode::Refuses);
    let IntentOutcome::Committed { effects, .. } = a.commit(&mut h, &result).unwrap() else {
        panic!()
    };
    // Certainly not performed, but the task is not done either.
    assert_eq!(effects.failed, std::slice::from_ref(&op_id));
    assert_eq!(h.task("t")["state"], "held");
    h.upstream.set(Mode::Works);
    let retry = json!({"op_id": op_id, "decision": "retry", "reason": "it works again"});
    let alone = h.call("effect.resolve", retry.clone());
    refused(alone, RefusalCode::OperatorRequired);
    let report = h.operator("effect.resolve", retry.clone()).unwrap();
    assert_eq!(report["performed"], json!([op_id]));
    assert_eq!(h.upstream.done(), ["pay"]);
    assert_eq!(h.task("t")["state"], "done");
    assert_eq!(h.wag("task-grant:t").spent_micro_usd, 10);
    refused(h.operator("effect.resolve", retry), RefusalCode::WrongState);
}

/// Register the task `t` with a grant that ends at `exp_unix`, and work on it.
fn work_until(h: &mut Host, exp_unix: u64) -> Agent {
    let grant = json!({"parent_jti": "root", "tool_scopes": ["shell", "mail.send"],
                       "reversibility": "irreversible", "exp_unix": exp_unix,
                       "cost_cap_micro_usd": 100});
    let task = json!({"id": "t", "objective": "be good", "grant": grant});
    h.ok("task.register", task);
    h.ok("task.claim", json!({}));
    h.create_for("t", "a")
}

fn sleep_until(unix: u64) {
    while now() < unix {
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn having_paid_once_does_not_permit_an_effect_after_the_grant_has_expired() {
    let mut h = Host::new();
    let end = now() + 3;
    let mut a = work_until(&mut h, end);
    let op_id = a.stage(&mut h, "pay");
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);
    h.upstream.set(Mode::Refuses);
    a.commit(&mut h, &result).unwrap();
    assert_eq!(h.wag(&op_id).spent_micro_usd, 10, "it was still valid");
    h.upstream.set(Mode::Works);
    sleep_until(end);
    let resolve = |decision: &str| json!({"op_id": op_id, "decision": decision, "reason": "r"});
    let report = h.operator("effect.resolve", resolve("retry")).unwrap();
    assert_eq!(report["failed"], json!([op_id]));
    assert_eq!(h.upstream.done(), [""; 0]);
    let state = a.observe(&mut h, json!({"of": "operation", "op_id": op_id}));
    let note = state["operation"]["note"].as_str().unwrap();
    assert!(note.contains("GrantExpired"), "{note}");
    assert_eq!(h.task("t")["state"], "held");
    h.operator("effect.resolve", resolve("abandon")).unwrap();
    assert_eq!(h.task("t")["state"], "done");
}

/// Accepting a result ends the execution that the grant was derived for, which
/// must not keep the effects of the result from being performed.
#[test]
fn effects_under_a_derived_grant_are_performed_and_nothing_else_is() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let derive = |a: &mut Agent, h: &mut Host| {
        let wanted = json!({"tool_scopes": ["shell", "mail.send"], "exp_unix": FAR_FUTURE,
                            "reversibility": "irreversible", "cost_cap_micro_usd": 100});
        match a.json(h, IntentOp::Authorize, wanted).unwrap() {
            IntentOutcome::Authorized { grant_jti } => grant_jti,
            other => panic!("{other:?}"),
        }
    };
    let (used, unused) = (derive(&mut a, &mut h), derive(&mut a, &mut h));
    let fork = json!({"parent": "a", "child": "b", "grant_jti": used});
    let mut b = Agent::of(serde_json::from_value(h.ok("vm.fork", fork)).unwrap());
    let op_id = b.stage(&mut h, "mail");
    let result = b.submit(&mut h, "good");
    b.verify(&mut h, &result);

    // Its maker ends. The grant stays open, but for nothing new.
    h.client.destroy(&a.vm).unwrap();
    assert!(h.wag(&unused).settled);
    assert!(!h.wag(&used).settled);
    refused(
        h.client.exec(&sh(&b.vm, &used, "true")),
        RefusalCode::GrantSettled,
    );
    refused(
        b.invoke(&mut h, "mail.send", "more"),
        RefusalCode::GrantSettled,
    );
    // Also not after a restart, which closes what is of no use any more.
    h.restart().unwrap();
    assert!(!h.wag(&used).settled);
    let commit = json!({"task": "t", "result": result});
    let outcome = h.operator("gate.commit", commit).unwrap();
    assert_eq!(outcome["performed"], json!([op_id]), "{outcome}");
    assert_eq!(h.upstream.done(), ["mail"]);
    assert_eq!(h.task("t")["state"], "done");
    for jti in [&used, &op_id, "task-grant:t"] {
        assert!(h.wag(jti).settled, "{jti}");
    }
}

/// The grant can outlast its maker because of an effect of another task. Then it is up to that
/// one to give it back.
#[test]
fn a_derived_grant_is_closed_with_the_last_effect_that_needs_it_in_whatever_task() {
    for how in ["destroy", "cancel"] {
        let mut h = Host::new();
        let mut a = h.create("a");
        let wanted = json!({"tool_scopes": ["shell", "mail.send"], "exp_unix": FAR_FUTURE,
                            "reversibility": "irreversible", "cost_cap_micro_usd": 100});
        let IntentOutcome::Authorized { grant_jti } =
            a.json(&mut h, IntentOp::Authorize, wanted).unwrap()
        else {
            panic!()
        };
        let of_b = VmSpec {
            grant_jti: grant_jti.clone(),
            ..spec("b")
        };
        let mut b = Agent::of(h.client.create(&of_b).unwrap());
        assert_ne!(a.created.identity.task, b.created.identity.task);
        let op_id = b.stage(&mut h, "mail");

        // Control: as long as the effect can be performed, the grant stays open.
        h.client.destroy(&a.vm).unwrap();
        assert!(!h.wag(&grant_jti).settled);
        assert!(!h.wag(&op_id).settled);
        if how == "destroy" {
            h.client.destroy(&b.vm).unwrap();
        } else {
            let cancel = json!({"op_id": op_id, "reason": "enough"});
            b.json(&mut h, IntentOp::Cancel, cancel).unwrap();
        }
        assert!(h.wag(&op_id).settled, "{how}");
        assert!(h.wag(&grant_jti).settled, "{how}");
        assert_eq!(h.wag("root").reserved_micro_usd, 0, "{how}");
        assert!(h.upstream.done().is_empty());
    }
}

/// The state of an operation, whoever may ask for it.
fn state_of(h: &Host, op_id: &str) -> OperationState {
    let ops: Vec<Operation> = rows(h, "operation");
    ops.iter().find(|op| op.op_id == op_id).unwrap().state
}

#[test]
fn effects_of_a_lost_vm_are_only_kept_while_a_result_of_it_can_be_accepted() {
    for (artifact, verdict, state) in [
        ("bad", Verdict::Fail, OperationState::Discarded),
        // Control: this one can still be judged by somebody else.
        ("unclear", Verdict::Unmeasurable, OperationState::Staged),
    ] {
        let mut h = Host::new();
        let mut a = h.work("t", "a");
        let op_id = a.stage(&mut h, "mail");
        let result = a.submit(&mut h, artifact);
        assert_eq!(a.verify(&mut h, &result), verdict);
        // While it runs, it can submit another one.
        assert_eq!(state_of(&h, &op_id), OperationState::Staged);
        h.client.destroy(&a.vm).unwrap();
        assert_eq!(state_of(&h, &op_id), state, "{artifact}");
        let is_over = state == OperationState::Discarded;
        assert_eq!(h.wag(&op_id).settled, is_over, "{artifact}");
        assert!(h.upstream.done().is_empty());
    }
}

#[test]
fn the_last_hope_for_a_lost_vm_takes_its_effects_with_it() {
    // Another agent still works for it, and gives up.
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.stage(&mut h, "mail");
    a.delegate(&mut h, "do it");
    let result = a.submit(&mut h, "bad");
    assert_eq!(a.verify(&mut h, &result), Verdict::Fail);
    h.client.destroy(&a.vm).unwrap();
    // Control: until then, there can be another result.
    assert_eq!(state_of(&h, &op_id), OperationState::Staged);
    assert!(!h.wag(&op_id).settled);
    let failed = News::Failed("gave up".into());
    news(&h, &h.upstream.token(), "remote-1", failed).unwrap();
    assert_eq!(state_of(&h, &op_id), OperationState::Discarded);
    assert!(h.wag(&op_id).settled);

    // The verdict only comes when the VM is gone.
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let mut b = h.fork(&a, "b");
    let op_id = a.stage(&mut h, "mail");
    let of_b = b.stage(&mut h, "mail of b");
    let result = a.submit(&mut h, "bad");
    h.client.destroy(&a.vm).unwrap();
    assert_eq!(state_of(&h, &op_id), OperationState::Staged);
    assert_eq!(b.verify(&mut h, &result), Verdict::Fail);
    assert_eq!(state_of(&h, &op_id), OperationState::Discarded);
    assert!(h.wag(&op_id).settled);
    // Control: whoever still works keeps its own.
    assert_eq!(state_of(&h, &of_b), OperationState::Staged);
    assert!(!h.wag(&of_b).settled);
}

#[test]
fn an_effect_is_kept_for_a_copy_that_another_agent_still_works_for() {
    for is_done in [true, false] {
        let mut h = Host::new();
        let mut a = h.work("t", "a");
        let op_id = a.stage(&mut h, "mail");
        let mut b = h.fork(&a, "b");
        b.delegate(&mut h, "do it");
        let token = h.upstream.token();
        let bad = a.submit(&mut h, "bad");
        // Neither of them runs any more. One has a result, and the other one may get one.
        h.restart().unwrap();
        h.ok("task.claim", json!({}));
        let mut c = h.create_for("t", "c");
        assert_eq!(c.verify(&mut h, &bad), Verdict::Fail);
        assert_eq!(state_of(&h, &op_id), OperationState::Staged);
        assert!(!h.wag(&op_id).settled);
        if is_done {
            let good = News::Artifact(b"good".to_vec());
            news(&h, &token, "remote-1", good).unwrap();
            let good = ivm_proto::intent::ArtifactPayload {
                execution: b.execution.clone(),
                artifact: Sha256Digest::of(b"good"),
            };
            assert_eq!(c.verify(&mut h, &good), Verdict::Pass);
            c.commit(&mut h, &good).unwrap();
            assert_eq!(h.upstream.done(), ["do it", "mail"]);
            assert_eq!(state_of(&h, &op_id), OperationState::Performed);
        } else {
            // Control: that was the last one that it could have been performed with.
            news(&h, &token, "remote-1", News::Failed("gave up".into())).unwrap();
            assert_eq!(state_of(&h, &op_id), OperationState::Discarded);
            assert!(h.wag(&op_id).settled);
            assert_eq!(h.upstream.done(), ["do it"]);
        }
    }
}

#[test]
fn a_restart_drops_what_an_execution_without_a_result_has_set_aside() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let (mut b, mut c) = (h.fork(&a, "b"), h.fork(&a, "c"));
    let of_a = a.stage(&mut h, "a");
    let of_b = b.stage(&mut h, "b");
    let of_c = c.stage(&mut h, "c");
    c.delegate(&mut h, "do it");
    let token = h.upstream.token();
    a.submit(&mut h, "unclear");
    assert_eq!(state_of(&h, &of_b), OperationState::Staged);
    h.restart().unwrap();
    assert_eq!(state_of(&h, &of_b), OperationState::Discarded);
    assert!(h.wag(&of_b).settled);
    // Controls: there is a result of this one, and there can still be one of that.
    for op_id in [&of_a, &of_c] {
        assert_eq!(state_of(&h, op_id), OperationState::Staged);
        assert!(!h.wag(op_id).settled);
    }
    news(&h, &token, "remote-1", News::Failed("gave up".into())).unwrap();
    assert_eq!(state_of(&h, &of_c), OperationState::Discarded);
    assert!(h.wag(&of_c).settled);
    assert_eq!(state_of(&h, &of_a), OperationState::Staged);

    // The same if all of them wait for what only one of them can get.
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let mut b = h.fork(&a, "b");
    let of_a = a.stage(&mut h, "a");
    let of_b = b.stage(&mut h, "b");
    let wait = json!({"wake_on": a.delegate(&mut h, "do it"), "reason": "waiting"});
    for agent in [&mut a, &mut b] {
        agent.json(&mut h, IntentOp::Suspend, wait.clone()).unwrap();
    }
    h.restart().unwrap();
    assert_eq!(h.task("t")["state"], "waiting");
    assert_eq!(state_of(&h, &of_b), OperationState::Discarded);
    assert!(h.wag(&of_b).settled);
    assert_eq!(state_of(&h, &of_a), OperationState::Staged);
    assert!(!h.wag(&of_a).settled);
}

#[test]
fn tasks_are_claimed_by_priority_within_budgets_and_attempts() {
    let mut h = Host::new();
    h.register(
        "low",
        json!({"priority": 1, "max_attempts": 2, "max_vms": 1}),
    );
    h.register(
        "high",
        json!({"priority": 5, "token_cap": 100, "models": ["big", "small"]}),
    );
    assert_eq!(h.wag("root").reserved_micro_usd, 2000);
    let too_much = json!({
        "objective": "x",
        "grant": {"parent_jti": "root", "tool_scopes": [], "reversibility": "reversible",
                  "exp_unix": FAR_FUTURE, "cost_cap_micro_usd": CAP},
    });
    let error = h
        .call("task.register", too_much)
        .unwrap_err()
        .refusal()
        .unwrap();
    assert_eq!(error.refusal_code, RefusalCode::BudgetExceeded);
    assert_eq!(error.remaining_budget_micro_usd, Some(CAP - 2000));
    // Nothing is left of it.
    assert_eq!(h.ok("task.list", json!({})).as_array().unwrap().len(), 2);

    // Tokens and models.
    assert_eq!(h.ok("task.claim", json!({}))["id"], "high");
    let reserve = |h: &mut Host, tokens: u64| {
        h.call(
            "tokens.reserve",
            json!({"task": "high", "epoch": 1, "tokens": tokens}),
        )
    };
    let reservation = reserve(&mut h, 60).unwrap()["reservation"].clone();
    refused(reserve(&mut h, 41), RefusalCode::ResourceLimit);
    let settle = json!({"reservation": reservation, "used": 30});
    h.ok("tokens.settle", settle.clone());
    assert_eq!(h.ok("tokens.settle", settle)["tokens_used"], 30);
    reserve(&mut h, 70).unwrap();
    let switch = json!({"task": "high", "epoch": 1, "reason": "rate limit"});
    assert_eq!(h.ok("task.switch_model", switch.clone())["model_index"], 1);
    let held = h.ok("task.switch_model", switch);
    assert_eq!(held["state"], "held");
    assert_eq!(held["options"], json!(["wait", "switch_model"]));

    // Attempts and VMs.
    for (epoch, state) in [(1, "queued"), (2, "held")] {
        assert_eq!(h.ok("task.claim", json!({}))["id"], "low");
        h.create_for("low", &format!("vm{epoch}"));
        let mut second = json!(spec("surplus"));
        second["grant_jti"] = "task-grant:low".into();
        second["task"] = "low".into();
        if epoch == 1 {
            refused(h.call("vm.create", second), RefusalCode::ResourceLimit);
        }
        h.ok("vm.destroy", json!({"vm": format!("vm{epoch}")}));
        let fail = json!({"task": "low", "epoch": epoch, "reason": "it is hard"});
        assert_eq!(h.ok("task.fail", fail.clone())["state"], state);
        refused(h.call("task.fail", fail), RefusalCode::StaleEpoch);
    }
    assert_eq!(h.ok("task.claim", json!({})), Value::Null);
    let resolve = json!({"task": "low", "decision": "retry", "reason": "try harder"});
    refused(
        h.call("task.resolve", resolve.clone()),
        RefusalCode::OperatorRequired,
    );
    h.operator("task.resolve", resolve).unwrap();
    assert_eq!(h.ok("task.claim", json!({}))["id"], "low");
    h.ok(
        "task.cancel",
        json!({"task": "low", "reason": "never mind"}),
    );
    assert!(h.wag("task-grant:low").settled);
    // Budgets cannot be mixed.
    let mut foreign = json!(spec("x"));
    foreign["task"] = "high".into();
    h.operator(
        "task.resolve",
        json!({"task": "high", "decision": "retry", "reason": ""}),
    )
    .unwrap();
    h.ok("task.claim", json!({}));
    refused(h.call("vm.create", foreign), RefusalCode::ScopeDenied);
}

#[test]
fn schedules_and_deadlines_take_effect_by_themselves() {
    let mut h = Host::new();
    h.register("late", json!({"deadline_unix": now() + 1}));
    let schedule = json!({
        "id": "nightly",
        "first_unix": now() + 1,
        "every_secs": 100,
        "task": {
            "objective": "look around",
            "grant": {"parent_jti": "root", "tool_scopes": ["shell"],
                      "reversibility": "reversible", "exp_unix": FAR_FUTURE,
                      "cost_cap_micro_usd": 5},
        },
    });
    h.ok("schedule.put", schedule.clone());
    let start = Instant::now();
    let registered = loop {
        assert!(start.elapsed() < Duration::from_secs(10));
        let seq = h.ok("status", json!({}))["spine_head"]["seq"].clone();
        let tasks = h.ok("task.list", json!({}));
        let find = |state: &str| {
            let tasks = tasks.as_array().unwrap();
            tasks.iter().find(|t| t["state"] == state).cloned()
        };
        if let (Some(held), Some(new)) = (find("held"), find("queued")) {
            assert_eq!(held["id"], "late");
            assert_eq!(held["reason"], "the deadline has passed");
            break new;
        }
        h.ok("event.wait", json!({"after_seq": seq, "timeout_ms": 5000}));
    };
    assert_eq!(registered["objective"], "look around");
    let schedules = h.ok("schedule.list", json!({}));
    assert_eq!(schedules[0]["last_task"], registered["id"]);
    // Once, and then not before its time. Times that were missed do not pile up.
    let next = schedules[0]["next_unix"].as_u64().unwrap();
    assert_eq!(next, schedule["first_unix"].as_u64().unwrap() + 100);
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    engine.tick(next + 1000).unwrap();
    drop(engine);
    assert_eq!(h.ok("task.list", json!({})).as_array().unwrap().len(), 3);
    h.ok("schedule.delete", json!({"id": "nightly"}));
    assert_eq!(h.ok("schedule.list", json!({})), json!([]));
}

#[test]
fn a_ledger_that_has_forgotten_something_keeps_the_daemon_from_starting() {
    let mut h = Host::new();
    let vm = h.create("a").vm;
    h.client.exec(&sh(&vm, "root", "true")).unwrap();
    h.restart().unwrap();
    // The VM is reported as lost, with the task that only existed for it.
    let start = h.ok("status", json!({}))["last_start"].clone();
    assert_eq!(start["vms_lost"], json!(["a"]));
    assert_eq!(start["tasks_dropped"].as_array().unwrap().len(), 1);
    // Names are not used again, so that logs stay unambiguous.
    assert!(h.client.create(&spec("a")).is_err());
    h.stop();

    // Take away the last record: the ledger is consistent, but has less spent.
    let path = h.ledger.path().to_path_buf();
    let full = fs::read_to_string(&path).unwrap();
    let cut = full.trim_end().rfind('\n').unwrap() + 1;
    fs::write(&path, &full[..cut]).unwrap();
    assert_eq!(h.wag("root").spent_micro_usd, 0);
    let refusal = h.restart().unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
    fs::write(&path, &full).unwrap();
    h.restart().unwrap();

    // Neither does it start over if its own log is damaged.
    h.stop();
    let log = Layout::beside(&path).spine().join("cold/000001.jsonl");
    let mut text = fs::read(&log).unwrap();
    let middle = text.len() / 2;
    text[middle] ^= 1;
    fs::write(&log, text).unwrap();
    let refusal = h.restart().unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
}

#[test]
fn a_restored_backup_knows_what_it_does_not_know() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.stage(&mut h, "pay");
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);
    let dest = h.path("backup");
    refused(
        h.call("admin.backup", json!({"dest": dest})),
        RefusalCode::OperatorRequired,
    );
    let manifest = h.operator("admin.backup", json!({"dest": dest})).unwrap();
    // The original goes on, and the backup does not hear of it.
    a.commit(&mut h, &result).unwrap();
    assert_eq!(h.upstream.done(), ["pay"]);
    h.stop();

    let ledger = h.path("restored.jsonl");
    let layout = Layout::beside(&ledger);
    let report = restore(
        &dest,
        serde_json::from_value(manifest["root"].clone()).unwrap(),
        Keys::Same,
        &layout,
        &ledger,
    )
    .unwrap();
    assert_eq!(json!(report.state_sha256), manifest["state_sha256"]);
    assert_eq!(json!(report.spine_head), manifest["spine_head"]);
    assert_eq!(report.effects_unknown, std::slice::from_ref(&op_id));
    assert!(report.backup_unix_ms <= report.restored_unix_ms);
    assert!(
        restore(
            &dest,
            serde_json::from_value(manifest["root"].clone()).unwrap(),
            Keys::Same,
            &layout,
            &ledger
        )
        .is_err()
    );

    h.ledger = ivm_proto::WagLedger::open(&ledger).unwrap();
    h.restart().unwrap();
    // It does nothing before somebody has looked at it.
    refused(
        h.call("task.claim", json!({})),
        RefusalCode::KillSwitchEngaged,
    );
    h.operator("kill.release", json!({"reason": "the original is off"}))
        .unwrap();
    // Rights from before the backup are void, and nothing is paid for twice.
    refused(a.commit(&mut h, &result), RefusalCode::StaleEpoch);
    assert_eq!(h.task("t")["epoch"], 2);
    assert_eq!(a.op_state(&mut h, &op_id), "unknown");
    assert_eq!(h.upstream.done(), ["pay"]);
    let performed = json!({"op_id": op_id, "decision": "performed", "reason": "seen"});
    h.operator("effect.resolve", performed).unwrap();

    // A backup that was changed is not restored.
    let file = dest.join("wag.jsonl");
    let text = fs::read_to_string(&file).unwrap();
    fs::write(&file, text.replacen("1000", "9000", 1)).unwrap();
    let other = h.path("other.jsonl");
    let refusal = restore(
        &dest,
        serde_json::from_value(manifest["root"].clone()).unwrap(),
        Keys::Same,
        &Layout::beside(&other),
        &other,
    )
    .unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
    assert!(!other.exists());
    assert!(!Layout::beside(&other).dir().exists());
    fs::write(&file, text).unwrap();
    restore(
        &dest,
        serde_json::from_value(manifest["root"].clone()).unwrap(),
        Keys::Same,
        &Layout::beside(&other),
        &other,
    )
    .unwrap();
}

#[test]
fn a_rolled_back_machine_starts_over_without_its_effects() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.stage(&mut h, "pay");
    h.client.rollback(&a.vm, &a.created.snapshot).unwrap();
    // It may ask for the same again, so the first time does not count.
    assert_eq!(a.op_state(&mut h, &op_id), "discarded");
    refused(a.invoke(&mut h, "notes.put", "x"), RefusalCode::WrongState);
    let status = h.ok("vm.status", json!({"vm": "a"}));
    let branch = &status["execution"]["identity"]["branch"];
    assert_ne!(branch["execution"], json!(a.execution));
    assert_eq!(status["execution"]["parent"], json!(a.execution));
    a.execution = serde_json::from_value(branch["execution"].clone()).unwrap();
    a.seq = 0;
    a.stage(&mut h, "pay");
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);
    a.commit(&mut h, &result).unwrap();
    assert_eq!(h.upstream.done(), ["pay"]);
}

#[test]
fn derived_grants_are_narrower_and_end_with_their_execution() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let wanted = |scope: &str, cap: u64| {
        json!({"tool_scopes": [scope], "reversibility": "reversible",
               "exp_unix": FAR_FUTURE, "cost_cap_micro_usd": cap})
    };
    let wider = a.json(&mut h, IntentOp::Authorize, wanted("root.everything", 1));
    refused(wider, RefusalCode::MonotonicityViolation);
    let richer = a.json(&mut h, IntentOp::Authorize, wanted("shell", 1001));
    refused(richer, RefusalCode::BudgetExceeded);
    let IntentOutcome::Authorized { grant_jti } = a
        .json(&mut h, IntentOp::Authorize, wanted("shell", 100))
        .unwrap()
    else {
        panic!()
    };
    let vm = a.vm.clone();
    h.client.exec(&sh(&vm, &grant_jti, "true")).unwrap();
    // It is found that way, too: what it does not cover is not there.
    let IntentOutcome::Discovered { capabilities } =
        a.json(&mut h, IntentOp::Discover, json!({})).unwrap()
    else {
        panic!()
    };
    assert_eq!(capabilities.len(), 4);
    h.ok(
        "vm.fork",
        json!({"parent": "a", "child": "narrow", "grant_jti": grant_jti}),
    );
    let row = h.ok("vm.status", json!({"vm": "narrow"}));
    let mut narrow = a.clone();
    let id = &row["execution"]["identity"]["branch"]["execution"];
    narrow.execution = serde_json::from_value(id.clone()).unwrap();
    let IntentOutcome::Discovered { capabilities } =
        narrow.json(&mut h, IntentOp::Discover, json!({})).unwrap()
    else {
        panic!()
    };
    assert_eq!(capabilities, []);
    let mail = narrow.invoke(&mut h, "mail.send", "x");
    refused(mail, RefusalCode::ScopeDenied);

    let cancel = json!({"op_id": null, "reason": "done here"});
    a.json(&mut h, IntentOp::Cancel, cancel).unwrap();
    let status = h.wag(&grant_jti);
    assert!(status.settled);
    assert_eq!(status.spent_micro_usd, 1);
    assert_eq!(h.wag("task-grant:t").spent_micro_usd, 1);
}

#[test]
fn many_agents_cannot_accept_two_results_or_perform_an_effect_twice() {
    const BRANCHES: usize = 6;
    let mut h = Host::new();
    let mut root = h.work("t", "root");
    let mut results = Vec::new();
    for i in 0..BRANCHES {
        let mut branch = h.fork(&root, &format!("b{i}"));
        branch.stage(&mut h, &format!("mail {i}"));
        let result = branch.submit(&mut h, &format!("good {i}"));
        branch.verify(&mut h, &result);
        results.push(result);
    }
    root.seq += 1;
    let socket = h.server.as_ref().unwrap().path().to_path_buf();
    let accepted: Vec<bool> = std::thread::scope(|scope| {
        let threads: Vec<_> = results
            .iter()
            .enumerate()
            .map(|(i, result)| {
                let mut root = root.clone();
                root.seq += i as u64;
                let frame =
                    root.frame(IntentOp::Commit, None, json!(result).to_string().as_bytes());
                let socket = &socket;
                scope.spawn(move || Client::connect(socket).unwrap().intent(&frame).is_ok())
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let winners: Vec<usize> = (0..BRANCHES).filter(|&i| accepted[i]).collect();
    assert_eq!(winners.len(), 1, "{accepted:?}");
    assert_eq!(h.upstream.done(), [format!("mail {}", winners[0])]);
}

#[test]
fn the_log_has_all_of_it() {
    let mut h = Host::new();
    let vm: VmId = h.create("a").vm;
    h.client.exec(&sh(&vm, "root", "true")).unwrap();
    let dir = Layout::beside(h.ledger.path()).spine();
    // While the daemon runs, and by another reader.
    let head = spine::verify_history(&dir).unwrap();
    assert_eq!(json!(head), h.ok("status", json!({}))["spine_head"]);
    let reader = spine::hot::Reader::open(&dir).unwrap();
    let evidence = reader.list("evidence").unwrap();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].body["exit_code"], 0);
    let tap = h.client.tap_read(&vm, 0).unwrap();
    assert_eq!(
        evidence[0].body["tap_head"],
        json!(tap.last().unwrap().hash)
    );
}

#[test]
fn a_replaced_artifact_cannot_release_effects_or_enter_a_backup() {
    let mut h = Host::new();
    let mut agent = h.work("t", "a");
    agent.stage(&mut h, "send");
    let result = agent.submit(&mut h, "good");
    assert_eq!(agent.verify(&mut h, &result), Verdict::Pass);
    let path = Layout::beside(h.ledger.path())
        .artifacts()
        .join(result.artifact.to_string());
    let dest = h.path("backup");
    fs::write(&path, "evil").unwrap();
    refused(agent.commit(&mut h, &result), RefusalCode::Unmeasurable);
    refused(
        h.operator("gate.commit", json!({"task":"t","result":result})),
        RefusalCode::Unmeasurable,
    );
    refused(
        h.operator("admin.backup", json!({"dest":dest})),
        RefusalCode::Unmeasurable,
    );
    assert!(!dest.exists());
    assert!(h.upstream.done().is_empty());
    fs::write(&path, "good").unwrap();
    h.operator("admin.backup", json!({"dest":dest})).unwrap();
    agent.commit(&mut h, &result).unwrap();
    assert_eq!(h.upstream.done(), ["send"]);
}

#[test]
fn rollback_cannot_reactivate_an_execution_after_a_goal_change() {
    let mut h = Host::new();
    let old = h.work("t", "old");
    h.ok("task.update", json!({"task":"t","objective":"new goal"}));
    assert_eq!(h.ok("task.claim", json!({}))["epoch"], 2);
    h.client.rollback(&old.vm, &old.created.snapshot).unwrap();
    refused(
        h.client.exec(&sh(&old.vm, "task-grant:t", "true")),
        RefusalCode::StaleEpoch,
    );
    let current = h.create_for("t", "new");
    assert_eq!(
        h.client
            .exec(&sh(&current.vm, "task-grant:t", "true"))
            .unwrap()
            .exit_code,
        Some(0)
    );
}

#[test]
fn a_full_token_window_cannot_wrap_or_be_reconfigured_with_invalid_limits() {
    let mut h = Host::new();
    h.register("full", json!({"token_cap":u64::MAX}));
    h.ok("task.claim", json!({}));
    let reserve = |h: &mut Host, n: u64| {
        h.call(
            "tokens.reserve",
            json!({"task":"full","epoch":1,"tokens":n}),
        )
    };
    let first = reserve(&mut h, u64::MAX).unwrap();
    refused(reserve(&mut h, 1), RefusalCode::ResourceLimit);
    refused(
        h.call(
            "task.update",
            json!({"task":"full","constraints":{"max_attempts":0}}),
        ),
        RefusalCode::InvalidRequest,
    );
    h.ok(
        "tokens.settle",
        json!({"reservation":first["reservation"],"used":u64::MAX-1}),
    );
    reserve(&mut h, 1).unwrap();
    refused(reserve(&mut h, 1), RefusalCode::ResourceLimit);
}

#[test]
fn rights_to_snapshots_end_with_the_snapshots() {
    let mut h = Host::new();
    let rows = |h: &Host| {
        let dir = Layout::beside(h.ledger.path()).spine();
        let reader = spine::hot::Reader::open(dir).unwrap();
        reader.list("snapshot").unwrap()
    };
    let old = h.work("t", "a").created.snapshot;
    assert_eq!(rows(&h).len(), 1);
    // The next backend starts from nothing, and may use the same names again.
    h.restart().unwrap();
    assert_eq!(rows(&h), []);
    assert_eq!(h.ok("task.claim", json!({}))["id"], "t");
    let b = h.create_for("t", "b");
    assert_eq!(rows(&h).len(), 1);
    h.client.rollback(&b.vm, &b.created.snapshot).unwrap();
    // Gone VMs cannot be put back, whatever the snapshot.
    let gone = h.client.rollback(&VmId::new("a").unwrap(), &old);
    refused(gone, RefusalCode::NotFound);
}

/// Everything of a stream, as in the log of the host.
fn rows<T: serde::de::DeserializeOwned>(h: &Host, stream: &str) -> Vec<T> {
    let dir = Layout::beside(h.ledger.path()).spine();
    let rows = spine::hot::Reader::open(&dir).unwrap().list(stream);
    let rows = rows.unwrap().into_iter();
    rows.map(|r| serde_json::from_value(r.body).unwrap())
        .collect()
}

#[test]
fn every_verdict_leaves_a_sealed_atom_and_only_acceptance_a_receipt() {
    let mut h = Host::new();
    let mut agent = h.work("t", "a");
    let mut results = Vec::new();
    for (artifact, verdict) in [
        ("unclear", Verdict::Unmeasurable),
        ("bad", Verdict::Fail),
        ("good", Verdict::Pass),
    ] {
        results.push(agent.submit(&mut h, artifact));
        let result = results.last().unwrap();
        assert_eq!(agent.verify(&mut h, result), verdict);
    }
    let atoms: Vec<ExperienceRow> = rows(&h, "experience");
    let receipts: Vec<Sealed<Receipt>> = rows(&h, "receipt");
    assert_eq!((atoms.len(), receipts.len()), (3, 0));

    // Anybody who has the public keys can check them.
    let bundle = Layout::beside(h.ledger.path())
        .spine()
        .join("signing.sealed");
    let keys = Attestor::public_keys_of(&fs::read(bundle).unwrap()).unwrap();
    let mut parents = std::collections::BTreeSet::new();
    for row in &atoms {
        let atom = &row.sealed.value;
        let experience = atom.experience();
        keys.verify(experience::SEAL_DOMAIN, &atom.id(), &row.sealed.seal.0)
            .unwrap();
        let wanted = results
            .iter()
            .position(|r| r.artifact == experience.state.delta_digest);
        let verdicts = [Verdict::Unmeasurable, Verdict::Fail, Verdict::Pass];
        assert_eq!(atom.verdict(), verdicts[wanted.unwrap()]);
        assert_eq!(experience.reuse.eligible, wanted != Some(0));
        let host = Sha256Digest::of(b"judge");
        if atom.verdict() == Verdict::Unmeasurable {
            assert_eq!(experience.verification.oracle_digest, host);
        } else {
            // Independently recover and verify the nested hardware judgment.
            use ivm_proto::wire::Reader;
            let id = experience
                .verification
                .reason
                .strip_prefix("court:")
                .unwrap();
            let bytes = fs::read(Layout::beside(h.ledger.path()).artifacts().join(id)).unwrap();
            assert_eq!(Sha256Digest::of(&bytes).to_string(), id);
            let mut archive = Reader::new(&bytes);
            let spec = archive.bytes(1 << 20).unwrap();
            assert_eq!(
                experience.verification.oracle_digest,
                Sha256Digest::of(spec)
            );
            let mut policy = Reader::new(spec);
            assert_eq!(policy.digest().unwrap(), host);
            assert_eq!(
                policy.digest().unwrap(),
                Sha256Digest::of(&fs::read(env!("CARGO_BIN_EXE_ivm-court")).unwrap())
            );
            let rules = policy.digest().unwrap();
            assert_eq!(policy.u64().unwrap(), 0);
            assert_eq!(policy.bytes(64).unwrap(), b"good");
            assert_eq!(policy.bytes(64).unwrap(), b"bad");
            policy.finish().unwrap();
            archive.text(4096).unwrap();
            archive.bytes(1 << 20).unwrap();
            let key = ivm_attest::PublicKeys::decode(archive.bytes(65536).unwrap()).unwrap();
            let mut result = Reader::new(archive.bytes(1 << 20).unwrap());
            archive.finish().unwrap();
            let inner = ivm_proto::ExperienceAtom::decode(result.bytes(65536).unwrap()).unwrap();
            key.verify(
                experience::SEAL_DOMAIN,
                &inner.id(),
                result.bytes(65536).unwrap(),
            )
            .unwrap();
            assert_eq!(inner.verdict(), atom.verdict());
            assert_eq!(inner.experience().verification.oracle_digest, rules);
            assert_eq!(
                inner.experience().verification.evidence_digest,
                Sha256Digest::of(result.bytes(1 << 20).unwrap())
            );
            result.finish().unwrap();
        }
        parents.insert(experience.parent_id);
    }
    // Each goes back to the one before.
    assert_eq!(parents.len(), 3);
    assert!(parents.contains(&None));

    agent.commit(&mut h, &results[2]).unwrap();
    let receipts: Vec<Sealed<Receipt>> = rows(&h, "receipt");
    let [receipt] = &receipts[..] else {
        panic!("{receipts:?}");
    };
    let id = receipt.value.id();
    keys.verify(experience::RECEIPT_DOMAIN, &id, &receipt.seal.0)
        .unwrap();
    assert_eq!(receipt.value.artifact, results[2].artifact);
    assert!(atoms.iter().any(|row| {
        row.sealed.value.id() == receipt.value.experience_id
            && row.sealed.value.verdict() == Verdict::Pass
    }));
}

#[test]
fn a_verdict_without_its_sealed_atom_does_not_count() {
    // As if somebody had got a row into the log without having judged anything.
    let forge = |edit: fn(&mut Value)| {
        let mut h = Host::new();
        let mut agent = h.work("t", "a");
        let good = agent.submit(&mut h, "good");
        assert_eq!(agent.verify(&mut h, &good), Verdict::Pass);
        let bad = agent.submit(&mut h, "bad");
        assert_eq!(agent.verify(&mut h, &bad), Verdict::Fail);
        h.stop();
        let spine = spine::Spine::open(Layout::beside(h.ledger.path()).spine()).unwrap();
        spine
            .transact(|tx| {
                for key in tx.keys("submission", "") {
                    let mut row: Value = tx.get("submission", &key)?.unwrap();
                    if row["verdict"] == "fail" {
                        edit(&mut row);
                        tx.put("submission", &key, &row)?;
                    }
                }
                Ok::<_, spine::Unmeasurable>(())
            })
            .unwrap();
        drop(spine);
        h.restart().unwrap();
        h.ok("task.claim", json!({}));
        let mut agent = h.create_for("t", "b");
        let refusal = agent.commit(&mut h, &bad).unwrap_err();
        assert!(rows::<Value>(&h, "receipt").is_empty());
        // Control: with its atom, a verdict counts.
        agent.commit(&mut h, &good).unwrap();
        refusal.refusal().unwrap().failed_invariant.clone()
    };
    let passed = forge(|row| {
        row["verdict"] = json!("pass");
        row["experience"] = Value::Null;
    });
    assert!(passed.contains("no sealed record"), "{passed}");
    // The atom that there is says something else.
    let passed = forge(|row| row["verdict"] = json!("pass"));
    assert!(passed.contains("about something else"), "{passed}");
}

#[test]
fn missing_court_evidence_blocks_commit_and_backup() {
    let mut h = Host::new();
    let mut agent = h.work("t", "a");
    agent.stage(&mut h, "send");
    let result = agent.submit(&mut h, "good");
    assert_eq!(agent.verify(&mut h, &result), Verdict::Pass);
    let submissions = rows::<ivm_server::engine::model::Submission>(&h, "submission");
    let id = submissions[0].evidence.strip_prefix("court:").unwrap();
    let path = Layout::beside(h.ledger.path()).artifacts().join(id);
    let proof = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    refused(agent.commit(&mut h, &result), RefusalCode::Unmeasurable);
    let dest = h.path("backup");
    refused(
        h.operator("admin.backup", json!({"dest":dest})),
        RefusalCode::Unmeasurable,
    );
    assert!(h.upstream.done().is_empty());
    fs::write(path, proof).unwrap();
    agent.commit(&mut h, &result).unwrap();
    assert_eq!(h.upstream.done(), ["send"]);
}

fn operation(h: &Host, op_id: &str) -> ivm_server::engine::model::Operation {
    let all: Vec<ivm_server::engine::model::Operation> = rows(h, "operation");
    all.into_iter().find(|op| op.op_id == op_id).unwrap()
}

/// Another agent, in the eyes of the control plane.
fn stranger(name: &str) -> ivm_server::engine::Caller {
    ivm_server::engine::Caller {
        agent: ivm_proto::AgentId::new(name).unwrap(),
        operator: false,
    }
}

#[test]
fn whoever_worked_on_a_held_task_before_has_no_part_in_it_after() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.stage(&mut h, "pay");
    let switch = json!({"task": "t", "epoch": 1, "reason": "limit"});
    assert_eq!(h.ok("task.switch_model", switch)["state"], "held");
    assert_eq!(a.op_state(&mut h, &op_id), "discarded");
    let retry = json!({"task": "t", "decision": "retry", "reason": "again"});
    h.operator("task.resolve", retry).unwrap();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let task = engine.claim_task(&stranger("b")).unwrap().unwrap();
    assert_eq!((task.epoch.0, task.executions.len()), (2, 0));
    refused(a.invoke(&mut h, "notes.put", "x"), RefusalCode::StaleEpoch);
    let exec = h.client.exec(&sh(&a.vm, "task-grant:t", "true"));
    refused(exec, RefusalCode::StaleEpoch);
    assert_eq!(h.upstream.done(), [""; 0]);
}

#[test]
fn a_former_worker_does_not_see_what_others_do() {
    let mut h = Host::new();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    h.register("t", json!({}));
    let old = stranger("old");
    engine.claim_task(&old).unwrap().unwrap();
    let mut wanted = spec("a");
    wanted.grant_jti = "task-grant:t".into();
    let task = ivm_proto::TaskId::new("t").unwrap();
    let made = engine.create_vm(&old, &wanted, Some(&task)).unwrap();
    let see = |what: &str, seq| ivm_proto::IntentFrame {
        epoch_id: made.identity.epoch,
        execution_id: made.identity.branch.execution().clone(),
        call_seq: seq,
        capability_id: None,
        reversibility: EffectClass::Read,
        intent_op: IntentOp::Observe,
        payload_bytes: json!({"of": what}).to_string().into_bytes(),
    };
    engine.call(&old, &see("submissions", 1)).unwrap();
    h.ok(
        "task.update",
        json!({"task": "t", "objective": "be better"}),
    );
    h.ok("task.claim", json!({}));
    let mut b = h.create_for("t", "b");
    b.submit(&mut h, "good");
    for what in ["submissions", "task"] {
        let refusal = engine.call(&old, &see(what, 2)).unwrap_err();
        assert_eq!(refusal.refusal_code, RefusalCode::StaleEpoch);
    }
    // What has become of itself it may know.
    engine.call(&old, &see("execution", 3)).unwrap();
    assert_eq!(
        b.observe(&mut h, json!({"of": "submissions"}))
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_task_with_an_accepted_result_cannot_fail() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    a.stage(&mut h, "slow");
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);
    let mut other = Client::connect(h.path("ivm.sock")).unwrap();
    let upstream = std::sync::Arc::clone(&h.upstream);
    // The service does not answer while this is held.
    let slow = upstream.done.lock().unwrap();
    std::thread::scope(|s| {
        let commit = s.spawn(|| a.commit(&mut h, &result).unwrap());
        let start = Instant::now();
        while other.call("task.get", json!({"task": "t"})).unwrap()["accepted"].is_null() {
            assert!(start.elapsed() < Duration::from_secs(10));
        }
        for method in ["task.fail", "task.switch_model"] {
            let wanted = json!({"task": "t", "epoch": 1, "reason": "late"});
            refused(other.call(method, wanted), RefusalCode::AlreadyCommitted);
        }
        drop(slow);
        commit.join().unwrap();
    });
    assert_eq!(h.task("t")["state"], "done");
    assert_eq!(h.upstream.done(), ["slow"]);
}

#[test]
fn nothing_is_accepted_or_reserved_after_the_deadline() {
    let mut h = Host::new();
    let deadline = now() + 3;
    h.register("t", json!({"deadline_unix": deadline}));
    h.ok("task.claim", json!({}));
    let mut a = h.create_for("t", "a");
    a.stage(&mut h, "pay");
    let result = a.submit(&mut h, "good");
    assert_eq!(a.verify(&mut h, &result), Verdict::Pass);
    let reserve = json!({"task": "t", "epoch": 1, "tokens": 1});
    h.ok("tokens.reserve", reserve.clone());
    sleep_until(deadline);
    // Whether the clock was there already or not.
    assert!(h.call("tokens.reserve", reserve).is_err());
    assert!(a.commit(&mut h, &result).is_err());
    assert_eq!(h.upstream.done(), [""; 0]);
}

#[test]
fn the_last_copy_drops_what_its_parent_has_asked_for() {
    let mut h = Host::new();
    let mut a = h.create("a");
    let op_id = a.stage(&mut h, "pay");
    let mut b = h.fork(&a, "b");
    let cancel = json!({"reason": "enough"});
    a.json(&mut h, IntentOp::Cancel, cancel.clone()).unwrap();
    assert_eq!(
        operation(&h, &op_id).state,
        ivm_server::engine::model::OperationState::Staged
    );
    b.json(&mut h, IntentOp::Cancel, cancel).unwrap();
    assert_eq!(
        operation(&h, &op_id).state,
        ivm_server::engine::model::OperationState::Discarded
    );
    assert!(h.wag(&op_id).settled);
}

#[test]
fn a_restart_takes_only_the_current_attempt_for_interrupted() {
    let mut h = Host::new();
    h.work("t", "a");
    h.ok(
        "task.update",
        json!({"task": "t", "objective": "be better"}),
    );
    h.ok("task.claim", json!({}));
    // A task that owns its grant, and one that only uses that and is over.
    h.register("a-first", json!({}));
    h.ok("task.claim", json!({}));
    let mut implicit = json!(spec("i"));
    implicit["grant_jti"] = "task-grant:a-first".into();
    h.ok("vm.create", implicit);
    h.ok("vm.destroy", json!({"vm": "i"}));
    h.restart().unwrap();
    let task = h.task("t");
    assert_eq!(
        (&task["state"], &task["failed_attempts"]),
        (&json!("running"), &json!(0))
    );
    assert!(!h.wag("task-grant:a-first").settled);
    // Control: the VM of the current attempt does count.
    h.create_for("t", "b");
    h.restart().unwrap();
    assert_eq!(h.task("t")["failed_attempts"], 1);
}

#[test]
fn an_unknown_effect_of_another_execution_is_never_performed() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.stage(&mut h, "old");
    let dest = h.path("backup");
    let manifest = h.operator("admin.backup", json!({"dest": dest})).unwrap();
    h.stop();
    let ledger = h.path("restored.jsonl");
    let root: Sha256Digest = serde_json::from_value(manifest["root"].clone()).unwrap();
    // The ledger cannot be put there, so nothing is, and it can be tried again.
    let nowhere = h.path("missing/restored.jsonl");
    let layout = Layout::beside(&ledger);
    restore(&dest, root, Keys::Same, &layout, &nowhere).unwrap_err();
    assert!(!layout.dir().exists());
    restore(&dest, root, Keys::Same, &layout, &ledger).unwrap();
    h.ledger = ivm_proto::WagLedger::open(&ledger).unwrap();
    h.restart().unwrap();
    h.operator("kill.release", json!({"reason": "it is off"}))
        .unwrap();
    h.ok("task.claim", json!({}));
    let mut b = h.create_for("t", "b");
    let result = b.submit(&mut h, "good");
    b.verify(&mut h, &result);
    b.commit(&mut h, &result).unwrap();
    let retry = json!({"op_id": op_id, "decision": "retry", "reason": "why not"});
    refused(h.operator("effect.resolve", retry), RefusalCode::WrongState);
    *h.upstream.remembers.lock().unwrap() = true;
    b.json(&mut h, IntentOp::Reconcile, json!({})).unwrap();
    assert_eq!(h.upstream.done(), [""; 0]);
    assert_eq!(b.op_state(&mut h, &op_id), "discarded");
    assert_eq!(h.task("t")["state"], "done");
}

#[test]
fn commands_and_rollbacks_of_a_vm_do_not_overlap() {
    let mut h = Host::new();
    let a = h.work("t", "a");
    let mut other = Client::connect(h.path("ivm.sock")).unwrap();
    std::thread::scope(|s| {
        let exec = s.spawn(|| other.exec(&sh(&a.vm, "task-grant:t", "sleep 1; echo x > f")));
        std::thread::sleep(Duration::from_millis(300));
        h.client.rollback(&a.vm, &a.created.snapshot).unwrap();
        assert_eq!(exec.join().unwrap().unwrap().exit_code, Some(0));
    });
    // What the command has done was undone, and is evidence only of the old execution.
    let left = h
        .client
        .exec(&sh(&a.vm, "task-grant:t", "test ! -e f"))
        .unwrap();
    assert_eq!(left.exit_code, Some(0));
    let status = h.ok("vm.status", json!({"vm": "a"}));
    assert_eq!(status["execution"]["parent"], json!(a.execution));
}

#[test]
fn waiting_ends_in_time_whatever_others_do() {
    let h = Host::new();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let is_done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut client = Client::connect(h.path("ivm.sock")).unwrap();
            for n in 0.. {
                if is_done.load(Ordering::SeqCst) {
                    break;
                }
                let task = json!({"id": format!("t{n}"), "objective": "x", "grant": {
                    "parent_jti": "root", "tool_scopes": ["shell"], "exp_unix": FAR_FUTURE,
                    "reversibility": "reversible", "cost_cap_micro_usd": 1}});
                client.call("task.register", task).unwrap();
            }
        });
        let start = Instant::now();
        let after = engine.spine().head().seq;
        let timeout = Duration::from_millis(300);
        let changes = engine.wait_for_changes(&stranger("nobody"), after, 1, timeout);
        let elapsed = start.elapsed();
        is_done.store(true, Ordering::SeqCst);
        assert!(changes.unwrap().rows.is_empty());
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    });
    // The clock does not overflow either.
    let grant = json!({"parent_jti": "root", "tool_scopes": ["shell"], "exp_unix": FAR_FUTURE,
                       "reversibility": "reversible", "cost_cap_micro_usd": 1});
    let schedule = json!({"id": "s", "first_unix": u64::MAX - 1, "every_secs": 1,
                          "task": {"objective": "x", "grant": grant}});
    let mut client = Client::connect(h.path("ivm.sock")).unwrap();
    client.call("schedule.put", schedule).unwrap();
    engine.tick(u64::MAX).unwrap();
}

#[test]
fn a_delegation_that_fails_wakes_whoever_waits_for_it() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let mut b = h.fork(&a, "b");
    let upstream = std::sync::Arc::clone(&h.upstream);
    let slow = upstream.mode.lock().unwrap();
    let mut other = Client::connect(h.path("ivm.sock")).unwrap();
    std::thread::scope(|s| {
        a.seq += 1;
        let frame = a.frame(IntentOp::Delegate, Some("agent.b"), b"x");
        let asked = s.spawn(move || other.intent(&frame));
        let start = Instant::now();
        let op_id = loop {
            assert!(start.elapsed() < Duration::from_secs(10));
            let all: Vec<ivm_server::engine::model::Operation> = rows(&h, "operation");
            if let Some(op) = all.first() {
                break op.op_id.clone();
            }
        };
        let wait = json!({"reason": "waiting", "wake_on": op_id});
        b.json(&mut h, IntentOp::Suspend, wait).unwrap();
        let mut slow = slow;
        *slow = Mode::Refuses;
        drop(slow);
        refused(asked.join().unwrap(), RefusalCode::ExternalFailure);
        assert_eq!(
            operation(&h, &op_id).state,
            ivm_server::engine::model::OperationState::Failed
        );
        assert_eq!(
            b.observe(&mut h, json!({"of": "execution"}))["state"],
            "active"
        );
    });
}

#[test]
fn an_immediate_result_that_cannot_be_stored_is_unknown() {
    use std::os::unix::fs::PermissionsExt;
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let artifacts = Layout::beside(h.ledger.path()).artifacts();
    h.upstream.set(Mode::AnswersAtOnce);
    *h.upstream.locks_dir.lock().unwrap() = Some(artifacts.clone());
    let answer = a.call(&mut h, IntentOp::Delegate, Some("agent.b"), b"x");
    fs::set_permissions(&artifacts, fs::Permissions::from_mode(0o700)).unwrap();
    refused(answer, RefusalCode::OutcomeUnknown);
    let all: Vec<ivm_server::engine::model::Operation> = rows(&h, "operation");
    assert_eq!(
        all[0].state,
        ivm_server::engine::model::OperationState::Unknown
    );
    // Control: one that can be stored arrives.
    *h.upstream.locks_dir.lock().unwrap() = None;
    let op_id = a.delegate(&mut h, "y");
    assert_eq!(a.op_state(&mut h, &op_id), "artifact_received");
}

#[test]
fn a_question_that_was_wanted_before_the_work_had_a_name_is_asked_after() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let polls = |h: &Host| h.upstream.polls.load(Ordering::SeqCst);
    *h.upstream.news.lock().unwrap() = Some(News::Artifact(b"good".to_vec()));
    // Control: nobody asks if that was not wanted.
    let quiet = a.delegate(&mut h, "do it");
    assert_eq!(a.op_state(&mut h, &quiet), "awaiting");
    assert_eq!(polls(&h), 0);
    // It is done before it has even said that it has accepted the work.
    *h.upstream.before_answer.lock().unwrap() = Some(Box::new(move |token: &str| {
        for _ in 0..3 {
            engine.receive_message(token, None, None).unwrap();
        }
    }));
    let fast = a.delegate(&mut h, "do it fast");
    assert_eq!(a.op_state(&mut h, &fast), "artifact_received");
    assert_eq!(polls(&h), 1);
}

#[test]
fn a_call_that_may_have_had_an_effect_is_not_made_again() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    h.upstream.set(Mode::LosesResponses);
    refused(
        a.invoke(&mut h, "notes.put", "x"),
        RefusalCode::OutcomeUnknown,
    );
    let same = a.frame(IntentOp::Invoke, Some("notes.put"), b"x");
    h.upstream.set(Mode::Works);
    for _ in 0..2 {
        refused(h.client.intent(&same), RefusalCode::OutcomeUnknown);
    }
    let other = a.frame(IntentOp::Invoke, Some("notes.put"), b"y");
    refused(h.client.intent(&other), RefusalCode::SequenceConflict);
    assert_eq!(h.upstream.done(), ["x"]);
    assert_eq!(h.wag("task-grant:t").spent_micro_usd, 10);
    // Control: what has certainly not happened can be asked for again.
    h.upstream.set(Mode::Refuses);
    refused(
        a.invoke(&mut h, "notes.put", "z"),
        RefusalCode::ExternalFailure,
    );
    let same = a.frame(IntentOp::Invoke, Some("notes.put"), b"z");
    h.upstream.set(Mode::Works);
    h.client.intent(&same).unwrap();
    assert_eq!(h.upstream.done(), ["x", "z"]);
}

#[test]
fn a_result_goes_with_the_effects_that_a_rollback_drops() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    a.stage(&mut h, "pay");
    let old = a.submit(&mut h, "good");
    assert_eq!(a.verify(&mut h, &old), Verdict::Pass);
    h.client.rollback(&a.vm, &a.created.snapshot).unwrap();
    assert_eq!(h.task("t")["state"], "running");
    let status = h.ok("vm.status", json!({"vm": "a"}));
    let id = &status["execution"]["identity"]["branch"]["execution"];
    a.execution = serde_json::from_value(id.clone()).unwrap();
    a.seq = 0;
    refused(a.commit(&mut h, &old), RefusalCode::WrongState);
    let forced = h.operator("gate.commit", json!({"task": "t", "result": old}));
    refused(forced, RefusalCode::WrongState);
    // Control: the same artifact counts for whoever hands it in now.
    a.stage(&mut h, "pay");
    let new = a.submit(&mut h, "good");
    a.verify(&mut h, &new);
    a.commit(&mut h, &new).unwrap();
    assert_eq!(h.upstream.done(), ["pay"]);
    assert_eq!(h.task("t")["state"], "done");
}

#[test]
fn experience_starts_where_the_copy_was_made_and_has_only_its_own_cost() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let exec = sh(&a.vm, "task-grant:t", "true");
    let before = h.client.exec(&exec).unwrap().tap_head;
    let mut b = h.fork(&a, "b");
    let after = h.client.exec(&exec).unwrap().tap_head;
    assert_ne!(before, after);
    b.invoke(&mut h, "notes.put", "x").unwrap();
    let ours = b.submit(&mut h, "good b");
    b.verify(&mut h, &ours);
    let theirs = a.submit(&mut h, "good a");
    a.verify(&mut h, &theirs);
    let atoms: Vec<ExperienceRow> = rows(&h, "experience");
    let of = |artifact: Sha256Digest| {
        let mut all = atoms.iter().map(|row| row.sealed.value.experience());
        all.find(|e| e.state.delta_digest == artifact).unwrap()
    };
    let (b, a) = (of(ours.artifact), of(theirs.artifact));
    assert_eq!(b.state.before_digest, before);
    assert_eq!(b.execution.cost_micro_usd, 10);
    assert_eq!(a.state.before_digest, Sha256Digest::ZERO);
    assert_eq!(a.state.after_digest, after);
    assert_eq!(a.execution.cost_micro_usd, 2);
}

#[test]
fn the_budget_of_a_task_comes_with_its_limits() {
    let mut h = Host::new();
    let free = h.create("free");
    h.register("t", json!({"max_vms": 1}));
    assert_eq!(h.ok("task.claim", json!({}))["id"], "t");
    // It does not say which task it is for, but its grant does.
    let unnamed = |vm: &str| {
        let mut wanted = spec(vm);
        wanted.grant_jti = "task-grant:t".into();
        wanted
    };
    let a = h.client.create(&unnamed("a")).unwrap();
    assert_eq!(a.identity.task.as_str(), "t");
    refused(h.client.create(&unnamed("b")), RefusalCode::ResourceLimit);
    // Nor can another VM use it.
    let exec = h.client.exec(&sh(&free.vm, "task-grant:t", "true"));
    refused(exec, RefusalCode::ScopeDenied);
    assert_eq!(h.wag("task-grant:t").spent_micro_usd, 0);
    // Controls.
    h.client.exec(&sh(&free.vm, "root", "true")).unwrap();
    h.client.exec(&sh(&a.vm, "task-grant:t", "true")).unwrap();
}

/// A control plane without a clock, so that nothing happens before a test wants it to.
struct Still {
    engine: Arc<Engine>,
    ledger: WagLedger,
    dir: tempfile::TempDir,
}

impl Still {
    /// `prepare` gets the ledger before the control plane does.
    fn new(prepare: impl FnOnce(&WagLedger)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
        ledger.issue_root(grant("root", None, CAP), 0).unwrap();
        prepare(&ledger);
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let config = Config::default();
        let engine = Engine::open(layout, Arc::new(backend), ledger.clone(), config).unwrap();
        Self {
            engine,
            ledger,
            dir,
        }
    }

    fn request(constraints: Value) -> RegisterTask {
        let request = json!({"objective": "be good", "constraints": constraints, "grant": {
            "parent_jti": "root", "tool_scopes": ["shell"], "reversibility": "reversible",
            "exp_unix": FAR_FUTURE, "cost_cap_micro_usd": 100}});
        serde_json::from_value(request).unwrap()
    }

    fn register(&self, caller: &Caller, id: &str, constraints: Value) -> Task {
        let mut request = Self::request(constraints);
        request.id = Some(TaskId::new(id).unwrap());
        self.engine.register_task(caller, request).unwrap()
    }

    fn row<T: serde::de::DeserializeOwned>(&self, stream: &str, key: &str) -> Option<T> {
        self.engine.spine().get(stream, key).unwrap()
    }
}

fn operator() -> Caller {
    Caller {
        operator: true,
        ..stranger("operator")
    }
}

#[test]
fn a_grant_that_cannot_be_closed_is_noted_and_closed_later() {
    let s = Still::new(|_| {});
    let task = s.register(&operator(), "t", json!({}));
    let lock = |mode| {
        fs::set_permissions(s.ledger.path(), fs::Permissions::from_mode(mode)).unwrap();
    };
    let noted = || s.row::<Settlement>(stream::SETTLEMENT, "task-grant:t");
    lock(0o400);
    let canceled = s.engine.cancel_task(&operator(), &task.id, "enough");
    canceled.unwrap();
    assert!(!s.ledger.status("task-grant:t").unwrap().settled);
    let row = noted().unwrap();
    // Trying again without success neither fails nor writes, and is not the last time.
    let head = s.engine.spine().head();
    let now = now();
    assert!(s.engine.tick(now).unwrap().is_some_and(|next| next > now));
    assert_eq!(s.engine.spine().head(), head);
    assert_eq!(noted().unwrap(), row);
    lock(0o600);
    assert_eq!(s.engine.tick(now).unwrap(), None);
    assert!(s.ledger.status("task-grant:t").unwrap().settled);
    assert_eq!(noted(), None);
    // Control: nothing is noted if all goes well.
    let task = s.register(&operator(), "u", json!({}));
    s.engine
        .cancel_task(&operator(), &task.id, "enough")
        .unwrap();
    assert!(s.ledger.status("task-grant:u").unwrap().settled);
    assert_eq!(
        s.row::<Settlement>(stream::SETTLEMENT, "task-grant:u"),
        None
    );
}

/// Take the last record away, and return what there was.
fn cut_last_record(ledger: &WagLedger) -> String {
    let full = fs::read_to_string(ledger.path()).unwrap();
    let cut = full.trim_end().rfind('\n').unwrap() + 1;
    fs::write(ledger.path(), &full[..cut]).unwrap();
    full
}

#[test]
fn a_ledger_that_has_fallen_behind_does_not_fund_a_task() {
    let s = Still::new(|_| {});
    let me = stranger("me");
    s.engine.create_vm(&me, &spec("a"), None).unwrap();
    let mut spend = sh(&VmId::new("a").unwrap(), "root", "true");
    spend.cost_micro_usd = CAP - 50;
    s.engine.exec(&me, &spend).unwrap();
    let register = |cap| {
        let mut request = Still::request(json!({}));
        request.grant.cost_cap_micro_usd = cap;
        s.engine.register_task(&me, request)
    };
    // According to this one, nothing was spent.
    let full = cut_last_record(&s.ledger);
    assert_eq!(s.ledger.status("root").unwrap().spent_micro_usd, 0);
    let before = fs::read(s.ledger.path()).unwrap();
    let refusal = register(100).unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
    assert_eq!(fs::read(s.ledger.path()).unwrap(), before);
    // Control: the right one knows what is left.
    fs::write(s.ledger.path(), &full).unwrap();
    let refusal = register(100).unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::BudgetExceeded);
    register(50).unwrap();
}

#[test]
fn a_ledger_that_has_fallen_behind_does_not_fund_effects_or_grants() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    a.invoke(&mut h, "notes.put", "x").unwrap();
    let wanted = json!({"tool_scopes": ["shell"], "exp_unix": FAR_FUTURE,
                        "reversibility": "reversible", "cost_cap_micro_usd": 100});
    let full = cut_last_record(&h.ledger);
    let before = fs::read(h.ledger.path()).unwrap();
    refused(
        a.invoke(&mut h, "mail.send", "mail"),
        RefusalCode::Unmeasurable,
    );
    refused(
        a.json(&mut h, IntentOp::Authorize, wanted.clone()),
        RefusalCode::Unmeasurable,
    );
    assert_eq!(fs::read(h.ledger.path()).unwrap(), before);
    assert!(rows::<Operation>(&h, "operation").is_empty());
    // Control: with the right one, both work.
    fs::write(h.ledger.path(), &full).unwrap();
    a.stage(&mut h, "mail");
    a.json(&mut h, IntentOp::Authorize, wanted).unwrap();
    assert_eq!(h.wag("task-grant:t").reserved_micro_usd, 110);
}

#[test]
fn a_ledger_that_falls_behind_while_the_daemon_runs_does_not_become_the_anchor() {
    let s = Still::new(|_| {});
    s.register(&operator(), "t", json!({}));
    s.engine.backup(&s.dir.path().join("first")).unwrap();
    let anchor = || s.row::<Value>(stream::CONTROL, "ledger_anchor").unwrap();
    let noted = anchor();
    let full = fs::read_to_string(s.ledger.path()).unwrap();
    let cut = full.trim_end().rfind('\n').unwrap() + 1;
    fs::write(s.ledger.path(), &full[..cut]).unwrap();
    let refusal = s.engine.backup(&s.dir.path().join("second")).unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
    assert_eq!(anchor(), noted);
    // Control: it goes on with the one that it knows.
    fs::write(s.ledger.path(), &full).unwrap();
    s.register(&operator(), "u", json!({}));
    s.engine.backup(&s.dir.path().join("third")).unwrap();
    assert_ne!(anchor(), noted);
}

#[test]
fn a_ledger_that_has_fallen_behind_neither_pays_for_commands_nor_is_settled() {
    let s = Still::new(|_| {});
    let me = stranger("me");
    s.engine.create_vm(&me, &spec("a"), None).unwrap();
    let command = sh(&VmId::new("a").unwrap(), "root", "true");
    s.engine.exec(&me, &command).unwrap();
    let spent = || s.ledger.status("root").unwrap().spent_micro_usd;
    assert_eq!(spent(), 1);
    // Consistent, but without the payment.
    let full = fs::read_to_string(s.ledger.path()).unwrap();
    let cut = full.trim_end().rfind('\n').unwrap() + 1;
    fs::write(s.ledger.path(), &full[..cut]).unwrap();
    assert_eq!(spent(), 0);
    let ran = s.engine.exec(&me, &command).map(drop);
    let settled = s.engine.settle(&operator(), "root").map(drop);
    for result in [ran, settled] {
        match result.unwrap_err() {
            ivm_server::engine::VmError::Refused(refusal) => {
                assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable, "{refusal}");
            }
            other => panic!("{other}"),
        }
    }
    assert_eq!(fs::read_to_string(s.ledger.path()).unwrap(), full[..cut]);
    // Control: the one that it knows does both.
    fs::write(s.ledger.path(), &full).unwrap();
    s.engine.exec(&me, &command).unwrap();
    assert_eq!(spent(), 2);
    s.engine.settle(&operator(), "root").unwrap();
}

#[test]
fn a_settlement_is_anchored_before_anybody_hears_of_it() {
    let s = Still::new(|_| {});
    let anchor = || s.row::<Value>(stream::CONTROL, "ledger_anchor");
    let head = || Some(json!(s.ledger.head().unwrap()));
    let before = head();
    let receipt = s.engine.settle(&operator(), "root").unwrap();
    assert!(!receipt.already_settled);
    assert_ne!(head(), before);
    assert_eq!(anchor(), head());
    // Whoever has not heard of it can ask again, which changes nothing.
    let again = s.engine.settle(&operator(), "root").unwrap();
    assert!(again.already_settled);
    assert_eq!(again.refunded_micro_usd, receipt.refunded_micro_usd);
    assert_eq!(anchor(), head());
}

#[test]
fn vms_of_an_attempt_that_has_ended_do_not_count_for_the_next() {
    let (_dir, _backend, engine) = clumsy();
    let (first, second) = (stranger("first"), stranger("second"));
    let task = claimed(&engine, &first, json!({"max_vms": 1, "max_attempts": 2}));
    engine
        .create_vm(&first, &spec_of_task("a"), Some(&task))
        .unwrap();
    engine
        .fail_task(&first, &task, Epoch(1), "it is hard")
        .unwrap();
    let claimed = engine.claim_task(&second).unwrap().unwrap();
    assert_eq!((claimed.id, claimed.epoch), (task.clone(), Epoch(2)));
    engine
        .create_vm(&second, &spec_of_task("b"), Some(&task))
        .unwrap();
    // Control: its own do.
    match engine
        .create_vm(&second, &spec_of_task("c"), Some(&task))
        .unwrap_err()
    {
        ivm_server::engine::VmError::Refused(refusal) => {
            assert_eq!(
                refusal.refusal_code,
                RefusalCode::ResourceLimit,
                "{refusal}"
            );
        }
        other => panic!("{other}"),
    }
}

#[test]
fn a_start_closes_only_grants_that_the_control_plane_has_made_and_lost() {
    let digits = "0123456789abcdef0123456789abcdef";
    let (call, derived) = (format!("op-{digits}"), format!("sub-op-{digits}"));
    let issued = [
        "op-budget",
        "sub-op-budget",
        "task-grant:mine",
        &format!("op-{}", "f".repeat(32)),
    ]
    .map(str::to_owned);
    let s = Still::new(|ledger| {
        for jti in &issued {
            ledger.issue_root(grant(jti, None, 10), 0).unwrap();
        }
        for jti in [call.as_str(), &derived, "op-from-outside", "sub-contract"] {
            ledger
                .allocate_child(grant(jti, Some("root"), 10), 0)
                .unwrap();
        }
    });
    let is_closed = |jti: &str| s.ledger.status(jti).unwrap().settled;
    for jti in &issued {
        assert!(!is_closed(jti), "{jti}");
    }
    assert!(!is_closed("op-from-outside") && !is_closed("sub-contract"));
    // Control: a crash has kept these from being recorded.
    assert!(is_closed(&call) && is_closed(&derived));
}

#[test]
fn whoever_has_reserved_tokens_can_settle_them_after_the_attempt() {
    let s = Still::new(|_| {});
    let (owner, worker, other) = (operator(), stranger("worker"), stranger("other"));
    let id = s.register(&owner, "t", json!({"token_cap": 1000})).id;
    s.engine.claim_task(&worker).unwrap().unwrap();
    let name = s
        .engine
        .reserve_tokens(&worker, &id, Epoch(1), 1000)
        .unwrap();
    s.engine
        .update_task(&owner, &id, Some("a secret goal".into()), None)
        .unwrap();
    let refusal = s.engine.settle_tokens(&other, &name, 1).unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::IdentityMismatch);
    let seen = s.engine.settle_tokens(&worker, &name, 10).unwrap();
    assert_eq!((seen.tokens_used, seen.tokens_reserved), (10, 0));
    // It does not work on the task any more, so the new goal is none of its business.
    assert_eq!(seen.objective, "");
    assert_eq!(
        s.engine.read_task(&owner, &id).unwrap().objective,
        "a secret goal"
    );
    s.engine.claim_task(&other).unwrap().unwrap();
    s.engine.reserve_tokens(&other, &id, Epoch(2), 990).unwrap();
}

#[test]
fn a_schedule_spends_only_what_its_owner_may_spend_when_it_is_due() {
    let s = Still::new(|_| {});
    let (old, new) = (stranger("old"), stranger("new"));
    let assign = |to: &Caller| {
        let holders = [to.agent.clone()].into();
        s.engine.assign_grant(&operator(), "root", holders).unwrap();
    };
    let put = |caller: &Caller, id: &str| {
        let request = Still::request(json!({}));
        s.engine
            .put_schedule(caller, id, request, 10, Some(10))
            .unwrap();
    };
    let schedule = |id: &str| s.row::<Schedule>(stream::SCHEDULE, id).unwrap();
    assign(&old);
    put(&old, "his");
    s.engine.tick(10).unwrap();
    let first = schedule("his");
    assert!(first.last_task.is_some() && first.last_error.is_none());
    assign(&new);
    put(&operator(), "ours");
    s.engine.tick(20).unwrap();
    let second = schedule("his");
    assert_eq!(second.last_task, first.last_task);
    assert!(second.last_error.unwrap().contains("another agent"));
    // Control: the operator may spend it all the same.
    assert!(schedule("ours").last_task.is_some());
}

#[test]
fn nothing_is_started_after_the_deadline_even_before_the_clock_sees_it() {
    let s = Still::new(|_| {});
    let me = stranger("me");
    let deadline = now() + 4;
    let id = s.register(&me, "t", json!({"deadline_unix": deadline})).id;
    s.engine.claim_task(&me).unwrap().unwrap();
    let mut wanted = spec("a");
    wanted.grant_jti = "task-grant:t".into();
    let made = s.engine.create_vm(&me, &wanted, Some(&id)).unwrap();
    let call = |op, capability: Option<&str>, seq| {
        let payload = json!({"tool_scopes": ["shell"], "reversibility": "reversible",
                             "exp_unix": FAR_FUTURE, "cost_cap_micro_usd": 1});
        let frame = IntentFrame {
            epoch_id: made.identity.epoch,
            execution_id: made.identity.branch.execution().clone(),
            call_seq: seq,
            capability_id: capability.map(|c| ivm_proto::CapabilityId::new(c).unwrap()),
            reversibility: EffectClass::Irreversible,
            intent_op: op,
            payload_bytes: payload.to_string().into_bytes(),
        };
        s.engine.call(&me, &frame)
    };
    // Control: until then, only the capability is missing.
    call(IntentOp::Authorize, None, 1).unwrap();
    let missing = call(IntentOp::Invoke, Some("x"), 2).unwrap_err();
    assert_eq!(missing.refusal_code, RefusalCode::NotFound);
    // A command that has been started ends with the task.
    let start = Instant::now();
    let vm = VmId::new("a").unwrap();
    let receipt = s
        .engine
        .exec(&me, &sh(&vm, "task-grant:t", "sleep 15"))
        .unwrap();
    assert!(receipt.timed_out);
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );

    sleep_until(deadline);
    let grants = s.ledger.grants().unwrap().len();
    let error = s
        .engine
        .exec(&me, &sh(&vm, "task-grant:t", "true"))
        .unwrap_err();
    assert!(error.to_string().contains("deadline"), "{error}");
    assert_eq!(s.ledger.grants().unwrap().len(), grants);
    assert_eq!(
        s.engine.read_task(&me, &id).unwrap().state,
        TaskState::Running
    );
}

#[test]
fn intents_are_refused_after_the_deadline_even_before_the_clock_sees_it() {
    let s = Still::new(|_| {});
    let me = stranger("me");
    let deadline = now() + 4;
    let id = s.register(&me, "t", json!({"deadline_unix": deadline})).id;
    s.engine.claim_task(&me).unwrap().unwrap();
    let mut wanted = spec("a");
    wanted.grant_jti = "task-grant:t".into();
    let made = s.engine.create_vm(&me, &wanted, Some(&id)).unwrap();
    sleep_until(deadline);
    let grants = s.ledger.grants().unwrap().len();
    for (op, capability) in [
        (IntentOp::Authorize, None),
        (IntentOp::Invoke, Some("x")),
        (IntentOp::Delegate, Some("x")),
    ] {
        let payload = json!({"tool_scopes": ["shell"], "reversibility": "reversible",
                             "exp_unix": FAR_FUTURE, "cost_cap_micro_usd": 1});
        let frame = IntentFrame {
            epoch_id: made.identity.epoch,
            execution_id: made.identity.branch.execution().clone(),
            call_seq: 1,
            capability_id: capability.map(|c| ivm_proto::CapabilityId::new(c).unwrap()),
            reversibility: EffectClass::Irreversible,
            intent_op: op,
            payload_bytes: payload.to_string().into_bytes(),
        };
        let refusal = s.engine.call(&me, &frame).unwrap_err();
        assert!(refusal.failed_invariant.contains("deadline"), "{refusal}");
    }
    assert_eq!(s.ledger.grants().unwrap().len(), grants);
}

#[test]
fn waiting_without_time_does_not_wait_for_an_index_that_is_behind() {
    let s = Still::new(|_| {});
    s.register(&operator(), "t", json!({}));
    let wait = |after| {
        let changes = s
            .engine
            .wait_for_changes(&operator(), after, 100, Duration::ZERO);
        changes.unwrap()
    };
    // Control: what is there is returned at once.
    assert!(!wait(0).rows.is_empty());
    let log = s.engine.layout().spine().join("cold/000001.jsonl");
    let mut log = fs::OpenOptions::new().append(true).open(log).unwrap();
    std::io::Write::write_all(&mut log, b"x").unwrap();
    let start = Instant::now();
    let nothing = wait(0);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    assert!(nothing.rows.is_empty() && !nothing.incomplete);
    assert_eq!(nothing.next_seq, 0);
}

#[test]
fn waiting_without_end_does_not_overflow_the_clock() {
    let s = Still::new(|_| {});
    s.register(&operator(), "t", json!({}));
    let changes = s
        .engine
        .wait_for_changes(&operator(), 0, 100, Duration::MAX);
    assert!(!changes.unwrap().rows.is_empty());
}

#[test]
fn a_ledger_without_the_grant_of_a_task_keeps_the_daemon_from_starting() {
    let s = Still::new(|_| {});
    // As old as the last anchor, so that says nothing.
    let old = fs::read(s.ledger.path()).unwrap();
    s.register(&operator(), "t", json!({}));
    let full = fs::read(s.ledger.path()).unwrap();
    // Whoever looks at it from the outside sees the same, also while the daemon runs.
    let look = || check_grants(s.engine.layout(), s.ledger.path());
    look().unwrap();
    fs::write(s.ledger.path(), &old).unwrap();
    let refusal = look().unwrap_err();
    assert!(
        refusal.failed_invariant.contains("task-grant:t"),
        "{refusal}"
    );
    fs::write(s.ledger.path(), &full).unwrap();
    let Still {
        engine,
        ledger,
        dir,
    } = s;
    drop(engine);
    let start = |state: &str| {
        let backend = DirBackend::new(dir.path().join(state), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        Engine::open(layout, Arc::new(backend), ledger.clone(), Config::default()).map(drop)
    };
    fs::write(ledger.path(), old).unwrap();
    let refusal = start("state2").unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
    assert!(
        refusal.failed_invariant.contains("task-grant:t"),
        "{refusal}"
    );
    // Control: with it, the daemon starts.
    fs::write(ledger.path(), full).unwrap();
    start("state3").unwrap();
}

#[test]
fn the_budget_of_a_part_does_not_pay_for_the_whole() {
    let s = Still::new(|_| {});
    let me = stranger("me");
    let whole = s.register(&me, "whole", json!({"priority": 1})).id;
    let mut part = Still::request(json!({"max_vms": 0}));
    part.id = Some(TaskId::new("part").unwrap());
    part.grant.parent_jti = "task-grant:whole".into();
    part.grant.cost_cap_micro_usd = 10;
    assert_eq!(s.engine.claim_task(&me).unwrap().unwrap().id, whole);
    s.engine.register_task(&me, part).unwrap();
    let mut wanted = spec("a");
    wanted.grant_jti = "task-grant:part".into();
    let error = s.engine.create_vm(&me, &wanted, Some(&whole)).unwrap_err();
    assert!(
        error.to_string().contains("is not one of task whole"),
        "{error}"
    );
    // Control: with its own budget, it may have one.
    wanted.grant_jti = "task-grant:whole".into();
    s.engine.create_vm(&me, &wanted, Some(&whole)).unwrap();
}

#[test]
fn a_task_keeps_its_budget_when_the_one_that_has_paid_for_it_ends() {
    let s = Still::new(|_| {});
    let me = stranger("me");
    let whole = s.register(&me, "whole", json!({})).id;
    let request = |id: &str| {
        let mut part = Still::request(json!({}));
        part.id = Some(TaskId::new(id).unwrap());
        part.grant.parent_jti = "task-grant:whole".into();
        part.grant.cost_cap_micro_usd = 10;
        part
    };
    let part = s.engine.register_task(&me, request("part")).unwrap().id;
    let is_closed = |jti: &str| s.ledger.status(jti).unwrap().settled;
    s.engine.cancel_task(&me, &whole, "enough").unwrap();
    assert!(!is_closed("task-grant:part"));
    // What is left of the other budget is not for anything new, also as long as it is open.
    let refusal = s.engine.register_task(&me, request("late")).unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::GrantSettled);
    // The part can still be worked on.
    assert_eq!(s.engine.claim_task(&me).unwrap().unwrap().id, part);
    let mut wanted = spec("a");
    wanted.grant_jti = "task-grant:part".into();
    s.engine.create_vm(&me, &wanted, Some(&part)).unwrap();
    s.engine
        .exec(&me, &sh(&wanted.id, "task-grant:part", "true"))
        .unwrap();
    s.engine.tick(now()).unwrap();
    assert!(!is_closed("task-grant:part") && !is_closed("task-grant:whole"));
    // Control: once it is over as well, both are closed.
    s.engine.cancel_task(&me, &part, "enough").unwrap();
    s.engine.tick(now()).unwrap();
    assert!(is_closed("task-grant:part") && is_closed("task-grant:whole"));
    assert_eq!(s.ledger.status("root").unwrap().spent_micro_usd, 1);
}

#[test]
fn a_copy_of_a_copy_starts_where_the_first_one_was_made() {
    let mut h = Host::new();
    let a = h.work("t", "a");
    let head = h
        .client
        .exec(&sh(&a.vm, "task-grant:t", "true"))
        .unwrap()
        .tap_head;
    let b = h.fork(&a, "b");
    let c = h.fork(&b, "c");
    let all: Vec<Execution> = rows(&h, "execution");
    let before = |agent: &Agent| {
        let mut all = all.iter();
        all.find(|e| *e.identity.branch.execution() == agent.execution)
            .unwrap()
            .before
    };
    assert_ne!(head, Sha256Digest::ZERO);
    assert_eq!((before(&b), before(&c)), (Some(head), Some(head)));
    // Control: the first one has started from nothing.
    assert_eq!(before(&a), Some(Sha256Digest::ZERO));
}

#[test]
fn a_result_that_comes_early_stays_with_the_work_that_it_is_of() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let early = |h: &Host, name: &'static str, news: News| {
        let engine = Arc::clone(&engine);
        *h.upstream.before_answer.lock().unwrap() = Some(Box::new(move |token: &str| {
            engine
                .receive_message(token, Some(name), Some(news))
                .unwrap();
        }));
    };
    let good = || News::Artifact(b"good".to_vec());
    // The agent accepts it as `remote-1`.
    early(&h, "other", good());
    let mixed_up = a.delegate(&mut h, "do it");
    let op = operation(&h, &mixed_up);
    assert_eq!(op.state, OperationState::ArtifactReceived);
    assert_eq!(op.external_ref.as_deref(), Some("other"));
    // Without a result, nobody knows which of them it is.
    early(&h, "other", News::Progress("50 %".into()));
    let answer = a.call(&mut h, IntentOp::Delegate, Some("agent.b"), b"do it again");
    refused(answer, RefusalCode::OutcomeUnknown);
    let all: Vec<ivm_server::engine::model::Operation> = rows(&h, "operation");
    let op = all.iter().find(|op| op.op_id != mixed_up).unwrap();
    assert_eq!(op.state, OperationState::Unknown);
    assert_eq!(op.external_ref.as_deref(), Some("other"));
    // Control: under the same name, it goes on.
    early(&h, "remote-3", News::Progress("50 %".into()));
    let same = a.delegate(&mut h, "do something else");
    assert_eq!(operation(&h, &same).state, OperationState::Awaiting);
    news(&h, &h.upstream.token(), "remote-3", good()).unwrap();
    assert_eq!(operation(&h, &same).state, OperationState::ArtifactReceived);
}

#[test]
fn a_task_that_was_only_made_for_a_vm_is_never_offered_to_others() {
    // Whether the task is a registered one.
    for is_registered in [false, true] {
        let mut h = Host::new();
        let mut a = if is_registered {
            h.work("t", "a")
        } else {
            h.create("a")
        };
        let task = a.created.identity.task.clone();
        a.delegate(&mut h, "do it");
        a.submit(&mut h, "good");
        h.client.destroy(&a.vm).unwrap();
        assert_eq!(h.task(task.as_str())["state"], "verifying");
        let failed = News::Failed("no time".into());
        news(&h, &h.upstream.token(), "remote-1", failed).unwrap();
        let engine = h.server.as_ref().unwrap().engine().unwrap();
        let claimed = engine.claim_task(&stranger("b")).unwrap();
        if is_registered {
            // Control: with that one, somebody else has to go on.
            assert_eq!(claimed.unwrap().id, task);
        } else {
            assert_eq!(claimed, None);
            assert_eq!(h.task(task.as_str())["state"], "verifying");
        }
    }
}

/// How many artifacts were handed in for the task, dropped ones included.
fn submitted(h: &Host) -> usize {
    rows::<Value>(h, "submission").len()
}

#[test]
fn a_call_that_was_refused_outside_is_charged_once_however_often_it_is_repeated() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let spent = |h: &Host| h.wag("task-grant:t").spent_micro_usd;
    let mut expected = 0;
    for (op, capability) in [
        (IntentOp::Invoke, "notes.put"),
        (IntentOp::Delegate, "agent.b"),
    ] {
        h.upstream.set(Mode::Refuses);
        let answer = a.call(&mut h, op, Some(capability), b"x");
        refused(answer, RefusalCode::ExternalFailure);
        expected += 10;
        assert_eq!(spent(&h), expected);
        let same = a.frame(op, Some(capability), b"x");
        for _ in 0..2 {
            refused(h.client.intent(&same), RefusalCode::ExternalFailure);
        }
        assert_eq!(spent(&h), expected);
        // What was paid for is that request, and the number is not free for another one.
        let other = a.frame(op, Some(capability), b"y");
        refused(h.client.intent(&other), RefusalCode::SequenceConflict);
        h.upstream.set(Mode::Works);
        let done = h.client.intent(&same).unwrap();
        assert_eq!(spent(&h), expected);
        assert_eq!(h.client.intent(&same).unwrap(), done);
        // Control: another call has its own price.
        a.call(&mut h, op, Some(capability), b"x").unwrap();
        expected += 10;
        assert_eq!(spent(&h), expected);
    }
    assert_eq!(h.upstream.done(), ["x"; 4]);
    assert_eq!(
        a.observe(&mut h, json!({"of": "execution"}))["spent_micro_usd"],
        expected
    );
}

#[test]
fn nobody_waits_for_an_agent_that_waits_for_input() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let wait = |op_id: &str| json!({"wake_on": op_id, "reason": "waiting"});
    let input = || News::NeedsInput("which one?".into());
    let first = a.delegate(&mut h, "do it");
    let token = h.upstream.token();
    news(&h, &token, "remote-1", input()).unwrap();
    let answer = a.json(&mut h, IntentOp::Suspend, wait(&first)).unwrap();
    assert_eq!(answer, IntentOutcome::Resumed);
    // Control: once it goes on, there is something to wait for, until it asks again.
    news(&h, &token, "remote-1", News::Progress("50 %".into())).unwrap();
    let answer = a.json(&mut h, IntentOp::Suspend, wait(&first)).unwrap();
    assert!(matches!(answer, IntentOutcome::Suspended { .. }));
    news(&h, &token, "remote-1", input()).unwrap();
    assert_eq!(
        a.observe(&mut h, json!({"of": "execution"}))["state"],
        "active"
    );

    // It can also ask before it has said that it has accepted the work.
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    *h.upstream.before_answer.lock().unwrap() = Some(Box::new(move |token: &str| {
        let input = News::NeedsInput("which one?".into());
        engine.receive_message(token, None, Some(input)).unwrap();
    }));
    let second = a.delegate(&mut h, "do it again");
    assert!(operation(&h, &second).note.contains("which one?"));
    let answer = a.json(&mut h, IntentOp::Suspend, wait(&second)).unwrap();
    assert_eq!(answer, IntentOutcome::Resumed);
}

#[test]
fn what_arrives_for_an_execution_that_was_dropped_is_not_a_result() {
    for by_rollback in [true, false] {
        let mut h = Host::new();
        let mut a = h.work("t", "a");
        let mut b = h.fork(&a, "b");
        a.stage(&mut h, "pay");
        let op_id = a.delegate(&mut h, "do it");
        let token = h.upstream.token();
        let wait = json!({"wake_on": op_id, "reason": "waiting"});
        b.json(&mut h, IntentOp::Suspend, wait).unwrap();
        if by_rollback {
            h.client.rollback(&a.vm, &a.created.snapshot).unwrap();
        } else {
            a.json(&mut h, IntentOp::Cancel, json!({"reason": "enough"}))
                .unwrap();
        }
        let late = news(&h, &token, "remote-1", News::Artifact(b"good".to_vec())).unwrap_err();
        assert_eq!(late.refusal_code, RefusalCode::WrongState);
        assert_eq!(submitted(&h), 0);
        // Whoever else has waited for it need not go on doing so.
        assert_eq!(
            b.observe(&mut h, json!({"of": "execution"}))["state"],
            "active"
        );
        // Control: what arrives for one that goes on is.
        b.delegate(&mut h, "do it");
        let token = h.upstream.token();
        news(&h, &token, "remote-2", News::Artifact(b"good".to_vec())).unwrap();
        assert_eq!(submitted(&h), 1);
    }
}

#[test]
fn nobody_waits_for_what_an_earlier_attempt_has_asked_for() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let old = a.delegate(&mut h, "old goal");
    h.ok("task.update", json!({"task": "t", "objective": "new goal"}));
    h.ok("task.claim", json!({}));
    let mut b = h.create_for("t", "b");
    let wait = |op_id: &str| json!({"wake_on": op_id, "reason": "waiting"});
    refused(
        b.json(&mut h, IntentOp::Suspend, wait(&old)),
        RefusalCode::StaleEpoch,
    );
    // Control: it can wait for its own.
    let new = b.delegate(&mut h, "new goal");
    let answer = b.json(&mut h, IntentOp::Suspend, wait(&new)).unwrap();
    assert!(matches!(answer, IntentOutcome::Suspended { .. }));
}

#[test]
fn an_effect_that_a_copy_has_in_its_history_is_only_canceled_for_whoever_cancels_it() {
    for accept_copy in [true, false] {
        let mut h = Host::new();
        let mut a = h.work("t", "a");
        let op_id = a.stage(&mut h, "pay");
        let mut b = h.fork(&a, "b");
        let cancel = json!({"op_id": op_id, "reason": "never mind"});
        for _ in 0..2 {
            a.json(&mut h, IntentOp::Cancel, cancel.clone()).unwrap();
        }
        assert_eq!(b.op_state(&mut h, &op_id), "staged");
        assert!(!h.wag(&op_id).settled);
        let winner = if accept_copy { &mut b } else { &mut a };
        let result = winner.submit(&mut h, "good");
        winner.verify(&mut h, &result);
        a.commit(&mut h, &result).unwrap();
        let sent: &[&str] = if accept_copy { &["pay"] } else { &[] };
        assert_eq!(h.upstream.done(), sent);
        assert!(h.wag("task-grant:t").settled);
    }
    // Control: without a copy, or once that has ended, it is gone.
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let alone = a.stage(&mut h, "alone");
    a.json(
        &mut h,
        IntentOp::Cancel,
        json!({"op_id": alone, "reason": "r"}),
    )
    .unwrap();
    assert_eq!(a.op_state(&mut h, &alone), "discarded");
    let shared = a.stage(&mut h, "shared");
    let mut b = h.fork(&a, "b");
    a.json(
        &mut h,
        IntentOp::Cancel,
        json!({"op_id": shared, "reason": "r"}),
    )
    .unwrap();
    // A later copy does not get it any more.
    let c = h.fork(&a, "c");
    b.json(&mut h, IntentOp::Cancel, json!({"reason": "enough"}))
        .unwrap();
    assert_eq!(a.op_state(&mut h, &shared), "discarded");
    assert!(h.wag(&shared).settled);
    let status = h.ok("vm.status", json!({"vm": c.vm}));
    assert_eq!(status["execution"]["inherited"], json!([]));
}

#[test]
fn a_task_whose_agent_had_no_vm_can_be_claimed_after_a_restart() {
    let mut h = Host::new();
    h.register("t", json!({}));
    h.ok("task.claim", json!({}));
    assert_eq!(h.ok("task.claim", json!({})), Value::Null);
    h.restart().unwrap();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let task = engine.claim_task(&stranger("b")).unwrap().unwrap();
    // The one before may still be there, and has no part in it any more.
    assert_eq!(
        (task.id.as_str(), task.epoch.0, task.failed_attempts),
        ("t", 2, 0)
    );
    let late = json!({"task": "t", "epoch": 1, "tokens": 1});
    refused(h.call("tokens.reserve", late), RefusalCode::StaleEpoch);
    assert!(engine.claim_task(&stranger("c")).unwrap().is_none());
    drop(engine);

    // Control: nobody can take it from an agent that has gone on with it.
    h.register("u", json!({}));
    assert_eq!(h.ok("task.claim", json!({}))["id"], "u");
    h.operator("task.cancel", json!({"task": "t", "reason": "enough"}))
        .unwrap();
    h.restart().unwrap();
    h.create_for("u", "a");
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    assert!(engine.claim_task(&stranger("b")).unwrap().is_none());
}

type Step = Box<dyn FnOnce() + Send>;

/// Has trouble with VMs.
struct Clumsy {
    inner: DirBackend,
    /// Neither takes snapshots, nor goes back to them, nor removes anything.
    is_stuck: std::sync::atomic::AtomicBool,
    /// Happens while the next VM is being made, before the next command starts, or after the
    /// next machine was put back, whichever comes first.
    meanwhile: std::sync::Mutex<Option<Step>>,
}

impl Clumsy {
    fn check(&self) -> Result<(), BackendError> {
        if self.is_stuck.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("stuck").into());
        }
        Ok(())
    }

    fn take_step(&self) {
        let step = self.meanwhile.lock().unwrap().take();
        if let Some(step) = step {
            step();
        }
    }
}

impl SandboxBackend for Clumsy {
    fn create(&self, spec: &VmSpec) -> Result<(), BackendError> {
        self.take_step();
        self.inner.create(spec)
    }
    fn workspace_root(&self, vm: &VmId) -> Result<std::path::PathBuf, BackendError> {
        self.inner.workspace_root(vm)
    }

    fn snapshot(&self, vm: &VmId) -> Result<SnapshotId, BackendError> {
        self.check()?;
        self.inner.snapshot(vm)
    }
    fn release_snapshot(&self, id: &SnapshotId) -> Result<(), BackendError> {
        self.inner.release_snapshot(id)
    }
    fn fork(&self, req: &ForkRequest) -> Result<(), BackendError> {
        self.inner.fork(req)
    }
    fn exec(&self, req: &ExecRequest) -> Result<ExecReceipt, BackendError> {
        self.take_step();
        self.inner.exec(req)
    }
    fn tap_read(&self, vm: &VmId, from_seq: u64) -> Result<Vec<TapEvent>, BackendError> {
        self.inner.tap_read(vm, from_seq)
    }
    fn diff(&self, vm: &VmId, base: &SnapshotId) -> Result<Vec<DiffEntry>, BackendError> {
        self.inner.diff(vm, base)
    }
    fn rollback(&self, vm: &VmId, to: &SnapshotId) -> Result<(), BackendError> {
        self.check()?;
        self.inner.rollback(vm, to)?;
        self.take_step();
        Ok(())
    }
    fn destroy(&self, vm: &VmId) -> Result<(), BackendError> {
        self.check()?;
        self.inner.destroy(vm)
    }
    fn identity(&self, vm: &VmId) -> Result<BranchIdentity, BackendError> {
        self.inner.identity(vm)
    }
    fn set_halted(&self, halted: bool) -> Result<(), BackendError> {
        self.inner.set_halted(halted)
    }
}

fn clumsy() -> (tempfile::TempDir, Arc<Clumsy>, Arc<Engine>) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    ledger.issue_root(grant("root", None, CAP), 0).unwrap();
    let backend = Arc::new(Clumsy {
        inner: DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap(),
        is_stuck: false.into(),
        meanwhile: Default::default(),
    });
    let layout = Layout::beside(ledger.path());
    let engine = Engine::open(layout, backend.clone(), ledger, Config::default()).unwrap();
    (dir, backend, engine)
}

#[test]
fn a_vm_that_can_be_neither_used_nor_removed_stays_on_record() {
    let (_dir, backend, engine) = clumsy();
    let me = stranger("me");
    let vm = VmId::new("a").unwrap();
    backend.is_stuck.store(true, Ordering::SeqCst);
    engine.create_vm(&me, &spec("a"), None).unwrap_err();
    // It is still there, and so it counts.
    assert!(backend.identity(&vm).is_ok());
    assert_eq!(engine.live_vms().unwrap(), std::slice::from_ref(&vm));
    let exec = engine.exec(&me, &sh(&vm, "root", "true"));
    assert!(exec.is_err(), "nobody works in it");
    engine.destroy(&me, &vm).unwrap_err();
    assert_eq!(engine.live_vms().unwrap().len(), 1);
    backend.is_stuck.store(false, Ordering::SeqCst);
    engine.destroy(&me, &vm).unwrap();
    assert!(engine.live_vms().unwrap().is_empty());
    // The task that it was made for goes with it.
    let tasks = engine.tasks(&me).unwrap();
    assert!(
        tasks.iter().all(|t| t.state == TaskState::Canceled),
        "{tasks:?}"
    );
    // Control: of one that could be removed, nothing is left, and its name is free.
    let mut nowhere = spec("b");
    nowhere.source = Some("/no/such/directory".into());
    engine.create_vm(&me, &nowhere, None).unwrap_err();
    assert_eq!(engine.tasks(&me).unwrap().len(), tasks.len());
    engine.create_vm(&me, &spec("b"), None).unwrap();
}

#[test]
fn a_vm_that_fails_does_not_take_the_task_of_another_one_with_it() {
    let (_dir, backend, engine) = clumsy();
    let me = stranger("me");
    let (weak, other) = (Arc::downgrade(&engine), me.clone());
    *backend.meanwhile.lock().unwrap() = Some(Box::new(move || {
        let engine = weak.upgrade().unwrap();
        let task = engine.tasks(&other).unwrap().remove(0).id;
        let mut nowhere = spec("b");
        nowhere.source = Some("/no/such/directory".into());
        engine.create_vm(&other, &nowhere, Some(&task)).unwrap_err();
    }));
    let made = engine.create_vm(&me, &spec("a"), None).unwrap();
    let task = engine.read_task(&me, &made.identity.task).unwrap();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(engine.live_vms().unwrap(), [VmId::new("a").unwrap()]);
    // Control: it ends with its last VM.
    engine.destroy(&me, &VmId::new("a").unwrap()).unwrap();
    let task = engine.read_task(&me, &made.identity.task).unwrap();
    assert_eq!(task.state, TaskState::Canceled);
}

/// Have `me` register the task `t` and claim it.
fn claimed(engine: &Engine, me: &Caller, constraints: Value) -> TaskId {
    let mut request = Still::request(constraints);
    request.id = Some(TaskId::new("t").unwrap());
    engine.register_task(me, request).unwrap();
    engine.claim_task(me).unwrap().unwrap().id
}

fn spec_of_task(vm: &str) -> VmSpec {
    let mut wanted = spec(vm);
    wanted.grant_jti = "task-grant:t".into();
    wanted
}

#[test]
fn no_vm_is_taken_into_use_after_the_deadline() {
    let (_dir, backend, engine) = clumsy();
    let me = stranger("me");
    let deadline = now() + 3;
    let task = claimed(&engine, &me, json!({"deadline_unix": deadline}));
    // Control: before it, one is.
    engine
        .create_vm(&me, &spec_of_task("a"), Some(&task))
        .unwrap();
    let live = engine.live_vms().unwrap();
    assert_eq!(live.len(), 1);
    // It passes while the next one is being made.
    *backend.meanwhile.lock().unwrap() = Some(Box::new(move || sleep_until(deadline)));
    let late = engine
        .create_vm(&me, &spec_of_task("b"), Some(&task))
        .unwrap_err();
    assert!(late.to_string().contains("deadline"), "{late}");
    assert!(
        backend.meanwhile.lock().unwrap().is_none(),
        "it was refused too early"
    );
    assert!(backend.identity(&VmId::new("b").unwrap()).is_err());
    // After it, none is even begun.
    let late = engine
        .create_vm(&me, &spec_of_task("c"), Some(&task))
        .unwrap_err();
    assert!(late.to_string().contains("deadline"), "{late}");
    let fork = ForkRequest {
        parent: VmId::new("a").unwrap(),
        child: VmId::new("d").unwrap(),
        grant_jti: "task-grant:t".into(),
    };
    let late = engine.fork_vm(&me, &fork).unwrap_err();
    assert!(late.to_string().contains("deadline"), "{late}");
    assert_eq!(engine.live_vms().unwrap(), live);
}

#[test]
fn a_command_that_has_waited_does_not_start_after_a_change_of_goal() {
    let (_dir, backend, engine) = clumsy();
    let me = stranger("me");
    let task = claimed(&engine, &me, json!({}));
    engine
        .create_vm(&me, &spec_of_task("a"), Some(&task))
        .unwrap();
    let vm = VmId::new("a").unwrap();
    // Control: without a change, it does.
    engine.exec(&me, &sh(&vm, "task-grant:t", "true")).unwrap();
    let ran = || {
        let log = backend.tap_read(&vm, 0).unwrap();
        log.iter().filter(|e| e.kind == TapEventKind::Exec).count()
    };
    let before = ran();
    assert!(before > 0);
    let (weak, owner) = (Arc::downgrade(&engine), me.clone());
    *backend.meanwhile.lock().unwrap() = Some(Box::new(move || {
        let engine = weak.upgrade().unwrap();
        engine
            .update_task(&owner, &task, Some("something else".into()), None)
            .unwrap();
    }));
    let error = engine
        .exec(&me, &sh(&vm, "task-grant:t", "echo x > f"))
        .unwrap_err();
    match error {
        ivm_server::engine::VmError::Refused(refusal) => {
            assert_eq!(refusal.refusal_code, RefusalCode::StaleEpoch);
        }
        other => panic!("{other}"),
    }
    assert_eq!(ran(), before);
    assert_eq!(
        engine
            .ledger()
            .status("task-grant:t")
            .unwrap()
            .spent_micro_usd,
        1
    );
}

#[test]
fn a_command_that_has_waited_does_not_spend_a_grant_whose_maker_has_ended() {
    let (_dir, backend, engine) = clumsy();
    let me = stranger("me");
    let task = claimed(&engine, &me, json!({}));
    let made = engine
        .create_vm(&me, &spec_of_task("a"), Some(&task))
        .unwrap();
    let wanted = json!({"tool_scopes": ["shell"], "exp_unix": FAR_FUTURE,
                        "reversibility": "reversible", "cost_cap_micro_usd": 10});
    let authorize = IntentFrame {
        epoch_id: made.identity.epoch,
        execution_id: made.identity.branch.execution().clone(),
        call_seq: 1,
        capability_id: None,
        reversibility: EffectClass::Read,
        intent_op: IntentOp::Authorize,
        payload_bytes: wanted.to_string().into_bytes(),
    };
    let IntentOutcome::Authorized { grant_jti } = engine.call(&me, &authorize).unwrap() else {
        panic!("no grant");
    };
    let fork = ForkRequest {
        parent: VmId::new("a").unwrap(),
        child: VmId::new("b").unwrap(),
        grant_jti: grant_jti.clone(),
    };
    let copy = engine.fork_vm(&me, &fork).unwrap();
    // An effect of the copy keeps the grant open in the ledger.
    let op = Operation {
        op_id: "op-x".into(),
        execution: copy.identity.branch.execution().clone(),
        task,
        epoch: copy.identity.epoch,
        capability: ivm_proto::CapabilityId::new("mail").unwrap(),
        origin: Origin::Guest,
        delegate: false,
        reversibility: EffectClass::Irreversible,
        cost_micro_usd: 0,
        grant_jti: grant_jti.clone(),
        reserved_jti: None,
        request: Sha256Digest::ZERO,
        state: OperationState::Staged,
        external_ref: None,
        callback_sha256: None,
        result: None,
        note: String::new(),
        attempts: 0,
        messages: 0,
        asked: 0,
        poll_wanted: false,
        needs_input: false,
    };
    let written: Result<(), spine::Unmeasurable> = engine
        .spine()
        .transact(|tx| tx.put(stream::OPERATION, "op-x", &op));
    written.unwrap();
    // Control: as long as its maker goes on, the grant can be used.
    let command = sh(&fork.child, &grant_jti, "true");
    engine.exec(&me, &command).unwrap();

    let (weak, other) = (Arc::downgrade(&engine), me.clone());
    *backend.meanwhile.lock().unwrap() = Some(Box::new(move || {
        let engine = weak.upgrade().unwrap();
        engine.destroy(&other, &VmId::new("a").unwrap()).unwrap();
    }));
    match engine.exec(&me, &command).unwrap_err() {
        ivm_server::engine::VmError::Refused(refusal) => {
            assert_eq!(refusal.refusal_code, RefusalCode::GrantSettled, "{refusal}");
        }
        other => panic!("{other}"),
    }
    let status = engine.ledger().status(&grant_jti).unwrap();
    assert!(!status.settled, "the ledger would have permitted it");
    assert_eq!(status.spent_micro_usd, 1);
}

#[test]
fn a_command_that_was_paid_for_and_could_not_be_run_counts_as_spent() {
    let s = Still::new(|_| {});
    let me = stranger("me");
    let made = s.engine.create_vm(&me, &spec("a"), None).unwrap();
    let id = made.identity.branch.execution().as_str();
    let spent = || {
        let execution: Execution = s.row(stream::EXECUTION, id).unwrap();
        let of_grant = s.ledger.status("root").unwrap().spent_micro_usd;
        (execution.spent_micro_usd, of_grant)
    };
    let vm = VmId::new("a").unwrap();
    // Control: one that is refused before that costs nothing.
    let mut refused = sh(&vm, "root", "true");
    refused.argv.clear();
    s.engine.exec(&me, &refused).unwrap_err();
    assert_eq!(spent(), (0, 0));
    // More than the kernel accepts as arguments of a process.
    let mut long = sh(&vm, "root", "true");
    long.argv.push("x".repeat(2 << 20));
    s.engine.exec(&me, &long).unwrap_err();
    assert_eq!(spent(), (1, 1));
    // The payment is anchored, too.
    let anchor: Value = s.row(stream::CONTROL, "ledger_anchor").unwrap();
    assert_eq!(anchor, json!(s.ledger.head().unwrap()));
}

#[test]
fn destroying_a_vm_can_be_repeated_if_it_was_not_recorded() {
    let (_dir, backend, engine) = clumsy();
    let me = stranger("me");
    let vm = VmId::new("a").unwrap();
    engine.create_vm(&me, &spec("a"), None).unwrap();
    // As if the record had failed after this.
    backend.destroy(&vm).unwrap();
    assert_eq!(engine.live_vms().unwrap(), std::slice::from_ref(&vm));
    engine.destroy(&me, &vm).unwrap();
    assert!(engine.live_vms().unwrap().is_empty());
    let tasks = engine.tasks(&me).unwrap();
    assert!(tasks.iter().all(|t| t.executions.is_empty()), "{tasks:?}");
    // Control: once it is recorded, there is no such VM any more.
    let error = engine.destroy(&me, &vm).unwrap_err();
    assert!(error.to_string().contains("not found"), "{error}");
}

#[test]
fn destroying_a_vm_waits_until_a_rollback_is_recorded() {
    let (_dir, backend, engine) = clumsy();
    let me = stranger("me");
    let task = claimed(&engine, &me, json!({}));
    let made = engine
        .create_vm(&me, &spec_of_task("a"), Some(&task))
        .unwrap();
    let vm = VmId::new("a").unwrap();
    let submit = IntentFrame {
        epoch_id: made.identity.epoch,
        execution_id: made.identity.branch.execution().clone(),
        call_seq: 1,
        capability_id: None,
        reversibility: EffectClass::Read,
        intent_op: IntentOp::Submit,
        payload_bytes: b"good".to_vec(),
    };
    engine.call(&me, &submit).unwrap();
    let discarded = || {
        let all: Vec<Submission> = engine.spine().list(stream::SUBMISSION).unwrap();
        assert_eq!(all.len(), 1);
        all[0].discarded
    };
    // Control: it counts until then.
    assert!(!discarded());
    let (done, destroyed) = std::sync::mpsc::channel();
    let (other, by, name) = (Arc::clone(&engine), me.clone(), vm.clone());
    *backend.meanwhile.lock().unwrap() = Some(Box::new(move || {
        std::thread::spawn(move || {
            let result = other.destroy(&by, &name).map_err(|e| e.to_string());
            drop(other);
            done.send(result).unwrap();
        });
        // Enough for it, if nothing keeps it waiting.
        std::thread::sleep(Duration::from_millis(500));
    }));
    engine.rollback(&me, &vm, &made.snapshot).unwrap();
    destroyed
        .recv_timeout(Duration::from_secs(20))
        .unwrap()
        .unwrap();
    assert!(
        discarded(),
        "the machine that has submitted it was put back"
    );
    assert!(engine.live_vms().unwrap().is_empty());
}

#[test]
fn a_rollback_that_cannot_be_recorded_leaves_nothing_of_the_old_execution_to_accept() {
    let (_dir, backend, engine) = clumsy();
    let me = stranger("me");
    let task = claimed(&engine, &me, json!({}));
    let made = engine
        .create_vm(&me, &spec_of_task("a"), Some(&task))
        .unwrap();
    let vm = VmId::new("a").unwrap();
    let old = made.identity.branch.execution().clone();
    let submit = |seq: u64, payload: &str| {
        let frame = IntentFrame {
            epoch_id: made.identity.epoch,
            execution_id: old.clone(),
            call_seq: seq,
            capability_id: None,
            reversibility: EffectClass::Read,
            intent_op: IntentOp::Submit,
            payload_bytes: payload.into(),
        };
        engine.call(&me, &frame)
    };
    let row =
        |id: &str| -> Option<Execution> { engine.spine().get(stream::EXECUTION, id).unwrap() };
    let discarded = || {
        let all: Vec<Submission> = engine.spine().list(stream::SUBMISSION).unwrap();
        all.iter().all(|s| s.discarded)
    };
    submit(1, "good").unwrap();
    // Control: one that the backend refuses changes nothing.
    backend.is_stuck.store(true, Ordering::SeqCst);
    engine.rollback(&me, &vm, &made.snapshot).unwrap_err();
    backend.is_stuck.store(false, Ordering::SeqCst);
    assert!(!row(old.as_str()).unwrap().rolling_back);
    submit(2, "good too").unwrap();
    assert!(!discarded());

    // Something is in the way of the record of the new execution.
    let (weak, other, name) = (
        Arc::downgrade(&backend),
        Arc::downgrade(&engine),
        vm.clone(),
    );
    let in_the_way = row(old.as_str()).unwrap();
    *backend.meanwhile.lock().unwrap() = Some(Box::new(move || {
        let new = weak.upgrade().unwrap().identity(&name).unwrap();
        let engine = other.upgrade().unwrap();
        let written: Result<(), spine::Unmeasurable> = engine
            .spine()
            .transact(|tx| tx.put(stream::EXECUTION, new.execution().as_str(), &in_the_way));
        written.unwrap();
    }));
    engine.rollback(&me, &vm, &made.snapshot).unwrap_err();
    let new = backend.identity(&vm).unwrap().execution().clone();
    assert_ne!(new, old);
    assert!(row(old.as_str()).unwrap().rolling_back);
    let refusal = submit(3, "good as well").unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::WrongState);
    assert!(engine.exec(&me, &sh(&vm, "task-grant:t", "true")).is_err());

    // Once it can be recorded, the next command makes up for it.
    let removed: Result<(), spine::Unmeasurable> = engine.spine().transact(|tx| {
        tx.delete(stream::EXECUTION, new.as_str());
        Ok(())
    });
    removed.unwrap();
    engine.exec(&me, &sh(&vm, "task-grant:t", "true")).unwrap();
    assert!(discarded());
    let now = row(new.as_str()).unwrap();
    assert_eq!((now.parent, now.rolling_back), (Some(old.clone()), false));
    let task = engine.read_task(&me, &task).unwrap();
    assert!(task.executions.contains(&new) && !task.executions.contains(&old));
}

#[test]
fn whoever_has_claimed_a_task_keeps_it_when_a_message_arrives_twice() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.delegate(&mut h, "do it");
    let wait = json!({"wake_on": op_id, "reason": "waiting"});
    a.json(&mut h, IntentOp::Suspend, wait).unwrap();
    h.restart().unwrap();
    assert_eq!(h.task("t")["state"], "waiting");
    let token = h.upstream.token();
    let input = || News::NeedsInput("which one?".into());
    // Control: whoever has waited is gone, so somebody else can have it.
    news(&h, &token, "remote-1", input()).unwrap();
    assert_eq!(h.task("t")["state"], "queued");
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let b = stranger("b");
    let task = engine.claim_task(&b).unwrap().unwrap();
    for _ in 0..2 {
        news(&h, &token, "remote-1", input()).unwrap();
        let now = engine.read_task(&b, &task.id).unwrap();
        assert_eq!(
            (now.state, now.agent),
            (TaskState::Running, Some(b.agent.clone()))
        );
    }
    assert!(engine.claim_task(&stranger("c")).unwrap().is_none());
}

#[test]
fn a_former_worker_cannot_reconcile_what_others_have_asked_for() {
    let mut h = Host::new();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    h.register("t", json!({}));
    let old = stranger("old");
    let task = engine.claim_task(&old).unwrap().unwrap();
    let made = engine
        .create_vm(&old, &spec_of_task("a"), Some(&task.id))
        .unwrap();
    let reconcile = |caller: &Caller, seq| {
        let frame = IntentFrame {
            epoch_id: made.identity.epoch,
            execution_id: made.identity.branch.execution().clone(),
            call_seq: seq,
            capability_id: None,
            reversibility: EffectClass::Read,
            intent_op: IntentOp::Reconcile,
            payload_bytes: b"{}".to_vec(),
        };
        engine.call(caller, &frame)
    };
    // Control: as long as it works on the task, it may.
    reconcile(&old, 1).unwrap();
    engine
        .fail_task(&old, &task.id, task.epoch, "too hard")
        .unwrap();
    h.ok("task.claim", json!({}));
    let mut b = h.create_for("t", "b");
    let op_id = b.delegate(&mut h, "do it");
    let refusal = reconcile(&old, 2).unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::StaleEpoch);
    assert_eq!(h.upstream.polls.load(Ordering::SeqCst), 0);
    assert_eq!(b.op_state(&mut h, &op_id), "awaiting");
    // Controls: whoever works on it now may, and so may the operator.
    b.json(&mut h, IntentOp::Reconcile, json!({})).unwrap();
    assert_eq!(h.upstream.polls.load(Ordering::SeqCst), 1);
    reconcile(&operator(), 3).unwrap();
    assert_eq!(h.upstream.polls.load(Ordering::SeqCst), 2);
}

#[test]
fn a_ledger_without_a_payment_that_was_recorded_keeps_the_daemon_from_starting() {
    let s = Still::new(|_| {});
    let me = stranger("me");
    let vm = VmId::new("a").unwrap();
    s.engine.create_vm(&me, &spec("a"), None).unwrap();
    let old = fs::read(s.ledger.path()).unwrap();
    s.engine.exec(&me, &sh(&vm, "root", "true")).unwrap();
    let full = fs::read(s.ledger.path()).unwrap();
    assert!(full.len() > old.len());
    let Still {
        engine,
        ledger,
        dir,
    } = s;
    drop(engine);
    let start = |state: &str| {
        let backend = DirBackend::new(dir.path().join(state), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        Engine::open(layout, Arc::new(backend), ledger.clone(), Config::default()).map(drop)
    };
    // It has every grant, and is valid.
    fs::write(ledger.path(), old).unwrap();
    assert_eq!(ledger.status("root").unwrap().spent_micro_usd, 0);
    let refusal = start("state2").unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
    // Control: with the payment, the daemon starts.
    fs::write(ledger.path(), full).unwrap();
    start("state3").unwrap();
}

#[test]
fn a_backup_with_a_ledger_that_is_older_than_its_state_is_refused() {
    let s = Still::new(|_| {});
    let path = s.dir.path().join("old.jsonl");
    fs::copy(s.ledger.path(), &path).unwrap();
    let old = WagLedger::open(&path).unwrap();
    s.register(&operator(), "t", json!({}));
    let artifacts = s.engine.layout().artifacts();
    let backup = |ledger: &WagLedger, name: &str| {
        let dest = s.dir.path().join(name);
        spine::backup::create(s.engine.spine(), ledger, &artifacts, &dest)
    };
    let error = backup(&old, "bad").unwrap_err();
    assert!(error.to_string().contains("task-grant:t"), "{error}");
    assert!(!s.dir.path().join("bad").exists());
    // Control.
    backup(&s.ledger, "good").unwrap();
}

#[test]
fn an_effect_that_had_failed_before_the_backup_may_have_been_performed_since() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    let op_id = a.stage(&mut h, "pay");
    let result = a.submit(&mut h, "good");
    a.verify(&mut h, &result);
    h.upstream.set(Mode::Refuses);
    a.commit(&mut h, &result).unwrap();
    assert_eq!(operation(&h, &op_id).state, OperationState::Failed);
    let dest = h.path("backup");
    let manifest = h.operator("admin.backup", json!({"dest": dest})).unwrap();
    // The original tries again, and the backup does not hear of it.
    h.upstream.set(Mode::Works);
    let retry = json!({"op_id": op_id, "decision": "retry", "reason": "it works again"});
    h.operator("effect.resolve", retry).unwrap();
    assert_eq!(h.upstream.done(), ["pay"]);
    h.stop();

    let ledger = h.path("restored.jsonl");
    let root: Sha256Digest = serde_json::from_value(manifest["root"].clone()).unwrap();
    let report = restore(&dest, root, Keys::Same, &Layout::beside(&ledger), &ledger).unwrap();
    assert_eq!(report.effects_unknown, std::slice::from_ref(&op_id));
    h.ledger = WagLedger::open(&ledger).unwrap();
    h.restart().unwrap();
    assert_eq!(operation(&h, &op_id).state, OperationState::Unknown);
    assert_eq!(h.upstream.done(), ["pay"]);
}

#[test]
fn what_a_restart_has_found_is_only_told_to_whom_it_belongs() {
    let mut h = Host::new();
    let (her, other) = (stranger("her"), stranger("other"));
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let made = engine.create_vm(&her, &spec("hers"), None).unwrap();
    drop(engine);
    h.restart().unwrap();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let found = |caller: &Caller| {
        let start = engine.status(caller).unwrap().last_start.unwrap();
        (start.vms_lost, start.tasks_dropped)
    };
    let is_logged = |caller: &Caller| {
        let changes = engine
            .wait_for_changes(caller, 0, 1000, Duration::ZERO)
            .unwrap();
        changes
            .rows
            .iter()
            .any(|row| row.key == "last_start" && row.body["vms_lost"][0] == "hers")
    };
    assert_eq!(found(&other), (Vec::new(), Vec::new()));
    assert!(!is_logged(&other));
    // Controls: she sees it, and so does the operator.
    let all = (vec![VmId::new("hers").unwrap()], vec![made.identity.task]);
    for caller in [&her, &operator()] {
        assert_eq!(found(caller), all);
        assert!(is_logged(caller));
    }
}

#[test]
fn a_cursor_of_another_log_is_told_so_at_once() {
    let s = Still::new(|_| {});
    s.register(&operator(), "t", json!({}));
    let head = s.engine.spine().head().seq;
    let start = Instant::now();
    let changes = s
        .engine
        .wait_for_changes(&operator(), head + 400, 100, Duration::from_secs(30));
    let changes = changes.unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
    assert!(changes.incomplete && changes.rows.is_empty());
    assert_eq!(changes.next_seq, head);
    // Control: at the end, there is nothing yet, and nothing is missing.
    let changes = s
        .engine
        .wait_for_changes(&operator(), head, 100, Duration::ZERO)
        .unwrap();
    assert_eq!((changes.next_seq, changes.incomplete), (head, false));
}
