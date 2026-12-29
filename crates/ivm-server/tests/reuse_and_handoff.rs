// SPDX-License-Identifier: Apache-2.0
//! Real control socket, workspace, hardware Court and signed Spine.
mod common;
use common::{Host, refused, sh};
use ivm_proto::{
    IntentOp, IntentOutcome, RefusalCode, Sha256Digest, Verdict, intent::ArtifactPayload,
};
use ivm_server::engine::{Caller, Config, Engine, Layout, model::stream};
use serde_json::{Value, json};
use std::{process::Command, sync::Arc};

fn claim(h: &mut Host, task: &str, mode: &str) {
    let result = h.ok("task.claim", json!({"task":task,"reuse_mode":mode}));
    assert_eq!(result["id"], task);
    assert_eq!(result["reuse_mode"], mode);
}

#[test]
fn all_modes_record_and_sealed_experience_is_scoped() {
    let mut h = Host::new();
    h.register("seed", json!({}));
    claim(&mut h, "seed", "clean-room");
    let mut first = h.create_for("seed", "first");
    let rejected = first.submit(&mut h, "bad attempt");
    assert_eq!(first.verify(&mut h, &rejected), Verdict::Fail);
    h.client.destroy(&first.vm).unwrap();
    let flight = h.operator("flight.list", json!({"task":"seed"})).unwrap();
    let proof = flight
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["event"] == "task.verify")
        .unwrap();
    let id = proof["experience_id"].clone();
    assert!(id.is_string());
    h.restart().unwrap();
    h.ok(
        "task.cancel",
        json!({"task":"seed","reason":"finished baseline"}),
    );
    h.register("fresh", json!({}));
    claim(&mut h, "fresh", "clean-room");
    let fresh = h.create_for("fresh", "fresh");
    let empty = h.task("fresh")["reuse"][0].clone();
    assert_eq!(empty["referenced_atoms"], json!([]));
    assert_eq!(empty["selected"], json!([]));
    assert_eq!(empty["excluded"], json!([]));
    assert!(
        h.client
            .rollback(&fresh.vm, &fresh.created.snapshot)
            .is_err()
    );
    assert!(
        !h.ok(
            "event.wait",
            json!({"after_seq":0,"limit":1000,"timeout_ms":0})
        )
        .to_string()
        .contains(id.as_str().unwrap())
    );
    assert!(
        h.ok("reuse.list", json!({"task":"seed"}))
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        h.ok("flight.list", json!({"task":"seed"}))
            .as_array()
            .unwrap()
            .is_empty()
    );
    h.client.destroy(&fresh.vm).unwrap();
    for (name, outcome) in [("fresh", "unverified"), ("seed", "neutral")] {
        let audit = h.operator("reuse.list", json!({"task": name})).unwrap();
        assert_eq!(audit[0]["outcome"], outcome);
    }
    h.ok(
        "task.cancel",
        json!({"task":"fresh","reason":"finished control"}),
    );
    h.register("retry", json!({}));
    claim(&mut h, "retry", "experience-reuse");
    let mut retry = h.create_for("retry", "retry");
    let info = h.ok("reuse.list", json!({"task":"retry"}));
    assert_eq!(info[0]["referenced_atoms"], json!([id]));
    assert_eq!(info[0]["selected"][0]["verdict"], "fail");
    assert!(!info.to_string().contains("looked at the first letters"));
    assert!(!info.to_string().contains("court:"));
    assert_eq!(info[0]["outcome"], "pending");
    for role in ["verifier", "court", "verdict"] {
        let digest = proof["blobs"][role]["sha256"].clone();
        assert!(digest.is_string());
        let get = json!({"sha256":digest});
        assert!(h.operator("cas.get", get.clone()).is_ok());
        refused(h.call("cas.get", get), RefusalCode::NotFound);
    }
    let again = retry.submit(&mut h, "bad again");
    assert_eq!(retry.verify(&mut h, &again), Verdict::Fail);
    let corrected = retry.submit(&mut h, "good finally");
    assert_eq!(retry.verify(&mut h, &corrected), Verdict::Pass);
    retry.commit(&mut h, &corrected).unwrap();
    assert_eq!(h.task("retry")["reuse"][0]["outcome"], "negative_transfer");
    h.register("positive", json!({}));
    claim(&mut h, "positive", "experience-reuse");
    let mut positive = h.create_for("positive", "positive");
    let run = |script| sh(&positive.vm, "task-grant:positive", script);
    let failed = h
        .client
        .exec(&run("echo bad > answer; grep -qx good answer"))
        .unwrap();
    assert_eq!(failed.exit_code, Some(1));
    assert_eq!(h.task("positive")["reuse"][0]["outcome"], "pending");
    let repair = h
        .client
        .exec(&run("echo good > answer; grep -x good answer"))
        .unwrap();
    assert_eq!(repair.exit_code, Some(0));
    let answer = positive.submit(&mut h, std::str::from_utf8(&repair.stdout).unwrap());
    assert_eq!(positive.verify(&mut h, &answer), Verdict::Pass);
    let undecided = positive.submit(&mut h, "unknown");
    assert_eq!(positive.verify(&mut h, &undecided), Verdict::Unmeasurable);
    assert_eq!(
        h.task("positive")["reuse"][0]["outcome"],
        "positive_transfer"
    );
    positive.commit(&mut h, &answer).unwrap();
    assert_eq!(
        h.task("positive")["reuse"][0]["outcome"],
        "positive_transfer"
    );
    h.register("changed", json!({"max_vms":2}));
    claim(&mut h, "changed", "experience-reuse");
    let _changed = h.create_for("changed", "changed");
    let drift = h.task("changed")["reuse"][0].clone();
    assert_eq!(drift["selected"], json!([]));
    assert_eq!(drift["precondition_drift_detected"], true);
    assert!(
        drift["excluded"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["candidate_id"] == id && e["precondition_drift"] == true)
    );

    h.register("dependency", json!({}));
    claim(&mut h, "dependency", "experience-reuse");
    let source = h.path("project");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("Cargo.lock"), b"new dependency").unwrap();
    let mut vm = common::spec("dependency");
    vm.source = Some(source);
    vm.grant_jti = "task-grant:dependency".into();
    h.client.create(&vm).unwrap();
    let invalidated = h.task("dependency")["reuse"][0].clone();
    assert_eq!(invalidated["selected"], json!([]));
    assert_eq!(invalidated["precondition_drift_detected"], true);

    h.register("fork", json!({}));
    claim(&mut h, "fork", "fork");
    let p = h.create_for("fork", "p");
    let cmd = |id, script| sh(id, "task-grant:fork", script);
    let saved = h
        .client
        .exec(&cmd(&p.vm, "echo one > file"))
        .unwrap()
        .tap_head;
    let base = h.client.snapshot(&p.vm).unwrap();
    let live = h
        .client
        .exec(&cmd(&p.vm, "echo two > file"))
        .unwrap()
        .tap_head;
    assert_ne!(saved, live);
    let copy = h.ok(
        "vm.fork",
        json!({"parent":"p","child":"q","snapshot":base,"grant_jti":"task-grant:fork"}),
    );
    assert_eq!(copy["identity"]["branch"]["authority"], "hypothesis");
    let child = ivm_proto::VmId::new("q").unwrap();
    let before = h.ok("vm.status", json!({"vm":child}))["execution"]["before"].clone();
    assert_eq!(before, json!(saved));
    assert_ne!(before, json!(live));
    assert_eq!(
        h.client
            .exec(&cmd(&child, "cat file; echo three > file"))
            .unwrap()
            .stdout,
        b"one\n"
    );
    assert_eq!(
        h.client.exec(&cmd(&p.vm, "cat file")).unwrap().stdout,
        b"two\n"
    );

    h.register("parked", json!({}));
    assert_eq!(
        h.ok("task.claim", json!({"task":"parked","reuse_mode":"resume"})),
        Value::Null
    );
    claim(&mut h, "parked", "clean-room");
    let mut parked = h.create_for("parked", "r");
    let run = sh(&parked.vm, "task-grant:parked", "echo checkpoint > file");
    h.client.exec(&run).unwrap();
    parked
        .json(
            &mut h,
            IntentOp::Suspend,
            json!({"reason":"park","wake_on":null}),
        )
        .unwrap();
    refused(h.client.exec(&run), RefusalCode::Suspended);
    claim(&mut h, "parked", "resume");
    assert_eq!(
        h.client
            .exec(&sh(&parked.vm, "task-grant:parked", "cat file"))
            .unwrap()
            .stdout,
        b"checkpoint\n"
    );
    for (name, mode) in [
        ("fresh", "clean-room"),
        ("parked", "resume"),
        ("fork", "fork"),
        ("retry", "experience-reuse"),
    ] {
        let rows = h.operator("reuse.list", json!({"task":name})).unwrap();
        assert!(rows.as_array().unwrap().iter().any(|r| r["mode"] == mode));
        let flights = h.operator("flight.list", json!({"task":name})).unwrap();
        for row in rows.as_array().unwrap() {
            assert!(
                flights
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["execution"] == row["execution"]
                        && f["blobs"]["tree"]["sha256"].is_string())
            );
        }
    }
}

fn command(
    h: &Host,
    agent: Option<(&str, &str)>,
    method: &str,
    params: Value,
    mode: Option<&str>,
) -> Value {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_ivm"));
    cli.env_remove("IVM_AGENT").env_remove("IVM_AGENT_TOKEN");
    if let Some((name, token)) = agent {
        cli.env("IVM_AGENT", name).env("IVM_AGENT_TOKEN", token);
    }
    let socket = h.server.as_ref().unwrap().path();
    if method == "task.handoff" {
        cli.arg("handoff").arg(socket);
    } else {
        cli.arg("call").arg(socket).arg(method);
    }
    cli.arg(params.to_string());
    if let Some(mode) = mode {
        cli.args(["--reuse-mode", mode]);
    }
    let result = cli.output().unwrap();
    assert!(
        result.status.success(),
        "{method}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn checkpoint_handoff_fences_the_sender_and_commits_once() {
    let mut h = Host::new();
    let a = h.ok("agent.register", json!({"agent":"claude-code"}));
    let b = command(&h, None, "agent.register", json!({"agent":"codex"}), None);
    let mut old = h.work("transfer", "active");
    let vm = old.vm.clone();
    let cmd = |script| sh(&vm, "task-grant:transfer", script);
    assert_eq!(
        h.client
            .exec(&cmd("echo progress > state"))
            .unwrap()
            .exit_code,
        Some(0)
    );
    let snapshot = h.client.snapshot(&old.vm).unwrap();
    let mut packet = json!({"task":"transfer","epoch":1,"execution":old.execution,"to_agent":"codex","summary":"one edit","completed_steps":["created state"],"next_hypothesis":"fix","snapshot_or_vm":"unknown"});
    assert!(h.call("task.handoff", packet.clone()).is_err());
    packet["snapshot_or_vm"] = json!(snapshot);
    old.json(
        &mut h,
        IntentOp::Suspend,
        json!({"reason":"handoff","wake_on":null}),
    )
    .unwrap();
    let sent = command(
        &h,
        Some(("claude-code", a["token"].as_str().unwrap())),
        "task.handoff",
        packet,
        None,
    );
    assert_eq!(sent["successor"]["epoch"], 2);
    assert_eq!(h.ok("task.claim", json!({"task":"transfer"})), Value::Null);
    let codex = Some(("codex", b["token"].as_str().unwrap()));
    let claimed = command(
        &h,
        codex,
        "task.claim",
        json!({"task":"transfer"}),
        Some("resume"),
    );
    assert_eq!(claimed["handoff"], sent);
    let recipient = |method, params| command(&h, codex, method, params, None);
    let history = recipient("flight.list", json!({"task":"transfer"}));
    assert!(
        history
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["event"] == "vm.exec" && r["execution"] == json!(old.execution))
    );
    refused(
        h.client.exec(&cmd("echo stale > state")),
        RefusalCode::IdentityMismatch,
    );
    refused(
        old.call(&mut h, IntentOp::Submit, None, b"late"),
        RefusalCode::StaleEpoch,
    );
    let run = command(
        &h,
        codex,
        "vm.exec",
        json!(cmd("cat state; echo good > state")),
        None,
    );
    assert_eq!(run["stdout"], json!(b"progress\n"));
    let mut next = old.clone();
    next.execution =
        serde_json::from_value(sent["successor"]["branch"]["execution"].clone()).unwrap();
    next.epoch = old.epoch.next();
    assert_ne!(old.execution, next.execution);
    let successor = next.execution.clone();
    let mut intent = |op, payload: &[u8]| {
        next.seq += 1;
        let answer = command(
            &h,
            codex,
            "intent.call",
            json!(next.frame(op, None, payload)),
            None,
        );
        serde_json::from_value::<IntentOutcome>(answer).unwrap()
    };
    let source = b"good";
    let artifact = Sha256Digest::of(source);
    assert_eq!(
        intent(IntentOp::Submit, source),
        IntentOutcome::Submitted { artifact }
    );
    let payload = serde_json::to_vec(&ArtifactPayload {
        execution: successor,
        artifact,
    })
    .unwrap();
    assert!(matches!(
        intent(IntentOp::Verify, &payload),
        IntentOutcome::Verified {
            verdict: Verdict::Pass,
            ..
        }
    ));
    intent(IntentOp::Commit, &payload);
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let receipts = engine
        .spine()
        .list::<ivm_proto::Sealed<ivm_proto::Receipt>>(stream::RECEIPT)
        .unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].value.branch, next.execution);
}

#[test]
fn rollback_and_failed_reservation_preserve_recorder_provenance() {
    let mut h = Host::new();
    h.register("t", json!({}));
    let marker = format!("token={}", Sha256Digest::of(b"prompt"));
    h.ok("task.update", json!({"task":"t","objective":marker}));
    h.ok(
        "task.update",
        json!({"task":"t","constraints":{"max_vms":2}}),
    );
    h.ok("task.claim", json!({}));
    let a = h.create_for("t", "one");
    h.client
        .exec(&sh(&a.vm, "task-grant:t", "echo discarded > file"))
        .unwrap();
    h.client.rollback(&a.vm, &a.created.snapshot).unwrap();
    let rows = h.ok("flight.list", json!({"task":"t"}));
    let rows = rows.as_array().unwrap();
    let event = |name| rows.iter().find(|r| r["event"] == name).unwrap();
    assert_eq!(event("task.claim")["blobs"]["prompt"]["redacted"], true);
    assert_eq!(
        event("vm.create")["blobs"]["tree"],
        event("vm.rollback")["blobs"]["tree"]
    );
    assert_ne!(
        event("vm.exec")["blobs"]["tree"],
        event("vm.rollback")["blobs"]["tree"]
    );
    h.stop();
    let dir = tempfile::tempdir().unwrap();
    let backend = ivm_server::DirBackend::new(dir.path().join("vms"), h.ledger.clone()).unwrap();
    let engine = Engine::open(
        Layout::new(dir.path().join("control")),
        Arc::new(backend),
        h.ledger.clone(),
        Config {
            flight_retention_ms: 0,
            ..Config::default()
        },
    )
    .unwrap();
    let caller = Caller {
        agent: ivm_proto::AgentId::new("operator").unwrap(),
        operator: true,
    };
    let mut invalid = common::spec("broken");
    invalid.vcpus = 0;
    assert!(engine.create_vm(&caller, &invalid, None).is_err());
    assert!(engine.tasks(&caller).unwrap().is_empty());
    let rows = engine.flights(&caller, None).unwrap();
    let prompt = rows
        .iter()
        .find(|r| r.event == "task.register")
        .unwrap()
        .blobs["prompt"]
        .body
        .sha256;
    assert!(engine.cas_get(&caller, prompt).is_ok());
    assert!(engine.cas_gc(&caller).unwrap().removed.contains(&prompt));
    assert!(engine.cas_get(&caller, prompt).is_err());
}

fn check_private_records(h: &mut Host, task: &str) {
    let params = json!({"task":task});
    let all = h.operator("flight.list", params.clone()).unwrap();
    let public = h.ok("flight.list", params);
    let verification = |rows: &Value| {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r["event"] == "task.verify")
            .unwrap()
            .clone()
    };
    let proof = verification(&all);
    let visible = verification(&public);
    assert_eq!(visible["blobs"]["source"], proof["blobs"]["source"]);
    assert!(visible["experience_id"].is_null());
    let source = visible["blobs"]["source"]["sha256"].clone();
    assert_eq!(
        h.ok("cas.get", json!({"sha256":source})),
        json!(b"good example")
    );
    for role in ["verifier", "court", "verdict"] {
        assert!(
            public
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["blobs"].get(role).is_none())
        );
        let digest = proof["blobs"][role]["sha256"].clone();
        let params = json!({"sha256":digest});
        let bytes: Vec<u8> =
            serde_json::from_value(h.operator("cas.get", params.clone()).unwrap()).unwrap();
        assert_eq!(json!(Sha256Digest::of(&bytes)), digest);
        refused(h.call("cas.get", params), RefusalCode::NotFound);
    }
    let wait = json!({"after_seq":0,"limit":1000,"timeout_ms":1000});
    let audit = h.operator("event.wait", wait.clone()).unwrap();
    let changes = h.ok("event.wait", wait);
    for stream in [stream::EXPERIENCE, stream::FLIGHT] {
        assert!(
            audit["rows"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["stream"] == stream)
        );
        assert!(
            changes["rows"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["stream"] != stream)
        );
    }
}

#[test]
fn private_verification_blobs_stay_private_across_default_and_reuse_claims() {
    let mut h = Host::new();
    let mut worker = h.work("default", "original");
    assert!(h.task("default")["reuse_mode"].is_null());
    let mut standalone = h.create("standalone");
    for agent in [&mut worker, &mut standalone] {
        let submission = agent.submit(&mut h, "good example");
        assert_eq!(agent.verify(&mut h, &submission), Verdict::Pass);
        agent.commit(&mut h, &submission).unwrap();
        let task = agent.created.identity.task.as_str();
        check_private_records(&mut h, task);
        h.client.destroy(&agent.vm).unwrap();
    }
    h.register("later", json!({}));
    claim(&mut h, "later", "experience-reuse");
    h.create_for("later", "new");
    assert!(
        !h.task("later")["reuse"][0]["selected"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for agent in [worker, standalone] {
        check_private_records(&mut h, agent.created.identity.task.as_str());
    }
}

#[test]
fn clean_room_restricts_history_for_the_whole_claim() {
    let mut h = Host::new();
    let old = h.work("old", "old");
    let out = h
        .client
        .exec(&sh(&old.vm, "task-grant:old", "printf only-in-history"))
        .unwrap();
    let params = json!({"sha256": Sha256Digest::of(&out.stdout)});
    let history = json!({"task":"old"});
    assert_eq!(h.ok("cas.get", params.clone()), json!(b"only-in-history"));
    h.register("clean", json!({}));
    claim(&mut h, "clean", "clean-room");
    let check = |h: &mut Host| {
        for method in ["flight.list", "reuse.list"] {
            assert_eq!(h.ok(method, history.clone()), json!([]));
            assert!(
                !h.operator(method, history.clone())
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
        }
        refused(h.call("cas.get", params.clone()), RefusalCode::NotFound);
        assert_eq!(
            h.operator("cas.get", params.clone()).unwrap(),
            json!(b"only-in-history")
        );
        let own = h.ok("flight.list", json!({"task":"clean"}));
        assert!(
            own.as_array()
                .unwrap()
                .iter()
                .any(|r| r["event"] == "task.claim")
        );
    };
    check(&mut h);
    let current = h.create_for("clean", "clean");
    check(&mut h);
    h.client.destroy(&current.vm).unwrap();
    assert_eq!(h.task("clean")["state"], "running");
    check(&mut h);
    h.ok(
        "task.cancel",
        json!({"task":"clean","reason":"control complete"}),
    );
    assert_eq!(h.ok("cas.get", params), json!(b"only-in-history"));
}

fn transfer(h: &mut Host, mode: Option<&str>, attempts: u32) -> common::Agent {
    h.register("transfer", json!({"max_attempts":attempts}));
    h.ok("task.claim", json!({"task":"transfer","reuse_mode":mode}));
    let from = h.create_for("transfer", "parked");
    let packet = json!({"task":"transfer","epoch":from.epoch,"execution":from.execution,
        "to_agent":"recipient","summary":"work","completed_steps":[],"next_hypothesis":"verify",
        "snapshot_or_vm":from.vm});
    let sent = h.ok("task.handoff", packet);
    assert_eq!(sent["successor"]["epoch"], 2);
    assert_eq!(h.ok("task.claim", json!({})), Value::Null);
    from
}

#[test]
fn lost_pending_checkpoint_advances_once_and_respects_attempt_limit() {
    for (restart, attempts) in [(true, 2), (false, 2), (true, 1), (false, 1)] {
        let mut h = Host::new();
        let old = transfer(&mut h, Some("clean-room"), attempts);
        if restart {
            h.restart().unwrap();
            let report = h.operator("status", json!({})).unwrap()["last_start"].clone();
            let group = if attempts == 1 {
                "tasks_held"
            } else {
                "tasks_requeued"
            };
            assert_eq!(report[group], json!(["transfer"]));
        } else {
            h.operator("vm.destroy", json!({"vm":old.vm})).unwrap();
        }
        h.restart().unwrap();
        let task = h.operator("task.get", json!({"task":"transfer"})).unwrap();
        assert_eq!(task["epoch"], 3);
        assert_eq!(task["failed_attempts"], 1);
        assert!(task["handoff"].is_null());
        assert_eq!(task["reuse_mode"], "clean-room");
        assert_eq!(
            h.ok("task.claim", json!({"reuse_mode":"resume"})),
            Value::Null
        );
        let next = h.ok("task.claim", json!({}));
        if attempts == 1 {
            assert_eq!(task["state"], "held");
            assert_eq!(next, Value::Null);
        } else {
            assert_eq!(task["state"], "queued");
            assert_eq!(next["id"], "transfer");
            assert_eq!(next["epoch"], 3);
            h.create_for("transfer", "replacement");
        }
    }
}

#[test]
fn resumed_failure_returns_to_base_policy_and_allows_a_fresh_vm() {
    for mode in [None, Some("experience-reuse")] {
        let mut h = Host::new();
        let old = transfer(&mut h, mode, 3);
        h.ok("agent.register", json!({"agent":"recipient"}));
        let resumed = h.ok("task.claim", json!({}));
        assert_eq!(resumed["reuse_mode"], "resume");
        assert_eq!(resumed["epoch"], 2);
        let fail = json!({"task":"transfer","epoch":2,"reason":"retry"});
        let failed = h.ok("task.fail", fail.clone());
        assert!(failed["handoff"].is_null());
        assert_eq!(failed["reuse_mode"], json!(mode));
        let next = h.ok("task.claim", json!({}));
        refused(h.call("task.fail", fail), RefusalCode::StaleEpoch);
        assert_eq!(next["id"], "transfer");
        assert_eq!(next["epoch"], 3);
        assert_eq!(next["reuse_mode"], json!(mode));
        h.create_for("transfer", "fresh");
        h.client.destroy(&old.vm).unwrap();
        assert_eq!(h.task("transfer")["epoch"], 3);
    }
}

#[test]
fn unavailable_checkpoint_does_not_block_an_untargeted_claim() {
    for settled in [false, true] {
        let mut h = Host::new();
        let old = transfer(&mut h, None, 3);
        h.register("ready", json!({}));
        if settled {
            h.operator("wag.settle", json!({"jti":"task-grant:transfer"}))
                .unwrap();
        } else {
            h.server
                .as_ref()
                .unwrap()
                .engine()
                .unwrap()
                .backend()
                .destroy(&old.vm)
                .unwrap();
        }
        h.ok("agent.register", json!({"agent":"recipient"}));
        let code = if settled {
            RefusalCode::GrantSettled
        } else {
            RefusalCode::NotFound
        };
        refused(h.call("task.claim", json!({"task":"transfer"})), code);
        assert_eq!(h.ok("task.claim", json!({}))["id"], "ready");
        assert_eq!(h.ok("task.claim", json!({})), Value::Null);
    }
}

#[test]
fn abandoned_resumed_claim_can_be_reclaimed_without_the_destroyed_vm() {
    let mut h = Host::new();
    let old = transfer(&mut h, Some("fork"), 3);
    h.ok("agent.register", json!({"agent":"recipient"}));
    assert_eq!(h.ok("task.claim", json!({}))["reuse_mode"], "resume");
    h.client.destroy(&old.vm).unwrap();
    assert_eq!(h.ok("task.claim", json!({})), Value::Null);
    h.restart().unwrap();
    let next = h.ok("task.claim", json!({}));
    assert_eq!(next["epoch"], 3);
    assert_eq!(next["reuse_mode"], "fork");
    assert!(next["handoff"].is_null());
    h.create_for("transfer", "new");
}
