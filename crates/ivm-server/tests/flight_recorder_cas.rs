// SPDX-License-Identifier: Apache-2.0
//! Exercise the public control socket, signed Court worker, cold log, SQLite
//! and the physical blob directory together. No in-memory persistence layer.
mod common;
use common::{Host, refused, sh};
use ivm_proto::{AgentId, RefusalCode, Sha256Digest, Verdict};
use ivm_server::{
    DirBackend,
    cas::FlightRecord,
    engine::{
        Caller, Config, Engine, Layout,
        model::{ExperienceRow, stream},
    },
    spine,
};
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Arc};

fn operator() -> Caller {
    Caller {
        agent: AgentId::new("operator").unwrap(),
        operator: true,
    }
}
fn layout(h: &Host) -> Layout {
    Layout::beside(h.ledger.path())
}
fn flights(h: &mut Host) -> Vec<FlightRecord> {
    serde_json::from_value(h.ok("flight.list", json!({"task":"t"}))).unwrap()
}
fn audit_flights(h: &mut Host) -> Vec<FlightRecord> {
    serde_json::from_value(h.operator("flight.list", json!({"task":"t"})).unwrap()).unwrap()
}
fn get(h: &mut Host, r: &FlightRecord, key: &str) -> Vec<u8> {
    let blob = &r.blobs[key].body;
    let params = json!({"sha256":blob.sha256});
    let value = if matches!(key, "court" | "verifier" | "verdict") {
        refused(h.call("cas.get", params.clone()), RefusalCode::NotFound);
        h.operator("cas.get", params).unwrap()
    } else {
        h.ok("cas.get", params)
    };
    let bytes: Vec<u8> = serde_json::from_value(value).unwrap();
    assert!(blob.matches(&bytes));
    bytes
}
fn find<'a>(rows: &'a [FlightRecord], event: &str) -> &'a FlightRecord {
    rows.iter().find(|r| r.event == event).unwrap()
}
fn verify_all(h: &mut Host) {
    let rows = audit_flights(h);
    assert!(!rows.is_empty());
    for record in rows {
        for name in record.blobs.keys() {
            get(h, &record, name);
        }
    }
}

#[test]
fn teardown_and_recovery_retain_each_outcome_and_intermediate_edits() {
    for outcome in [
        "uncommitted_normal_exit",
        "rejected",
        "canceled",
        "interrupted",
        "failed",
        "timed_out",
        "committed",
    ] {
        let mut h = Host::new();
        let mut agent = h.work("t", "one");
        let cmd = |s| sh(&agent.vm, "task-grant:t", s);
        let first = h.client.exec(&cmd("echo first > source")).unwrap();
        assert_eq!(first.exit_code, Some(0));
        h.ok("vm.snapshot", json!({"vm":"one"}));
        h.client.exec(&cmd("echo second > source")).unwrap();
        match outcome {
            "rejected" | "committed" => {
                let accepted = outcome == "committed";
                let source = if accepted {
                    "good change"
                } else {
                    "bad change"
                };
                let wanted = agent.submit(&mut h, source);
                let verdict = agent.verify(&mut h, &wanted);
                if accepted {
                    assert_eq!(verdict, Verdict::Pass);
                    agent.commit(&mut h, &wanted).unwrap();
                } else {
                    assert_eq!(verdict, Verdict::Fail);
                    refused(agent.commit(&mut h, &wanted), RefusalCode::NotVerified);
                }
            }
            "canceled" => {
                h.ok("task.cancel", json!({"task":"t","reason":"stop here"}));
            }
            "failed" => assert_eq!(h.client.exec(&cmd("exit 9")).unwrap().exit_code, Some(9)),
            "timed_out" => {
                let mut r = cmd("sleep 2");
                r.timeout_ms = 50;
                assert!(h.client.exec(&r).unwrap().timed_out);
            }
            _ => {}
        }
        if outcome != "interrupted" {
            h.client.destroy(&agent.vm).unwrap();
        }
        h.restart().unwrap();
        let rows = audit_flights(&mut h);
        let prompts: Value =
            serde_json::from_slice(&get(&mut h, find(&rows, "task.register"), "prompt")).unwrap();
        assert_eq!(prompts["objective"], "be good");
        assert_eq!(prompts["constraints"]["max_attempts"], 3);
        assert_eq!(
            find(&rows, "task.claim").blobs["prompt"],
            find(&rows, "task.register").blobs["prompt"]
        );
        let edits: Vec<_> = rows.iter().filter(|r| r.event == "vm.exec").collect();
        let diff = String::from_utf8(get(&mut h, edits[1], "diff")).unwrap();
        assert!(
            diff.contains("--- a/source\n+++ b/source") && diff.contains("-first\n+second\n"),
            "{diff}"
        );
        let end = find(
            &rows,
            if outcome == "interrupted" {
                "recovery"
            } else {
                "vm.destroy"
            },
        );
        assert_eq!(end.state, outcome);
        if matches!(outcome, "committed" | "rejected") {
            let result = find(&rows, "task.verify");
            assert_eq!(result.blobs["tree"], find(&rows, "vm.submit").blobs["tree"]);
            assert_eq!(
                get(&mut h, result, "source"),
                if outcome == "committed" {
                    b"good change".as_slice()
                } else {
                    b"bad change".as_slice()
                }
            );
            assert_eq!(
                get(&mut h, result, "verifier"),
                b"looked at the first letters"
            );
            let proof = get(&mut h, result, "court");
            let mut reader = ivm_proto::wire::Reader::new(&proof);
            let inner = ivm_proto::ExperienceAtom::decode(reader.bytes(1 << 20).unwrap()).unwrap();
            assert_eq!(Some(inner.verdict()), result.verdict);
            assert_eq!(
                rows.iter().any(|r| r.event == "task.complete"),
                outcome == "committed"
            );
        }
        verify_all(&mut h);
    }
}

#[test]
fn abandoned_writes_are_removed_but_damaged_published_bodies_block_acceptance() {
    let mut h = Host::new();
    let mut agent = h.work("t", "a");
    let result = agent.submit(&mut h, "good");
    assert_eq!(agent.verify(&mut h, &result), Verdict::Pass);
    let rows = audit_flights(&mut h);
    let proof = find(&rows, "task.verify");
    let bytes = get(&mut h, proof, "court");
    let cas = layout(&h).cas();
    let id = proof.blobs["court"].body.sha256;
    let path = cas.join("blobs").join(id.to_string());
    fs::write(&path, b"torn").unwrap();
    refused(
        h.operator("cas.get", json!({"sha256":id})),
        RefusalCode::Unmeasurable,
    );
    refused(agent.commit(&mut h, &result), RefusalCode::Unmeasurable);
    assert!(
        h.server
            .as_ref()
            .unwrap()
            .engine()
            .unwrap()
            .spine()
            .list::<Value>(stream::RECEIPT)
            .unwrap()
            .is_empty()
    );
    fs::write(path, bytes).unwrap();
    h.stop();
    let torn = [
        cas.join(".tmppublish"),
        cas.join("blobs").join(".tmpinterrupted"),
    ];
    for path in &torn {
        fs::write(path, b"incomplete").unwrap();
    }
    h.restart().unwrap();
    for path in torn {
        assert!(!path.exists());
    }
    assert!(fs::read_dir(&cas).unwrap().any(|entry| {
        fs::read(entry.unwrap().path().join(".tmpinterrupted")).is_ok_and(|b| b == b"incomplete")
    }));
    verify_all(&mut h);
    assert_eq!(
        flights(&mut h)
            .iter()
            .filter(|r| r.event == "task.verify")
            .count(),
        1
    );
}

#[test]
fn gc_and_quota_preserve_sealed_sources_and_verification_bodies() {
    let mut h = Host::new();
    let mut a = h.work("t", "a");
    for (input, verdict) in [("bad", Verdict::Fail), ("good", Verdict::Pass)] {
        let wanted = a.submit(&mut h, input);
        assert_eq!(a.verify(&mut h, &wanted), verdict);
        if verdict == Verdict::Pass {
            a.commit(&mut h, &wanted).unwrap();
        }
    }
    h.client.destroy(&a.vm).unwrap();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let op = operator();
    let scratch = engine.cas_put(&op, b"unreferenced").unwrap().body.sha256;
    refused(h.call("cas.gc", json!({})), RefusalCode::OperatorRequired);
    let collected = h.operator("cas.gc", json!({})).unwrap();
    assert_eq!(collected["removed"], json!([scratch]));
    assert!(engine.cas_get(&op, scratch).is_err());
    verify_all(&mut h);
    let used = engine.cas_status().unwrap().used_bytes;
    let atoms: Vec<ExperienceRow> = engine.spine().list(stream::EXPERIENCE).unwrap();
    assert_eq!(atoms.len(), 2);
    drop(engine);
    h.stop();
    let config = Config {
        cas_max_bytes: used + 12,
        ..Default::default()
    };
    let backend = DirBackend::new(h.path("limited"), h.ledger.clone()).unwrap();
    let engine = Engine::open(layout(&h), Arc::new(backend), h.ledger.clone(), config).unwrap();
    let one = engine.cas_put(&op, b"first1").unwrap().body.sha256;
    let two = engine.cas_put(&op, b"second").unwrap().body.sha256;
    let pinned = atoms[0]
        .sealed
        .verified(&*engine.spine().sealer())
        .unwrap()
        .experience()
        .verification
        .evidence_digest;
    let path = layout(&h).cas().join("blobs").join(pinned.to_string());
    let original = fs::read(&path).unwrap();
    let mut changed = original.clone();
    changed[0] ^= 1;
    fs::write(&path, changed).unwrap();
    assert_eq!(
        engine.cas_put(&op, b"third3").unwrap_err().refusal_code,
        RefusalCode::Unmeasurable
    );
    fs::write(path, original).unwrap();
    assert_eq!(engine.cas_get(&op, two).unwrap(), b"second");
    std::thread::sleep(std::time::Duration::from_millis(10));
    assert_eq!(engine.cas_get(&op, one).unwrap(), b"first1");
    engine.cas_put(&op, b"third3").unwrap();
    assert!(engine.cas_get(&op, two).is_err());
    assert_eq!(engine.cas_get(&op, one).unwrap(), b"first1");
    let err = engine.cas_put(&op, b"1234567890123").unwrap_err();
    assert_eq!(err.refusal_code, RefusalCode::ResourceExhausted);
    assert_eq!(engine.cas_status().unwrap().used_bytes, used + 12);
    for row in atoms {
        let atom = row.sealed.verified(&*engine.spine().sealer()).unwrap();
        let exp = atom.experience();
        for id in [exp.state.delta_digest, exp.verification.evidence_digest] {
            assert_eq!(Sha256Digest::of(&engine.cas_get(&op, id).unwrap()), id);
        }
    }
    assert_eq!(engine.cas_gc(&op).unwrap().reclaimed_bytes, 12);
    assert_eq!(engine.cas_status().unwrap().used_bytes, used);
}

#[test]
fn missing_index_replays_signed_rows_and_refuses_corruption() {
    let mut h = Host::new();
    let agent = h.work("t", "a");
    h.client.destroy(&agent.vm).unwrap();
    let path = layout(&h).spine();
    let expected = flights(&mut h);
    h.stop();
    let index = path.join("hot.sqlite");
    let head = spine::verify_index(&path).unwrap();
    let digest = spine::Spine::open(&path).unwrap().state_digest();
    fs::remove_file(&index).unwrap();
    {
        let rebuilt = spine::Spine::open(&path).unwrap();
        assert_eq!(rebuilt.head(), head);
        assert_eq!(rebuilt.state_digest(), digest);
        assert_eq!(spine::verify_index(&path).unwrap(), head);
    }
    fs::remove_file(&index).unwrap();
    assert!(!index.exists());
    h.restart().unwrap();
    assert_eq!(flights(&mut h), expected);
    let status = h.ok("cas.status", json!({}));
    assert!(status["last_hot_rebuild_ms"].as_u64().unwrap() < 60_000);
    assert!(status["hot_rebuild_rows"].as_u64().unwrap() >= expected.len() as u64);
    assert_eq!(
        status["last_hot_rebuild_ms"],
        h.ok("status", json!({}))["last_hot_rebuild_ms"]
    );
    assert!(spine::verify_index(&path).unwrap().seq >= head.seq);
    h.stop();
    fs::remove_file(index).unwrap();
    let segment = path.join("cold/000001.jsonl");
    let mut bytes = fs::read(&segment).unwrap();
    bytes[1] ^= 1;
    fs::write(segment, bytes).unwrap();
    assert!(h.restart().is_err());
}

fn clean(path: &Path, needles: &[&str]) {
    for entry in fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            clean(&path, needles);
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        for needle in needles {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "raw marker at {}",
                path.display()
            );
        }
    }
}

#[test]
fn scrubbing_precedes_both_persistent_stores_and_preserves_benign_content() {
    let mut h = Host::new();
    let home = ["", "Users", "testperson"].join("/");
    let marker = format!("sentinel-{}", Sha256Digest::of(b"recorder test"));
    let literal = Sha256Digest::of(b"recorder declaration").to_string();
    let text = format!(
        "keep token={marker} {home}/src; let password = \"{literal}\"; let api_token = env_var;"
    );
    h.register("t", json!({}));
    h.ok("task.update", json!({"task":"t","objective":text}));
    h.ok("task.claim", json!({}));
    let agent = h.create_for("t", "a");
    let cmd = sh(&agent.vm, "task-grant:t", &format!("echo '{text}' > file"));
    assert_eq!(h.client.exec(&cmd).unwrap().exit_code, Some(0));
    h.client.destroy(&agent.vm).unwrap();
    let records = flights(&mut h);
    let masked = format!(
        "keep token={} /Users/<USER_HOME>/src; let password = \"{}\"; let api_token = env_var;",
        "*".repeat(marker.len()),
        "*".repeat(literal.len())
    );
    for (event, key) in [("task.update", "prompt"), ("vm.exec", "diff")] {
        let r = find(&records, event);
        assert!(r.blobs[key].redacted);
        let body = get(&mut h, r, key);
        if key == "prompt" {
            let prompt: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(prompt["objective"], masked);
        } else {
            assert!(String::from_utf8(body).unwrap().contains(&masked));
        }
    }
    let layout = layout(&h);
    h.stop();
    for dir in [layout.cas(), layout.spine()] {
        clean(&dir, &[&marker, &home, &literal]);
    }
}

#[test]
fn sibling_names_survive_capture_and_redacted_collisions_keep_both_bodies() {
    let assets = [2, 3].map(|scale| format!("assets/icon@{scale}x.png"));
    let benign = [&*assets[0], &*assets[1], "src/Users/A.cs", "src/Users/B.cs"];
    // Alice and Carol force equal-length masks. Bob exercises a different length.
    let emails = ["alice", "bob", "carol"].map(|user| format!("{user}@example.com"));
    let mask = "*".repeat(emails[0].len() + 4);
    let reserved = format!("{mask}#2");
    for sensitive in [false, true] {
        let mut h = Host::new();
        let source = h.path("source");
        for name in benign {
            let path = source.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, name).unwrap();
        }
        if sensitive {
            fs::write(source.join(&reserved), "literal").unwrap();
            for (i, email) in emails.iter().enumerate().rev() {
                fs::write(source.join(format!("{email}.txt")), [i as u8]).unwrap();
            }
        }
        h.register("t", json!({}));
        h.ok("task.claim", json!({}));
        let mut spec = json!(common::spec("parent"));
        spec["task"] = json!("t");
        spec["grant_jti"] = json!("task-grant:t");
        spec["source"] = json!(source);
        let parent = common::Agent::of(serde_json::from_value(h.ok("vm.create", spec)).unwrap());
        h.ok("vm.snapshot", json!({"vm":parent.vm}));
        let mut child = h.fork(&parent, "child");
        let submission = child.submit(&mut h, "good change");
        assert_eq!(child.verify(&mut h, &submission), Verdict::Pass);
        let rows = flights(&mut h);
        for event in [
            "vm.create",
            "vm.snapshot",
            "vm.fork",
            "vm.submit",
            "task.verify",
        ] {
            let row = find(&rows, event);
            assert_eq!(row.blobs["tree"].redacted, sensitive, "{event}");
            let tree: Value = serde_json::from_slice(&get(&mut h, row, "tree")).unwrap();
            for name in benign {
                assert_eq!(
                    tree[name]["contents"],
                    json!(Sha256Digest::of(name.as_bytes())),
                    "{event}: {name}"
                );
            }
            if sensitive {
                let names = [
                    mask.clone(),
                    "*".repeat(emails[1].len() + 4),
                    format!("{mask}#3"),
                ];
                for (i, name) in names.iter().enumerate() {
                    let id = Sha256Digest::of(&[i as u8]);
                    assert_eq!(tree[name]["contents"], json!(id), "{event}: {name}");
                    assert_eq!(get(&mut h, row, &format!("file/{id}")), [i as u8]);
                }
                assert_eq!(
                    tree[&reserved]["contents"],
                    json!(Sha256Digest::of(b"literal"))
                );
            }
        }
        h.client.destroy(&child.vm).unwrap();
        h.client.destroy(&parent.vm).unwrap();
        let layout = layout(&h);
        h.stop();
        for dir in [layout.cas(), layout.spine()] {
            clean(&dir, &emails.each_ref().map(String::as_str));
        }
    }
}

#[test]
fn empty_files_count_toward_the_workspace_limit_even_when_deduplicated() {
    let mut h = Host::new();
    let a = h.work("t", "worker");
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let root = engine.backend().workspace_root(&a.vm).unwrap();
    for i in 0..4096 {
        fs::write(root.join(i.to_string()), []).unwrap();
    }
    h.ok("vm.snapshot", json!({"vm":a.vm}));
    let rows = flights(&mut h);
    let snapshot = find(&rows, "vm.snapshot");
    let tree = engine
        .cas_get(&operator(), snapshot.blobs["tree"].body.sha256)
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&tree)
            .unwrap()
            .as_object()
            .unwrap()
            .len(),
        4096
    );
    let before = engine.cas_status().unwrap().blobs;
    fs::write(root.join("extra"), b"over limit").unwrap();
    refused(
        h.call("vm.snapshot", json!({"vm":a.vm})),
        RefusalCode::ResourceExhausted,
    );
    assert_eq!(engine.cas_status().unwrap().blobs, before);
    h.client.destroy(&a.vm).unwrap();
}

#[test]
fn apfs_enospc_keeps_the_last_published_body_and_permits_retry() {
    use std::io::Write;
    use std::process::Command;

    struct Mount(String);
    impl Drop for Mount {
        fn drop(&mut self) {
            let detached = Command::new("/usr/bin/hdiutil")
                .args(["detach", "-quiet", "-force", &self.0])
                .status()
                .unwrap();
            assert!(detached.success());
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("cas.dmg");
    let point = dir.path().join("volume");
    fs::create_dir(&point).unwrap();
    assert!(
        Command::new("/usr/bin/hdiutil")
            .args([
                "create", "-quiet", "-size", "24m", "-fs", "APFS", "-volname", "ivm-cas"
            ])
            .arg(&image)
            .status()
            .unwrap()
            .success()
    );
    let output = Command::new("/usr/bin/hdiutil")
        .args(["attach", "-nobrowse", "-mountpoint"])
        .arg(&point)
        .arg(&image)
        .output()
        .unwrap();
    assert!(output.status.success());
    let _mount = Mount(
        String::from_utf8(output.stdout)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .into(),
    );
    let mut h = Host::new();
    h.stop();
    let backend = DirBackend::new(h.path("disk"), h.ledger.clone()).unwrap();
    let engine = Engine::open(
        Layout::new(point.join("control")),
        Arc::new(backend),
        h.ledger.clone(),
        Config {
            cas_max_bytes: (1 << 20) + 4096,
            ..Config::default()
        },
    )
    .unwrap();
    let caller = operator();
    let created = engine
        .create_vm(&caller, &common::spec("disk"), None)
        .unwrap();
    let before = engine.spine().head();
    let saved = engine
        .flights(&caller, Some(&created.identity.task))
        .unwrap();
    let id = find(&saved, "task.register").blobs["prompt"].body.sha256;
    let initial = engine.cas_get(&caller, id).unwrap();
    let scratch = vec![0x41; 8192];
    let temporary = engine.cas_put(&caller, &scratch).unwrap().body.sha256;
    let ballast = point.join("ballast");
    let mut file = fs::File::create(&ballast).unwrap();
    let bytes = vec![0x5a; 1 << 20];
    let full = loop {
        if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_data()) {
            break e;
        }
    };
    assert_eq!(full.raw_os_error(), Some(libc::ENOSPC));
    drop(file);
    let error = engine.cas_put(&caller, &bytes).unwrap_err();
    assert_eq!(
        error.refusal_code,
        RefusalCode::ResourceExhausted,
        "{error}"
    );
    assert_eq!(engine.spine().head(), before);
    fs::remove_file(ballast).unwrap();
    assert_eq!(engine.cas_get(&caller, id).unwrap(), initial);
    assert_eq!(engine.cas_get(&caller, temporary).unwrap(), scratch);
    let retried = engine.cas_put(&caller, &bytes).unwrap();
    assert!(engine.cas_get(&caller, temporary).is_err());
    assert_eq!(engine.cas_get(&caller, retried.body.sha256).unwrap(), bytes);
    engine.destroy(&caller, &common::spec("disk").id).unwrap();
}

#[test]
fn the_signed_backup_includes_pins_and_omits_scratch() {
    let mut h = Host::new();
    let a = h.work("t", "a");
    h.client
        .exec(&sh(&a.vm, "task-grant:t", "echo text > file"))
        .unwrap();
    h.client.destroy(&a.vm).unwrap();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let scratch = engine
        .cas_put(&operator(), b"no durable reference")
        .unwrap()
        .body
        .sha256;
    let dest = h.path("archive");
    let manifest = engine.backup(&dest).unwrap();
    let blobs = dest.join("cas/blobs");
    assert!(!blobs.join(scratch.to_string()).exists());
    let diff = find(&flights(&mut h), "vm.exec").blobs["diff"].body.sha256;
    let path = blobs.join(diff.to_string());
    assert_eq!(
        fs::read(&path).unwrap(),
        engine.cas_get(&operator(), diff).unwrap()
    );
    spine::backup::verify(&dest, manifest.root).unwrap();
    fs::remove_file(path).unwrap();
    assert!(spine::backup::verify(&dest, manifest.root).is_err());
}

#[test]
fn live_pins_are_private_and_a_partial_tree_cannot_earn_a_receipt() {
    let mut h = Host::new();
    let mut agent = h.work("t", "a");
    let cmd = |s| sh(&agent.vm, "task-grant:t", s);
    let blocked = cmd("mkdir hidden && echo abc > hidden/file && chmod 000 hidden");
    let restore = cmd("chmod 700 hidden");
    assert_eq!(h.client.exec(&blocked).unwrap().exit_code, Some(0));
    let rows = flights(&mut h);
    let partial = find(&rows, "vm.exec");
    assert_eq!(get(&mut h, partial, "unmeasurable"), br#"["hidden"]"#);
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let outsider = Caller {
        agent: AgentId::new("outsider").unwrap(),
        operator: false,
    };
    let id = partial.blobs["tree"].body.sha256;
    assert!(engine.flights(&outsider, None).unwrap().is_empty());
    assert_eq!(
        engine.cas_get(&outsider, id).unwrap_err().refusal_code,
        RefusalCode::NotFound
    );
    let scratch = engine
        .cas_put(&operator(), b"scratch while active")
        .unwrap();
    assert_eq!(
        engine.cas_gc(&operator()).unwrap().removed,
        vec![scratch.body.sha256]
    );
    verify_all(&mut h);
    let wanted = agent.submit(&mut h, "good incomplete");
    refused(
        agent.json(&mut h, ivm_proto::IntentOp::Verify, json!(wanted)),
        RefusalCode::Unmeasurable,
    );
    assert!(
        engine
            .spine()
            .list::<Value>(stream::RECEIPT)
            .unwrap()
            .is_empty()
    );
    assert_eq!(h.client.exec(&restore).unwrap().exit_code, Some(0));
    let complete = agent.submit(&mut h, "good complete");
    assert_eq!(agent.verify(&mut h, &complete), Verdict::Pass);
    agent.commit(&mut h, &complete).unwrap();
    h.client.destroy(&agent.vm).unwrap();
    verify_all(&mut h);
}

#[test]
fn thousand_signed_flights_rebuild_within_five_seconds_and_retain_pins() {
    use std::collections::BTreeSet;
    let mut h = Host::new();
    h.register("t", json!({}));
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let task = ivm_proto::TaskId::new("t").unwrap();
    let op = operator();
    let start = engine.spine().head();
    // Exercise both distinct and shared CAS objects in separate signed transactions.
    for i in 0..1_000 {
        let objective = format!("iteration {}", i % 32);
        engine
            .update_task(&op, &task, Some(objective), None)
            .unwrap();
    }
    let expected = engine.flights(&op, Some(&task)).unwrap();
    let updates: BTreeSet<_> = expected
        .iter()
        .filter(|r| r.event == "task.update" && r.blobs.contains_key("prompt"))
        .map(|r| r.sequence)
        .collect();
    assert_eq!(updates.len(), 1_000);
    let pins: BTreeSet<_> = expected
        .iter()
        .map(|r| r.blobs["prompt"].body.sha256)
        .collect();
    assert_eq!(pins.len(), 33);
    assert_eq!(engine.cas_status().unwrap().pinned, pins.len());
    h.stop();
    let path = layout(&h).spine();
    let head = engine.spine().head();
    assert!(head.seq >= start.seq + 1_000);
    let digest = engine.spine().state_digest();
    drop(engine);

    fs::remove_file(path.join("hot.sqlite")).unwrap();
    for sidecar in ["hot.sqlite-wal", "hot.sqlite-shm"] {
        let file = path.join(sidecar);
        if file.try_exists().unwrap() {
            fs::remove_file(file).unwrap();
        }
    }
    let rebuilt = spine::Spine::open(&path).unwrap();
    let elapsed = rebuilt.last_hot_rebuild_ms.unwrap();
    eprintln!("{} signed events rebuilt in {elapsed} ms", head.seq);
    assert!(elapsed < 5_000, "rebuild took {elapsed} ms");
    assert!(rebuilt.hot_rebuild_rows >= expected.len());
    assert_eq!(rebuilt.head(), head);
    assert_eq!(rebuilt.state_digest(), digest);
    assert_eq!(spine::verify_index(&path).unwrap(), head);
    drop(rebuilt);

    h.restart().unwrap();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    assert_eq!(engine.flights(&op, Some(&task)).unwrap(), expected);
    assert_eq!(engine.cas_status().unwrap().pinned, pins.len());
    assert!(engine.cas_gc(&op).unwrap().removed.is_empty());
    for id in pins {
        assert_eq!(Sha256Digest::of(&engine.cas_get(&op, id).unwrap()), id);
    }
}

#[test]
fn destroy_withholds_unreadable_files_and_survives_oversize() {
    use std::os::unix::fs::PermissionsExt;
    for large in [false, true] {
        let mut h = Host::new();
        let agent = h.work("t", "worker");
        let engine = h.server.as_ref().unwrap().engine().unwrap();
        let root = engine.backend().workspace_root(&agent.vm).unwrap();
        let path = root.join("opaque");
        fs::write(root.join("visible"), b"still captured").unwrap();
        if large {
            fs::File::create(&path)
                .unwrap()
                .set_len((64 << 20) + 1)
                .unwrap();
        } else {
            fs::write(&path, b"withheld").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(
                fs::read(path).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
        h.client.destroy(&agent.vm).unwrap();
        assert!(!root.exists());
        let rows = flights(&mut h);
        let before = find(&rows, "before_destroy");
        assert!(before.sequence < find(&rows, "vm.destroy").sequence);
        if large {
            assert_eq!(before.state, "unmeasurable");
            assert!(before.blobs.is_empty());
            assert!(
                before
                    .reason
                    .as_ref()
                    .unwrap()
                    .contains("67108864 byte capture limit")
            );
        } else {
            assert_eq!(get(&mut h, before, "unmeasurable"), br#"["opaque"]"#);
            let tree: Value = serde_json::from_slice(&get(&mut h, before, "tree")).unwrap();
            assert_eq!(tree["opaque"]["kind"], "file");
            assert!(tree["opaque"]["contents"].is_null());
            assert_eq!(
                tree["visible"]["contents"],
                json!(Sha256Digest::of(b"still captured"))
            );
        }
        assert_eq!(
            spine::verify_history(&layout(&h).spine()).unwrap(),
            engine.spine().head()
        );
    }
}

fn reopen(h: &mut Host, dir: &str, config: Config) -> Arc<Engine> {
    if h.server.is_some() {
        h.stop();
    }
    let backend = DirBackend::new(h.path(dir), h.ledger.clone()).unwrap();
    Engine::open(layout(h), Arc::new(backend), h.ledger.clone(), config).unwrap()
}

#[test]
fn full_pinned_quota_still_allows_destroy() {
    let mut h = Host::new();
    let pilot = h.create("base");
    h.client.destroy(&pilot.vm).unwrap();
    let used = h.ok("cas.status", json!({}))["used_bytes"]
        .as_u64()
        .unwrap();
    let engine = reopen(
        &mut h,
        "limited",
        Config {
            cas_max_bytes: used,
            ..Config::default()
        },
    );
    let caller = operator();
    let spec = common::spec("duplicate");
    let made = engine.create_vm(&caller, &spec, None).unwrap();
    let status = engine.cas_status().unwrap();
    assert_eq!(status.cas_max_bytes, status.pinned_bytes);
    assert_eq!(status.reclaimable_bytes, 0);
    let root = engine.backend().workspace_root(&spec.id).unwrap();
    fs::write(root.join("file"), b"new bytes").unwrap();
    let receipt = engine
        .exec(&caller, &sh(&spec.id, "root", "echo changed"))
        .unwrap();
    assert_eq!(receipt.exit_code, Some(0));
    assert!(engine.snapshot(&caller, &spec.id).is_err());
    assert_eq!(
        fs::read_dir(h.path("limited/snapshots")).unwrap().count(),
        1
    );
    engine.destroy(&caller, &spec.id).unwrap();
    assert!(!root.exists());
    let rows = engine.flights(&caller, Some(&made.identity.task)).unwrap();
    for event in ["vm.exec", "before_destroy"] {
        let row = find(&rows, event);
        assert_eq!(row.state, "unmeasurable");
        assert!(
            row.reason
                .as_ref()
                .unwrap()
                .contains("CAS capacity exhausted")
        );
        assert!(row.blobs.is_empty());
    }
    assert!(
        !rows
            .iter()
            .any(|r| r.event == "vm.snapshot" && r.state == "captured")
    );
    assert_eq!(engine.cas_status().unwrap().pinned_bytes, used);
}

#[test]
fn command_streams_have_priority_over_optional_exit_blob() {
    let mut h = Host::new();
    let pilot = h.create("initial");
    h.client.destroy(&pilot.vm).unwrap();
    let used = h.ok("cas.status", json!({}))["used_bytes"]
        .as_u64()
        .unwrap();
    let engine = reopen(
        &mut h,
        "streams",
        Config {
            cas_max_bytes: used + 6,
            ..Config::default()
        },
    );
    let caller = operator();
    let spec = common::spec("command");
    let made = engine.create_vm(&caller, &spec, None).unwrap();
    let command = sh(&spec.id, "root", "printf out; printf err >&2; exit 3");
    assert_eq!(engine.exec(&caller, &command).unwrap().exit_code, Some(3));
    let rows = engine.flights(&caller, Some(&made.identity.task)).unwrap();
    let r = find(&rows, "vm.exec");
    assert_eq!(r.state, "unmeasurable");
    assert_eq!(r.exit_code, Some(3));
    assert!(!r.blobs.contains_key("exit_code"));
    for (name, bytes) in [("stdout", b"out"), ("stderr", b"err")] {
        assert_eq!(
            engine.cas_get(&caller, r.blobs[name].body.sha256).unwrap(),
            bytes
        );
    }
    assert_eq!(engine.cas_status().unwrap().pinned_bytes, used + 6);
    engine.destroy(&caller, &spec.id).unwrap();
}

#[test]
fn command_outputs_survive_workspace_failure() {
    let mut h = Host::new();
    let a = h.work("t", "worker");
    let r = h.client.exec(&sh(&a.vm,"task-grant:t",
        "printf kept; printf diagnostic >&2; /bin/dd if=/dev/zero of=oversize bs=1 count=1 seek=67108864 2>/dev/null || exit 8; exit 7")).unwrap();
    assert_eq!(r.exit_code, Some(7));
    let rows = flights(&mut h);
    let command = find(&rows, "vm.exec");
    assert_eq!(command.state, "unmeasurable");
    assert_eq!(command.exit_code, Some(7));
    assert!(
        command
            .reason
            .as_ref()
            .unwrap()
            .contains("67108864 byte capture limit")
    );
    assert!(!command.blobs.contains_key("tree"));
    for (name, bytes) in [
        ("stdout", "kept"),
        ("stderr", "diagnostic"),
        ("exit_code", "7"),
    ] {
        assert_eq!(get(&mut h, command, name), bytes.as_bytes());
    }
    h.client.destroy(&a.vm).unwrap();
    verify_all(&mut h);
}

#[test]
fn large_diffs_preserve_tree_digests() {
    let mut h = Host::new();
    let a = h.work("t", "worker");
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let root = engine.backend().workspace_root(&a.vm).unwrap();
    for version in ["before", "after"] {
        for file in ["one", "two"] {
            fs::write(root.join(file), format!("{version} {file}\n").repeat(16000)).unwrap();
        }
        let start = std::time::Instant::now();
        h.ok("vm.snapshot", json!({"vm":a.vm}));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }
    let rows = flights(&mut h);
    let edits: Vec<_> = rows.iter().filter(|r| r.event == "vm.snapshot").collect();
    assert_eq!(edits.len(), 2);
    let omitted = edits[1].diff_omitted.as_ref().unwrap();
    assert_eq!(omitted.reason, "file exceeds 4000 lines");
    assert_eq!(
        omitted.before_tree,
        Some(edits[0].blobs["tree"].body.sha256)
    );
    assert_eq!(omitted.after_tree, edits[1].blobs["tree"].body.sha256);
    assert_ne!(omitted.before_tree, Some(omitted.after_tree));
    for (edit, version) in edits.iter().zip(["before", "after"]) {
        assert!(!edit.blobs.contains_key("diff"));
        let tree: Value = serde_json::from_slice(&get(&mut h, edit, "tree")).unwrap();
        for file in ["one", "two"] {
            let bytes = format!("{version} {file}\n").repeat(16000).into_bytes();
            let digest = Sha256Digest::of(&bytes);
            assert_eq!(tree[file]["contents"], json!(digest));
            assert_eq!(engine.cas_get(&operator(), digest).unwrap(), bytes);
        }
    }
    h.client.destroy(&a.vm).unwrap();
}

#[test]
fn foreign_entries_survive_gc_and_canonical_damage_is_refused() {
    let mut h = Host::new();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let blobs = layout(&h).cas().join("blobs");
    let foreign = blobs.join(".DS_Store");
    fs::write(&foreign, b"metadata").unwrap();
    let op = operator();
    let id = engine.cas_put(&op, b"scratch").unwrap().body.sha256;
    let status = engine.cas_status().unwrap();
    assert_eq!(status.foreign_entries, 1);
    assert_eq!(status.used_bytes, 7);
    assert_eq!(engine.cas_gc(&op).unwrap().removed, [id]);
    assert_eq!(fs::read(&foreign).unwrap(), b"metadata");
    drop(engine);
    h.restart().unwrap();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    assert_eq!(engine.cas_status().unwrap().foreign_entries, 1);
    assert_eq!(fs::read(&foreign).unwrap(), b"metadata");
    let canonical = blobs.join(id.to_string());
    fs::create_dir(&canonical).unwrap();
    assert_eq!(
        engine.cas_status().unwrap_err().refusal_code,
        RefusalCode::Unmeasurable
    );
    fs::remove_dir(&canonical).unwrap();
    fs::write(&canonical, b"damaged").unwrap();
    assert_eq!(
        engine.cas_gc(&op).unwrap_err().refusal_code,
        RefusalCode::Unmeasurable
    );
    assert_eq!(fs::read(canonical).unwrap(), b"damaged");
}

#[test]
fn failed_snapshots_never_claim_capture_or_leak_storage() {
    use std::os::unix::fs::PermissionsExt;
    let mut h = Host::new();
    let a = h.work("t", "worker");
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let root = engine.backend().workspace_root(&a.vm).unwrap();
    fs::write(root.join("file"), b"new snapshot").unwrap();
    let dir = h.path("state0/snapshots");
    let count = || fs::read_dir(&dir).unwrap().count();
    let owned = || {
        engine
            .spine()
            .list::<Value>(stream::SNAPSHOT)
            .unwrap()
            .len()
    };
    assert_eq!((count(), owned()), (1, 1));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let failed = h.call("vm.snapshot", json!({"vm":a.vm}));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(failed.is_err());
    let rows = flights(&mut h);
    let failure = find(&rows, "vm.snapshot");
    assert_eq!(failure.state, "failed");
    assert!(failure.reason.is_some() && failure.blobs.is_empty());
    assert!(rows.iter().all(|r| r.state != "captured"));
    assert_eq!((count(), owned()), (1, 1));
    h.ok("vm.snapshot", json!({"vm":a.vm}));
    assert_eq!((count(), owned()), (2, 2));
    let rows = flights(&mut h);
    let captured = rows.iter().find(|r| r.state == "captured").unwrap();
    assert!(captured.blobs.contains_key("tree"));
    assert_eq!(captured.sequence, engine.spine().head().seq);
    h.client.destroy(&a.vm).unwrap();
}

#[test]
fn expired_flights_require_signed_pruning_and_sealed_bodies_survive() {
    use ivm_server::cas::Pruning;
    use std::collections::BTreeSet;
    let mut h = Host::new();
    let mut a = h.work("t", "sealed");
    h.client
        .exec(&sh(
            &a.vm,
            "task-grant:t",
            "printf temporary-output; echo durable > file",
        ))
        .unwrap();
    let artifact = a.submit(&mut h, "good final");
    assert_eq!(a.verify(&mut h, &artifact), Verdict::Pass);
    a.commit(&mut h, &artifact).unwrap();
    h.client.destroy(&a.vm).unwrap();
    let rows = audit_flights(&mut h);
    let expired = find(&rows, "vm.exec").blobs["stdout"].body.sha256;
    let permanent: BTreeSet<_> = rows
        .iter()
        .filter(|r| r.artifact.is_some())
        .flat_map(|r| r.blobs.values().map(|b| b.body.sha256))
        .collect();
    assert!(permanent.contains(&artifact.artifact) && !permanent.contains(&expired));
    let b = h.work("active", "active");
    h.client
        .exec(&sh(&b.vm, "task-grant:active", "printf active-output"))
        .unwrap();
    let live = Sha256Digest::of(b"active-output");
    let op = operator();
    let engine = h.server.as_ref().unwrap().engine().unwrap();
    let status = engine.cas_status().unwrap();
    assert_eq!(status.flight_retention_ms, 7 * 24 * 60 * 60 * 1000);
    assert_eq!(status.reclaimable_bytes, 0);
    assert!(engine.cas_gc(&op).unwrap().removed.is_empty());
    assert!(
        engine
            .spine()
            .list::<Pruning>(stream::PRUNING)
            .unwrap()
            .is_empty()
    );
    drop(engine);
    let config = Config {
        flight_retention_ms: 1,
        ..Config::default()
    };
    std::thread::sleep(std::time::Duration::from_millis(5));
    let engine = reopen(&mut h, "expired", config);
    let before = engine.cas_status().unwrap();
    assert!(before.reclaimable_bytes > 0 && before.pinned_bytes > 0);
    assert_eq!(
        before.used_bytes,
        before.pinned_bytes + before.reclaimable_bytes
    );
    let path = layout(&h).cas().join("blobs").join(expired.to_string());
    fs::remove_file(&path).unwrap();
    assert_eq!(
        engine.cas_gc(&op).unwrap_err().refusal_code,
        RefusalCode::Unmeasurable
    );
    assert!(
        engine
            .spine()
            .list::<Pruning>(stream::PRUNING)
            .unwrap()
            .is_empty()
    );
    fs::write(&path, b"temporary-output").unwrap();
    let gc = engine.cas_gc(&op).unwrap();
    assert_eq!(gc.reclaimed_bytes, before.reclaimable_bytes);
    let tombstones = engine.spine().list::<Pruning>(stream::PRUNING).unwrap();
    assert_eq!(tombstones.len(), 1);
    let pruned: BTreeSet<_> = tombstones[0].digests.iter().copied().collect();
    assert_eq!(pruned, gc.removed.into_iter().collect());
    assert!(pruned.contains(&expired) && pruned.is_disjoint(&permanent));
    assert_eq!(
        engine.spine().head(),
        spine::verify_history(&layout(&h).spine()).unwrap()
    );
    assert!(!path.exists());
    assert_eq!(engine.cas_get(&op, live).unwrap(), b"active-output");
    let receipt = engine
        .spine()
        .list::<ivm_proto::Sealed<ivm_proto::Receipt>>(stream::RECEIPT)
        .unwrap();
    assert_eq!(receipt.len(), 1);
    assert_eq!(
        receipt[0]
            .verified(&*engine.spine().sealer())
            .unwrap()
            .artifact,
        artifact.artifact
    );
    let atoms = engine
        .spine()
        .list::<ExperienceRow>(stream::EXPERIENCE)
        .unwrap();
    assert_eq!(atoms.len(), 1);
    let atom = atoms[0].sealed.verified(&*engine.spine().sealer()).unwrap();
    assert!(permanent.contains(&atom.experience().verification.evidence_digest));
    for r in engine.flights(&op, None).unwrap() {
        for b in r.blobs.values() {
            if !pruned.contains(&b.body.sha256) {
                assert!(b.body.matches(&engine.cas_get(&op, b.body.sha256).unwrap()));
            }
        }
    }
    assert_eq!(engine.cas_status().unwrap().used_bytes, before.pinned_bytes);
    assert!(engine.cas_gc(&op).unwrap().removed.is_empty());
    let dest = h.path("post-gc");
    let backup = engine.backup(&dest).unwrap();
    spine::backup::verify(&dest, backup.root).unwrap();
    engine.spine().rotate().unwrap();
    drop(engine);
    let engine = reopen(&mut h, "post-gc-state", Config::default());
    assert_eq!(engine.cas_status().unwrap().used_bytes, before.pinned_bytes);
    let proof = find(&rows, "task.verify").blobs["court"].body.sha256;
    fs::remove_file(layout(&h).cas().join("blobs").join(proof.to_string())).unwrap();
    assert_eq!(
        engine.cas_status().unwrap_err().refusal_code,
        RefusalCode::Unmeasurable
    );
    assert!(engine.backup(&h.path("damaged")).is_err());
}

#[test]
fn oversize_rewind_fences_old_execution_and_records_a_gap() {
    use ivm_proto::{SandboxBackend, WagLedger};
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
    ledger
        .issue_root(common::grant("root", None, 100), 0)
        .unwrap();
    let backend = Arc::new(DirBackend::new(dir.path().join("workers"), ledger.clone()).unwrap());
    let engine = Engine::open(
        Layout::beside(ledger.path()),
        backend.clone(),
        ledger,
        Config::default(),
    )
    .unwrap();
    let caller = operator();
    let spec = common::spec("rewind");
    let made = engine.create_vm(&caller, &spec, None).unwrap();
    let vm = &spec.id;
    let root = backend.workspace_root(vm).unwrap();
    // The worker can save more than the recorder can admit. Use a real
    // backend rewind so the next command must first reconcile its new ID.
    fs::File::create(root.join("oversize"))
        .unwrap()
        .set_len((64 << 20) + 1)
        .unwrap();
    let large = backend.snapshot(vm).unwrap();
    backend.rollback(vm, &large).unwrap();
    let restored = backend.identity(vm).unwrap();
    assert_ne!(restored, made.identity.branch);
    assert_eq!(
        engine
            .exec(&caller, &sh(vm, "root", "rm oversize"))
            .unwrap()
            .exit_code,
        Some(0)
    );
    let rows = engine.flights(&caller, None).unwrap();
    let gap = find(&rows, "vm.rollback");
    assert_eq!(gap.execution.as_ref(), Some(restored.execution()));
    assert_eq!(gap.state, "unmeasurable");
    assert!(gap.blobs.is_empty());
    assert!(gap.reason.as_ref().unwrap().contains("capture limit"));
    assert!(find(&rows, "vm.exec").blobs.contains_key("tree"));
    engine.rollback(&caller, vm, &made.snapshot).unwrap();
    let rows = engine.flights(&caller, None).unwrap();
    let recovered = rows
        .iter()
        .rev()
        .find(|r| r.event == "vm.rollback")
        .unwrap();
    assert!(recovered.blobs.contains_key("tree"));
    assert_ne!(recovered.execution, gap.execution);
    engine.destroy(&caller, vm).unwrap();
}
