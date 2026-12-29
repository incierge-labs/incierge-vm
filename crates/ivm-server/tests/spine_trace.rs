// SPDX-License-Identifier: Apache-2.0
//! Replay real Court decisions through the independent trace checker.
#[path = "common/development.rs"]
mod development;

use development::*;
use ivm_proto::{IntentOp, IntentOutcome, Sha256Digest, Verdict};
use ivm_server::{
    engine::model::{ReuseMode, Task, stream},
    spine::{self, Spine},
};
use serde_json::json;
use std::{fs, path::Path, process::Command, time::Duration};

#[test]
fn signed_court_trace_requires_pass_and_retained_blobs() {
    let lab = Lab::new();
    let mut options = lab.options();
    options.flight_retention_ms = 1;
    let engine = lab.boot(options);
    let (sender, recipient) = (worker("claude-code"), worker("codex"));
    let initial = lab.start(&engine, &sender, ReuseMode::CleanRoom);
    run(&engine, &sender, &initial, "printf temporary-output", 0);
    let packet = serde_json::from_value(json!({
        "task":initial.task,"epoch":initial.epoch,"execution":initial.branch.execution(),
        "to_agent":recipient.agent,"summary":"first attempt","next_hypothesis":"repair",
        "completed_steps":["diagnostic"],"snapshot_or_vm":initial.branch.vm()
    }))
    .unwrap();
    let id = engine.handoff(&sender, packet).unwrap().successor;
    engine
        .claim_with_mode(&recipient, Some(&id.task), Some(ReuseMode::Resume))
        .unwrap()
        .unwrap();
    for (seq, body, expected) in [(1, BAD, Verdict::Fail), (4, GOOD, Verdict::Pass)] {
        if expected == Verdict::Pass {
            run(&engine, &recipient, &id, REPAIR, 0);
        }
        let data = submit(&engine, &recipient, &id, seq, body);
        let verify = frame(&id, seq + 1, IntentOp::Verify, &data);
        let result = engine.call(&recipient, &verify).unwrap();
        assert!(matches!(result, IntentOutcome::Verified{ verdict, .. } if verdict == expected));
        let commit = frame(&id, seq + 2, IntentOp::Commit, &data);
        assert_eq!(
            engine.call(&recipient, &commit).is_ok(),
            expected == Verdict::Pass
        );
    }
    let fixed = receipt(engine.spine(), &id);
    engine.destroy(&recipient, id.branch.vm()).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    let gc = engine.cas_gc(&operator()).unwrap();
    assert!(!gc.removed.is_empty());
    drop(engine);
    let layout = &lab.layout;
    let trace = |path: &Path, expected: bool| {
        let result = Command::new("python3")
            .args(["-B", "../../scripts/verify_tla_trace.py", "--trace"])
            .arg(path)
            .env("IVM_BIN", env!("CARGO_BIN_EXE_ivm"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap();
        assert_eq!(result.status.success(), expected, "{result:?}");
        result
    };
    let cold = layout.spine().join("cold");
    trace(&cold.join("000001.jsonl"), true);
    Spine::open(layout.spine()).unwrap().rotate().unwrap();
    trace(&cold, true);
    let blob = layout.cas().join("blobs").join(fixed.artifact.to_string());
    let contents = fs::read(&blob).unwrap();
    fs::remove_file(&blob).unwrap();
    let failure = trace(&cold, false);
    assert!(String::from_utf8_lossy(&failure.stderr).contains("CasPinAndTombstoneIntegrity"));
    fs::write(blob, contents).unwrap();
    trace(&cold, true);

    // A well-formed, correctly signed transaction still fails the model if
    // the accepted artifact diverges from its Pass and Receipt.
    let spine = Spine::open(layout.spine()).unwrap();
    let mut changed: Task = spine.get(stream::TASK, id.task.as_str()).unwrap().unwrap();
    changed.accepted.as_mut().unwrap().artifact = Sha256Digest::of(BAD);
    spine
        .transact(|tx| tx.put(stream::TASK, id.task.as_str(), &changed))
        .unwrap();
    assert_eq!(spine::verify_index(&layout.spine()).unwrap(), spine.head());
    drop(spine);
    let failure = trace(&cold, false);
    assert!(String::from_utf8_lossy(&failure.stderr).contains("DoneGateSoundness"));
}
