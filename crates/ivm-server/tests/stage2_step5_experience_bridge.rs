// SPDX-License-Identifier: Apache-2.0
//! The producer can be tested alone. The paired run supplies a standalone
//! consumer by executable path, with no extension in the Core build graph.
mod common;

use common::{Host, refused};
use ivm_proto::{Receipt, RefusalCode, Sealed, Sha256Digest, Verdict};
use ivm_server::engine::model::{ExperienceRow, stream};
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn sealed_failure_and_accepted_repair_survive_the_worker() {
    let mut host = Host::new();
    let mut worker = host.work("boundary", "first");
    let bad = worker.submit(&mut host, "bad");
    assert_eq!(worker.verify(&mut host, &bad), Verdict::Fail);
    refused(worker.commit(&mut host, &bad), RefusalCode::NotVerified);
    let good = worker.submit(&mut host, "good");
    assert_eq!(worker.verify(&mut host, &good), Verdict::Pass);
    worker.commit(&mut host, &good).unwrap();
    host.client.destroy(&worker.vm).unwrap();
    let (owner, purpose) = {
        let engine = host.server.as_ref().unwrap().engine().unwrap();
        let spine = engine.spine();
        let rows: Vec<ExperienceRow> = spine.list(stream::EXPERIENCE).unwrap();
        let receipts: Vec<Sealed<Receipt>> = spine.list(stream::RECEIPT).unwrap();
        assert_eq!((rows.len(), receipts.len()), (2, 1));
        let key = spine.sealer();
        let accepted = receipts[0].verified(&*key).unwrap();
        assert_eq!(accepted.artifact, good.artifact);
        for (artifact, expected) in [
            (bad.artifact, Verdict::Fail),
            (good.artifact, Verdict::Pass),
        ] {
            let row = rows
                .iter()
                .find(|r| r.sealed.value.experience().state.delta_digest == artifact)
                .unwrap();
            let atom = row.sealed.verified(&*key).unwrap();
            let exp = atom.experience();
            assert_eq!(atom.verdict(), expected);
            assert_eq!(
                atom.id() == accepted.experience_id,
                expected == Verdict::Pass
            );
            assert!(exp.reuse.eligible && exp.verification.reason.starts_with("court:"));
            assert_ne!(exp.verification.evidence_digest, Sha256Digest::ZERO);
            assert_ne!(exp.verification.oracle_digest, Sha256Digest::ZERO);
        }
        let exp = rows[0].sealed.value.experience();
        (
            exp.execution.agent_id.to_string(),
            exp.purpose_id.to_string(),
        )
    };
    host.stop();
    let Some(tool) = std::env::var_os("IVM_EXPERIENCE_BIN") else {
        return;
    };
    let store = host.path("experience");
    let invoke = |method: &str, args: &[&str], input: &Value| {
        let mut child = Command::new(&tool)
            .env("IVM_BIN", env!("CARGO_BIN_EXE_ivm"))
            .arg(method)
            .arg(&store)
            .arg("lane")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let ledger = host.ledger.path().to_str().unwrap();
    assert!(
        invoke("import-spine", &[ledger], &Value::Null)["appended"]
            .as_u64()
            .unwrap()
            > 1
    );
    assert_eq!(
        invoke("import-spine", &[ledger], &Value::Null)["appended"],
        0
    );
    let history = invoke(
        "why",
        &["boundary", "100", "--owner", &owner, "--runner", &owner],
        &Value::Null,
    );
    let fail = history
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["atom"])
        .find(|a| a["atom_kind"] == "NegativeConstraint")
        .unwrap();
    let query = |target: &Value| {
        invoke(
            "reuse",
            &[&purpose, "--owner", &owner, "--runner", &owner],
            target,
        )
    };
    let mut pre = fail["preconditions"].clone();
    let result = query(&pre);
    let valid = result["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 2);
    for (digest, verdict) in [(bad.artifact, "Fail"), (good.artifact, "Pass")] {
        assert!(valid.iter().any(|r| r["disposition"] == "ValidReuse"
            && r["atom"]["provenance"] == "CourtVerified"
            && r["atom"]["verification"]["verdict"] == verdict
            && r["atom"]["state_change"]["delta_digest"] == json!(digest)));
    }
    pre["court_policy_sha256"] = json!(Sha256Digest::of(b"next generation"));
    let drift = query(&pre);
    assert_eq!(drift["valid"], json!([]));
    assert!(
        drift["rejected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["atom"] == *fail && r["disposition"] == "Invalidated")
    );
}
