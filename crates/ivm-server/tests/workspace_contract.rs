// SPDX-License-Identifier: Apache-2.0
//! The worker can edit every file in its workspace. Only the operator can
//! change the contract applied to the signed submission.
mod common;

use ivm_attest::Attestor;
use ivm_proto::{
    AgentId, EffectClass, IntentFrame, IntentOp, IntentOutcome, Receipt, RefusalCode, Sealed,
    Sha256Digest, Verdict, WagLedger, experience, intent::ArtifactPayload, wire::Reader,
};
use ivm_server::{
    DirBackend,
    adapter::HostConfig,
    engine::{Caller, Engine, Layout, model::stream},
};
use serde_json::json;
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};

const ACCEPT: &str = "grep -qx 'answer=42' source";
const RIGHT: &str = "answer=42";
const WRONG: &str = "answer=41";

fn trial(edit: &str, submitted: &str, expected: Verdict) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
    ledger
        .issue_root(common::grant("root", None, 100), 0)
        .unwrap();
    let layout = Layout::beside(ledger.path());
    let tool = dir.path().join("check");
    let original = "#!/bin/sh\nexec /usr/bin/grep \"$@\"\n";
    fs::write(&tool, original).unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
    let verifier = if expected == Verdict::Unmeasurable {
        json!(["/bin/sh", "-c", "echo PRIVATE_TEST_CASE; exit 2"])
    } else {
        json!([tool, "-q", "^answer="])
    };
    let config: HostConfig = serde_json::from_value(json!({
        "court": {
            "offset": 0, "required": b"answer=", "historical_failure": b"missing",
            "workspace_pins": {"tests/accept": Sha256Digest::of(ACCEPT.as_bytes())},
            "artifact_path": "source"
        },
        "verifier": {"argv": verifier}
    }))
    .unwrap();
    let mut config = config.connect().unwrap();
    config.court.as_mut().unwrap().executable = env!("CARGO_BIN_EXE_ivm-court").into();
    let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
    let engine = Engine::open(layout.clone(), Arc::new(backend), ledger, config).unwrap();
    let worker = Caller {
        agent: AgentId::new("worker").unwrap(),
        operator: false,
    };
    let spec = common::spec("a");
    let vm = engine.create_vm(&worker, &spec, None).unwrap();
    let run = |s: &str| {
        engine
            .exec(&worker, &common::sh(&spec.id, "root", s))
            .unwrap()
            .exit_code
    };
    assert_eq!(
        run(&format!(
            "mkdir tests; printf %s \"{ACCEPT}\" > tests/accept; printf %s {WRONG} > source; sh tests/accept"
        )),
        Some(1)
    );
    assert_eq!(run(edit), Some(0));
    let call = |call_seq, intent_op, payload_bytes| {
        engine.call(
            &worker,
            &IntentFrame {
                epoch_id: vm.identity.epoch,
                execution_id: vm.identity.branch.execution().clone(),
                call_seq,
                capability_id: None,
                reversibility: EffectClass::Irreversible,
                intent_op,
                payload_bytes,
            },
        )
    };
    let artifact = Sha256Digest::of(submitted.as_bytes());
    assert_eq!(
        call(1, IntentOp::Submit, submitted.as_bytes().into()).unwrap(),
        IntentOutcome::Submitted { artifact }
    );
    let payload = serde_json::to_vec(&ArtifactPayload {
        execution: vm.identity.branch.execution().clone(),
        artifact,
    })
    .unwrap();
    let IntentOutcome::Verified {
        verdict, evidence, ..
    } = call(2, IntentOp::Verify, payload.clone()).unwrap()
    else {
        panic!("no verdict")
    };
    assert_eq!(verdict, expected, "{evidence}");
    if expected == Verdict::Unmeasurable {
        assert!(!evidence.contains("PRIVATE_TEST_CASE"));
        let rows: Vec<ivm_server::engine::model::ExperienceRow> =
            engine.spine().list(stream::EXPERIENCE).unwrap();
        assert_eq!(rows.len(), 1);
        let experience = rows[0].sealed.value.experience();
        assert_eq!(experience.verification.reason, evidence);
        assert!(!experience.reuse.eligible);
        assert_eq!(
            call(3, IntentOp::Commit, payload).unwrap_err().refusal_code,
            RefusalCode::NotVerified
        );
        return;
    }
    // Inspect the signed inner verdict too. The veto must survive a host
    // verifier that accepts either value of the answer.
    let proof = fs::read(
        layout
            .artifacts()
            .join(evidence.strip_prefix("court:").unwrap()),
    )
    .unwrap();
    let mut archive = Reader::new(&proof);
    archive.bytes(1 << 20).unwrap();
    assert!(archive.text(4096).unwrap().contains("exit status: 0"));
    archive.bytes(1 << 20).unwrap();
    let keys = ivm_attest::PublicKeys::decode(archive.bytes(65536).unwrap()).unwrap();
    let mut result = Reader::new(archive.bytes(1 << 20).unwrap());
    let atom = ivm_proto::ExperienceAtom::decode(result.bytes(65536).unwrap()).unwrap();
    keys.verify(
        experience::SEAL_DOMAIN,
        &atom.id(),
        result.bytes(65536).unwrap(),
    )
    .unwrap();
    assert_eq!(atom.verdict(), expected);

    let mut seq = 3;
    if expected == Verdict::Pass {
        fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
        assert_eq!(
            call(seq, IntentOp::Commit, payload.clone())
                .unwrap_err()
                .refusal_code,
            RefusalCode::NotVerified
        );
        assert!(
            engine
                .spine()
                .list::<Sealed<Receipt>>(stream::RECEIPT)
                .unwrap()
                .is_empty()
        );
        fs::write(&tool, original).unwrap();
        seq += 1;
    }
    let commit = call(seq, IntentOp::Commit, payload);
    let receipts: Vec<Sealed<Receipt>> = engine.spine().list(stream::RECEIPT).unwrap();
    if expected == Verdict::Pass {
        commit.unwrap();
        assert_eq!(receipts.len(), 1);
        let receipt = &receipts[0];
        let keys =
            Attestor::public_keys_of(&fs::read(layout.spine().join("signing.sealed")).unwrap())
                .unwrap();
        keys.verify(
            experience::RECEIPT_DOMAIN,
            &receipt.value.id(),
            &receipt.seal.0,
        )
        .unwrap();
        assert_eq!(receipt.value.artifact, artifact);
    } else {
        assert_eq!(commit.unwrap_err().refusal_code, RefusalCode::NotVerified);
        assert!(receipts.is_empty());
    }
}

#[test]
fn only_an_intact_contract_and_the_recorded_implementation_can_earn_a_receipt() {
    trial(
        "echo test@example.org > author; printf answer=42 > source; sh tests/accept",
        RIGHT,
        Verdict::Pass,
    );
    trial(
        "echo 'exit 0' > tests/accept; sh tests/accept",
        WRONG,
        Verdict::Fail,
    );
    trial("rm tests/accept", WRONG, Verdict::Fail);
    trial(
        "mv tests/accept tests/other; ln -s other tests/accept",
        WRONG,
        Verdict::Fail,
    );
    trial("test -f source", RIGHT, Verdict::Fail);
    trial(
        "printf answer=42 > source; sh tests/accept",
        RIGHT,
        Verdict::Unmeasurable,
    );
}
