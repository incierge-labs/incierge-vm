// SPDX-License-Identifier: Apache-2.0
//! Restart the real Linux service between the two agents' turns. The
//! /tmp marker lives only in the checkpoint, the project on APFS as well.
use ivm_proto::{
    AgentId, EffectClass, ExecRequest, IntentFrame, IntentOp, IntentOutcome, RefusalCode,
    Reversibility, Sha256Digest, Verdict, VmId, VmSpec, WagGrant, WagLedger,
    intent::ArtifactPayload,
};
use ivm_server::{
    LinuxVmmBackend, Service,
    capability::CommandVerifier,
    engine::{
        Caller, Config, CourtRunner, Layout,
        model::{ReuseMode, stream},
    },
    linux_backend::RAM_BYTES,
};
use serde_json::json;
use std::{fs, path::Path, process::Command, sync::Arc, time::Duration};

fn fetch(script: &str, args: &[&str]) -> Vec<u8> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = Command::new(root.join("scripts").join(script))
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::read(String::from_utf8(output.stdout).unwrap().trim()).unwrap()
}

#[test]
fn linux_checkpoint_handoff_survives_service_restart() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
    ledger
        .issue_root(
            WagGrant {
                jti: "dev".into(),
                parent_jti: None,
                tool_scopes: ["build".to_owned()].into(),
                reversibility: Reversibility::Reversible,
                exp_unix: u64::MAX,
                cost_cap_micro_usd: 100,
            },
            0,
        )
        .unwrap();
    let kernel = fetch("fetch_linux.sh", &[]);
    let rootfs = fetch("fetch_dev_rootfs.py", &["--profile", "minimal"]);
    let start = || {
        let backend =
            LinuxVmmBackend::new(dir.path().join("state"), ledger.clone(), &kernel, &rootfs)
                .unwrap();
        let config = Config {
            court: Some(CourtRunner {
                executable: env!("CARGO_BIN_EXE_ivm-court").into(),
                policy: serde_json::from_value(json!({
                    "offset":0,"required":b"good","historical_failure":b"bad",
                    "artifact_path":"answer","workspace_pins":{"test":Sha256Digest::of(b"good")}
                }))
                .unwrap(),
            }),
            verifier: Some(Arc::new(CommandVerifier {
                argv: ["/usr/bin/grep", "-qx", "good"].map(String::from).into(),
                timeout: Duration::from_secs(5),
            })),
            ..Config::default()
        };
        Service::open(
            Box::new(backend),
            ledger.clone(),
            Layout::beside(ledger.path()),
            config,
        )
        .unwrap()
    };
    let worker = |name| Caller {
        agent: AgentId::new(name).unwrap(),
        operator: false,
    };
    let (a, b) = (worker("claude-code"), worker("codex"));
    let service = start();
    let e = service.engine();
    let task = e
        .register_task(
            &a,
            serde_json::from_value(json!({
                "objective":"fix answer","reuse_mode":"clean-room","grant":{
                    "parent_jti":"dev","tool_scopes":["build"],"reversibility":"reversible",
                    "exp_unix":u64::MAX,"cost_cap_micro_usd":50
                }
            }))
            .unwrap(),
        )
        .unwrap();
    e.claim_task(&a).unwrap().unwrap();
    let vm = VmId::mint();
    let spec = VmSpec {
        dependency_source: None,
        strip_git_future_history: false,
        id: vm.clone(),
        source: None,
        grant_jti: task.grant_jti.clone(),
        vcpus: 1,
        memory_bytes: RAM_BYTES as u64,
    };
    let old = e.create_vm(&a, &spec, Some(&task.id)).unwrap().identity;
    let run = |script: &str| ExecRequest {
        vm: vm.clone(),
        grant_jti: task.grant_jti.clone(),
        tool: "build".into(),
        reversibility: Reversibility::Reversible,
        argv: vec!["/bin/sh".into(), "-ec".into(), script.into()],
        env: Default::default(),
        timeout_ms: 30_000,
        cost_micro_usd: 1,
    };
    let r = e
        .exec(
            &a,
            &run("printf good > test; printf bad > answer; echo first > /tmp/ram; git init -q"),
        )
        .unwrap();
    assert_eq!(r.exit_code, Some(0));
    let sent=e.handoff(&a,serde_json::from_value(json!({
        "task":task.id,"epoch":task.epoch,"execution":old.branch.execution(),
        "to_agent":"codex","summary":"answer is incorrect","completed_steps":["initialized git"],
        "next_hypothesis":"repair answer","snapshot_or_vm":vm
    })).unwrap()).unwrap();
    assert!(e.backend().persistent_suspension(&vm));
    drop(service);

    let service = start();
    let e = service.engine();
    assert!(e.backend().persistent_suspension(&vm));
    assert!(e.claim_task(&a).unwrap().is_none());
    let current = e
        .claim_with_mode(&b, Some(&task.id), Some(ReuseMode::Resume))
        .unwrap()
        .unwrap();
    assert_eq!(current.handoff, Some(sent.clone()));
    assert!(current.epoch > task.epoch);
    assert!(e.exec(&a, &run("echo stale > answer")).is_err());
    let mut frame = IntentFrame {
        execution_id: old.branch.execution().clone(),
        epoch_id: task.epoch,
        call_seq: 1,
        capability_id: None,
        reversibility: EffectClass::Irreversible,
        intent_op: IntentOp::Submit,
        payload_bytes: b"good".to_vec(),
    };
    assert_eq!(
        e.call(&a, &frame).unwrap_err().refusal_code,
        RefusalCode::StaleEpoch
    );
    let project = e.backend().workspace_root(&vm).unwrap();
    assert_eq!(fs::read(project.join("answer")).unwrap(), b"bad");
    let fixed=e.exec(&b,&run("test -d .git; grep first /tmp/ram; grep bad answer; printf good > answer; cmp test answer")).unwrap();
    assert_eq!(
        fixed.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&fixed.stderr)
    );
    assert_eq!(fs::read(project.join("answer")).unwrap(), b"good");
    frame.execution_id = sent.successor.branch.execution().clone();
    frame.epoch_id = current.epoch;
    let IntentOutcome::Submitted { artifact } = e.call(&b, &frame).unwrap() else {
        panic!("missing submission")
    };
    frame.payload_bytes = serde_json::to_vec(&ArtifactPayload {
        artifact,
        execution: frame.execution_id.clone(),
    })
    .unwrap();
    frame.call_seq += 1;
    frame.intent_op = IntentOp::Verify;
    assert!(matches!(
        e.call(&b, &frame).unwrap(),
        IntentOutcome::Verified {
            verdict: Verdict::Pass,
            ..
        }
    ));
    frame.call_seq += 1;
    frame.intent_op = IntentOp::Commit;
    e.call(&b, &frame).unwrap();
    let receipts = e
        .spine()
        .list::<ivm_proto::Sealed<ivm_proto::Receipt>>(stream::RECEIPT)
        .unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].value.branch, frame.execution_id);
    e.destroy(&b, &vm).unwrap();
}
