// SPDX-License-Identifier: Apache-2.0
//! Court vetoes and the state observed on both sides of a rejected intent.
mod common;
#[path = "support/stage2_git.rs"]
mod stage2_git;

use ivm_driver::Manifest;
use ivm_proto::{
    AgentId, EffectClass, ExecutionIdentity, ForkRequest, IntentFrame, IntentOp, IntentOutcome,
    Receipt, RefusalCode, SandboxBackend, Sealed, Sha256Digest, Verdict, VmId, WagLedger,
    intent::ArtifactPayload,
};
use ivm_server::{
    DirBackend,
    capability::CommandVerifier,
    engine::{Caller, Config, CourtPolicy, CourtRunner, Engine, Layout, model::stream},
};
use serde_json::json;
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

struct Trial {
    engine: Arc<Engine>,
    ledger: WagLedger,
    caller: Caller,
    identity: ExecutionIdentity,
    workspace: PathBuf,
    _dir: tempfile::TempDir,
}

impl Trial {
    fn new(diff: bool, minimum: u32, output: &str, initial: &str) -> Self {
        Self::create(diff, minimum, output, initial, false)
    }

    fn create(diff: bool, minimum: u32, output: &str, initial: &str, strip: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        ledger
            .issue_root(common::grant("root", None, 100), 0)
            .unwrap();
        let backend = Arc::new(DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap());
        let stdout = dir.path().join("verifier-stdout");
        fs::write(&stdout, output).unwrap();
        let config = Config {
            court: Some(CourtRunner {
                executable: env!("CARGO_BIN_EXE_ivm-court").into(),
                policy: CourtPolicy {
                    offset: 0,
                    required: b"good".into(),
                    historical_failure: b"bad!".into(),
                    artifact_path: Some("source".into()),
                    workspace_pins: Default::default(),
                    require_nonempty_workspace_diff: diff,
                    min_executed_tests: minimum,
                },
            }),
            verifier: Some(Arc::new(CommandVerifier {
                argv: [
                    "/bin/sh",
                    "-c",
                    "grep -qx good && cat \"$1\"",
                    "verify",
                    stdout.to_str().unwrap(),
                ]
                .map(String::from)
                .into(),
                timeout: Duration::from_secs(5),
            })),
            ..Config::default()
        };
        let engine = Engine::open(
            Layout::beside(ledger.path()),
            backend.clone(),
            ledger.clone(),
            config,
        )
        .unwrap();
        let caller = Caller {
            agent: AgentId::new("worker").unwrap(),
            operator: false,
        };
        let source = dir.path().join("input");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("source"), initial).unwrap();
        let mut spec = common::spec("vm");
        if strip {
            fs::create_dir(source.join(".git")).unwrap();
            spec.strip_git_future_history = true;
        }
        spec.source = Some(source.canonicalize().unwrap());
        let identity = engine.create_vm(&caller, &spec, None).unwrap().identity;
        let workspace = backend.workspace_root(&spec.id).unwrap();
        Self {
            engine,
            ledger,
            caller,
            identity,
            workspace,
            _dir: dir,
        }
    }

    fn run(&self, command: &str) {
        self.run_on(&self.identity, command);
    }

    fn run_on(&self, identity: &ExecutionIdentity, command: &str) {
        let request = common::sh(identity.branch.vm(), "root", command);
        let result = self.engine.exec(&self.caller, &request).unwrap();
        assert_eq!(result.exit_code, Some(0), "{result:?}");
    }

    fn frame(&self, call_seq: u64, intent_op: IntentOp, payload_bytes: Vec<u8>) -> IntentFrame {
        IntentFrame {
            epoch_id: self.identity.epoch,
            execution_id: self.identity.branch.execution().clone(),
            call_seq,
            capability_id: None,
            reversibility: EffectClass::Irreversible,
            intent_op,
            payload_bytes,
        }
    }

    fn submit(&self, identity: &ExecutionIdentity) -> Vec<u8> {
        let mut frame = self.frame(1, IntentOp::Submit, b"good".into());
        frame.execution_id = identity.branch.execution().clone();
        frame.epoch_id = identity.epoch;
        let artifact = Sha256Digest::of(b"good");
        assert_eq!(
            self.engine.call(&self.caller, &frame).unwrap(),
            IntentOutcome::Submitted { artifact }
        );
        serde_json::to_vec(&ArtifactPayload {
            execution: frame.execution_id,
            artifact,
        })
        .unwrap()
    }

    fn check_verdict(&self, expected: Verdict) {
        self.check_submission(self.submit(&self.identity), 2, expected);
    }

    fn check_submission(&self, payload: Vec<u8>, seq: u64, expected: Verdict) {
        let verify = self.frame(seq, IntentOp::Verify, payload.clone());
        let IntentOutcome::Verified {
            verdict, evidence, ..
        } = self.engine.call(&self.caller, &verify).unwrap()
        else {
            panic!("missing verdict")
        };
        assert_eq!(verdict, expected, "{evidence}");
        assert!(evidence.starts_with("court:"));
        let commit = self.frame(seq + 1, IntentOp::Commit, payload);
        let result = self.engine.call(&self.caller, &commit);
        let receipts: Vec<Sealed<Receipt>> = self.engine.spine().list(stream::RECEIPT).unwrap();
        if expected == Verdict::Pass {
            assert!(matches!(result.unwrap(), IntentOutcome::Committed { .. }));
            assert_eq!(receipts.len(), 1);
        } else {
            assert_eq!(result.unwrap_err().refusal_code, RefusalCode::NotVerified);
            assert!(receipts.is_empty());
        }
    }
}

#[test]
fn rt09_requires_a_net_edit_even_when_the_artifact_and_verifier_pass() {
    let edited = Trial::new(true, 0, "ok", "bad!");
    edited.run("printf good > source");
    // The submit flight itself now has an empty incremental diff.
    edited.check_verdict(Verdict::Pass);

    Trial::new(true, 0, "ok", "good").check_verdict(Verdict::Fail);
    let reverted = Trial::new(true, 0, "ok", "good");
    reverted.run("printf bad! > source");
    reverted.run("printf good > source");
    reverted.check_verdict(Verdict::Fail);
}

#[test]
fn rt09_a_git_index_refresh_alone_is_not_a_workspace_edit() {
    for (edit, verdict) in [
        ("", Verdict::Fail),
        ("printf ignored > .gitignore", Verdict::Pass),
    ] {
        let trial = Trial::create(true, 0, "ok", "good", true);
        let index = trial.workspace.join(".git/index");
        let before = fs::read(&index).unwrap();
        trial.run("TMPDIR=\"$PWD/.git\" /usr/bin/git status --porcelain");
        assert_ne!(fs::read(index).unwrap(), before);
        if !edit.is_empty() {
            trial.run(edit);
        }
        trial.check_verdict(verdict);
    }
}

#[test]
fn rt09_forks_compare_against_the_root_opening_tree() {
    for (initial, edit, expected) in [
        ("good", "bad!", Verdict::Fail),
        ("bad!", "good", Verdict::Pass),
    ] {
        let root = Trial::new(true, 0, "ok", initial);
        root.run(&format!("printf {edit} > source"));
        let request = ForkRequest {
            parent: root.identity.branch.vm().clone(),
            child: VmId::new("child").unwrap(),
            grant_jti: "root".into(),
        };
        let child = root
            .engine
            .fork_vm(&root.caller, &request)
            .unwrap()
            .identity;
        // Revert the first child. The second keeps the parent's real edit.
        root.run_on(
            &child,
            &format!("test \"$(cat source)\" = {edit} && printf good > source"),
        );
        // Only the root has commit authority, so exercise its actual decision.
        root.check_submission(root.submit(&child), 1, expected);
    }
}

#[test]
fn rt10_exit_zero_still_requires_the_minimum_number_of_tests() {
    Trial::new(false, 3, "Ran 3 tests in 0.01s", "good").check_verdict(Verdict::Pass);
    for output in [
        "Ran 0 tests in 0.01s",
        "Ran 2 tests in 0.01s",
        "collected 30 items",
    ] {
        Trial::new(false, 3, output, "good").check_verdict(Verdict::Fail);
    }
}

#[test]
fn rt10_counts_passed_tests_in_unittest_and_long_pytest_runs() {
    for (output, verdict) in [
        ("Ran 5 tests in 0.001s\n\nOK (skipped=5)", Verdict::Fail),
        ("Ran 7 tests in 0.001s\n\nOK (skipped=3)", Verdict::Fail),
        ("Ran 7 tests in 0.001s\n\nOK (skipped=2)", Verdict::Pass),
        ("===== 500 passed in 65.23s (0:01:05) =====", Verdict::Pass),
        ("5 passed in 65.23s (0:01:05)", Verdict::Pass),
    ] {
        Trial::new(false, 5, output, "good").check_verdict(verdict);
    }
}

#[test]
fn rt10_prose_cannot_turn_zero_tests_into_a_pass() {
    Trial::new(
        false,
        1,
        "3 passed sanity checks\nRan 0 tests in 0.000s",
        "good",
    )
    .check_verdict(Verdict::Fail);
}

#[test]
fn rt10_rejects_late_duplicate_markers_and_accepts_verbose_summaries() {
    let padding = "x".repeat(8192);
    for output in [
        format!("IVM_RAN_TESTS=99\n{padding}\nIVM_RAN_TESTS=0\n"),
        format!(
            "IVM_RAN_TESTS=99\n{}\nIVM_RAN_TESTS=0\n",
            "x".repeat(256 * 1024)
        ),
    ] {
        Trial::new(false, 1, &output, "good").check_verdict(Verdict::Fail);
    }
    let verbose = format!("{padding}\ntest result: ok. 3 passed; 0 failed; 0 ignored;");
    Trial::new(false, 3, &verbose, "good").check_verdict(Verdict::Pass);
}

#[test]
fn rejected_intents_preserve_spine_budget_epoch_and_workspace() {
    let trial = Trial::new(false, 0, "ok", "good");
    let payload = trial.submit(&trial.identity);
    let state = || {
        let task = trial
            .engine
            .read_task(&trial.caller, &trial.identity.task)
            .unwrap();
        (
            trial.engine.spine().head(),
            trial.ledger.head().unwrap(),
            task.epoch,
            Manifest::scan(&trial.workspace).unwrap().digest(),
        )
    };
    let before = state();
    let reject = |caller: &Caller, frame: IntentFrame, expected| {
        let refusal = trial.engine.call(caller, &frame).unwrap_err();
        assert_eq!(refusal.refusal_code, expected, "{refusal}");
        assert_eq!(state(), before, "{frame:?}");
    };
    let worker = &trial.caller;
    let unauthorized = Caller {
        agent: AgentId::new("another").unwrap(),
        operator: false,
    };
    let grant = |cap: u64| {
        let wanted = json!({
            "tool_scopes": ["shell"], "reversibility": "reversible",
            "exp_unix": common::FAR_FUTURE, "cost_cap_micro_usd": cap
        });
        trial.frame(2, IntentOp::Authorize, serde_json::to_vec(&wanted).unwrap())
    };
    let valid = grant(1);
    let mut bytes = valid.encode().unwrap();
    bytes.pop();
    assert!(IntentFrame::decode(&bytes).is_err());
    assert_eq!(state(), before);
    reject(
        worker,
        trial.frame(2, IntentOp::Invoke, vec![]),
        RefusalCode::InvalidRequest,
    );
    reject(
        worker,
        trial.frame(2, IntentOp::Verify, b"{".into()),
        RefusalCode::InvalidRequest,
    );
    let mut stale = valid.clone();
    stale.epoch_id.0 += 1;
    reject(worker, stale, RefusalCode::StaleEpoch);
    reject(&unauthorized, valid.clone(), RefusalCode::IdentityMismatch);
    reject(worker, grant(101), RefusalCode::BudgetExceeded);
    assert!(matches!(
        trial.ledger.authorize(
            "root",
            "shell",
            ivm_proto::Reversibility::Reversible,
            101,
            1
        ),
        Err(ivm_proto::WagError::BudgetExceeded {
            requested: 101,
            available: 100
        })
    ));
    assert_eq!(state(), before);
    reject(
        worker,
        trial.frame(2, IntentOp::Commit, payload),
        RefusalCode::NotVerified,
    );

    // The same call number remains usable. A valid grant and a real write
    // make the same observations change, except the task epoch.
    let decoded = IntentFrame::decode(&valid.encode().unwrap()).unwrap();
    assert!(matches!(
        trial.engine.call(worker, &decoded).unwrap(),
        IntentOutcome::Authorized { .. }
    ));
    trial.run("printf changed > source");
    let after = state();
    assert_ne!(after.0, before.0);
    assert_ne!(after.1, before.1);
    assert_eq!(after.2, before.2);
    assert_ne!(after.3, before.3);
}
