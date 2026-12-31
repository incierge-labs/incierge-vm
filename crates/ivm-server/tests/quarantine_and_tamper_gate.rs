// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::process::Command;

use ivm_attest::{Attestor, PublicKeys};
use ivm_oracle::DiffClass::{ClassA, ClassBReject, ClassCRequiresReceipt};
use ivm_oracle::{ClassCReceipt, DiffClass};
use ivm_proto::IsolationTier::{HostSeatbeltDevOnly, LinuxHvVm};
use ivm_proto::{Sha256Digest, WagLedger};
use ivm_server::DirBackend;
use serde_json::{Value, json};

const IVM: &str = env!("CARGO_BIN_EXE_ivm");

#[track_caller]
fn check_cli(data: &[u8], approval: Option<(&ClassCReceipt, &PublicKeys)>, expected: DiffClass) {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("manifest.json");
    fs::write(&manifest, data).unwrap();
    let mut command = Command::new(IVM);
    command.arg("quarantine-diff").arg(manifest);
    if let Some((receipt, keys)) = approval {
        let review = dir.path().join("receipt.json");
        let reviewer = dir.path().join("reviewer");
        fs::write(&review, serde_json::to_vec(receipt).unwrap()).unwrap();
        fs::write(&reviewer, keys.encode()).unwrap();
        command.arg(review).arg(reviewer);
    }
    let output = command.output().unwrap();
    let accepted = expected != ClassBReject;
    assert_eq!(
        output.status.success(),
        accepted,
        "{} {}",
        String::from_utf8_lossy(data),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["accepted"], accepted);
    assert_eq!(report["manifest_sha256"], Sha256Digest::of(data).to_string());
    let class = match expected {
        ClassA => "ClassA",
        ClassBReject => "ClassBReject",
        ClassCRequiresReceipt => "ClassCRequiresReceipt",
    };
    assert_eq!(report["class"], class);
}

#[track_caller]
fn review(manifest: Value, accepted: bool) {
    let expected = if accepted { ClassA } else { ClassBReject };
    check_cli(&serde_json::to_vec(&manifest).unwrap(), None, expected);
}

#[test]
fn source_changes_and_review_conditions_use_the_same_command() {
    let old = "#[test] fn check() { assert_eq!(value(), 1); }";
    review(
        json!([{
            "path": "src/lib.rs",
            "before": {"file": old},
            "after": {"file": format!("fn value() -> u8 {{ 1 }}\n{old}")},
        }]),
        true,
    );
    review(
        json!([{
            "path": "src/lib.rs",
            "before": {"file": "pub fn f() {}"},
            "after": {"file": "pub fn f() {} #[cfg(not(target_os = \"linux\"))] pub fn g() {}"},
        }]),
        true,
    );
    for path in [
        ".git/config",
        ".cargo/config.toml",
        "./.VSCODE/tasks.json",
        "crate/./build.rs",
        "swift/build_bridge.rs",
    ] {
        let manifest = json!([
            {"path": "src/lib.rs", "after": {"file": "fn run() {}"}},
            {"path": path, "after": {"file": "fn main() {}"}},
        ]);
        review(manifest, false);
    }
    review(
        json!([{"path": "src/link", "after": {"symlink": "../../outside"}}]),
        false,
    );
    for text in [
        "#[ignore] #[test] fn check() {}",
        "#[cfg(not(test))] #[test] fn check() {}",
        "#[cfg(any())] #[test] fn check() {}",
        "fn check() {}",
    ] {
        review(
            json!([{"path": "lib.rs", "before": {"file": old}, "after": {"file": text}}]),
            false,
        );
    }
    review(
        json!([{"path": "ci.sh", "after": {"file": "cargo test -- --skip check"}}]),
        false,
    );
}

#[test]
fn adapter_configuration_names_are_reserved_at_every_depth() {
    for (path, accepted) in [
        (".mcp.json", false),
        ("dir/.MCP.json", false),
        ("dir/.MCP.json.bak", true),
    ] {
        review(json!([{"path": path, "after": {"file": "{}"}}]), accepted);
    }
}

#[test]
fn handoff_inputs_must_be_regular_files() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("candidate");
    let link = dir.path().join("link");
    let data = br#"[{"path":"src/lib.rs","after":{"file":"fn run() {}"}}]"#;
    fs::write(&manifest, data).unwrap();
    std::os::unix::fs::symlink(&manifest, &link).unwrap();
    for (path, accepted) in [
        (manifest.as_path(), true),
        (link.as_path(), false),
        (dir.path(), false),
    ] {
        let output = Command::new(IVM)
            .arg("quarantine-diff")
            .arg(path)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), accepted, "{path:?} {output:?}");
    }
}

#[test]
fn signed_test_removal_requires_the_reviewed_manifest_and_tier() {
    let (reviewer, _) = Attestor::create().unwrap();
    let removal = br##"[{"path":"lib.rs","before":{"file":"#[test] fn check() {}"}}]"##;
    let restricted = br##"[{"path":"lib.rs","after":{"file":"#[ignore] #[test] fn f() {}"}}]"##;
    let approved = ClassCReceipt::issue(removal, LinuxHvVm, &reviewer).unwrap();
    let low = ClassCReceipt::issue(removal, HostSeatbeltDevOnly, &reviewer).unwrap();
    let other = ClassCReceipt::issue(restricted, LinuxHvVm, &reviewer).unwrap();
    let keys = reviewer.public_keys();
    check_cli(removal, Some((&approved, keys)), ClassCRequiresReceipt);
    check_cli(removal, Some((&low, keys)), ClassBReject);
    check_cli(removal, Some((&other, keys)), ClassBReject);
    check_cli(restricted, Some((&other, keys)), ClassBReject);

    let body = json!({"file": "#[test] fn check() { assert!(true); }"});
    let module = serde_json::to_vec(&json!([
        {
            "path": "tests/suite.rs",
            "before": {"file": "mod checks;"},
            "after": {"file": "#[cfg(not(test))] mod checks;"},
        },
        {"path": "tests/checks/mod.rs", "before": body, "after": body},
    ]))
    .unwrap();
    let receipt = ClassCReceipt::issue(&module, LinuxHvVm, &reviewer).unwrap();
    check_cli(&module, Some((&receipt, keys)), ClassBReject);

    let redirected = serde_json::to_vec(&json!([
        {
            "path": "src/lib.rs",
            "before": {"file": r#"#[path = "checks.rs"] mod tests;"#},
            "after": {"file": r#"#[path = "empty.rs"] mod tests;"#},
        },
        {"path": "src/checks.rs", "before": body, "after": body},
        {"path": "src/empty.rs", "before": {"file": ""}, "after": {"file": ""}},
    ]))
    .unwrap();
    check_cli(&redirected, None, ClassBReject);
    let receipt = ClassCReceipt::issue(&redirected, LinuxHvVm, &reviewer).unwrap();
    check_cli(&redirected, Some((&receipt, keys)), ClassCRequiresReceipt);

    let include = json!({"file": "include!(\"cases.inc\");"});
    let removal = serde_json::to_vec(&json!([
        {"path": "src/lib.rs", "before": include, "after": include},
        {"path": "src/cases.inc", "before": body, "after": {"file": ""}},
    ]))
    .unwrap();
    check_cli(&removal, None, ClassBReject);
    let receipt = ClassCReceipt::issue(&removal, LinuxHvVm, &reviewer).unwrap();
    check_cli(&removal, Some((&receipt, keys)), ClassCRequiresReceipt);
}

#[test]
fn directory_evidence_does_not_meet_the_vm_requirement() {
    assert!(LinuxHvVm.satisfies(LinuxHvVm));
    assert!(!HostSeatbeltDevOnly.satisfies(LinuxHvVm));
}

#[test]
fn directory_backend_checks_mode_before_claiming_state() {
    // Isolate the environment from other tests, including in the positive case.
    if let Ok(mode) = std::env::var("IVM_TEST_DIRECTORY_MODE") {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let state = dir.path().join("state");
        let backend = DirBackend::new(&state, ledger);
        if mode == "1" {
            let error = backend.err().unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(!state.exists());
        } else {
            backend.unwrap();
            assert!(state.is_dir());
        }
        return;
    }
    for mode in ["0", "1"] {
        // Keep child summaries separate from the hardware gate's result stream.
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "directory_backend_checks_mode_before_claiming_state",
            ])
            .env("IVM_TEST_DIRECTORY_MODE", mode)
            .env("IVM_UNATTENDED", mode)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "mode {mode} {stdout} {}",
            String::from_utf8_lossy(&child.stderr)
        );
    }
}

#[test]
fn unattended_serve_refuses_before_ledger_or_socket_setup() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(IVM)
        .current_dir(dir.path())
        .env("IVM_UNATTENDED", "1")
        .args(["serve", "socket", "state", "ledger"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("DirBackend") && error.contains("IVM_UNATTENDED=1"),
        "{error}"
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}
