// SPDX-License-Identifier: Apache-2.0
//! End-to-end CLI, daemon and workspace handoff contracts.

mod common;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "../../ivm-vmm/tests/common/guest_elf.rs"]
mod guest_elf;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "../../ivm-oracle/tests/common/hardware.rs"]
mod hardware;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use common::{Host, sh};
use ivm_attest::Attestor;
use ivm_oracle::ClassCReceipt;
use ivm_proto::{IsolationTier, Sha256Digest, VmId};
use serde_json::{Value, json};

fn ivm() -> Command {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_ivm"));
    cli.env_remove("IVM_AGENT").env_remove("IVM_AGENT_TOKEN");
    cli
}

#[track_caller]
fn export(socket: &Path, vm: &str, dest: &Path, args: &[&str], code: i32) -> Value {
    export_as(&mut ivm(), socket, vm, dest, args, code)
}

#[track_caller]
fn export_as(
    cli: &mut Command,
    socket: &Path,
    vm: &str,
    dest: &Path,
    args: &[&str],
    code: i32,
) -> Value {
    let output = cli
        .arg("export-workspace")
        .arg(socket)
        .arg(vm)
        .arg(dest)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    if code == 1 {
        return Value::Null;
    }
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["transport_verified"], true);
    assert_eq!(report["accepted"], code == 0);
    if code == 3 {
        assert_eq!(report["status"], "quarantine_rejected");
        assert_eq!(report["class"], "ClassBReject");
    }
    report
}

fn edit(host: &mut Host, vm: &str, script: &str) {
    let command = sh(&VmId::new(vm).unwrap(), "root", script);
    let receipt = host.client.exec(&command).unwrap();
    assert_eq!(receipt.exit_code, Some(0), "{receipt:?}");
}

#[test]
fn exact_bytes_modes_and_hashes_replace_an_empty_directory() {
    let mut host = Host::new();
    host.create("work");
    edit(
        &mut host,
        "work",
        "mkdir src && printf 'fn main() {}\\n' >src/main.rs && printf 'print(42)\\r\\n' >run.py && chmod 700 run.py",
    );
    let dest = host.path("out");
    fs::create_dir(&dest).unwrap();
    let report = export(
        &host.path("ivm.sock"),
        "work",
        &dest,
        &["--require", "src/main.rs", "--require", "run.py"],
        0,
    );
    assert_eq!(report["status"], "ok");
    assert_eq!(report["quarantine_reviewed"], true);
    assert_eq!(report["file_count"], 2);
    for (path, text, mode) in [
        ("src/main.rs", "fn main() {}\n", 0o644),
        ("run.py", "print(42)\r\n", 0o755),
    ] {
        let file = dest.join(path);
        let bytes = fs::read(&file).unwrap();
        assert_eq!(bytes, text.as_bytes());
        assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, mode);
        assert_eq!(
            report["files"][path],
            json!({"bytes": bytes.len(), "sha256": Sha256Digest::of(&bytes)})
        );
    }
    let digest = Sha256Digest::of(&serde_json::to_vec(&report["files"]).unwrap());
    assert_eq!(report["tree_sha256"], digest.to_string());
}

#[test]
fn missing_required_files_and_invalid_paths_have_distinct_outcomes() {
    let mut host = Host::new();
    host.create("work");
    edit(&mut host, "work", "mkdir src && echo pass >src/demo.py");
    let socket = host.path("ivm.sock");
    let dest = host.path("out");
    let report = export(
        &socket,
        "work",
        &dest,
        &[
            "--require",
            "src/demo.py",
            "--require",
            "nonexistent.py",
            "--require",
            "src",
        ],
        2,
    );
    assert_eq!(report["status"], "missing_required_files");
    assert_eq!(report["missing_required"], json!(["nonexistent.py", "src"]));
    for path in ["", "/abs", ".", "..", "../file", "src/./x", "x//y", "a\\b"] {
        export(&socket, "work", &dest, &["--require", path], 1);
    }
    export(&socket, "absent", &dest, &[], 1);

    edit(&mut host, "work", "ln -s src/demo.py link");
    export(&socket, "work", &dest, &["--require", "absent.py"], 3);
    export(
        &socket,
        "work",
        &dest,
        &["--unreviewed", "--require", "absent.py"],
        3,
    );
    assert!(!dest.exists());
}

#[test]
fn an_empty_workspace_passes_review_unless_it_has_a_reserved_name() {
    let mut host = Host::new();
    host.create("work");
    let socket = host.path("ivm.sock");
    let dest = host.path("out");
    let report = export(&socket, "work", &dest, &[], 0);
    assert_eq!(report["status"], "ok");
    assert_eq!(report["quarantine_reviewed"], true);
    assert_eq!(report["file_count"], 0);
    assert_eq!(report["files"], json!({}));
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);

    // No regular file here either, but the name alone is a policy violation.
    edit(&mut host, "work", "mkdir .git");
    let refused = host.path("refused");
    export(&socket, "work", &refused, &[], 3);
    assert!(!refused.exists());
}

#[test]
fn adapter_configuration_is_rejected_even_without_review() {
    let mut host = Host::new();
    host.create("work");
    let socket = host.path("ivm.sock");
    let dest = host.path("out");
    edit(&mut host, "work", "mkdir dir");
    for path in [".mcp.json", "dir/.MCP.json"] {
        edit(&mut host, "work", &format!("echo '{{}}' > {path}"));
        for args in [&[][..], &["--unreviewed"][..]] {
            export(&socket, "work", &dest, args, 3);
            assert!(!dest.exists());
        }
        edit(&mut host, "work", &format!("rm {path}"));
    }
    edit(&mut host, "work", "echo '{}' > dir/.MCP.json.bak");
    export(&socket, "work", &dest, &[], 0);
    assert!(dest.join("dir/.MCP.json.bak").is_file());
}

#[test]
fn deep_and_oversized_sources_refuse_review_and_leave_the_daemon_available() {
    let mut host = Host::new();
    host.create("work");
    let socket = host.path("ivm.sock");
    let dest = host.path("out");
    edit(
        &mut host,
        "work",
        r#"awk 'BEGIN {
            printf "m!{"
            for (i = 0; i < 100000; i++) printf "("
            for (i = 0; i < 100000; i++) printf ")"
            print "}"
        }' >lib.rs"#,
    );
    export(&socket, "work", &dest, &[], 3);
    assert!(!dest.exists());

    // Replacing the deep input isolates the byte limit on the same daemon.
    edit(
        &mut host,
        "work",
        r#"head -c 307200 /dev/zero | tr '\000' ' ' >lib.rs"#,
    );
    export(&socket, "work", &dest, &[], 3);
    assert!(!dest.exists());
    let report = export(&socket, "work", &dest, &["--unreviewed"], 0);
    assert_eq!(report["quarantine_reviewed"], false);
    assert_eq!(fs::read(dest.join("lib.rs")).unwrap(), vec![b' '; 300 * 1024]);
}

#[test]
fn unreviewed_skips_source_review_but_never_exports_links_or_special_files() {
    let mut host = Host::new();
    host.create("work");
    edit(
        &mut host,
        "work",
        "printf '[package]\\nautotests = false\\n' >Cargo.toml",
    );
    let socket = host.path("ivm.sock");
    let dest = host.path("out");
    export(&socket, "work", &dest, &[], 3);
    assert!(!dest.exists());
    let draft = host.path("draft");
    let report = export(&socket, "work", &draft, &["--unreviewed"], 0);
    assert_eq!(report["quarantine_reviewed"], false);
    assert_eq!(
        fs::read_to_string(draft.join("Cargo.toml")).unwrap(),
        "[package]\nautotests = false\n"
    );
    for script in [
        "ln -s Cargo.toml link",
        "rm link && mkfifo pipe",
        "rm pipe && mkdir .claude && echo '{}' >.claude/settings.json",
        "rm .claude/settings.json && rmdir .claude && mkdir .git && echo draft >.git/config",
    ] {
        edit(&mut host, "work", script);
        export(&socket, "work", &dest, &["--unreviewed"], 3);
        assert!(!dest.exists());
        assert!(fs::read_dir(dest.parent().unwrap()).unwrap().all(|entry| {
            !entry.unwrap().file_name().to_string_lossy().starts_with(".ivm-export-")
        }));
    }
}

#[test]
fn refuses_nonempty_linked_and_internal_destinations() {
    let mut host = Host::new();
    host.create("work");
    edit(&mut host, "work", "echo pass >main.py");
    let socket = host.path("ivm.sock");
    let dest = host.path("out");
    fs::create_dir(&dest).unwrap();
    fs::write(dest.join("keep"), b"original").unwrap();
    let empty = host.path("empty");
    fs::create_dir(&empty).unwrap();
    let link = host.path("link");
    symlink(&empty, &link).unwrap();
    for path in [&dest, &link, &link.join("nested"), &host.path("state0/out")] {
        export(&socket, "work", path, &[], 1);
    }
    assert!(link.is_symlink());
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 1);
    assert_eq!(fs::read(dest.join("keep")).unwrap(), b"original");
}

#[test]
fn fork_review_includes_deletions_and_binds_the_exact_manifest() {
    let mut host = Host::new();
    let parent = host.create("parent");
    edit(&mut host, "parent", "printf '#[test] fn check() {}' >lib.rs");
    host.fork(&parent, "work");
    edit(&mut host, "work", "rm lib.rs");
    let socket = host.path("ivm.sock");
    let dest = host.path("out");
    let later = host.client.snapshot(&VmId::new("work").unwrap()).unwrap();
    export(&socket, "work", &dest, &[], 3);
    let (reviewer, _) = Attestor::create().unwrap();
    let manifest = br##"[{"path":"lib.rs","before":{"file":"#[test] fn check() {}"}}]"##;
    let receipt = ClassCReceipt::issue(manifest, IsolationTier::LinuxHvVm, &reviewer).unwrap();
    let receipt_path = host.path("receipt");
    let keys = host.path("keys");
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    fs::write(&keys, reviewer.public_keys().encode()).unwrap();
    let approval = [
        "--class-c",
        receipt_path.to_str().unwrap(),
        keys.to_str().unwrap(),
    ];
    let mut conflicting = approval.to_vec();
    conflicting.push("--unreviewed");
    export(&socket, "work", &dest, &conflicting, 1);
    assert!(!dest.exists());
    export(&socket, "work", &dest, &approval, 0);
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
    edit(&mut host, "work", "echo pass >demo.py");
    export(&socket, "work", &dest, &approval, 3);
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
    export(&socket, "work", &dest, &["--base", later.as_str()], 0);
}

#[test]
fn default_review_spans_a_clean_room_handoff() {
    fn run(cli: &mut Command) -> Value {
        let output = cli.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    for (script, code) in [
        ("echo pass >demo.py", 0),
        ("echo 'cargo test -- --skip check' >ci.sh", 3),
    ] {
        let mut host = Host::new();
        let socket = host.path("ivm.sock");
        let dest = host.path("out");
        let sender = host.ok("agent.register", json!({"agent":"sender"}));
        let recipient = run(ivm().arg("call").arg(&socket).args([
            "agent.register",
            r#"{"agent":"recipient"}"#,
        ]));
        let successor = || {
            let mut cli = ivm();
            cli.env("IVM_AGENT", "recipient")
                .env("IVM_AGENT_TOKEN", recipient["token"].as_str().unwrap());
            cli
        };

        host.register("transfer", json!({}));
        host.ok("task.claim", json!({"task":"transfer","reuse_mode":"clean-room"}));
        let work = host.create_for("transfer", "work");
        let edit = sh(&work.vm, "task-grant:transfer", script);
        assert_eq!(host.client.exec(&edit).unwrap().exit_code, Some(0));
        let packet = json!({
            "task":"transfer", "epoch":work.epoch, "execution":work.execution,
            "to_agent":"recipient", "summary":"one edit", "completed_steps":[],
            "next_hypothesis":"review workspace", "snapshot_or_vm":work.vm
        });
        let sent = run(ivm()
            .env("IVM_AGENT", "sender")
            .env("IVM_AGENT_TOKEN", sender["token"].as_str().unwrap())
            .arg("handoff")
            .arg(&socket)
            .arg(packet.to_string()));
        let claimed = run(successor().arg("call").arg(&socket).args([
            "task.claim",
            r#"{"task":"transfer","reuse_mode":"resume"}"#,
        ]));
        assert_eq!(claimed["handoff"], sent);

        let export = |args: &[&str], expected| {
            export_as(&mut successor(), &socket, "work", &dest, args, expected)
        };
        // Naming the predecessor's snapshot explicitly still requires its scope.
        export(&["--base", work.created.snapshot.as_str()], 1);
        assert!(!dest.exists());
        let report = export(&[], code);
        if code == 0 {
            assert_eq!(report["quarantine_reviewed"], true);
            assert_eq!(fs::read(dest.join("demo.py")).unwrap(), b"pass\n");
        } else {
            export(&["--require", "absent.py"], 3);
            assert!(!dest.exists());
        }
    }
}

#[test]
fn only_the_owner_or_operator_can_export() {
    let mut host = Host::new();
    let registered = host.ok("agent.register", json!({"agent":"owner"}));
    host.create("work");
    edit(&mut host, "work", "echo pass >demo.py");
    let socket = host.path("ivm.sock");
    let dest = host.path("out");
    export(&socket, "work", &dest, &[], 1);
    assert!(!dest.exists());
    let owner = Command::new(env!("CARGO_BIN_EXE_ivm"))
        .env("IVM_AGENT", "owner")
        .env("IVM_AGENT_TOKEN", registered["token"].as_str().unwrap())
        .arg("export-workspace")
        .arg(&socket)
        .arg("work")
        .arg(&dest)
        .output()
        .unwrap();
    assert!(owner.status.success(), "{owner:?}");
    assert_eq!(fs::read(dest.join("demo.py")).unwrap(), b"pass\n");

    let ledger = host.ledger.path().to_owned();
    let operator = |params: Value, code: i32| {
        let output = Command::new(env!("CARGO_BIN_EXE_ivm"))
            .env_remove("IVM_AGENT")
            .env_remove("IVM_AGENT_TOKEN")
            .arg("operator")
            .arg(&socket)
            .arg(&ledger)
            .arg("vm.export_workspace")
            .arg(params.to_string())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
    };
    let other = host.path("operator");
    operator(json!({"vm":"work", "dest":other}), 0);
    assert_eq!(fs::read(other.join("demo.py")).unwrap(), b"pass\n");

    // A refusal is a result of the method, and still not a success of the command.
    let refused = host.path("refused");
    operator(json!({"vm":"work", "dest":refused, "require":["absent.py"]}), 2);
    edit(
        &mut host,
        "work",
        "printf '[package]\\nautotests = false\\n' >Cargo.toml",
    );
    operator(json!({"vm":"work", "dest":refused}), 3);
    assert!(!refused.exists());
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn real_vcpu_write_reaches_the_verified_host_file() {
    hardware::require_hvf!();
    use ivm_proto::WagLedger;
    use ivm_server::engine::{Config, Layout};
    use ivm_server::{Client, Server, Service, VmmBackend};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let ledger = WagLedger::create(root.join("ledger")).unwrap();
    let mut grant = common::grant("root", None, common::CAP);
    grant.tool_scopes = ["kernel".into()].into();
    ledger.issue_root(grant, 0).unwrap();
    let backend =
        VmmBackend::new(root.join("state"), ledger.clone(), guest_elf::elf(), vec![]).unwrap();
    let layout = Layout::beside(ledger.path());
    let service = Service::open(Box::new(backend), ledger, layout, Config::default()).unwrap();
    let server = Server::bind(root.join("ivm.sock"), service).unwrap().spawn();
    let mut client = Client::connect(server.path()).unwrap();
    let vm = client.create(&common::spec("work")).unwrap().vm;
    let mut req = sh(&vm, "root", "");
    req.tool = "kernel".into();
    req.argv = ["write", "main.py", "print(42)"].map(String::from).into();
    assert_eq!(client.exec(&req).unwrap().exit_code, Some(0));
    let dest = root.join("out");
    let result = export(server.path(), "work", &dest, &["--require", "main.py"], 0);
    assert_eq!(fs::read(dest.join("main.py")).unwrap(), b"print(42)");
    assert_eq!(
        result["files"]["main.py"]["sha256"],
        Sha256Digest::of(b"print(42)").to_string()
    );
}
