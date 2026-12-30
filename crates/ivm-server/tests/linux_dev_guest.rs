// SPDX-License-Identifier: Apache-2.0
//! Run against the verified ARM64 image and a real APFS volume.
use ivm_proto::{
    AgentId, BackendError, Epoch, ExecReceipt, ExecRequest, ExecutionIdentity, ForkRequest,
    Reversibility, SandboxBackend, Sha256Digest, TaskId, VmId, VmSpec, WagGrant, WagLedger,
};
use ivm_server::{LinuxVmmBackend, linux_backend::RAM_BYTES};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn artifact(script: &str, args: &[&str]) -> Vec<u8> {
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

fn command(vm: &VmId, cmd: &str) -> ExecRequest {
    ExecRequest {
        vm: vm.clone(),
        grant_jti: "dev".into(),
        tool: "build".into(),
        reversibility: Reversibility::Reversible,
        argv: vec!["/bin/sh".into(), "-ec".into(), cmd.into()],
        env: Default::default(),
        timeout_ms: 120_000,
        cost_micro_usd: 1,
    }
}

fn run(hw: &LinuxVmmBackend, vm: &VmId, cmd: &str, code: i32) -> ExecReceipt {
    let result = hw
        .exec(&command(vm, cmd))
        .unwrap_or_else(|e| panic!("{cmd}: {e}"));
    assert_eq!(
        result.exit_code,
        Some(code),
        "{cmd}\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn spec(id: &VmId, path: PathBuf) -> VmSpec {
    VmSpec {
        dependency_source: None,
        strip_git_future_history: false,
        id: id.clone(),
        source: Some(path),
        vcpus: 1,
        memory_bytes: RAM_BYTES as u64,
        grant_jti: "dev".into(),
    }
}

const VENDOR_CHECK: &str = r#"test "$IVM_VENDOR_DIR" = /vendor
test "$(cat /vendor/library)" = original
test "$(stat -c %a /vendor/library)" = 444
test "$(stat -c %a /vendor)" = 555
python3 - <<'PYTHON'
import errno, os
assert os.getuid() == 0
for path in ('/vendor/library','/vendor/new'):
    try:
        open(path,'wb')
    except OSError as e:
        assert e.errno == errno.EROFS, e
    else:
        raise AssertionError(path)
PYTHON
"#;

fn check_sync(hw: &LinuxVmmBackend, vm: &VmId, delta: bool) {
    let events = hw.tap_read(vm, 0).unwrap();
    let payload: serde_json::Value =
        serde_json::from_slice(&events.last().unwrap().payload).unwrap();
    assert_eq!(payload["delta"], delta, "{payload}");
}

#[test]
fn linux_development_forks_streams_and_resumes_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(root.path().join("ledger")).unwrap();
    ledger
        .issue_root(
            WagGrant {
                jti: "dev".into(),
                parent_jti: None,
                tool_scopes: ["build".into()].into(),
                reversibility: Reversibility::Reversible,
                exp_unix: u64::MAX,
                cost_cap_micro_usd: 100,
            },
            0,
        )
        .unwrap();
    let source = root.path().join("project");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("maths.py"), "def add(a,b): return a-b\n").unwrap();
    fs::write(
        source.join("test_add.py"),
        "from maths import add\ndef test_add(): assert add(3,2)==5\n",
    )
    .unwrap();
    let kernel = artifact("fetch_linux.sh", &[]);
    let state = root.path().join("state");
    let stale = VmId::mint();
    // Preserve a genuine signed checkpoint made with a different rootfs
    // under the same state key, to restore beside the current worker.
    let old = LinuxVmmBackend::new(
        &state,
        ledger.clone(),
        &kernel,
        &artifact("fetch_dev_rootfs.py", &["--profile", "minimal"]),
    )
    .unwrap();
    old.create(&spec(&stale, source.clone())).unwrap();
    old.suspend(&stale).unwrap();
    let stale_dir = old
        .workspace_root(&stale)
        .unwrap()
        .parent()
        .unwrap()
        .to_owned();
    let saved = root.path().join("saved");
    drop(old);
    fs::rename(&stale_dir, &saved).unwrap();
    let archive = artifact("fetch_dev_rootfs.py", &["--profile", "full"]);
    let start = || LinuxVmmBackend::new(&state, ledger.clone(), &kernel, &archive);
    let hw = start().unwrap();
    let (a, b) = (VmId::mint(), VmId::mint());
    let deps = root.path().join("deps");
    fs::create_dir(&deps).unwrap();
    fs::write(deps.join("library"), "original").unwrap();
    let mut seeded = spec(&a, source.clone());
    seeded.dependency_source = Some(state.clone());
    assert!(matches!(
        hw.create(&seeded),
        Err(BackendError::InvalidRequest(_))
    ));
    seeded.dependency_source = Some(deps.clone());
    hw.create(&seeded).unwrap();
    fs::write(deps.join("library"), "changed").unwrap();
    let mut refused = command(&a, "touch forbidden");
    refused.cost_micro_usd = 101;
    assert!(matches!(hw.exec(&refused), Err(BackendError::Wag(_))));
    run(
        &hw,
        &a,
        "test ! -e forbidden; test $(uname -m) = aarch64; git init -q; git add maths.py; git status --short | grep test_add.py",
        0,
    );
    check_sync(&hw, &a, false);
    run(&hw, &a, VENDOR_CHECK, 0);
    check_sync(&hw, &a, true);
    let failed = run(&hw, &a, "python3 -m pytest -q", 1);
    assert!(String::from_utf8_lossy(&failed.stdout).contains("1 failed"));
    // Deliberately import old timestamp-based bytecode with matching size
    // and mtime after the fix. Never depend on the host crossing a second.
    run(
        &hw,
        &a,
        "test ! -d __pycache__; touch -t 202001010000 maths.py; \
         unset PYTHONPYCACHEPREFIX PYTHONDONTWRITEBYTECODE; \
         python3 -m py_compile maths.py; test -f __pycache__/maths.*.pyc",
        0,
    );
    let snap = hw.snapshot(&a).unwrap();
    run(
        &hw,
        &a,
        "sed -i 's/a-b/a+b/' maths.py; touch -t 202001010000 maths.py; \
         git diff | grep 'return a+b'; \
         (unset PYTHONPYCACHEPREFIX; python3 -c 'import maths; assert maths.add(3,2)==1'); \
         python3 -m pytest -q",
        0,
    );
    assert!(!hw.diff(&a, &snap).unwrap().is_empty());
    hw.fork(&ForkRequest {
        parent: a.clone(),
        child: b.clone(),
        grant_jti: "dev".into(),
    })
    .unwrap();
    assert!(!hw.identity(&b).unwrap().may_commit());
    run(
        &hw,
        &b,
        "rm maths.py; echo sibling > branch; ln -s branch link; chmod +x branch",
        0,
    );
    check_sync(&hw, &b, true);
    run(&hw, &b, VENDOR_CHECK, 0);
    let branch = hw.workspace_root(&b).unwrap();
    assert_eq!(fs::read(branch.join("link")).unwrap(), b"sibling\n");
    assert!(!branch.join("maths.py").exists());
    run(
        &hw,
        &a,
        "test ! -e branch; python3 -m pytest -q; echo retained >/tmp/checkpoint",
        0,
    );
    hw.rollback(&b, &snap).unwrap();
    assert!(hw.diff(&b, &snap).unwrap().is_empty());
    run(&hw, &b, "test ! -e link; grep 'a-b' maths.py", 0);
    check_sync(&hw, &b, false);
    run(&hw, &b, VENDOR_CHECK, 0);
    check_sync(&hw, &b, true);
    let mut limited = command(&b, "sleep 60");
    limited.timeout_ms = 250;
    assert!(hw.exec(&limited).unwrap().timed_out);
    run(&hw, &b, "grep 'a-b' maths.py", 0);
    check_sync(&hw, &b, false);
    for (cmd, path, detail) in [
        (
            "python3 -c 'import os; os.mkfifo(\"pipe\")'",
            "/workspace/pipe",
            "FIFO",
        ),
        (
            "python3 -c 'open(\"large\",\"w\").truncate(67108864)'",
            "/workspace/large",
            "67108864 bytes",
        ),
    ] {
        let error = hw.exec(&command(&b, cmd)).unwrap_err().to_string();
        assert!(error.contains(path) && error.contains(detail), "{error}");
    }
    run(
        &hw,
        &b,
        "test ! -e pipe; test ! -e large; grep 'a-b' maths.py",
        0,
    );
    check_sync(&hw, &b, false);
    hw.destroy(&b).unwrap();
    hw.release_snapshot(&snap).unwrap();
    let output = run(
        &hw,
        &a,
        "python3 -c 'import sys;sys.stdout.buffer.write(bytes(range(256))*8193)'",
        0,
    );
    let expected: Vec<_> = (0..8193 * 256).map(|i| i as u8).collect();
    assert_eq!(output.stdout.len(), expected.len());
    assert_eq!(
        Sha256Digest::of(&output.stdout),
        Sha256Digest::of(&expected)
    );
    run(
        &hw,
        &a,
        "printf 'fn main(){println!(\"compiled\");}' >/tmp/demo.rs; rustc /tmp/demo.rs -o /tmp/demo; /tmp/demo | grep compiled",
        0,
    );
    run(
        &hw,
        &a,
        "mkdir -p src; cp /tmp/demo.rs src/main.rs; printf '[package]\\nname=\"demo\"\\nversion=\"0.1.0\"\\n' >Cargo.toml; cargo run --offline --target-dir /tmp/build | grep compiled",
        0,
    );
    // Workspace traffic uses the same UART in both directions.
    let path = hw.workspace_root(&a).unwrap().join("batch");
    fs::write(&path, &expected).unwrap();
    run(&hw, &a, "mv batch received", 0);
    assert!(!path.exists());
    let got = path.with_file_name("received");
    assert_eq!(
        Sha256Digest::of(&fs::read(&got).unwrap()),
        Sha256Digest::of(&expected)
    );
    fs::remove_file(got).unwrap();
    let prefix = run(
        &hw,
        &a,
        "python3 -c 'import sys;sys.stdout.buffer.write(bytes(range(256))*65537)'",
        0,
    );
    assert_eq!(
        prefix.stdout.len(),
        ivm_guest_init::process::SERIAL_OUTPUT_LIMIT
    );
    assert!(
        prefix
            .stdout
            .iter()
            .enumerate()
            .all(|(n, byte)| *byte == n as u8)
    );
    let previous = hw.identity(&a).unwrap();
    let orphan = VmId::mint();
    hw.create(&spec(&orphan, source.clone())).unwrap();
    let orphan_tree = hw.workspace_root(&orphan).unwrap();
    let snapshot = hw.snapshot(&orphan).unwrap();
    assert!(hw.rollback(&a, &snapshot).is_err());
    let trees = state.join("snapshots/snapshots");
    assert_eq!(trees.read_dir().unwrap().count(), 1);
    let staging = state.join("snapshots/staging/unfinished");
    fs::create_dir(&staging).unwrap();
    let broken = VmId::mint();
    hw.create(&spec(&broken, source.clone())).unwrap();
    hw.suspend(&broken).unwrap();
    let damaged = hw
        .workspace_root(&broken)
        .unwrap()
        .parent()
        .unwrap()
        .to_owned();
    hw.suspend(&a).unwrap();
    let parked = hw.workspace_root(&a).unwrap().parent().unwrap().to_owned();
    drop(hw);
    fs::rename(&saved, &stale_dir).unwrap();
    // Published RAM is read-only. Replace only this worker's file.
    fs::remove_file(damaged.join("ram")).unwrap();
    fs::write(damaged.join("ram"), b"incomplete").unwrap();
    let hw = start().unwrap();
    assert!(!orphan_tree.parent().unwrap().exists());
    assert!(!staging.exists());
    assert_eq!(trees.read_dir().unwrap().count(), 0);
    assert!(matches!(
        hw.diff(&a, &snapshot),
        Err(BackendError::SnapshotNotFound(_))
    ));
    assert!(matches!(
        hw.identity(&stale),
        Err(BackendError::VmNotFound(_))
    ));
    assert!(matches!(
        hw.identity(&broken),
        Err(BackendError::VmNotFound(_))
    ));
    assert!(!stale_dir.exists() && !damaged.exists());
    let quarantine = state.join("quarantine");
    assert_eq!(quarantine.read_dir().unwrap().count(), 2);
    for item in quarantine.read_dir().unwrap() {
        let dir = item.unwrap().path();
        assert!(dir.join("suspended").is_file() && dir.join("ram").is_file());
    }
    assert_eq!(hw.identity(&a).unwrap(), previous);
    let next = ExecutionIdentity {
        task: TaskId::new("development").unwrap(),
        agent: AgentId::new("codex").unwrap(),
        epoch: Epoch(2),
        branch: previous.resume(),
    };
    hw.reassign(&next).unwrap();
    hw.reassign(&next).unwrap();
    assert!(
        hw.reassign(&ExecutionIdentity {
            epoch: Epoch::FIRST,
            branch: previous,
            ..next
        })
        .is_err()
    );
    hw.resume(&a).unwrap();
    // Restart after restoring RAM but before the claimant can use the VM.
    assert!(parked.join("suspended").is_file() && parked.join("ram").is_file());
    assert!(!hw.persistent_suspension(&a));
    drop(hw);
    let hw = start().unwrap();
    assert_eq!(hw.identity(&a).unwrap(), next.branch);
    assert!(hw.persistent_suspension(&a));
    assert_eq!(quarantine.read_dir().unwrap().count(), 2);
    run(
        &hw,
        &a,
        "grep retained /tmp/checkpoint; git diff | grep 'return a+b'; python3 -m pytest -q",
        0,
    );
    check_sync(&hw, &a, false);
    run(&hw, &a, VENDOR_CHECK, 0);
    check_sync(&hw, &a, true);
    assert!(!parked.join("suspended").exists() && !parked.join("ram").exists());
    assert!(
        fs::read_to_string(source.join("maths.py"))
            .unwrap()
            .contains("a-b")
    );
    // An announced edit wakes the machine up, so that nothing saved contradicts it.
    hw.suspend(&a).unwrap();
    assert!(parked.join("suspended").is_file());
    let tree = hw.edit_workspace(&a).unwrap();
    assert!(!parked.join("suspended").exists() && !parked.join("ram").exists());
    fs::write(tree.join("edited"), b"by the host").unwrap();
    hw.suspend(&a).unwrap();
    hw.resume(&a).unwrap();
    run(&hw, &a, "grep 'by the host' edited", 0);
    // Control: one that was not announced.
    hw.suspend(&a).unwrap();
    fs::write(hw.workspace_root(&a).unwrap().join("maths.py"), b"changed").unwrap();
    assert!(hw.resume(&a).is_err());
    assert!(parked.join("suspended").is_file() && parked.join("ram").is_file());
    hw.destroy(&a).unwrap();
    assert!(hw.identity(&a).is_err());
}
