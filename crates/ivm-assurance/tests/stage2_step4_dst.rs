// SPDX-License-Identifier: Apache-2.0
//! Run in a signed test process with a signed ivm-court beside the test binaries.
#![deny(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, OnceLock};

use ivm_assurance::dst::{
    Counterexample, DstMode, Host, MAX_OPS, Op, Outcome, RECOVERY_BOUND, Schedule,
};
use ivm_proto::{
    ExecRequest, ForkRequest, Reversibility, SandboxBackend, Sha256Digest, VmId, VmSpec, WagGrant,
    WagLedger,
};
use ivm_server::VmmBackend;

// One hardware VM per process. Descriptor counts are process-wide too.
fn exclusive() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn host() -> Host<'static> {
    static KERNEL: OnceLock<Vec<u8>> = OnceLock::new();
    static COURT: OnceLock<PathBuf> = OnceLock::new();
    let kernel = KERNEL.get_or_init(|| {
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| ivm_assurance::repository().join("target"));
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ivm-guest-kernel/Cargo.toml");
        let build = Command::new(env!("CARGO"))
            .args([
                "build",
                "--release",
                "--locked",
                "--target",
                "aarch64-unknown-none",
                "--bin",
                "ivm-guest-kernel",
                "--manifest-path",
            ])
            .arg(src)
            .env("CARGO_TARGET_DIR", &target)
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
        fs::read(target.join("aarch64-unknown-none/release/ivm-guest-kernel")).unwrap()
    });
    let court = COURT
        .get_or_init(|| Path::new(env!("CARGO_BIN_EXE_ivm-assurance")).with_file_name("ivm-court"));
    Host { kernel, court }
}

#[test]
fn bounded_seed_and_modes_replay_with_budget_and_epoch_fences() {
    let _guard = exclusive();
    let host = host();
    assert_eq!(
        Schedule::seeded(0, DstMode::Safety, usize::MAX).ops().len(),
        MAX_OPS
    );
    let schedule = Schedule::seeded(42, DstMode::Safety, 20);
    assert_eq!(schedule, Schedule::seeded(42, DstMode::Safety, 20));
    let report = schedule.run(&host).unwrap();
    assert_eq!(report, schedule.run(&host).unwrap());
    assert_eq!(report.outcome, Outcome::Safe);
    assert_eq!(report.spent_micro_usd, 255);
    assert_eq!(report.stale_commits_rejected, 20);
    assert_eq!(report.failures, 1);
    assert_eq!(report.recovery_steps, 0);

    let live = Schedule::seeded(42, DstMode::Liveness, 4);
    assert_eq!(live.ops(), &schedule.ops()[..4]);
    let recovered = live.run(&host).unwrap();
    assert_eq!(recovered.outcome, Outcome::Verified);
    assert_eq!(recovered.stale_commits_rejected, 4);
    assert_eq!(recovered.recovery_steps, RECOVERY_BOUND);
    let exhausted = Schedule::seeded(42, DstMode::Liveness, 5)
        .run(&host)
        .unwrap();
    assert_eq!(exhausted.outcome, Outcome::Hold);
    assert_eq!(exhausted.recovery_steps, 1);
    assert_eq!(exhausted.stale_commits_rejected, 6);
}

#[test]
fn reduction_preserves_the_fault_and_the_minimal_prerequisite() {
    let _guard = exclusive();
    let host = host();
    let schedule = Schedule::seeded(243, DstMode::Safety, 48);
    // Model a failed command losing a file written by an earlier operation.
    let lose_file = |op, workspace: &Path| {
        let file = workspace.join("f0");
        if op == Op::FailedCommand && file.exists() {
            fs::remove_file(file).unwrap();
        }
    };
    let json = schedule.run_with(&host, lose_file).unwrap_err();
    let example: Counterexample = serde_json::from_str(&json).unwrap();
    assert_eq!(example.seed, 243);
    assert_eq!(example.mode, DstMode::Safety);
    assert_eq!(example.original_len, 48);
    assert_eq!(example.violated_invariant, "workspace rollback");
    assert!(example.shrunk_ops.len() <= 5);
    assert_eq!(example.shrunk_ops, [Op::Write(0), Op::FailedCommand]);
    assert_eq!(serde_json::to_string(&example).unwrap(), json);
    let replay = |ops| Schedule::from_ops(example.seed, example.mode, ops);
    let minimal = replay(example.shrunk_ops.clone());
    minimal.run(&host).unwrap();
    let again = minimal.run_with(&host, lose_file).unwrap_err();
    assert_eq!(
        serde_json::from_str::<Counterexample>(&again)
            .unwrap()
            .shrunk_ops,
        example.shrunk_ops
    );
    for op in example.shrunk_ops {
        replay(vec![op]).run_with(&host, lose_file).unwrap();
    }
}

#[test]
fn rt01_to_rt03_consecutive_restores_check_ram_tree_and_fork_isolation() {
    let _guard = exclusive();
    let temp = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(temp.path().join("wag")).unwrap();
    ledger
        .issue_root(
            WagGrant {
                jti: "root".into(),
                parent_jti: None,
                tool_scopes: ["kernel".into()].into(),
                reversibility: Reversibility::Reversible,
                exp_unix: u64::MAX,
                cost_cap_micro_usd: 100,
            },
            0,
        )
        .unwrap();
    let backend = VmmBackend::new(
        temp.path().join("worker"),
        ledger.clone(),
        host().kernel,
        vec![],
    )
    .unwrap();
    let parent = VmId::new("parent").unwrap();
    backend
        .create(&VmSpec {
            id: parent.clone(),
            grant_jti: "root".into(),
            vcpus: 1,
            memory_bytes: 1 << 20,
            source: None,
            dependency_source: None,
            strip_git_future_history: false,
        })
        .unwrap();
    let run = |vm: &VmId, args: &[&str], cost| {
        let result = backend
            .exec(&ExecRequest {
                vm: vm.clone(),
                grant_jti: "root".into(),
                tool: "kernel".into(),
                reversibility: Reversibility::Reversible,
                argv: args.iter().map(|s| s.to_string()).collect(),
                env: Default::default(),
                timeout_ms: 5000,
                cost_micro_usd: cost,
            })
            .unwrap();
        assert_eq!(result.exit_code, Some(0), "{result:?}");
        result.stdout
    };
    let digest = |vm: &VmId| {
        let ram = run(vm, &["recall"], 0);
        let disk = run(vm, &["cat", "f"], 0);
        Sha256Digest::of(&[ram, vec![0], disk].concat())
    };
    for n in 1..=100 {
        let value = n.to_string();
        run(&parent, &["keep", &value], 0);
        run(&parent, &["write", "f", &value], 0);
        let good = Sha256Digest::of(format!("{value}\0{value}").as_bytes());
        assert_eq!(digest(&parent), good);
        let saved = backend.snapshot(&parent).unwrap();
        run(&parent, &["keep", "changed"], 1);
        run(&parent, &["write", "f", "changed"], 0);
        assert_ne!(digest(&parent), good);
        assert!(!backend.diff(&parent, &saved).unwrap().is_empty());
        backend.rollback(&parent, &saved).unwrap();
        assert!(backend.diff(&parent, &saved).unwrap().is_empty());
        assert_eq!(digest(&parent), good);
        assert_eq!(ledger.status("root").unwrap().spent_micro_usd, n);
        let child = VmId::new(format!("child-{n}")).unwrap();
        backend
            .fork(&ForkRequest {
                parent: parent.clone(),
                child: child.clone(),
                grant_jti: "root".into(),
            })
            .unwrap();
        assert_eq!(digest(&child), good);
        run(&child, &["keep", "child"], 0);
        run(&child, &["write", "f", "child"], 0);
        assert_ne!(digest(&child), good);
        assert_eq!(digest(&parent), good);
        backend.destroy(&child).unwrap();
        backend.release_snapshot(&saved).unwrap();
    }
    backend.destroy(&parent).unwrap();
}
