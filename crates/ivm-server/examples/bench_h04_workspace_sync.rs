// SPDX-License-Identifier: Apache-2.0
//! Run with scripts/bench_h04_workspace_sync.py on an APFS/HVF host.
#![deny(unsafe_code)]

use ivm_driver::clone_tree;
use ivm_guest_init::workspace::pack;
use ivm_proto::{
    ExecRequest, ForkRequest, Reversibility, SandboxBackend, Sha256Digest, VmId, VmSpec, WagGrant,
    WagLedger,
};
use ivm_server::{LinuxVmmBackend, linux_backend::RAM_BYTES};
use serde_json::{Value, json};
use std::{env, fs, path::Path, process::ExitCode};

const DEFAULT_EDITS: &str = "10";
const EDIT_COST: u64 = 1;
const FILES: usize = 5000;
const SIZE: usize = 5243;
const MIN_SOURCES: usize = 120;
const EROFS: &str = r#"test "$IVM_VENDOR_DIR" = /vendor
python3 - <<'PY'
import os, errno
assert os.getuid() == 0
for path in ["/vendor/0", "/vendor/new"]:
    try:
        open(path, "wb")
    except OSError as e:
        assert e.errno == errno.EROFS, e
    else:
        raise AssertionError(path)
print("EROFS")
PY
"#;

#[derive(Default)]
struct Arm {
    bytes: u64,
    micros: Vec<u64>,
    digests: Vec<Sha256Digest>,
    erofs: Vec<bool>,
}

impl Arm {
    fn p95(&self) -> u64 {
        let mut times = self.micros.clone();
        times.sort_unstable();
        times[(95 * times.len()).div_ceil(100) - 1]
    }
}

fn run(hw: &LinuxVmmBackend, root: &Path, separate: bool, edits: usize) -> Arm {
    let mut result = Arm::default();
    let parent = VmId::mint();
    let child = VmId::mint();
    let deps = root.join("full/vendor");
    let source = root.join(if separate { "split" } else { "full" });
    hw.create(&VmSpec {
        id: parent.clone(),
        grant_jti: "bench".into(),
        vcpus: 1,
        memory_bytes: RAM_BYTES as u64,
        source: Some(source),
        dependency_source: separate.then(|| deps.clone()),
        strip_git_future_history: false,
    })
    .unwrap();

    // Keep a single materialization of the immutable seed across comparisons.
    let temp = tempfile::tempdir_in(root).unwrap();
    let paired = temp.path().join("paired");
    if separate {
        fs::create_dir(&paired).unwrap();
        clone_tree(&deps, &paired.join("vendor")).unwrap();
    }
    for i in 0..=edits {
        let vm = if i == edits {
            hw.fork(&ForkRequest {
                parent: parent.clone(),
                child: child.clone(),
                grant_jti: "bench".into(),
            })
            .unwrap();
            &child
        } else {
            &parent
        };
        let live = hw.workspace_root(vm).unwrap();
        // Exercise imports as well as exports. Force the full exchange in
        // the control with an identity rollback outside the timed interval.
        fs::write(live.join("src/input"), i.to_string()).unwrap();
        if !separate && i > 0 {
            let cp = hw.snapshot(vm).unwrap();
            hw.rollback(vm, &cp).unwrap();
            hw.release_snapshot(&cp).unwrap();
        }
        let probe = separate && (i == 0 || i == edits);
        let check = if probe { EROFS } else { "" };
        let cmd = format!(
            "{check}test \"$(cat src/input)\" = {i}; test -s \"${{IVM_VENDOR_DIR:-vendor}}/{i}\"; echo edit-{i} >>src/{i}.py"
        );
        let receipt = hw
            .exec(&ExecRequest {
                vm: vm.clone(),
                grant_jti: "bench".into(),
                tool: "edit".into(),
                reversibility: Reversibility::Reversible,
                argv: vec!["/bin/sh".into(), "-ec".into(), cmd],
                env: Default::default(),
                timeout_ms: 300_000,
                cost_micro_usd: EDIT_COST,
            })
            .unwrap();
        assert_eq!(receipt.exit_code, Some(0), "{receipt:?}");
        if probe {
            result.erofs.push(receipt.stdout == b"EROFS\n");
        }
        assert_eq!(
            fs::read_to_string(live.join(format!("src/{i}.py"))).unwrap(),
            format!("source-{i}\nedit-{i}\n")
        );
        let events = hw.tap_read(vm, 0).unwrap();
        let event = events.last().unwrap();
        assert_eq!(event.hash, receipt.tap_head);
        let stats: Value = serde_json::from_slice(&event.payload).unwrap();
        assert_eq!(stats["delta"], separate && i > 0);
        result.bytes += stats["workspace_input_bytes"].as_u64().unwrap()
            + stats["workspace_output_bytes"].as_u64().unwrap();
        result
            .micros
            .push(stats["workspace_sync_us"].as_u64().unwrap());

        // Materialize the same layout for the independent full-tree oracle.
        let materialized = if separate {
            let roots: Vec<_> = fs::read_dir(&live)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(roots, ["src"]);
            let src = paired.join("src");
            if i > 0 {
                ivm_driver::tree::remove(&src).unwrap();
            }
            clone_tree(&live.join("src"), &src).unwrap();
            &paired
        } else {
            &live
        };
        result
            .digests
            .push(Sha256Digest::of(&pack(materialized).unwrap()));
        eprintln!("{} edit {i}/{edits}", if separate { "B" } else { "A" });
    }
    assert_eq!(
        fs::read_to_string(
            hw.workspace_root(&parent)
                .unwrap()
                .join(format!("src/{edits}.py"))
        )
        .unwrap(),
        format!("source-{edits}\n")
    );
    hw.destroy(&child).unwrap();
    hw.destroy(&parent).unwrap();
    result
}

fn workload(value: &str) -> Option<(usize, u64)> {
    let edits: usize = value.parse().ok()?;
    // Each arm needs a parent probe and a distinct fork probe. The last
    // command reads vendor/{edits}, so the file count also bounds the cost.
    if !(1..FILES).contains(&edits) {
        return None;
    }
    Some((edits, 2 * (edits as u64 + 1) * EDIT_COST))
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let (Some(kernel_path), Some(initrd_path)) = (args.next(), args.next()) else {
        eprintln!("usage: bench_h04_workspace_sync KERNEL INITRD [EDITS]");
        return ExitCode::from(2);
    };
    let value = args.next().unwrap_or_else(|| DEFAULT_EDITS.into());
    let Some((edits, cost_cap_micro_usd)) = value.to_str().and_then(workload) else {
        eprintln!("edits must be between 1 and {}", FILES - 1);
        return ExitCode::from(2);
    };
    let sources = MIN_SOURCES.max(edits + 1);
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let full = root.join("full");
    let split = root.join("split");
    let deps = full.join("vendor");
    fs::create_dir_all(split.join("src")).unwrap();
    for i in 0..sources {
        fs::write(split.join(format!("src/{i}.py")), format!("source-{i}\n")).unwrap();
    }
    clone_tree(&split, &full).unwrap();
    fs::create_dir(&deps).unwrap();
    for i in 0..FILES {
        fs::write(deps.join(i.to_string()), [i as u8; SIZE]).unwrap();
    }
    let seed = pack(&deps).unwrap().len() as u64;
    let ledger = WagLedger::create(root.join("ledger")).unwrap();
    ledger
        .issue_root(
            WagGrant {
                jti: "bench".into(),
                parent_jti: None,
                tool_scopes: ["edit".into()].into(),
                reversibility: Reversibility::Reversible,
                exp_unix: u64::MAX,
                cost_cap_micro_usd,
            },
            0,
        )
        .unwrap();
    let hw = LinuxVmmBackend::new(
        root.join("state"),
        ledger,
        &fs::read(kernel_path).unwrap(),
        &fs::read(initrd_path).unwrap(),
    )
    .unwrap();
    let a = run(&hw, root, false, edits);
    let b = run(&hw, root, true, edits);
    let equal = a.digests == b.digests;
    let reduction = 1.0 - (b.bytes + seed) as f64 / a.bytes as f64;
    let ok = equal && b.erofs == [true, true] && reduction > 0.95 && b.p95() < 50_000;
    println!(
        "{}",
        json!({
            "pass":ok, "backend":"LinuxVmmBackend", "edits":edits,"fork_edits":1,
            "dependency_files":FILES,"dependency_bytes":SIZE*FILES,"source_files":sources,
            "materialized_digests_equal":equal,
            "full":{"workspace_payload_bytes":a.bytes,"p95_sync_us":a.p95(),"sync_us":a.micros,"digests":a.digests},
            "delta":{"workspace_payload_bytes":b.bytes,"seed_bytes":seed,"p95_sync_us":b.p95(),"sync_us":b.micros,"digests":b.digests},
            "erofs_parent":b.erofs[0],"erofs_child":b.erofs[1],
            "payload_reduction_including_seed":reduction
        })
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[test]
fn workload_funds_both_arms_and_bounds_the_fork_index() {
    assert_eq!(workload("1"), Some((1, 4)));
    assert_eq!(workload("50"), Some((50, 102)));
    assert_eq!(workload("4999"), Some((4999, 10_000)));
    for value in ["0", "-1", "5000", "invalid", "18446744073709551615"] {
        assert_eq!(workload(value), None);
    }
}
