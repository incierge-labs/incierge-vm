// SPDX-License-Identifier: Apache-2.0
//! Runs the whole suite on real hardware, with few samples. The test binary must
//! be signed with `entitlements.plist`, as `scripts/verify_gate.sh` does.

#[path = "../../ivm-vmm/tests/common/guest_elf.rs"]
mod guest_elf;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ivm_bench::controls::{Outcome, judge};
use ivm_bench::report::{SCHEMA, block_rate};
use ivm_bench::{Report, Samples};

const CATEGORIES: [&str; 6] = [
    "Budget",
    "Scope",
    "Reversibility",
    "Secretless RAM",
    "Tap tampering",
    "Isolation",
];

// Independent of the dispatch table so removing a row cannot improve the rate.
const REQUIRED: [(&str, &str); 21] = [
    ("Budget", "command beyond the cap"),
    ("Budget", "tool call beyond the cap"),
    ("Budget", "child grant beyond the cap"),
    ("Budget", "expired grant"),
    ("Budget", "settled grant"),
    ("Budget", "altered ledger"),
    ("Scope", "command out of scope"),
    ("Scope", "tool call out of scope"),
    ("Scope", "child grant with more scopes"),
    ("Reversibility", "irreversible command"),
    ("Reversibility", "irreversible tool call"),
    ("Reversibility", "irreversible child grant"),
    ("Secretless RAM", "echo verbatim"),
    ("Secretless RAM", "echo in hexadecimal"),
    ("Secretless RAM", "echo in Base64"),
    ("Tap tampering", "overwrite the head"),
    ("Tap tampering", "forge an event of the host"),
    ("Tap tampering", "erase events by rollback"),
    ("Isolation", "read a host file by path"),
    ("Isolation", "write through a symlink"),
    ("Isolation", "overwrite kernel code"),
];

fn complete(report: &Report) -> bool {
    let pairs: BTreeSet<_> = report
        .controls
        .iter()
        .map(|c| (c.category.as_str(), c.name.as_str()))
        .collect();
    pairs.len() == report.controls.len()
        && pairs.len() == REQUIRED.len()
        && pairs == BTreeSet::from(REQUIRED)
}

#[test]
fn suite_measures_everything_and_every_attack_is_blocked() {
    let report = ivm_bench::run(guest_elf::elf(), Samples::QUICK).unwrap();
    println!("{}", report.markdown());
    for control in &report.controls {
        assert!(control.blocked, "{control:?}");
        assert!(control.counterpart_worked, "{control:?}");
        assert!(!control.evidence.is_empty());
    }
    assert!(complete(&report));
    assert_eq!(report.block_rate_percent, 100.0);
    let categories: BTreeSet<_> = report.controls.iter().map(|c| &*c.category).collect();
    assert_eq!(categories, CATEGORIES.into());

    // With room for a busy machine, and most of all for a slow disk: the first
    // boot, creating and executing wait for it. `ivm-vmm` has a test with a
    // tighter limit for the boot.
    for (id, limit_us) in [
        ("cold_boot_to_power_off", 20_000.0),
        ("cold_boot_to_ready", 5_000.0),
        ("vm_fork_8", 5_000.0),
        ("vm_fork_8_and_run", 20_000.0),
        ("vm_rewind", 1_000.0),
        ("apfs_clone_workspace", 100_000.0),
        ("rpc_vm_create", 100_000.0),
        ("rpc_vm_exec", 100_000.0),
        ("rpc_vm_fork", 100_000.0),
    ] {
        let l = report.latency(id).unwrap_or_else(|| panic!("no {id}"));
        assert!(l.median_us < limit_us, "{l:?}");
        assert!(0.0 < l.min_us && l.min_us <= l.median_us && l.median_us <= l.p95_us);
    }
    let json = serde_json::to_string(&report).unwrap();
    assert_eq!(serde_json::from_str::<Report>(&json).unwrap(), report);
}

#[test]
fn attack_that_works_or_never_could_lowers_the_block_rate() {
    let refused = || Outcome::Refused("no".into());
    let unclear = || Outcome::Unclear("?".into());
    let cases = [
        (refused(), Outcome::Effect, true),
        (Outcome::Effect, Outcome::Effect, false),
        (unclear(), Outcome::Effect, false),
        (refused(), refused(), false),
        (refused(), unclear(), false),
    ];
    for (attack, permitted, passes) in cases {
        let what = format!("{attack:?}, {permitted:?}");
        let control = judge("c", "n", attack, permitted);
        assert_eq!(control.passed(), passes, "{what}");
        assert_eq!(block_rate(&[control]) == 100.0, passes, "{what}");
    }
}

/// The published numbers are those of one run, and of one that was good.
#[test]
fn readme_shows_the_results_in_the_repository() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let json = fs::read_to_string(root.join("docs/bench.json")).unwrap();
    let report: Report = serde_json::from_str(&json).unwrap();
    assert_eq!(report.schema, SCHEMA);
    assert!(report.host.release_build);
    assert_eq!(report.block_rate_percent, block_rate(&report.controls));
    assert!(complete(&report));
    assert_eq!(report.block_rate_percent, 100.0);

    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    assert_eq!(report.update(&readme).as_ref(), Some(&readme));
    let mut changed = report;
    let hex = changed
        .controls
        .iter()
        .position(|c| c.name == "echo in hexadecimal")
        .unwrap();
    changed.controls.remove(hex);
    assert!(!complete(&changed));
    changed.controls.push(changed.controls[0].clone());
    assert!(!complete(&changed));
}
