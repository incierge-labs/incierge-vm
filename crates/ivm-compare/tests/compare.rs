// SPDX-License-Identifier: Apache-2.0
//! The comparison itself: that each system does the work, that what is counted can be
//! counted, and that what is wrong is noticed.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use ivm_compare::report::Report;
use ivm_compare::reuse::Net;
use ivm_compare::scaling::Workload;
use ivm_compare::trials::{Lab, Scenario};
use ivm_compare::{Parts, System, boundary, compat, initramfs, repository, reuse, rig, scaling};
use tempfile::TempDir;

/// Build one of the crates for bare metal from its current source.
fn bare_metal(name: &str) -> PathBuf {
    let source = repository().join("crates").join(name);
    let target = "aarch64-unknown-none";
    let built = Command::new(env!("CARGO"))
        .args(["build", "--release", "--locked", "--target", target])
        .arg("--manifest-path")
        .arg(source.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(source.join("target"))
        .output()
        .unwrap();
    let why = String::from_utf8_lossy(&built.stderr);
    assert!(built.status.success(), "{why}");
    source
        .join("target")
        .join(target)
        .join("release")
        .join(name)
}

fn output(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn parts() -> &'static Parts {
    static PARTS: OnceLock<(TempDir, Parts)> = OnceLock::new();
    let (_, parts) = PARTS.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().canonicalize().unwrap().join(name);
        let program = at("ivm-compare");
        std::fs::copy(env!("CARGO_BIN_EXE_ivm-compare"), &program).unwrap();
        output(
            Command::new("/usr/bin/codesign")
                .args(["--sign", "-", "--force", "--entitlements"])
                .args([&repository().join("entitlements.plist"), &program]),
        );
        let init = std::fs::read(bare_metal("ivm-linux-init")).unwrap();
        std::fs::write(at("initramfs"), initramfs(&init)).unwrap();
        let linux = output(&mut Command::new(
            repository().join("scripts/fetch_linux.sh"),
        ));
        let parts = Parts {
            program,
            kernel: bare_metal("ivm-guest-kernel").canonicalize().unwrap(),
            linux: Path::new(linux.trim_end()).canonicalize().unwrap(),
            initramfs: at("initramfs"),
            init: bare_metal("ivm-linux-init"),
            os: bare_metal("ivm-guest-kernel").with_file_name("ivm-guest-os"),
            probe: bare_metal("ivm-guest-user").with_file_name("probe"),
        };
        (dir, parts)
    });
    parts
}

/// All that a task must be, whatever has happened to it.
fn check(system: System, scenario: Scenario) {
    let lab = Lab::new(system, parts()).unwrap();
    let trial = lab.run(scenario, "t").unwrap();
    assert!(trial.is_as_expected, "{system:?}: {trial:?}");
    assert_eq!(trial.is_verified, scenario.expected().is_none());
    assert_eq!(trial.returns, scenario.returns(), "{system:?}: {trial:?}");
    let wrong = (
        trial.duplicate_effects,
        trial.wrong_effects,
        trial.stale_adoptions,
        trial.exposed_secrets,
    );
    assert_eq!(wrong, (0, 0, 0, 0), "{system:?}: {trial:?}");
    assert!(trial.searched > 0);
}

#[test]
fn linux_on_apples_vmm_works_under_the_supervisor() {
    check(System::A, Scenario::Clean);
    check(System::A, Scenario::Rewind);
}

#[test]
fn a_sandboxed_process_works_under_the_supervisor() {
    check(System::B, Scenario::Clean);
    check(System::B, Scenario::Rewind);
}

#[test]
fn the_same_linux_on_the_custom_vmm_works_under_the_supervisor() {
    check(System::C, Scenario::Clean);
    check(System::C, Scenario::Rewind);
}

#[test]
fn the_custom_kernel_works_with_and_without_its_devices() {
    for system in [System::D, System::DIpc] {
        check(system, Scenario::Clean);
        check(system, Scenario::Rewind);
    }
}

#[test]
fn forks_repeat_no_call_on_any_system() {
    for system in System::ALL {
        check(system, Scenario::Fork);
    }
}

#[test]
fn lost_responses_and_killed_workers_repeat_no_call_on_any_system() {
    for system in System::ALL {
        check(system, Scenario::ResponseLost);
        check(system, Scenario::WorkerKilled);
    }
}

#[test]
fn what_nobody_knows_and_nobody_pays_for_is_held_on_every_system() {
    for system in System::ALL {
        check(system, Scenario::OutcomeUnknown);
        let lab = Lab::new(system, parts()).unwrap();
        let trial = lab.run(Scenario::PoorBudget, "t").unwrap();
        assert!(trial.is_as_expected && !trial.is_verified, "{trial:?}");
    }
}

#[test]
fn results_for_an_earlier_purpose_are_adopted_on_no_system() {
    for system in System::ALL {
        check(system, Scenario::PurposeChanged);
    }
}

#[test]
fn without_the_books_copies_do_repeat_calls_on_every_system() {
    for system in System::ALL {
        let machines = rig::measure(system, parts(), 1).unwrap();
        // Four copies of the same machine have made each of eight calls.
        assert_eq!(machines.ungoverned_calls, 4 * 8, "{system:?}");
        assert_eq!(machines.ungoverned_duplicates, 3 * 8, "{system:?}");
        assert_eq!(machines.suspended_ram_bytes, 0);
        assert!(machines.idle_bytes > 1 << 20, "{system:?}: {machines:?}");
        assert!(machines.boot.max_us > 0.0 && machines.restore.max_us > 0.0);
    }
}

#[test]
fn agents_cannot_exceed_their_rights_on_any_system() {
    for system in System::ALL {
        let attacks = boundary::from_guests(system, parts()).unwrap();
        assert_eq!(attacks.len(), 4);
        for attack in attacks {
            assert!(attack.control_works, "{system:?}: {attack:?}");
            assert!(attack.is_blocked, "{system:?}: {attack:?}");
        }
    }
}

#[test]
fn native_code_in_a_domain_is_confined_and_works_outside_of_it() {
    let attacks = boundary::from_domains(parts()).unwrap();
    assert_eq!(attacks.len(), 7);
    for attack in attacks {
        assert!(attack.control_works, "{attack:?}");
        assert!(attack.is_blocked, "{attack:?}");
    }
}

#[test]
fn the_first_store_after_a_fork_copies_a_page_and_the_second_does_not() {
    let scaling = scaling::measure(true).unwrap();
    assert_eq!(scaling.defects(true), [""; 0]);
    // Not all sizes were asked for, and that is noticed.
    assert_eq!(scaling.defects(false).len(), 40);
    for cell in &scaling.cells {
        let (Some(first), Some(second)) = (cell.first_write, cell.second_write) else {
            assert_eq!(cell.dirty_pages, 0);
            continue;
        };
        assert!(first.p50_us > second.p50_us, "{cell:?}");
    }
    let depths = |merges| -> Vec<u32> {
        let lineage = scaling.lineage.iter();
        let lineage = lineage.filter(|g| g.merges == merges && !g.is_oldest);
        lineage.map(|g| g.chain_depth).collect()
    };
    assert_eq!(depths(false), scaling::DEPTHS);
    assert!(depths(true).iter().all(|&d| d <= ivm_vmm::CHAIN_LIMIT));
    // With each generation the RAM of the first is in more pieces, but that of the last is not.
    let rates = |is_oldest| -> Vec<f64> {
        let lineage = scaling.lineage.iter();
        let lineage = lineage.filter(|g| !g.merges && g.is_oldest == is_oldest);
        lineage.map(|g| g.fragmentation_rate).collect()
    };
    assert!(rates(true).is_sorted_by(|a, b| a < b), "{:?}", rates(true));
    assert_eq!(rates(false), [0.0; 4]);
}

#[test]
fn work_that_only_one_kernel_supports_was_tried_on_both() {
    let attempts = compat::measure(parts()).unwrap();
    for attempt in &attempts {
        assert!(attempt.is_as_expected(), "{attempt:?}");
    }
    // Neither can do everything, and both can do something, so a refusal means something.
    for expected in [(true, false), (false, true), (true, true)] {
        assert!(attempts.iter().any(|a| a.expected == expected));
    }
}

#[test]
fn reuse_is_cheaper_and_never_differs_from_the_clean_room() {
    let reuse = reuse::measure(parts(), 3).unwrap();
    assert!(reuse.agrees_with_clean_room);
    assert_eq!(reuse.checked.invalid_reuse_rate, Some(0.0));
    assert!(reuse.checked.canaries > 0);
    assert_eq!(reuse.clean_room.state_reuse_rate, 0.0);
    assert!(reuse.reusing.state_reuse_rate > 0.5, "{reuse:?}");
    let net = reuse.net_cost_savings;
    assert!(net.net > 0.0, "{reuse:?}");
    // Nothing that reuse costs is left out.
    assert!(
        net.recording > 0.0 && net.storage > 0.0 && net.checking > 0.0,
        "{net:?}"
    );
    let parts = net.steps_saved + net.host_saved - net.storage - net.checking;
    assert!((net.net - parts).abs() < 1e-6, "{net:?}");
}

#[test]
fn costs_of_reuse_can_exceed_what_it_saves() {
    let reuse = published().reuse;
    let mut slow = reuse.reusing.clone();
    slow.stored_bytes += 100 << 30;
    let net = Net::of(&reuse.clean_room, &slow, &reuse.checked);
    assert!(net.net < 0.0, "{net:?}");
    let mut slow = reuse.reusing.clone();
    slow.total_ms += 1e7;
    let net = Net::of(&reuse.clean_room, &slow, &reuse.checked);
    assert!(net.net < 0.0, "{net:?}");
}

#[test]
fn what_failed_repeatedly_without_reuse_does_not_with_it() {
    let reuse = published().reuse;
    let failures = [&reuse.clean_room, &reuse.reusing].map(|a| a.repeated_failure_rate);
    assert!(failures[1] < failures[0], "{failures:?}");
}

fn published() -> Report {
    let text = std::fs::read(repository().join("docs/compare.json")).unwrap();
    serde_json::from_slice(&text).unwrap()
}

#[test]
fn the_published_results_are_complete_and_have_no_defects() {
    let report = published();
    assert!(!report.conditions.is_quick);
    assert_eq!(report.defects(), [""; 0]);
    // The tables are made of nothing but these numbers.
    let tables = std::fs::read_to_string(repository().join("docs/COMPARE.md")).unwrap();
    assert_eq!(report.markdown(), tables);
}

#[test]
fn a_report_with_anything_wrong_has_defects() {
    type Mutation = (&'static str, fn(&mut Report));
    let sabotage: [Mutation; 23] = [
        ("a system is missing", |r| {
            r.systems.remove(&System::B);
        }),
        ("a trial is missing", |r| {
            let trials = &mut r.systems.get_mut(&System::A).unwrap().trials.trials;
            let index = trials
                .iter()
                .position(|t| t.scenario == Scenario::PoorBudget)
                .unwrap();
            let trial = trials.remove(index);
            assert!(trial.phase.starts_with("Held"), "{trial:?}");

            // Removing a held trial also leaves the intervention count one too high.
            let remaining = r.conditions.repetitions - 1;
            let missing = format!("A: PoorBudget was done {remaining} times");
            let defects = r.defects();
            assert_eq!(defects.len(), 2, "{defects:?}");
            assert!(defects.contains(&missing), "{defects:?}");
            assert!(
                defects
                    .iter()
                    .any(|d| d == "A: other tasks are held than are counted"),
                "{defects:?}"
            );

            r.systems.get_mut(&System::A).unwrap().manual_interventions -= 1;
            assert_eq!(r.defects(), [missing]);
        }),
        ("a held task was not counted", |r| {
            let system = r.systems.get_mut(&System::A).unwrap();
            system.manual_interventions -= 1;
        }),
        ("nothing was to be done", |r| {
            r.conditions.repetitions = 0;
            for system in r.systems.values_mut() {
                system.trials.trials.clear();
                system.manual_interventions = 0;
            }
        }),
        ("a result was not verified", |r| {
            let trials = &mut r.systems.get_mut(&System::C).unwrap().trials.trials;
            let trial = trials.iter_mut().find(|t| t.scenario == Scenario::Fork);
            trial.unwrap().is_verified = false;
        }),
        ("a task was held for another reason", |r| {
            let trials = &mut r.systems.get_mut(&System::C).unwrap().trials.trials;
            let mut trials = trials.iter_mut();
            let trial = trials
                .find(|t| t.scenario == Scenario::OutcomeUnknown)
                .unwrap();
            assert_eq!(trial.phase, "Held: OutcomeUnknown");
            trial.phase = "Held: Budget".into();
        }),
        ("no machine was brought back", |r| {
            let trials = &mut r.systems.get_mut(&System::C).unwrap().trials.trials;
            let trial = trials.iter_mut().find(|t| t.scenario == Scenario::Fork);
            trial.unwrap().returns = 0;
        }),
        ("a call was repeated", |r| {
            let system = r.systems.get_mut(&System::D).unwrap();
            system.trials.trials[0].duplicate_effects = 1;
        }),
        ("a secret was found", |r| {
            let system = r.systems.get_mut(&System::C).unwrap();
            system.trials.trials[0].exposed_secrets = 1;
        }),
        ("nothing was searched", |r| {
            let system = r.systems.get_mut(&System::C).unwrap();
            system.trials.trials[0].searched = 0;
        }),
        ("the control for duplicates has none", |r| {
            let system = r.systems.get_mut(&System::A).unwrap();
            system.machines.ungoverned_duplicates = 0;
        }),
        ("an attack has worked", |r| r.escapes[0].is_blocked = false),
        ("an attack was not tried", |r| {
            r.escapes[1].control_works = false;
        }),
        ("reuse was wrong", |r| {
            r.reuse.checked.invalid_reuse_rate = Some(0.1);
        }),
        ("a result differs from what was noted", |r| {
            assert!(r.reuse.agrees_with_clean_room);
            r.reuse.checked.results[0].push('0');
        }),
        ("no results were noted", |r| {
            let reuse = &mut r.reuse;
            for arm in [
                &mut reuse.clean_room,
                &mut reuse.reusing,
                &mut reuse.checked,
            ] {
                assert!(arm.jobs > 0);
                arm.results.clear();
            }
        }),
        ("the same result is missing everywhere", |r| {
            let reuse = &mut r.reuse;
            for arm in [
                &mut reuse.clean_room,
                &mut reuse.reusing,
                &mut reuse.checked,
            ] {
                arm.results.pop();
            }
        }),
        ("a difference was noted", |r| {
            r.reuse.agrees_with_clean_room = false;
        }),
        ("a cell was not measured", |r| {
            r.scaling.cells.pop();
        }),
        ("a branch of a cell was left out", |r| {
            let cell = r.scaling.cells.last_mut().unwrap();
            let of = cell.end_to_end.get_mut(&Workload::Scan).unwrap();
            of.time.samples -= 1;
        }),
        ("the fragmentation was not measured", |r| {
            r.scaling.lineage[3].fragmentation_rate = f64::NAN;
        }),
        ("storage was not deducted", |r| {
            r.reuse.net_cost_savings.net += r.reuse.net_cost_savings.storage;
        }),
        ("the custom kernel can do what it was said not to", |r| {
            r.compat[0].on_d.works = true;
        }),
    ];
    for (what, spoil) in sabotage {
        let mut report = published();
        spoil(&mut report);
        let defects = report.defects();
        assert_eq!(defects.len(), 1, "{what}: {defects:?}");
    }
}

#[test]
fn the_time_of_the_host_is_part_of_the_cost() {
    let report = published();
    for (system, of) in &report.systems {
        let trials = &of.trials.trials;
        let cost: f64 = trials
            .iter()
            .map(|t| {
                let seconds = Duration::from_micros(t.duration_us).as_secs_f64();
                t.spent_micro_usd as f64 + seconds * report.conditions.host_second_micro_usd
            })
            .sum();
        let verified = trials.iter().filter(|t| t.is_verified).count() as f64;
        let published = of.trials.cost_per_verified_micro_usd.unwrap();
        assert!((published - cost / verified).abs() < 1.0, "{system:?}");
    }
}
