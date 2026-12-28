// SPDX-License-Identifier: Apache-2.0
//! Injects every fault of `state/fault_catalog.json`, one test for each family. The test
//! binary must be signed with `entitlements.plist`, as `scripts/verify_gate.sh` does.
//!
//! The injectors are in the modules, by the component that they attack. They do not know what
//! the catalog expects: see `ivm_assurance::harness`.

// The host fixtures share guest_elf.rs.
#![allow(clippy::duplicate_mod)]

#[macro_use]
#[path = "../../../ivm-vmm/tests/common/mod.rs"]
mod guest;
#[path = "../../../ivm-lifecycle/tests/common/mod.rs"]
mod fleet_host;
#[path = "../../../ivm-vmm/tests/common/kernel_host.rs"]
mod kernel_host;
#[path = "../../../ivm-supervisor/tests/common/mod.rs"]
mod supervisor_host;

mod disk;
mod fleet;
mod gate;
mod ledger;
mod machine;
mod supervisor;
mod victim;

use std::sync::OnceLock;

use ivm_assurance::catalog::{Catalog, Family, Hazard, Outcome, Scenario};
use ivm_assurance::harness::{self, Injector, Probe, Record, Registry, Report};
use ivm_proto::{ActionableRefusal, RefusalCode, Sha256Digest};

/// What an answer amounts to, whatever was expected.
fn outcome<T>(answer: &Result<T, ActionableRefusal>) -> Outcome {
    match answer {
        Ok(_) => Outcome::Recovered,
        Err(refusal) => match refusal.refusal_code {
            RefusalCode::KillSwitchEngaged => Outcome::Stopped,
            RefusalCode::Unmeasurable | RefusalCode::OutcomeUnknown => Outcome::Held,
            _ => Outcome::Refused,
        },
    }
}

fn code<T>(answer: &Result<T, ActionableRefusal>) -> Option<RefusalCode> {
    answer.as_ref().err().map(|refusal| refusal.refusal_code)
}

fn catalog() -> &'static (Catalog, Sha256Digest) {
    static CATALOG: OnceLock<(Catalog, Sha256Digest)> = OnceLock::new();
    CATALOG.get_or_init(|| Catalog::load(&ivm_assurance::repository()).unwrap())
}

fn registry() -> Registry {
    let all = [
        machine::INJECTORS,
        disk::INJECTORS,
        victim::INJECTORS,
        gate::INJECTORS,
        ledger::INJECTORS,
        fleet::INJECTORS,
        supervisor::INJECTORS,
    ];
    let mut registry = Registry::new();
    for (id, injector) in all.into_iter().flatten() {
        assert!(
            registry.insert(id, *injector).is_none(),
            "{id} is there twice"
        );
    }
    registry
}

/// Inject everything that is registered for `family`, whatever fails, and leave a record.
#[track_caller]
fn all_of(family: Family) {
    let (catalog, digest) = catalog();
    // Nothing is injected before all of it is known to be registered.
    assert_eq!(catalog.defects(&ivm_assurance::repository()), [""; 0]);
    let registry = registry();
    assert_eq!(harness::mismatches(catalog, &registry), [""; 0]);
    let scenarios = catalog.scenarios.iter().filter(|s| s.family == family);
    let records: Vec<Record> = scenarios
        .map(|s| {
            let record = harness::run(s, registry.get(&s.id[..]));
            println!(
                "{} {:?} after {:.1} of {} ms{}",
                record.id,
                record.observed,
                record.elapsed_ms,
                record.deadline_ms,
                if record.failures.is_empty() {
                    ""
                } else {
                    ": FAILED"
                }
            );
            record
        })
        .collect();
    let report = Report {
        catalog: *digest,
        records,
    };
    let name = serde_json::to_value(family).unwrap();
    let name = format!("faults-{}.json", name.as_str().unwrap());
    let path = ivm_assurance::evidence().unwrap().join(name);
    std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    assert!(!report.records.is_empty());
    let failed: Vec<_> = report
        .records
        .iter()
        .filter(|r| !r.failures.is_empty())
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn agents_that_crash_or_loop_disturb_nobody() {
    all_of(Family::AgentCrashOrLoop);
}

#[test]
fn work_goes_on_after_a_vmm_or_the_host_has_died() {
    all_of(Family::VmmCrashOrHostRestart);
}

#[test]
fn management_machines_are_replaced_and_then_ignored() {
    all_of(Family::ManagementVmStop);
}

#[test]
fn lost_links_and_used_up_quotas_lead_to_no_endless_retries() {
    all_of(Family::LinkLossOrApiLimit);
}

#[test]
fn a_full_disk_or_memory_makes_nothing_come_true() {
    let _volume = disk::Volume::mount();
    all_of(Family::DiskOrMemoryExhaustion);
}

#[test]
fn damaged_snapshots_are_refused_and_another_one_is_used() {
    all_of(Family::SnapshotDamagedOrIncompatible);
}

#[test]
fn without_a_verifier_nothing_is_accepted() {
    all_of(Family::VerifierStopped);
}

#[test]
fn results_for_another_purpose_are_not_adopted() {
    all_of(Family::PurposeOrDependencyChange);
}

#[test]
fn rights_and_budgets_that_are_gone_permit_nothing() {
    all_of(Family::RightsRevokedOrBudgetSpent);
}

#[test]
fn duplicates_and_late_results_change_nothing() {
    all_of(Family::DuplicateOrLateSubmission);
}

#[test]
fn effects_without_a_response_are_looked_up_or_held() {
    all_of(Family::LinkLossAfterEffect);
}

#[test]
fn what_was_stopped_stays_so_whatever_is_restored() {
    all_of(Family::RestoreAfterStop);
}

#[test]
fn at_least_a_hundred_different_faults_are_registered_and_each_has_an_injector() {
    let root = ivm_assurance::repository();
    let (catalog, _) = catalog();
    assert_eq!(catalog.defects(&root), [""; 0]);
    assert_eq!(harness::mismatches(catalog, &registry()), [""; 0]);
    for outcome in Outcome::ALL {
        assert!(
            catalog
                .scenarios
                .iter()
                .any(|s| s.expected_outcome == outcome)
        );
    }

    // Controls: what is wrong with a catalog is noticed.
    let broken = |change: &dyn Fn(&mut Catalog)| {
        let mut other = catalog.clone();
        change(&mut other);
        other.defects(&root)
    };
    assert!(broken(&|c| c.scenarios.truncate(99))[0].contains("only 99"));
    // The same fault under another name does not count as another one.
    let renamed = broken(&|c| {
        let mut copy = c.scenarios[0].clone();
        copy.id = "another".into();
        c.scenarios.push(copy);
    });
    assert_eq!(renamed, ["another repeats another one"]);
    let changes: [&dyn Fn(&mut Catalog); 6] = [
        &|c| c.schema.clear(),
        &|c| c.scenarios[1].id = c.scenarios[0].id.clone(),
        &|c| c.scenarios[0].recovery_deadline_ms = 0,
        &|c| c.scenarios[0].target = "crates/nothing.rs".into(),
        &|c| c.scenarios.retain(|s| s.family != Family::RestoreAfterStop),
        &|c| c.scenarios.retain(|s| s.hazard != Hazard::NotGiven),
    ];
    for (n, change) in changes.iter().enumerate() {
        assert!(!broken(*change).is_empty(), "{n}");
    }
    let mut fewer = registry();
    let (id, injector) = fewer.pop_first().unwrap();
    assert_eq!(harness::mismatches(catalog, &fewer).len(), 1, "{id}");
    fewer.insert("F99-01", injector);
    assert_eq!(harness::mismatches(catalog, &fewer).len(), 2);
}

/// Without this, that all scenarios pass would say nothing.
#[test]
fn the_harness_fails_whoever_does_not_do_what_was_registered() {
    let scenario = Scenario {
        expected_outcome: Outcome::Refused,
        recovery_deadline_ms: 20,
        ..catalog().0.scenarios[0].clone()
    };
    fn fine(p: &mut Probe) {
        p.inject();
        p.observe(Outcome::Refused);
        p.control("it works", true);
        p.invariant("nothing has happened", true);
    }
    let run = |injector: Injector| harness::run(&scenario, Some(&injector)).failures;
    assert_eq!(run(fine), [""; 0]);
    let wrong: [(&str, Injector); 9] = [
        ("Recovered", |p| {
            p.inject();
            p.observe(Outcome::Recovered);
            p.control("", true);
            p.invariant("", true);
        }),
        ("took", |p| {
            p.inject();
            std::thread::sleep(std::time::Duration::from_millis(30));
            p.observe(Outcome::Refused);
            p.control("", true);
            p.invariant("", true);
        }),
        ("no outcome", |p| {
            p.inject();
            p.control("", true);
            p.invariant("", true);
        }),
        ("stalled after the fault", |p| {
            p.inject();
            loop {
                std::thread::park();
            }
        }),
        ("nothing was injected", |p| p.observe(Outcome::Refused)),
        ("no control", |p| {
            p.inject();
            p.observe(Outcome::Refused);
            p.invariant("", true);
        }),
        ("no invariant", |p| {
            p.inject();
            p.observe(Outcome::Refused);
            p.control("", true);
        }),
        ("invariant: twice", |p| {
            fine(p);
            p.invariant("twice", false);
        }),
        ("panicked: on purpose", |p| {
            fine(p);
            panic!("on purpose");
        }),
    ];
    for (what, injector) in wrong {
        let failures = run(injector);
        assert!(
            failures.iter().any(|f| f.contains(what)),
            "{what}: {failures:?}"
        );
    }
    assert_eq!(harness::run(&scenario, None).failures.len(), 4);
}
