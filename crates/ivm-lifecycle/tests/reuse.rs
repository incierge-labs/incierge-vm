// SPDX-License-Identifier: Apache-2.0
//! Using again what earlier jobs have left, and not using it.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use common::{Host, argv, id, job, pure, reach, step};
use ivm_lifecycle::fleet::Fleet;
use ivm_lifecycle::journal::Journal;
use ivm_lifecycle::model::{CheckRecord, Counters, Event, Phase, Verdict, argv_digest};
use ivm_lifecycle::reuse::ReusePolicy;
use ivm_lifecycle::rules::{Knob, Range};
use ivm_lifecycle::spec::{Branch, JobSpec};
use ivm_proto::Sha256Digest;

/// Far more than what reusing something can cost.
const EXPENSIVE: u64 = 5_000;

fn host(canary_every: u32) -> Host {
    let mut host = Host::new();
    host.config.rules = [(Knob::CanaryEvery, Range::exactly(canary_every))].into();
    host
}

fn source(host: &Host) -> PathBuf {
    let source = host.dir.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("lock"), "1").unwrap();
    fs::write(source.join("code"), "a").unwrap();
    source
}

/// Three steps of setup, and work that needs what they have done to RAM and files.
fn with_setup(name: &str, source: PathBuf) -> JobSpec {
    let mut spec = job(name, "x");
    spec.step_cost_micro_usd = EXPENSIVE;
    spec.cost_cap_micro_usd = EXPENSIVE * 20;
    spec.source = Some(source);
    spec.lockfile = Some("lock".into());
    spec.setup = ["keep installed", "write deps 1", "echo built"]
        .map(argv)
        .into();
    spec.work = vec![step("recall"), step("cat deps"), step("write out x")];
    spec
}

/// Run a job to its end. Returns what it has cost, and what has changed.
fn run(host: &Host, fleet: &Fleet, spec: JobSpec) -> (u64, Counters) {
    let (spent, before) = (host.spent(), fleet.status().counters);
    let name = spec.id.as_str().to_string();
    fleet.submit(spec).unwrap();
    reach(fleet, &name, Phase::Done);
    assert!(fleet.wait(common::PLENTY, |_| host.reserved() == 0));
    let after = fleet.status().counters;
    let change = Counters {
        state_reuses: after.state_reuses - before.state_reuses,
        state_partial: after.state_partial - before.state_partial,
        state_full: after.state_full - before.state_full,
        computations: after.computations - before.computations,
        computations_reused: after.computations_reused - before.computations_reused,
        canaries: after.canaries - before.canaries,
        invalid_reuses: after.invalid_reuses - before.invalid_reuses,
        net_saved_us: after.net_saved_us - before.net_saved_us,
        repeated_failures: after.repeated_failures - before.repeated_failures,
    };
    ((host.spent() - spent) / EXPENSIVE, change)
}

#[test]
fn a_setup_is_reused_as_far_as_it_is_the_same() {
    let host = host(64);
    let fleet = host.open();
    let source = source(&host);
    let base = with_setup("first", source.clone());
    let named = |name: &str| JobSpec {
        id: id(name),
        ..base.clone()
    };
    // Setup, work and the verifier.
    let (commands, change) = run(&host, &fleet, base.clone());
    assert_eq!((commands, change.state_full), (7, 1));

    let (commands, change) = run(&host, &fleet, named("same"));
    assert_eq!((commands, change.state_reuses), (4, 1));
    assert!(change.net_saved_us > 0);

    let mut longer = named("longer");
    longer.setup.push(argv("echo more"));
    let (commands, change) = run(&host, &fleet, longer);
    assert_eq!((commands, change.state_partial), (5, 1));

    // Whoever does not want any gets none, and leaves none.
    let mut clean = named("clean");
    clean.reuse = ReusePolicy::NoReuse;
    clean.setup.push(argv("echo clean"));
    let known = fleet.state().prefixes.len();
    let (commands, change) = run(&host, &fleet, clean);
    assert_eq!((commands, change.state_full), (8, 0));
    assert_eq!(fleet.state().prefixes.len(), known);

    // Another step, other variables, other code, other dependencies: all else is new.
    let mut other = named("other-step");
    other.setup[0] = argv("keep otherwise");
    assert_eq!(run(&host, &fleet, other).0, 7);
    let mut other = named("other-env");
    other.env.insert("A".into(), "1".into());
    assert_eq!(run(&host, &fleet, other).0, 7);
    fs::write(source.join("lock"), "2").unwrap();
    assert_eq!(run(&host, &fleet, named("other-lock")).0, 7);
    fs::write(source.join("lock"), "1").unwrap();
    assert_eq!(run(&host, &fleet, named("as-before")).0, 4);

    // If it is damaged, that is noticed, and it is done again.
    let state = fleet.state();
    for prefix in state.prefixes.values() {
        let ram = host.path("images").join(&prefix.image).join("ram");
        let mut bytes = fs::read(&ram).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::remove_file(&ram).unwrap();
        fs::write(&ram, bytes).unwrap();
    }
    let (commands, change) = run(&host, &fleet, named("damaged"));
    assert_eq!((commands, change.state_reuses), (7, 0));
    assert_eq!(run(&host, &fleet, named("repaired")).0, 4);

    // A damaged boot baseline must also force a clean setup.
    for prefix in fleet.state().prefixes.values() {
        let path = host.path("images").join(&prefix.image).join("boot-stack");
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 1;
        fs::write(path, bytes).unwrap();
    }
    let (commands, change) = run(&host, &fleet, named("bad-baseline"));
    assert_eq!((commands, change.state_reuses), (7, 0));
    assert_eq!(run(&host, &fleet, named("new-baseline")).0, 4);
}

#[test]
fn what_is_cheap_is_done_again() {
    let host = host(64);
    let fleet = host.open();
    let mut spec = with_setup("first", source(&host));
    spec.step_cost_micro_usd = 0;
    // To write this much to the disk takes far longer than to have the guest do it.
    spec.heap_bytes = 128 * common::MIB;
    spec.setup = vec![argv("fill 8192 1")];
    spec.work = vec![step("write out x")];
    fleet.submit(spec.clone()).unwrap();
    reach(&fleet, "first", Phase::Done);
    // Once it is known what reuse costs, it is not worth it.
    spec.id = id("second");
    spec.setup = vec![argv("fill 8192 2")];
    fleet.submit(spec.clone()).unwrap();
    reach(&fleet, "second", Phase::Done);
    spec.id = id("third");
    fleet.submit(spec).unwrap();
    reach(&fleet, "third", Phase::Done);
    let counters = fleet.status().counters;
    assert_eq!((counters.state_full, counters.state_reuses), (3, 0));
}

#[test]
fn a_fresh_branch_starts_from_scratch() {
    let host = host(64);
    let fleet = host.open();
    let mut spec = with_setup("first", source(&host));
    run(&host, &fleet, spec.clone());
    spec.id = id("second");
    // The root reuses the setup, and leaves a file and a computation.
    spec.work = vec![step("write seen 1"), pure("cat code")];
    let branch = |steps: &[&str], fresh| Branch {
        steps: [
            steps.iter().map(|l| step(l)).collect(),
            vec![pure("cat code")],
        ]
        .concat(),
        fresh,
        ..Branch::default()
    };
    spec.branches = vec![
        branch(&["recall", "cat seen"], true),
        branch(&["recall", "cat seen", "write out x"], false),
        branch(&["recall", "write out x"], true),
    ];
    let (commands, change) = run(&host, &fleet, spec);
    let state = fleet.state();
    let verdict = |n: u32| state.nodes[&format!("second-1-{n}")].verdict;
    assert_eq!(verdict(0), Verdict::Failed, "it has never seen the root");
    assert_eq!(verdict(1), Verdict::Accepted);
    assert_eq!(verdict(2), Verdict::Passed);
    // Only the root has reused the setup, and only the copy of it the computation.
    assert_eq!((change.state_reuses, change.state_full), (1, 0));
    assert_eq!((change.computations, change.computations_reused), (3, 1));
    // The root, its copy, the fresh ones with a setup each, and the verifier.
    assert_eq!(commands, 2 + 3 + (3 + 2) + (3 + 3) + 1);
}

#[test]
fn a_fresh_branch_runs_the_checks_in_the_order_that_was_declared() {
    let host = host(64);
    drop(host.open());
    let checks = ["cat a", "cat b"].map(argv);
    // The second was found to be the better one.
    let record = |failures, total_us| CheckRecord {
        runs: 10,
        failures,
        total_us,
    };
    let records = [
        (argv_digest(&checks[0]), record(0, 1_000_000)),
        (argv_digest(&checks[1]), record(10, 10)),
    ];
    let journal = Journal::open::<Event>(&host.path("journal"))
        .unwrap()
        .journal;
    let checked = Event::Checked(records.into());
    journal.wait(journal.enqueue(&checked).unwrap()).unwrap();
    drop(journal);

    let fleet = host.open();
    let mut spec = job("first", "x");
    spec.check = checks.to_vec();
    spec.branches = [true, false]
        .map(|fresh| Branch {
            steps: vec![step("echo nothing")],
            fresh,
            ..Branch::default()
        })
        .into();
    fleet.submit(spec).unwrap();
    reach(&fleet, "first", Phase::Held);
    // Both would fail, so the one that has is the one that came first.
    let nodes = fleet.state().nodes;
    assert_eq!(nodes["first-1-0"].check, checks[..1]);
    // Control: the other branch goes by what was learned.
    assert_eq!(nodes["first-1-1"].check, checks[1..]);
}

#[test]
fn computations_are_skipped_if_all_they_have_read_is_the_same() {
    let host = host(64);
    let fleet = host.open();
    let source = source(&host);
    let mut base = job("first", "x");
    base.step_cost_micro_usd = EXPENSIVE;
    base.cost_cap_micro_usd = EXPENSIVE * 20;
    base.source = Some(source.clone());
    // One depends on `code`, one on nothing, and one on something that is not there.
    base.work = vec![
        pure("cat code"),
        pure("write built 1"),
        step("cat built"),
        step("write out x"),
    ];
    let named = |name: &str| JobSpec {
        id: id(name),
        ..base.clone()
    };
    let reused = |name: &str| {
        let (commands, change) = run(&host, &fleet, named(name));
        assert_eq!(change.computations, 2);
        // The others and the verifier always run.
        assert_eq!(commands, 5 - change.computations_reused, "{name}");
        change.computations_reused
    };
    assert_eq!(reused("first"), 0);
    assert_eq!(reused("same"), 2, "and what they have written is there");
    fs::write(source.join("unrelated"), "1").unwrap();
    assert_eq!(reused("unrelated"), 2);
    fs::write(source.join("code"), "b").unwrap();
    assert_eq!(reused("changed"), 1);
    assert_eq!(reused("changed-again"), 2);
    fs::write(source.join("code"), "a").unwrap();
    assert_eq!(reused("both-are-known"), 2);
    assert_eq!(fleet.status().counters.invalid_reuses, 0);
}

#[test]
fn canaries_find_wrong_results_and_end_their_use() {
    let host = host(1);
    let mut spec = job("first", "x");
    spec.step_cost_micro_usd = EXPENSIVE;
    spec.cost_cap_micro_usd = EXPENSIVE * 20;
    spec.work = vec![pure("write out x")];
    let named = |name: &str| JobSpec {
        id: id(name),
        ..spec.clone()
    };
    let fleet = host.open();
    run(&host, &fleet, spec.clone());
    let (_, change) = run(&host, &fleet, named("second"));
    assert_eq!((change.computations_reused, change.canaries), (1, 1));
    assert_eq!(change.invalid_reuses, 0);
    let state = fleet.state();
    drop(fleet);

    // Something that is well recorded, and wrong: the output is said to be the file.
    let (key, memos) = state.memos.iter().next().unwrap();
    let mut memo = memos[0].clone();
    let wrong = Sha256Digest::of(b"wrong");
    memo.writes = BTreeMap::from([("out".to_string(), Some(wrong))]);
    fs::write(host.path("artifacts").join(wrong.to_string()), "wrong").unwrap();
    let journal = Journal::open::<Event>(&host.path("journal"))
        .unwrap()
        .journal;
    let poison = Event::MemoStored { key: *key, memo };
    journal.wait(journal.enqueue(&poison).unwrap()).unwrap();
    drop(journal);

    let fleet = host.open();
    let (_, change) = run(&host, &fleet, named("third"));
    assert_eq!((change.canaries, change.invalid_reuses), (1, 1));
    let job = fleet.job(&id("third")).unwrap();
    assert_eq!(job.epoch.0, 2, "it has started again without");
    assert!(fleet.state().memos.is_empty());
    let (_, change) = run(&host, &fleet, named("fourth"));
    assert_eq!(change.computations_reused, 0);
    drop(fleet);
    // That was learned for this kernel, and a restart does not change it.
    let fleet = host.open();
    let rule = fleet.state().rules.resolve(Knob::ReuseMemo, None);
    assert_eq!(rule.value, 0);
    drop(fleet);
    let mut upgraded = host.config.clone();
    // What follows the segments of an ELF file is not loaded.
    upgraded.kernel.push(0);
    let fleet = Fleet::open(upgraded).unwrap();
    let rule = fleet.state().rules.resolve(Knob::ReuseMemo, None);
    assert_eq!(rule.value, 1);
}

#[test]
fn forced_reuse_stops_for_other_keys_until_the_kernel_changes() {
    for knob in [Knob::ReuseMemo, Knob::ReusePrefix] {
        let mut host = host(2);
        host.config.rules.insert(knob, Range::exactly(1));
        let prefix = knob == Knob::ReusePrefix;
        let source = source(&host);
        let spec = |name: &str, other: bool| {
            if prefix {
                let mut spec = with_setup(name, source.clone());
                if other {
                    spec.setup[1] = argv("write deps 2");
                }
                spec
            } else {
                let mut spec = job(name, if other { "y" } else { "x" });
                spec.step_cost_micro_usd = EXPENSIVE;
                spec.cost_cap_micro_usd = EXPENSIVE * 20;
                spec.work = vec![pure(if other { "write out y" } else { "write out x" })];
                spec
            }
        };
        let fleet = host.open();
        run(&host, &fleet, spec("first", false));
        let first = fleet.state();
        run(&host, &fleet, spec("other", true));
        let hits = |c: &Counters| c.computations_reused + c.state_reuses + c.state_partial;
        let (warm, change) = run(&host, &fleet, spec("unchecked", true));
        assert_eq!((hits(&change), change.canaries), (1, 0));
        let state = fleet.state();
        drop(fleet);

        // Put the other key's intact result under the first key for the checked hit.
        let poison = if prefix {
            let key = *first.prefixes.keys().next().unwrap();
            let (_, other) = state.prefixes.iter().find(|(k, _)| **k != key).unwrap();
            Event::PrefixStored {
                key,
                prefix: other.clone(),
                image: state.images[&other.image].clone(),
            }
        } else {
            let key = *first.memos.keys().next().unwrap();
            let (_, other) = state.memos.iter().find(|(k, _)| **k != key).unwrap();
            Event::MemoStored {
                key,
                memo: other[0].clone(),
            }
        };
        let journal = Journal::open::<Event>(&host.path("journal"))
            .unwrap()
            .journal;
        journal.wait(journal.enqueue(&poison).unwrap()).unwrap();
        drop(journal);
        let fleet = host.open();
        let (_, change) = run(&host, &fleet, spec("checked", false));
        assert_eq!(
            (hits(&change), change.canaries, change.invalid_reuses),
            (1, 1, 1)
        );
        assert_eq!(fleet.job(&id("checked")).unwrap().epoch.0, 2);
        let cold = if prefix { 7 } else { 2 };
        let blocked = |fleet: &Fleet, name| {
            let state = fleet.state();
            assert_eq!(state.rules.resolve(knob, None).value, 1);
            assert_eq!(state.rules.adaptive(knob).unwrap().value, 0);
            assert_eq!(state.memos.len() + state.prefixes.len(), 1);
            let (commands, change) = run(&host, fleet, spec(name, true));
            assert_eq!((commands, hits(&change), change.canaries), (cold, 0, 0));
        };
        blocked(&fleet, "blocked");
        drop(fleet);
        let fleet = host.open();
        blocked(&fleet, "reopened");
        drop(fleet);

        // The trailing byte changes the kernel digest without changing any ELF segment.
        host.config.kernel.push(0);
        let fleet = host.open();
        assert!(fleet.state().rules.adaptive(knob).is_none());
        assert_eq!(run(&host, &fleet, spec("new-kernel", true)).0, cold);
        let (commands, change) = run(&host, &fleet, spec("eligible", true));
        assert_eq!((commands, hits(&change), change.canaries), (warm, 1, 0));
    }
}

#[test]
fn canaries_also_check_what_a_setup_has_led_to() {
    let host = host(1);
    let fleet = host.open();
    let source = source(&host);
    let first = with_setup("first", source.clone());
    let mut other = with_setup("other", source);
    other.setup[1] = argv("write deps 2");
    run(&host, &fleet, first.clone());
    let (_, change) = run(
        &host,
        &fleet,
        JobSpec {
            id: id("second"),
            ..first.clone()
        },
    );
    assert_eq!((change.state_reuses, change.canaries), (1, 1));
    assert_eq!(change.invalid_reuses, 0);
    let known = fleet.state().prefixes;
    run(&host, &fleet, other);
    let state = fleet.state();
    drop(fleet);

    // An image that is intact, and the wrong one.
    let (key, _) = known.iter().next().unwrap();
    let (_, wrong) = state.prefixes.iter().find(|(k, _)| *k != key).unwrap();
    let poison = Event::PrefixStored {
        key: *key,
        prefix: wrong.clone(),
        image: state.images[&wrong.image].clone(),
    };
    let journal = Journal::open::<Event>(&host.path("journal"))
        .unwrap()
        .journal;
    journal.wait(journal.enqueue(&poison).unwrap()).unwrap();
    drop(journal);
    let fleet = host.open();
    let third = JobSpec {
        id: id("third"),
        ..first
    };
    let (_, change) = run(&host, &fleet, third);
    assert_eq!((change.canaries, change.invalid_reuses), (1, 1));
    assert_eq!(fleet.job(&id("third")).unwrap().epoch.0, 2);
    assert!(!fleet.state().rules.is_on(Knob::ReusePrefix));
}

#[test]
fn prefix_canaries_compare_ram_before_the_suffix_changes_it() {
    let host = host(1);
    let fleet = host.open();
    let first = with_setup("first", source(&host));
    run(&host, &fleet, first.clone());
    let state = fleet.state();
    let (key, original) = state.prefixes.iter().next().unwrap();

    // The prefix agrees. The extra step intentionally replaces its note.
    let mut longer = first.clone();
    longer.id = id("longer");
    longer.setup.push(argv("keep replaced"));
    let (_, change) = run(&host, &fleet, longer);
    assert_eq!((change.state_partial, change.canaries), (1, 1));
    assert_eq!(change.invalid_reuses, 0);

    // Both setups succeed and write the very same files. Only the value
    // that recall will read from the guest is wrong.
    let mut other = first.clone();
    other.id = id("other");
    other.setup[0] = argv("keep different");
    let known = fleet.state().prefixes;
    run(&host, &fleet, other);
    let after = fleet.state();
    drop(fleet);
    let (_, wrong) = after
        .prefixes
        .iter()
        .find(|(k, _)| !known.contains_key(*k))
        .unwrap();
    let image = &after.images[&wrong.image];
    assert_eq!(image.tree, state.images[&original.image].tree);
    let poison = Event::PrefixStored {
        key: *key,
        prefix: wrong.clone(),
        image: image.clone(),
    };
    let journal = Journal::open::<Event>(&host.path("journal"))
        .unwrap()
        .journal;
    journal.wait(journal.enqueue(&poison).unwrap()).unwrap();
    drop(journal);

    let fleet = host.open();
    let mut next = first;
    next.id = id("next");
    let (_, change) = run(&host, &fleet, next);
    assert_eq!(
        (change.state_reuses, change.canaries, change.invalid_reuses),
        (1, 1, 1)
    );
    assert_eq!(fleet.job(&id("next")).unwrap().epoch.0, 2);
    assert!(!fleet.state().prefixes.contains_key(key));
    assert!(!fleet.state().rules.is_on(Knob::ReusePrefix));
}

#[test]
fn what_has_failed_before_helps_whoever_tries_next() {
    let host = host(64);
    let fleet = host.open();
    let mut first = job("first", "x");
    first.subject = Some("bug-1".into());
    first.premises = [("api".to_string(), "1".to_string())].into();
    // It works in one place, and not where there is something in the way.
    first.work = vec![step("keep context"), step("write state 1")];
    first.branches = vec![Branch {
        steps: vec![step("write out bad")],
        ..Branch::default()
    }];
    first.check = vec![argv("cat fixed")];
    fleet.submit(first.clone()).unwrap();
    let held = reach(&fleet, "first", Phase::Held);
    assert!(held.reason.contains("cat"), "{}", held.reason);
    let node = fleet.state().nodes["first-1-0"].clone();
    assert_eq!(node.verdict, Verdict::Failed);
    assert_eq!(node.checkpoint, {
        let state = fleet.state();
        node.image.as_ref().map(|name| state.images[name].ram)
    });

    // Another job for the same thing, which is satisfied with less, is refused where
    // the first has failed.
    let mut second = job("second", "x");
    second.subject = first.subject.clone();
    second.premises = first.premises.clone();
    second.work = vec![step("write out x")];
    fleet.submit(second.clone()).unwrap();
    let held = reach(&fleet, "second", Phase::Held);
    assert!(held.reason.contains("first-1-0"), "{}", held.reason);
    // Under other premises, or for something else, that says nothing.
    second.id = id("third");
    second.premises.insert("api".into(), "2".into());
    fleet.submit(second).unwrap();
    reach(&fleet, "third", Phase::Done);

    // The same attempt once more goes last, fails again, and is counted.
    let mut again = first.clone();
    again.id = id("again");
    again.branches.push(Branch {
        steps: vec![step("write out x"), step("write fixed 1")],
        ..Branch::default()
    });
    again.branches.swap(0, 1);
    fleet.submit(again).unwrap();
    // The oracle does not have `fixed`, so nobody gets past it.
    reach(&fleet, "again", Phase::Held);
    assert_eq!(fleet.status().counters.repeated_failures, 1);

    // Now the premise has changed, and somebody goes on from where it was tried, with
    // all that was known then.
    let mut resumed = job("resumed", "x");
    resumed.from = Some("first-1-0".into());
    resumed.work = vec![step("recall"), step("cat state"), step("write out x")];
    fleet.submit(resumed).unwrap();
    reach(&fleet, "resumed", Phase::Done);
    // The log can start over with the state alone.
    assert!(fleet.wait(common::PLENTY, |state| {
        let mut grants = state.jobs.values().flat_map(|j| j.grants.values());
        grants.all(Option::is_some)
    }));
    let state = fleet.state();
    drop(fleet);
    let mut opened = Journal::open::<Event>(&host.path("journal")).unwrap();
    let all = Event::State(Box::new(state.clone()));
    opened.journal.rotate(&all).unwrap();
    drop(opened);
    let fleet = host.open();
    assert_eq!(fleet.state(), state);
    assert!(fleet.history().unwrap().len() > 10, "nothing is forgotten");
    // The record stays when the machine is gone.
    drop(fleet);
    let mut config = host.config.clone();
    config.retention.warm_ms = 0;
    let fleet = Fleet::open(config).unwrap();
    assert_eq!(host.count("images"), 0);
    let cold = &fleet.state().nodes["first-1-0"];
    assert_eq!(
        (cold.image.as_ref(), cold.checkpoint),
        (None, node.checkpoint)
    );
    let mut late = job("late", "x");
    late.from = Some("first-1-0".into());
    fleet.submit(late).unwrap();
    let held = reach(&fleet, "late", Phase::Held);
    assert!(held.reason.contains("not kept"), "{}", held.reason);
}

#[test]
fn reuse_is_scoped_to_subject_and_external_premises() {
    let host = host(64);
    let fleet = host.open();
    let mut spec = with_setup("original", source(&host));
    spec.work.push(pure("cat code"));
    for (name, subject, version, expected) in [
        ("original", "one", "1", 0),
        ("hit", "one", "1", 1),
        ("updated", "one", "2", 0),
        ("different", "two", "2", 0),
    ] {
        spec.id = id(name);
        spec.subject = Some(subject.into());
        spec.premises.insert("service".into(), version.into());
        let (_, delta) = run(&host, &fleet, spec.clone());
        assert_eq!(
            (delta.state_reuses, delta.computations_reused),
            (expected, expected)
        );
    }
    let mut clean = job("clean", "x");
    clean.from = Some("original-1-0".into());
    clean.reuse = ReusePolicy::NoReuse;
    assert!(fleet.submit(clean).is_err());
}

/// Submit a job that has to be held, and return why. Nothing of it may be published.
/// Whatever becomes of it, `check` has to pass first.
#[track_caller]
fn held(host: &Host, fleet: &Fleet, spec: JobSpec, check: impl Fn()) -> String {
    let (id, name) = (spec.id.clone(), spec.id.as_str().to_string());
    fleet.submit(spec).unwrap();
    assert!(fleet.wait(common::PLENTY, |state| state.jobs[&id].phase.is_final()));
    check();
    let job = reach(fleet, &name, Phase::Held);
    assert!(!host.path("results/final").join(&name).exists());
    job.reason
}

/// Puts a link into a source.
type Link<'a> = &'a dyn Fn(PathBuf);

/// Files next to the workspaces, and what must be there at the end.
fn victims(host: &Host) -> (PathBuf, impl Fn() + use<>) {
    let dir = host.dir.path().join("victims");
    fs::create_dir(&dir).unwrap();
    for name in ["out", "f"] {
        fs::write(dir.join(name), "host").unwrap();
    }
    let checked = dir.clone();
    let check = move || {
        assert_eq!(fs::read(checked.join("out")).unwrap(), b"host");
        assert_eq!(fs::read(checked.join("f")).unwrap(), b"host");
        assert_eq!(fs::read_dir(&checked).unwrap().count(), 2);
    };
    (dir, check)
}

#[test]
fn a_replay_does_not_write_through_links() {
    let host = host(64);
    let fleet = host.open();
    let (victims, check_victims) = victims(&host);
    let clean = host.dir.path().join("clean");
    fs::create_dir_all(clean.join("d")).unwrap();
    let mut base = job("first", "x");
    base.step_cost_micro_usd = EXPENSIVE;
    base.cost_cap_micro_usd = EXPENSIVE * 20;
    base.max_attempts = 1;
    let sources: [(&str, Link); 4] = [
        ("file", &|s| {
            fs::create_dir(s.join("d")).unwrap();
            symlink(victims.join("out"), s.join("d/out")).unwrap();
        }),
        ("dangling", &|s| {
            fs::create_dir(s.join("d")).unwrap();
            symlink(victims.join("new"), s.join("d/out")).unwrap();
        }),
        ("parent", &|s| symlink(&victims, s.join("d")).unwrap()),
        ("inside", &|s| {
            fs::create_dir(s.join("real")).unwrap();
            symlink("real", s.join("d")).unwrap();
        }),
    ];
    base.artifact = "d/out".into();
    base.verify.argv = argv("cat d/out");
    base.work = vec![pure("write d/out x")];
    let from = |name: &str, source: &PathBuf| JobSpec {
        id: id(name),
        source: Some(source.clone()),
        ..base.clone()
    };
    let (_, change) = run(&host, &fleet, from("first", &clean));
    assert_eq!((change.computations, change.computations_reused), (1, 0));
    let (_, change) = run(&host, &fleet, from("same", &clean));
    assert_eq!(change.computations_reused, 1, "it is there to be replayed");
    for (name, link) in sources {
        let source = host.dir.path().join(format!("source-{name}"));
        fs::create_dir(&source).unwrap();
        link(source.clone());
        let before = fleet.status().counters;
        let why = held(&host, &fleet, from(name, &source), &check_victims);
        // What the device says to the guest: `PATH_DENIED`.
        assert!(why.contains("error -3"), "{name}: {why}");
        let after = fleet.status().counters;
        assert_eq!(after.computations_reused, before.computations_reused);
    }
    assert!(!host.dir.path().join("source-inside/real/out").exists());
    // The entry was not to blame.
    let (_, change) = run(&host, &fleet, from("again", &clean));
    assert_eq!(change.computations_reused, 1);
}

#[test]
fn a_replay_neither_reads_nor_removes_through_links() {
    let host = host(64);
    let fleet = host.open();
    let clean = host.dir.path().join("clean");
    fs::create_dir_all(clean.join("d")).unwrap();
    fs::write(clean.join("d/f"), "same").unwrap();
    // Everything is inside of the workspace, with the same contents.
    let linked = host.dir.path().join("linked");
    fs::create_dir_all(linked.join("real")).unwrap();
    fs::write(linked.join("real/f"), "same").unwrap();
    symlink("real", linked.join("d")).unwrap();
    for (n, line) in ["cat d/f", "rm d/f"].into_iter().enumerate() {
        let mut spec = job("any", "x");
        spec.step_cost_micro_usd = EXPENSIVE;
        spec.cost_cap_micro_usd = EXPENSIVE * 20;
        spec.max_attempts = 1;
        spec.work = vec![pure(line), step("write out x")];
        let from = |name: &str, source: &PathBuf| JobSpec {
            id: id(&format!("{name}-{n}")),
            source: Some(source.clone()),
            ..spec.clone()
        };
        run(&host, &fleet, from("first", &clean));
        let (_, change) = run(&host, &fleet, from("same", &clean));
        assert_eq!(change.computations_reused, 1, "{line}");
        let why = held(&host, &fleet, from("linked", &linked), || {});
        assert!(why.contains("error -3"), "{line}: {why}");
    }
}

#[test]
fn a_replay_that_fails_leaves_nothing_behind() {
    let host = host(64);
    let mut spec = job("first", "x");
    spec.step_cost_micro_usd = EXPENSIVE;
    spec.cost_cap_micro_usd = EXPENSIVE * 20;
    spec.work = vec![pure("write out x")];
    let fleet = host.open();
    run(&host, &fleet, spec.clone());
    let state = fleet.state();
    drop(fleet);
    // An entry that writes `a`, and then where nothing can be created, which only
    // turns out when it is tried.
    let (key, memos) = state.memos.iter().next().unwrap();
    let mut memo = memos[0].clone();
    let digest = memo.writes["out"];
    memo.writes = ["a", "locked/b"].map(|p| (p.to_string(), digest)).into();
    let poison = Event::MemoStored { key: *key, memo };
    let journal = Journal::open::<Event>(&host.path("journal"))
        .unwrap()
        .journal;
    journal.wait(journal.enqueue(&poison).unwrap()).unwrap();
    drop(journal);

    let source = host.dir.path().join("source");
    fs::create_dir_all(source.join("locked")).unwrap();
    let locked = std::os::unix::fs::PermissionsExt::from_mode(0o555);
    fs::set_permissions(source.join("locked"), locked).unwrap();
    let fleet = host.open();
    spec.source = Some(source);
    spec.max_attempts = 1;
    spec.id = id("second");
    let (_, change) = run(&host, &fleet, spec.clone());
    assert_eq!((change.computations, change.computations_reused), (1, 0));
    drop(fleet);

    // The same once more, for a job that would notice.
    let journal = Journal::open::<Event>(&host.path("journal"))
        .unwrap()
        .journal;
    journal.wait(journal.enqueue(&poison).unwrap()).unwrap();
    drop(journal);
    let fleet = host.open();
    spec.id = id("third");
    spec.work.push(step("cat a"));
    let why = held(&host, &fleet, spec, || {});
    assert!(why.contains("error -4"), "{why}");
}

#[test]
fn artifacts_are_not_tried_through_links() {
    let host = host(64);
    let fleet = host.open();
    let (victims, check_victims) = victims(&host);
    let sources: [(&str, Option<Link>); 4] = [
        ("none", None),
        (
            "file",
            Some(&|s| {
                fs::create_dir(s.join("d")).unwrap();
                symlink(victims.join("out"), s.join("d/out")).unwrap();
            }),
        ),
        ("parent", Some(&|s| symlink(&victims, s.join("d")).unwrap())),
        (
            "inside",
            Some(&|s| {
                fs::create_dir(s.join("real")).unwrap();
                symlink("real", s.join("d")).unwrap();
            }),
        ),
    ];
    let clean = host.dir.path().join("clean");
    fs::create_dir_all(clean.join("d")).unwrap();
    for (name, link) in sources {
        let source = host.dir.path().join(format!("source-{name}"));
        fs::create_dir(&source).unwrap();
        if let Some(link) = link {
            link(source.clone());
        }
        // It fails since there is no artifact, and its machine is kept.
        let mut failing = job(&format!("{name}-failing"), "x");
        failing.artifact = "d/out".into();
        failing.verify.argv = argv("cat d/out");
        failing.subject = Some(name.into());
        failing.source = Some(source);
        failing.branches = vec![Branch {
            steps: vec![step("echo nothing")],
            ..Branch::default()
        }];
        failing.check = vec![argv("cat d/out")];
        let mut next = failing.clone();
        held(&host, &fleet, failing, &check_victims);
        let node = format!("{name}-failing-1-0");
        assert!(fleet.state().nodes[&node].image.is_some());

        next.id = id(&format!("{name}-next"));
        next.source = Some(clean.clone());
        next.branches.clear();
        next.check.clear();
        next.work = vec![step("write d/out x")];
        match link {
            // There is not even a directory, and it passes there.
            None => drop(run(&host, &fleet, next)),
            Some(_) => {
                let why = held(&host, &fleet, next, &check_victims);
                assert!(why.contains("cannot be tried"), "{name}: {why}");
                assert!(why.contains(&node), "{name}: {why}");
            }
        }
    }
}

#[test]
fn failures_are_replayed_as_they_were_and_only_what_fails_is_refused() {
    let host = host(64);
    let fleet = host.open();
    let mut first = job("first", "x");
    first.artifact = "old.out".into();
    first.verify.argv = argv("cat old.out");
    first.subject = Some("bug".into());
    first.branches = vec![Branch {
        steps: vec![step("echo nothing")],
        ..Branch::default()
    }];
    first.check = vec![argv("cat old.out")];
    fleet.submit(first).unwrap();
    reach(&fleet, "first", Phase::Held);
    let node = &fleet.state().nodes["first-1-0"];
    assert!(node.image.is_some());
    assert_eq!(node.artifact.as_deref(), Some("old.out"));

    // The result has another name now, and the check finds it nevertheless.
    let mut second = job("second", "x");
    second.artifact = "new.out".into();
    second.verify.argv = argv("cat new.out");
    second.subject = Some("bug".into());
    second.work = vec![step("write new.out x")];
    run(&host, &fleet, second.clone());

    // The check does not come to an end any more. Nobody has seen the result fail then.
    assert!(fleet.wait(common::PLENTY, |state| {
        let mut grants = state.jobs.values().flat_map(|j| j.grants.values());
        grants.all(Option::is_some)
    }));
    let mut state = fleet.state();
    drop(fleet);
    state.nodes.get_mut("first-1-0").unwrap().check = vec![argv("spin")];
    let mut opened = Journal::open::<Event>(&host.path("journal")).unwrap();
    let all = Event::State(Box::new(state));
    opened.journal.rotate(&all).unwrap();
    drop(opened);
    let fleet = host.open();
    let mut third = second;
    third.id = id("third");
    third.work.clear();
    third.branches = vec![Branch {
        steps: vec![step("write new.out x")],
        ..Branch::default()
    }];
    third.step_timeout_ms = 900;
    third.max_attempts = 2;
    fleet.submit(third).unwrap();
    let held = reach(&fleet, "third", Phase::Held);
    assert!(held.reason.contains("cannot be told"), "{}", held.reason);
    let nodes = fleet.state().nodes;
    for attempt in ["third-1-0", "third-2-0"] {
        assert_eq!(nodes[attempt].verdict, Verdict::Undecided, "{attempt}");
    }
}

#[test]
fn branches_that_reuse_at_the_same_time_are_checked_as_often_as_others() {
    let host = host(2);
    let fleet = host.open();
    let mut first = job("first", "x");
    first.step_cost_micro_usd = EXPENSIVE;
    first.cost_cap_micro_usd = EXPENSIVE * 40;
    first.work = vec![pure("write out x")];
    run(&host, &fleet, first.clone());
    let mut second = first;
    second.id = id("second");
    second.work.clear();
    second.branches = vec![
        Branch {
            steps: vec![pure("write out x")],
            ..Branch::default()
        };
        6
    ];
    // Nobody passes, so all are tried.
    second.check = vec![argv("cat missing")];
    fleet.submit(second).unwrap();
    reach(&fleet, "second", Phase::Held);
    let counters = fleet.status().counters;
    assert_eq!((counters.computations_reused, counters.canaries), (6, 3));
}

#[test]
fn a_canary_that_fails_ends_the_use_of_what_it_has_checked() {
    let host = host(1);
    let mut spec = job("first", "x");
    spec.step_cost_micro_usd = EXPENSIVE;
    spec.cost_cap_micro_usd = EXPENSIVE * 20;
    spec.work = vec![pure("write out x")];
    let fleet = host.open();
    run(&host, &fleet, spec.clone());
    let state = fleet.state();
    drop(fleet);

    // It is recorded that this has succeeded, for a file that is not there.
    let fails = argv("cat missing");
    let command = (
        Sha256Digest::of(&host.config.kernel),
        spec.heap_bytes,
        &fails,
        &spec.env,
        &spec.subject,
        &spec.premises,
    );
    let key = Sha256Digest::of(&serde_json::to_vec(&command).unwrap());
    let mut memo = state.memos.values().next().unwrap()[0].clone();
    memo.reads = [("missing".to_string(), None)].into();
    memo.writes.clear();
    let journal = Journal::open::<Event>(&host.path("journal"))
        .unwrap()
        .journal;
    let poison = Event::MemoStored { key, memo };
    journal.wait(journal.enqueue(&poison).unwrap()).unwrap();
    drop(journal);

    let fleet = host.open();
    spec.id = id("second");
    spec.work = vec![pure("cat missing"), step("write out x")];
    let before = fleet.status().counters;
    held(&host, &fleet, spec, || {});
    let after = fleet.status().counters;
    assert_eq!(after.computations_reused - before.computations_reused, 1);
    assert_eq!(after.canaries - before.canaries, 1);
    assert_eq!(after.invalid_reuses - before.invalid_reuses, 1);
    let state = fleet.state();
    assert!(!state.memos.contains_key(&key));
    assert_eq!(state.rules.resolve(Knob::ReuseMemo, None).value, 0);
    let job = fleet.job(&id("second")).unwrap();
    assert_eq!(job.epoch.0, 2, "it has started again without");
}

#[test]
fn a_branch_with_another_artifact_than_the_accepted_one_has_not_passed() {
    let host = host(64);
    let fleet = host.open();
    let mut spec = job("a", "x");
    spec.branches = ["write out x", "write out y", "write out x"]
        .map(|line| Branch {
            steps: vec![step(line)],
            ..Branch::default()
        })
        .into();
    // The branches and one verifier: a copy is not judged again.
    assert_eq!(run(&host, &fleet, spec).1.repeated_failures, 0);
    assert_eq!(host.spent(), 4);
    let nodes = fleet.state().nodes;
    let verdicts = ["a-1-0", "a-1-1", "a-1-2"].map(|name| nodes[name].verdict);
    assert_eq!(
        verdicts,
        [Verdict::Accepted, Verdict::Failed, Verdict::Passed]
    );
    assert!(nodes["a-1-1"].why.contains("accepted"));
}

#[test]
fn what_has_failed_in_a_clean_room_does_not_change_what_others_try() {
    let mut host = host(64);
    // One after the other, so what is known decides which one comes first.
    let one = Range::exactly(1);
    host.config.rules.insert(Knob::Fanout, one);
    let fleet = host.open();
    let branch = |line: &str| Branch {
        steps: vec![step(line)],
        ..Branch::default()
    };
    let mut clean = job("clean", "x");
    clean.subject = Some("bug".into());
    clean.reuse = ReusePolicy::NoReuse;
    clean.branches = vec![branch("cat missing")];
    held(&host, &fleet, clean.clone(), || {});
    // It is recorded nevertheless.
    assert_eq!(fleet.state().nodes["clean-1-0"].verdict, Verdict::Failed);

    let mut second = clean;
    second.id = id("second");
    second.reuse = ReusePolicy::CostGated;
    second.branches.push(branch("write out x"));
    run(&host, &fleet, second.clone());
    let nodes = fleet.state().nodes;
    assert_eq!(nodes["second-1-0"].verdict, Verdict::Failed, "it is first");

    // Control: from that one, others do learn.
    second.id = id("third");
    run(&host, &fleet, second);
    let nodes = fleet.state().nodes;
    assert_eq!(nodes["third-1-1"].verdict, Verdict::Accepted);
    assert!(!nodes.contains_key("third-1-0"), "it was not needed");
}

#[test]
fn a_check_that_a_branch_did_not_get_to_is_no_evidence() {
    let host = host(64);
    let fleet = host.open();
    let mut first = job("first", "x");
    first.subject = Some("bug".into());
    // It would write what the check needs, but does not get that far.
    first.branches = vec![Branch {
        steps: vec![step("cat missing"), step("write extra 1")],
        ..Branch::default()
    }];
    first.check = vec![argv("cat extra")];
    held(&host, &fleet, first.clone(), || {});
    let node = &fleet.state().nodes["first-1-0"];
    assert_eq!((node.verdict, node.check.len()), (Verdict::Failed, 0));

    let mut second = job("second", "x");
    second.subject = first.subject.clone();
    second.work = vec![step("write out x")];
    run(&host, &fleet, second.clone());

    // Control: one that has failed the check is.
    first.id = id("third");
    first.branches[0].steps = vec![step("echo nothing")];
    held(&host, &fleet, first.clone(), || {});
    assert_eq!(fleet.state().nodes["third-1-0"].check, first.check);
    second.id = id("fourth");
    let why = held(&host, &fleet, second, || {});
    assert!(why.contains("third-1-0"), "{why}");
}

#[test]
fn checks_in_a_clean_room_do_not_change_the_order_for_others() {
    let host = host(64);
    let fleet = host.open();
    let mut clean = job("clean", "x");
    clean.work = vec![step("write out x")];
    clean.check = vec![argv("cat out")];
    clean.reuse = ReusePolicy::NoReuse;
    run(&host, &fleet, clean.clone());
    assert!(fleet.state().checks.is_empty());
    let branch = Branch {
        steps: std::mem::take(&mut clean.work),
        ..Branch::default()
    };
    clean.id = id("clean-branch");
    clean.branches = vec![branch];
    run(&host, &fleet, clean.clone());
    assert!(fleet.state().checks.is_empty());

    // Control: others learn from any other job.
    clean.id = id("other");
    clean.reuse = ReusePolicy::CostGated;
    run(&host, &fleet, clean);
    let checks = fleet.state().checks;
    assert_eq!(checks.values().map(|c| c.runs).collect::<Vec<_>>(), [1]);
}
