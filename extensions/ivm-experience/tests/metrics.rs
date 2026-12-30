// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use ivm_experience::*;
use proptest::prelude::*;
use std::fs;

fn verified(name: &str) -> Fields {
    let mut f = Fields::new("work", name, Substrate::HostWorktree);
    f.reuse.eligible = true;
    f.reuse_policy.scope = ReuseScope::SameProjectCrossRunner;
    f.provenance = Provenance::CourtVerified;
    f.verification.verdict = Verdict::Pass;
    f.verification.oracle_digest = sha256("acceptance criteria");
    f.verification.evidence_digest = sha256(name);
    f
}

fn spec() -> CanonSpec {
    CanonSpec {
        live_roots: vec!["projects/current".into()],
        archived_roots: vec!["archive/".into()],
        archived_repo_names: vec!["retired".into(), "current".into()],
        deprecated_path_prefixes: vec!["src/legacy".into()],
        obsoleted_policy_versions: vec!["old".into()],
    }
}

#[test]
fn canon_checks_identifiers_and_components_only() -> Result<()> {
    use CanonReason::*;
    let mut f = verified("check");
    f.touched_paths = vec![
        "projects/current/mod.rs".into(),
        "archive2/retired2".into(),
        "src/legacy2".into(),
    ];
    f.verification.reason = "archive/retired".into();
    f.preconditions.policy_version = "older".into();
    let scan = |atom: &Atom| spec().evaluate(atom, ReuseDisposition::ValidReuse, false);
    assert!(scan(&f.clone().seal()?)?.is_none());
    f.touched_paths.extend([
        "~/archive/src".into(),
        "projects/retired/lib".into(),
        "./src/tmp/../legacy/mod.rs".into(),
    ]);
    f.verification.violated_rules.push("policy:old".into());
    let atom = f.seal()?;
    let flag = scan(&atom)?.unwrap();
    assert_eq!(
        flag.reasons,
        [
            ArchivedRoot,
            ArchivedRepository,
            DeprecatedPath,
            ObsoletePolicy
        ]
    );
    assert_eq!(flag.spec_sha256, sha256(serde_json::to_vec(&spec())?));
    assert!(
        spec()
            .evaluate(&atom, ReuseDisposition::ReferenceOnly, false)?
            .is_none()
    );
    assert!(
        spec()
            .evaluate(&atom, ReuseDisposition::ValidReuse, true)?
            .is_none()
    );
    let mut invalid = spec();
    invalid.archived_roots.push("".into());
    assert!(
        invalid
            .evaluate(&atom, ReuseDisposition::ValidReuse, false)
            .is_err()
    );
    Ok(())
}

#[test]
fn canon_acknowledgments_do_not_edit_receipts_or_restore_invalidated_atoms() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let mut old = verified("path");
    old.touched_paths.push("archive/mod.rs".into());
    let path = old.clone().seal()?;
    let mut obsolete = verified("spec");
    obsolete.preconditions.policy_version = "old".into();
    let policy = obsolete.seal()?;
    old.task = "ack".into();
    let ack = old.clone().seal()?;
    old.task = "receipt".into();
    old.historical = true;
    let receipt = old.clone().seal()?;
    old.lineage.disposition = BranchDisposition::RolledBack;
    let rollback = old.clone().seal()?;
    old.historical = false;
    old.lineage.disposition = BranchDisposition::Active;
    old.owner_id = "other".into();
    let other = old.clone().seal()?;
    old.owner_id = "work".into();
    old.visibility = VisibilityPlane::CourtSecret;
    let secret = old.seal()?;
    store.append_batch(&[
        path.clone(),
        policy.clone(),
        ack.clone(),
        receipt.clone(),
        rollback.clone(),
        other.clone(),
        secret.clone(),
    ])?;
    let chain = dir.path().join("atoms.chain.jsonl");
    let original = fs::read(&chain)?;
    assert!(store.ack_topology("unknown", "history").is_err());
    assert!(store.ack_topology(&secret.atom_id, "history").is_err());
    assert!(store.ack_topology(&ack.atom_id, "invalid reason").is_err());
    assert!(store.ack_topology(&ack.atom_id, "history")?);
    assert!(!store.ack_topology(&ack.atom_id, "history")?);
    assert!(store.ack_topology(&ack.atom_id, "conflict").is_err());
    let flags = store.check_canon("work", "work", &spec())?;
    assert_eq!(flags.len(), 2);
    assert_eq!(flags[0].atom_id, path.atom_id);
    assert_eq!(flags[1].atom_id, policy.atom_id);
    assert!(store.ack_topology(&path.atom_id, "late")?);
    assert!(store.check_canon("work", "work", &spec())?.is_empty());
    assert!(fs::read(&chain)?.starts_with(&original));
    fs::remove_file(dir.path().join("index.sqlite"))?;
    assert_eq!(store.verify()?, 11);
    let reports = store.precision_report("work", "work")?;
    let state = |a: &Atom| {
        reports
            .iter()
            .find(|r| r.subject == a.atom_id)
            .unwrap()
            .disposition
    };
    assert_eq!(reports.len(), 5);
    assert_eq!(state(&path), ReuseDisposition::Invalidated);
    assert_eq!(state(&policy), ReuseDisposition::Invalidated);
    assert_eq!(state(&ack), ReuseDisposition::ValidReuse);
    assert_eq!(state(&receipt), ReuseDisposition::ReferenceOnly);
    assert_eq!(state(&rollback), ReuseDisposition::ReferenceOnly);
    let answer = store.ask(&Caller::new("work", "work"), &[])?;
    assert_eq!(answer.invalidated_count, 2);
    assert_eq!(answer.stacks.len(), 2);
    assert_eq!(answer.serving_shelf.len(), 1);
    assert_eq!(answer.serving_shelf[0].atom, ack);
    assert_eq!(
        store.precision_report("other", "work")?[0].disposition,
        ReuseDisposition::ValidReuse
    );
    let db = rusqlite::Connection::open(dir.path().join("index.sqlite"))?;
    let reason: String = db.query_row(
        "SELECT reason FROM atoms WHERE id=?",
        [&path.atom_id],
        |r| r.get(0),
    )?;
    assert_eq!(reason, "canon_contradiction");
    Ok(())
}

#[test]
fn execution_and_noise_history_survive_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let atom = verified("noisy").seal()?;
    store.append(&atom)?;
    let id = &atom.atom_id;
    let report =
        || -> Result<PrecisionReport> { Ok(store.precision_report("work", "work")?.remove(0)) };
    assert_eq!(report()?.execution_status, ExecutionStatus::NeverExecuted);
    assert!(store.record_run("missing", "bad", true).is_err());
    assert!(store.record_run(id, "", true).is_err());
    assert!(store.record_firing("missing", "orphan").is_err());
    assert!(store.grade_firing("missing", false).is_err());
    assert!(store.record_run(id, "review", false)?);
    assert!(!store.record_run(id, "review", false)?);
    assert!(store.record_run(id, "review", true).is_err());
    assert_eq!(report()?.execution_status, ExecutionStatus::ManualOnly);
    assert!(store.record_run(id, "ci", true)?);
    let clean = report()?;
    assert_eq!(clean.execution_status, ExecutionStatus::Automatic);
    assert_eq!(clean.counts.runs_total, 2);
    assert_eq!(clean.counts.runs_automatic, 1);
    assert_eq!(clean.precision, None);
    assert!(store.record_firing("ci", "ungraded")?);
    assert!(!store.record_firing("ci", "ungraded")?);
    assert!(store.record_firing("review", "ungraded").is_err());
    assert_eq!(report()?.precision, None);
    for i in 0..4 {
        let firing = format!("sample{i}");
        store.record_firing("ci", &firing)?;
        assert!(store.grade_firing(&firing, i == 0)?);
        assert!(!store.grade_firing(&firing, i == 0)?);
        assert!(store.grade_firing(&firing, i != 0).is_err());
        if i < 2 {
            assert_eq!(report()?.disposition, ReuseDisposition::ValidReuse);
        }
    }
    let noisy = report()?;
    assert_eq!(noisy.ungraded, 1);
    assert_eq!((noisy.counts.tp, noisy.counts.fp), (1, 3));
    assert_eq!(noisy.precision, Some(0.25));
    assert_eq!(noisy.disposition, ReuseDisposition::ReferenceOnly);
    assert!(
        store
            .apply_precision_demotion("work", "work", 3, 0.5)?
            .is_empty()
    );
    fs::remove_file(dir.path().join("index.sqlite"))?;
    assert_eq!(store.verify()?, 12);
    assert_eq!(report()?, noisy);
    let hits = store.reuse(
        &["work".into()],
        &atom.purpose_digest,
        &atom.preconditions,
        1,
    )?;
    assert!(hits.valid.is_empty());
    assert_eq!(hits.reference_only[0].atom, atom);
    let answer = store.ask(&Caller::new("work", "work"), &["noisy".into()])?;
    assert!(answer.serving_shelf.is_empty());
    assert_eq!(answer.stacks[0].atom, atom);
    let db = rusqlite::Connection::open(dir.path().join("index.sqlite"))?;
    db.execute("UPDATE precision_totals SET fp=0", [])?;
    assert!(store.verify().is_err());
    Ok(())
}

#[test]
fn precision_thresholds_are_strict_and_scoped() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let atom = verified("conditional").seal()?;
    store.append(&atom)?;
    store.record_run(&atom.atom_id, "manual", false)?;
    for n in 0..4 {
        let id = format!("event{n}");
        store.record_firing("manual", &id)?;
        store.grade_firing_with_thresholds(&id, n % 2 == 0, 5, 0.9)?;
    }
    let apply = |min, p| store.apply_precision_demotion("work", "work", min, p);
    assert!(apply(0, 1.0).is_err());
    assert!(apply(1, f64::NAN).is_err());
    assert!(apply(1, 1.1).is_err());
    assert!(apply(5, 1.0)?.is_empty());
    assert!(apply(4, 0.5)?.is_empty());
    assert!(
        store
            .apply_precision_demotion("other", "work", 4, 0.51)?
            .is_empty()
    );
    assert_eq!(apply(4, 0.51)?, [atom.atom_id]);
    assert_eq!(store.verify()?, 11);
    Ok(())
}

proptest! {
    #[test]
    fn ungraded_firings_never_vote(grades in proptest::collection::vec(proptest::option::of(any::<bool>()), 0..100)) {
        let tp = grades.iter().filter(|g| **g == Some(true)).count() as u64;
        let fp = grades.iter().filter(|g| **g == Some(false)).count() as u64;
        let report = PrecisionCounts { runs_total: 1, runs_automatic: 1, tp, fp, firings: grades.len() as u64 }
            .report("check".into(), ReuseDisposition::ValidReuse).unwrap();
        prop_assert_eq!(report.ungraded, grades.iter().filter(|g| g.is_none()).count() as u64);
        prop_assert_eq!(report.should_demote(3, 0.5).unwrap(), tp + fp >= 3 && fp > tp);
        prop_assert_eq!(report.precision.is_none(), tp + fp == 0);
    }
}

#[test]
fn imprecise_causal_edges_remain_auditable_but_stop_firing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let actor = Caller::new("work", "work");
    let edge = CausalEdge {
        id: "drift".into(),
        owner_id: actor.owner.into(),
        project_lane: actor.lane.into(),
        cause: "obsolete".into(),
        effect: "rejection".into(),
        polarity: Polarity::Promotes,
        condition: None,
        breaker: Some("upgrade".into()),
        counterfactual: None,
        arm_with_cause: None,
        arm_without_cause: None,
        evidence_refs: vec![sha256("report")],
        approved: true,
        reuse_policy: verified("example").reuse_policy,
        training_policy: TrainingPolicy::default(),
    };
    store.add_causal_edge(&edge)?;
    let stable = verified("independent").seal()?;
    store.append(&stable)?;
    assert_eq!(
        store.causal_check(&actor)?.constraint_pack,
        std::slice::from_ref(&edge)
    );
    store.record_run(&edge.id, "cycle", true)?;
    for id in ["first", "second", "third"] {
        store.record_firing("cycle", id)?;
        store.grade_firing(id, false)?;
    }
    fs::remove_file(dir.path().join("index.sqlite"))?;
    assert_eq!(store.verify()?, 9);
    let result = store.causal_check(&actor)?;
    assert!(result.constraint_pack.is_empty());
    assert_eq!(result.edges, std::slice::from_ref(&edge));
    let reports = store.precision_report(actor.owner, actor.lane)?;
    let find = |id: &str| reports.iter().find(|r| r.subject == id).unwrap();
    assert_eq!(find(&edge.id).precision, Some(0.0));
    assert_eq!(find(&edge.id).disposition, ReuseDisposition::ReferenceOnly);
    assert_eq!(
        find(&stable.atom_id).execution_status,
        ExecutionStatus::NeverExecuted
    );
    assert_eq!(
        find(&stable.atom_id).disposition,
        ReuseDisposition::ValidReuse
    );
    Ok(())
}

#[test]
fn canon_scan_cascades_and_preserves_revoke_priority() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let mut obsolete = verified("obsolete");
    obsolete.preconditions.policy_version = "old".into();
    let upstream = obsolete.clone().seal()?;
    obsolete.task = "follows".into();
    let direct = obsolete.seal()?;
    let indirect = verified("secondary").seal()?;
    store.append_batch(&[upstream.clone(), direct.clone(), indirect.clone()])?;
    for (from, to) in [(&upstream, &direct), (&direct, &indirect)] {
        store.add_dependency(&Dependency {
            upstream: from.atom_id.clone(),
            downstream: to.atom_id.clone(),
            kind: DependencyKind::Indexes,
            upstream_content_hash: None,
        })?;
    }
    assert_eq!(store.check_canon("work", "work", &spec())?.len(), 2);
    let reasons = || -> Result<Vec<String>> {
        let db = rusqlite::Connection::open(dir.path().join("index.sqlite"))?;
        let mut q =
            db.prepare("SELECT reason FROM atoms WHERE disposition='Invalidated' ORDER BY seq")?;
        Ok(q.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    };
    assert_eq!(
        reasons()?,
        ["canon_contradiction", "canon_contradiction", "Reindex"]
    );
    store.cascade_invalidate(&upstream.atom_id, UpstreamState::Revoked)?;
    assert_eq!(reasons()?, ["Revoke"; 3]);
    assert_eq!(store.verify()?, 8);
    Ok(())
}

#[test]
fn impossible_counts_cannot_look_clean() {
    for counts in [
        PrecisionCounts {
            runs_automatic: 1,
            ..Default::default()
        },
        PrecisionCounts {
            firings: 1,
            ..Default::default()
        },
        PrecisionCounts {
            runs_total: 2,
            firings: 1,
            tp: 1,
            fp: 1,
            ..Default::default()
        },
        PrecisionCounts {
            runs_total: 1,
            firings: u64::MAX,
            tp: u64::MAX,
            fp: 1,
            ..Default::default()
        },
    ] {
        assert!(
            counts
                .report("check".into(), ReuseDisposition::ValidReuse)
                .is_err()
        );
    }
}

#[test]
fn stale_before_first_dependency_cannot_lower_revocation() -> Result<()> {
    use CascadeDisposition::{Regenerate, Revoke};
    use UpstreamState::*;
    for (initial, expected) in [
        (None, Revoke),
        (Some(Revoked), Revoke),
        (Some(Quarantined), Revoke),
        (Some(Tombstoned), Revoke),
        (Some(Active), Regenerate),
    ] {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let mut f = verified("seed");
        if initial.is_none() {
            f.verification.verdict = Verdict::Unmeasurable;
            f.verification.reason = "incomplete evidence".into();
        }
        let seed = f.seal()?;
        let child = verified("dependent").seal()?;
        store.append_batch(&[seed.clone(), child.clone()])?;
        if let Some(state) = initial {
            store.cascade_invalidate(&seed.atom_id, state)?;
        }
        let before = store.cascade_invalidate(&seed.atom_id, Stale)?;
        assert_eq!(before.dispositions[&seed.atom_id], expected);
        store.add_dependency(&Dependency {
            upstream: seed.atom_id.clone(),
            downstream: child.atom_id.clone(),
            kind: DependencyKind::DerivedFrom,
            upstream_content_hash: None,
        })?;
        fs::remove_file(dir.path().join("index.sqlite"))?;
        let after = store.cascade_invalidate(&seed.atom_id, Active)?;
        assert_eq!(after.dispositions[&child.atom_id], expected);
        store.verify()?;
    }
    Ok(())
}

#[test]
fn merged_invalidation_and_demotion_respect_destination_state() -> Result<()> {
    let mut retired = verified("retired");
    retired.preconditions.policy_version = "old".into();
    let old = retired.seal()?;
    let noisy = verified("noisy").seal()?;
    let src = tempfile::tempdir()?;
    let source = Store::open(src.path())?;
    source.append_batch(&[old.clone(), noisy.clone()])?;
    assert_eq!(source.check_canon("work", "work", &spec())?.len(), 1);
    source.record_run(&noisy.atom_id, "run", true)?;
    source.record_firing("run", "firing")?;
    source.grade_firing("firing", false)?;
    assert_eq!(
        source
            .apply_precision_demotion("work", "work", 1, 0.8)?
            .len(),
        1
    );
    let log = fs::read_to_string(src.path().join("atoms.chain.jsonl"))?;
    for state in ["revoked", "acknowledged", "active"] {
        let dir = tempfile::tempdir()?;
        let dest = Store::open(dir.path())?;
        dest.append_batch(&[old.clone(), noisy.clone()])?;
        for atom in [&old, &noisy] {
            match state {
                "revoked" => {
                    dest.cascade_invalidate(&atom.atom_id, UpstreamState::Revoked)?;
                }
                "acknowledged" => {
                    dest.ack_topology(&atom.atom_id, "reviewed")?;
                }
                _ => (),
            }
        }
        assert_eq!(
            dest.merge_stream(&log)?,
            if state == "active" { 5 } else { 3 }
        );
        assert_eq!(dest.merge_stream(&log)?, 0);
        fs::remove_file(dir.path().join("index.sqlite"))?;
        assert_eq!(dest.verify()?, 7);
        let reports = dest.precision_report("work", "work")?;
        let report = |a: &Atom| reports.iter().find(|r| r.subject == a.atom_id).unwrap();
        assert_eq!(report(&noisy).counts.fp, 1);
        use ReuseDisposition::*;
        let expected = match state {
            "revoked" => {
                let db = rusqlite::Connection::open(dir.path().join("index.sqlite"))?;
                assert_eq!(
                    db.query_row(
                        "SELECT count(*) FROM atoms WHERE reason='Revoke'",
                        [],
                        |r| r.get::<_, u64>(0)
                    )?,
                    2
                );
                [Invalidated, Invalidated]
            }
            "acknowledged" => [ValidReuse, ValidReuse],
            _ => [Invalidated, ReferenceOnly],
        };
        assert_eq!(
            [report(&old).disposition, report(&noisy).disposition],
            expected
        );
    }
    Ok(())
}
