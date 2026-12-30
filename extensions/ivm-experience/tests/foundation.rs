// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use ivm_experience::*;
use proptest::prelude::*;
use serde_json::json;
use std::fs;

fn fields(seq: u64) -> Fields {
    let mut f = Fields::new("build", "repair", Substrate::HostWorktree);
    f.owner_id = "alpha".into();
    f.actor = Actor {
        role: ActorRole::Worker,
        runner_id: "claude".into(),
        model_id: Some("model".into()),
    };
    f.coordinates = StreamCoordinates {
        host_id: "node-a".into(),
        host_chip: Some("M1".into()),
        host_ram_gib: Some(16),
        epoch_id: 1,
        local_seq: seq,
        ..Default::default()
    };
    f.lineage = BranchLineage {
        parent_snapshot_id: Some("base".into()),
        branch_id: format!("branch{seq}"),
        disposition: BranchDisposition::Committed,
    };
    f.purpose_digest = sha256("compile");
    f.preconditions.court_policy_sha256 = Some(sha256("generation one"));
    f.verification.verdict = Verdict::Pass;
    f.verification.oracle_digest = sha256("immutable test");
    f.verification.evidence_digest = sha256(format!("evidence {seq}"));
    f.verification.violated_rules = vec!["lint".into()];
    f.provenance = Provenance::CourtVerified;
    f.reuse.eligible = true;
    f.reuse_policy.scope = ReuseScope::SameProjectCrossRunner;
    f
}
fn failure(seq: u64) -> Fields {
    let mut f = fields(seq);
    f.lineage.disposition = BranchDisposition::RolledBack;
    f.verification.verdict = Verdict::Fail;
    f.verification.reason = "failed check".into();
    f.atom_kind = AtomKind::NegativeConstraint;
    f
}
fn caller() -> Caller<'static> {
    Caller::new("alpha", "build").with_runner("codex")
}

#[test]
fn canonical_legacy_and_explicit_policy_boundaries() -> Result<()> {
    let mut f = Fields::new("build", "repair", Substrate::HostWorktree);
    f.verification.verdict = Verdict::Pass;
    let original = serde_json::to_string(&f)?.replace("\"owner_id\":\"build\",", "");
    let legacy: Fields = serde_json::from_str(&original)?;
    assert_eq!(legacy.owner_id, "build");
    assert_eq!(legacy.reuse_policy.scope, ReuseScope::Deny);
    assert_eq!(
        legacy.training_policy.allowance,
        TrainingAllowance::Forbidden
    );
    let a = legacy.seal()?;
    assert_eq!(a.atom_id, format!("EA-{}", sha256(&original)));
    assert_eq!(serde_json::to_string(&a.fields)?, original);
    assert_eq!(serde_json::from_value::<Atom>(json!(a))?, a);
    for owner in [json!(" "), json!(""), json!(null)] {
        let mut v = json!(a);
        v["owner_id"] = owner;
        assert!(serde_json::from_value::<Atom>(v).is_err());
    }
    let a = fields(1).seal()?;
    for key in ["oracle_digest", "evidence_digest"] {
        let mut v = json!(a.fields);
        v["verification"][key] = json!("0".repeat(64));
        let unsigned: Fields = serde_json::from_value(v)?;
        let forged = Atom {
            atom_id: format!("EA-{}", sha256(serde_json::to_vec(&unsigned)?)),
            fields: unsigned.clone(),
        };
        assert!(unsigned.seal().is_err());
        assert!(forged.validate().is_err());
    }
    for (key, val) in [
        ("owner_id", json!("beta")),
        ("visibility", json!("CourtSecret")),
        ("actor", json!({"runner_id":"codex"})),
        ("coordinates", json!({"host_id":"remote"})),
        ("lineage", json!({"branch_id":"other"})),
        (
            "training_policy",
            json!({"allowance":"InternalModelTrainingAllowed"}),
        ),
        ("reuse_policy", json!({"scope":"Deny"})),
        ("trust_tier", json!("PublicShareable")),
    ] {
        let mut v = json!(a);
        v[key] = val;
        assert!(serde_json::from_value::<Atom>(v).is_err(), "{key}");
    }
    Ok(())
}

#[test]
fn worker_access_is_conjunctive_and_filtering_precedes_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let s = Store::open(dir.path())?;
    let good = fields(1).seal()?;
    s.append(&good)?;
    for i in 2..=7 {
        let mut f = fields(i);
        match i {
            2 => f.reuse_policy.scope = ReuseScope::SameRunnerOnly,
            3 => f.reuse_policy.scope = ReuseScope::SameTaskCrossRunner,
            4 => f.visibility = VisibilityPlane::CourtSecret,
            5 => f.reuse_policy.scope = ReuseScope::Deny,
            6 => f.owner_id = "beta".into(),
            _ => f.reuse_policy.allowed_runners.push("local".into()),
        }
        s.append(&f.seal()?)?;
    }
    let read = |who: &Caller| s.reuse_as(who, &good.purpose_digest, &good.preconditions, 20);
    assert!(read(&Caller::new("", "lane")).is_err());
    assert!(read(&Caller::new("owner", " ")).is_err());
    assert!(read(&Caller::new("owner", "lane").with_runner(" ")).is_err());
    assert!(read(&Caller::new("owner", "lane").with_task("")).is_err());
    assert_eq!(read(&caller())?.valid.len(), 1);
    assert_eq!(read(&caller().with_task("repair"))?.valid.len(), 2);
    assert_eq!(read(&caller().with_task("other"))?.valid.len(), 1);
    assert_eq!(read(&caller().with_runner("local"))?.valid.len(), 2);
    assert_eq!(read(&caller().with_runner("claude"))?.valid.len(), 2);
    assert_eq!(s.why_as(&caller(), "repair", 1)?[0].atom, good);
    assert_eq!(s.by_rule_as(&caller(), "lint", 1)?[0].atom, good);
    assert!(s.why(&["build".into()], "repair", 10)?.is_empty());
    let hits = s.ask(&caller(), &["LINT".into()])?;
    assert_eq!(hits.serving_shelf.len(), 1);
    assert!(
        s.ask(&caller(), &["unrelated".into()])?
            .serving_shelf
            .is_empty()
    );
    let mut newer = good.preconditions.clone();
    newer.court_policy_sha256 = Some(sha256("generation two"));
    let stale = s.reuse_as(&caller(), &good.purpose_digest, &newer, 1)?;
    assert!(stale.valid.is_empty());
    assert!(stale.rejected[0].delta.contains_key("court_policy_sha256"));
    assert_eq!(s.verify()?, 7);
    Ok(())
}

fn chain(host: &str, range: std::ops::RangeInclusive<u64>) -> Result<String> {
    let root = tempfile::tempdir()?;
    let src = Store::open(root.path())?;
    for n in range {
        let mut f = fields(n);
        f.coordinates.host_id = host.into();
        src.append(&f.seal()?)?;
    }
    Ok(fs::read_to_string(root.path().join("atoms.chain.jsonl"))?)
}

#[test]
fn composite_merge_epoch_fence_and_replay() -> Result<()> {
    let root = tempfile::tempdir()?;
    let store = Store::open(root.path())?;
    let path = root.path().join("atoms.chain.jsonl");
    for host in ["node-a", "node-b", "node-c"] {
        let src = chain(host, 1..=5)?;
        assert_eq!(store.merge_stream(&src)?, 5);
        assert_eq!(store.merge_stream(&src)?, 0);
        assert!(store.merge_stream(src.lines().next().unwrap()).is_err());
    }
    let before = fs::read_to_string(&path)?;
    let conflict = tempfile::tempdir()?;
    let other = Store::open(conflict.path())?;
    let mut bad = fields(2);
    bad.actor.model_id = None;
    other.append_batch(&[fields(6).seal()?, bad.seal()?])?;
    let err = store
        .merge_stream(&fs::read_to_string(
            conflict.path().join("atoms.chain.jsonl"),
        )?)
        .unwrap_err();
    assert!(err.to_string().contains("LedgerCorrupt"));
    assert_eq!(fs::read_to_string(&path)?, before);
    let first = store.ask(&caller(), &[])?.as_of;
    let next = store.rollover_epoch()?;
    assert_eq!(next.prev_epoch_tail_sha256, first.head_sha256);
    assert_eq!(next.epoch_id, 2);
    let mut f = fields(1);
    f.coordinates.epoch_id = 2;
    for tail in [None, Some(sha256("wrong"))] {
        f.coordinates.prev_epoch_tail_sha256 = tail;
        assert!(store.append(&f.clone().seal()?).is_err());
    }
    f.coordinates.prev_epoch_tail_sha256 = Some(next.prev_epoch_tail_sha256);
    store.append(&f.seal()?)?;
    fs::remove_file(root.path().join("index.sqlite"))?;
    let answer = store.ask(&caller(), &[])?;
    assert_eq!(answer.as_of.current_epoch, 2);
    assert_eq!(answer.as_of.head_seq, 17);
    assert_eq!(answer.serving_shelf[0].epoch_lag, 0);
    assert_eq!(
        answer
            .serving_shelf
            .iter()
            .filter(|hit| hit.epoch_lag == 1)
            .count(),
        15
    );
    assert_eq!(store.verify()?, 17);
    let replica = tempfile::tempdir()?;
    let destination = Store::open(replica.path())?;
    assert_eq!(destination.merge_stream(&fs::read_to_string(path)?)?, 17);
    assert_eq!(destination.verify()?, 17);
    Ok(())
}

#[test]
fn training_filters_each_arm_before_join_and_projection() -> Result<()> {
    let root = tempfile::tempdir()?;
    let s = Store::open(root.path())?;
    use TrainingAllowance::*;
    let export = |target, salt| s.export_training_pairs("alpha", "build", target, salt);
    for (i, allowance) in [
        Forbidden,
        EvaluationOnly,
        SameFamilyDistillationOnly,
        InternalModelTrainingAllowed,
        InternalModelTrainingAllowed,
    ]
    .into_iter()
    .enumerate()
    {
        let mut f = fields(i as u64 + 1);
        f.training_policy = TrainingPolicy {
            allowance,
            license_basis: "reviewed".into(),
            requires_structural_anonymization: i == 4,
        };
        if i == 3 {
            f.visibility = VisibilityPlane::CourtSecret
        }
        if i == 4 {
            f.rights_class = RightsClass::ScrubbedDiffHunk;
            f.verification.scrubbed_hunks = vec!["+ private source".into()];
            f.touched_paths = vec!["source/private.rs".into()];
        }
        s.append(&f.seal()?)?;
    }
    assert!(export(TrainingTarget::Internal, None)?.is_empty());
    let scrubbed = export(TrainingTarget::Internal, Some("private salt"))?;
    assert_eq!(scrubbed.len(), 1);
    assert!(!serde_json::to_string(&scrubbed)?.contains("private"));
    let mut fail = failure(6);
    fail.training_policy = TrainingPolicy {
        allowance: InternalModelTrainingAllowed,
        requires_structural_anonymization: false,
        license_basis: "reviewed".into(),
    };
    let mut pass = fields(7);
    pass.training_policy = fail.training_policy.clone();
    pass.coordinates.epoch_id = 2;
    let mut sibling = fail.clone();
    sibling.task = "different".into();
    sibling.coordinates.local_seq = 8;
    let mut foreign = sibling.clone();
    foreign.owner_id = "beta".into();
    let mut denied = fail.clone();
    denied.training_policy.allowance = Forbidden;
    denied.coordinates.local_seq = 9;
    s.append_batch(&[
        pass.seal()?,
        fail.seal()?,
        sibling.seal()?,
        foreign.seal()?,
        denied.seal()?,
    ])?;
    let results = export(TrainingTarget::Internal, None)?;
    assert_eq!(results.len(), 5);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, TrainingRow::Contrastive { .. }))
            .count(),
        2
    );
    assert!(export(TrainingTarget::OpenWeights, Some("salt"))?.is_empty());
    let mut open = fields(10);
    open.training_policy.allowance = OpenWeightsDistillationAllowed;
    open.training_policy.license_basis = "open".into();
    s.append(&open.seal()?)?;
    assert_eq!(export(TrainingTarget::OpenWeights, None)?.len(), 1);
    Ok(())
}

#[test]
fn cross_project_and_owner_only_receive_structural_facts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    for n in 1..=4 {
        let mut f = failure(n);
        f.verification.classification = Some("Class B".into());
        f.reuse_policy.scope = ReuseScope::CrossProjectStructural;
        if n == 2 {
            f.touched_paths.push("raw/path.rs".into())
        }
        if n == 3 {
            f.reuse_policy.scope = ReuseScope::CrossOwnerAnonymized;
            f.trust_tier = TrustTier::AnonymizedStructural
        }
        if n == 4 {
            f.reuse_policy.scope = ReuseScope::PublicAnonymized;
            f.trust_tier = TrustTier::PublicShareable
        }
        store.append(&f.seal()?)?;
    }
    let other = Caller::new("beta", "build");
    assert!(store.ask(&other, &[])?.serving_shelf.is_empty());
    let shared = store.structural_patterns(&other)?;
    assert_eq!(shared.len(), 2);
    let same = store.structural_patterns(&Caller::new("alpha", "next"))?;
    assert_eq!(same.len(), 3);
    for text in ["alpha", "repair", "path.rs", "claude"] {
        assert!(!serde_json::to_string(&same)?.contains(text))
    }
    let mut original = failure(5);
    original.touched_paths.push("raw/path.rs".into());
    let mut edge = project_anonymized_structural_edge(
        &original,
        &EdgeProjectionConfig {
            salt: "scope".into(),
            allowed_lanes: vec!["build".into()],
            forbidden_terms: vec!["raw/path".into()],
        },
    )?
    .fields;
    assert!(!edge.reuse.eligible);
    edge.reuse_policy.scope = ReuseScope::CrossOwnerAnonymized;
    edge.reuse.eligible = true;
    store.append(&edge.seal()?)?;
    assert_eq!(store.structural_patterns(&other)?.len(), 3);
    let mut raw = failure(9);
    raw.trust_tier = TrustTier::PublicShareable;
    raw.rights_class = RightsClass::ScrubbedDiffHunk;
    assert!(raw.seal().is_err());
    Ok(())
}

#[test]
fn sealing_rejects_a_host_id_that_needs_scrubbing() -> Result<()> {
    let mut f = fields(1);
    f.coordinates.epoch_id = 0;
    f.coordinates.host_id = "eyka".into();
    f.clone().seal()?.validate()?;
    f.coordinates.host_id = "eyja".into();
    assert_eq!(
        f.seal().unwrap_err().to_string(),
        "unscrubbed or overlong field"
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn changing_a_sealed_coordinate_invalidates_its_address(
        seq in 1..=u64::MAX, epoch in 0..=u32::MAX, host in "[a-z]{1,16}",
    ) {
        prop_assume!(scrub_and_bound(&host, 16) == host);
        let mut f = fields(seq);
        f.coordinates.host_id = host;
        f.coordinates.epoch_id = epoch;
        let mut a = f.seal().unwrap();
        prop_assert!(a.validate().is_ok());
        a.fields.coordinates.local_seq ^= 1;
        prop_assert!(a.validate().is_err());
    }
}

#[test]
fn foreign_or_stale_replacement_and_restricted_resolution_do_not_cross_grants() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let s = Store::open(dir.path())?;
    let mut f = failure(1);
    f.coordinates.epoch_id = 3;
    let fail = f.seal()?;
    s.append(&fail)?;
    let mut clean = fields(2);
    clean.verification.classification = Some("Class A".into());
    clean.supersedes_atom_id = Some(fail.atom_id.clone());
    assert!(s.append(&clean.clone().seal()?).is_err());
    clean.coordinates.epoch_id = 3;
    clean.owner_id = "beta".into();
    assert!(s.append(&clean.clone().seal()?).is_err());
    clean.owner_id = "alpha".into();
    clean.supersedes_atom_id = None;
    clean.reuse_policy.scope = ReuseScope::SameRunnerOnly;
    let pass = clean.seal()?;
    s.append(&pass)?;
    let producer = caller().with_runner("claude");
    assert!(s.resolve_for(&[producer], &fail.atom_id, &pass.atom_id, &"b".repeat(40))?);
    let resolutions = |who: &Caller| -> Result<usize> {
        Ok(s.why_as(who, "repair", 10)?
            .iter()
            .filter(|c| c.causal_links.clean_resolution.is_some())
            .count())
    };
    assert_eq!(resolutions(&producer)?, 1);
    assert_eq!(resolutions(&caller())?, 0);
    let mut edge = CausalEdge {
        id: "test".into(),
        owner_id: "alpha".into(),
        project_lane: "build".into(),
        cause: "change".into(),
        effect: "regression".into(),
        polarity: Polarity::Promotes,
        condition: None,
        breaker: Some("revert".into()),
        counterfactual: None,
        arm_with_cause: Some(fail.atom_id.clone()),
        arm_without_cause: Some(pass.atom_id.clone()),
        evidence_refs: vec![sha256("receipt")],
        approved: true,
        reuse_policy: fail.reuse_policy.clone(),
        training_policy: TrainingPolicy::default(),
    };
    s.add_causal_edge(&edge)?;
    assert!(s.why_chain(&caller(), "change", false)?.is_empty());
    assert_eq!(
        s.causal_check(&producer)?.tiers["test"],
        Testability::ObservedBothSides
    );
    edge.id = "opposing".into();
    edge.polarity = Polarity::Prevents;
    edge.arm_with_cause = None;
    edge.arm_without_cause = None;
    s.add_causal_edge(&edge)?;
    let audit = s.causal_check(&caller())?;
    assert_eq!(audit.edges.len(), 1);
    assert!(audit.constraint_pack.is_empty());
    assert_eq!(s.causal_check(&producer)?.contradictions.len(), 1);
    let mut foreign = fields(3);
    foreign.owner_id = "beta".into();
    let other = foreign.seal()?;
    s.append(&other)?;
    edge.id = "foreign".into();
    edge.arm_with_cause = Some(fail.atom_id.clone());
    edge.arm_without_cause = Some(other.atom_id.clone());
    assert!(s.add_causal_edge(&edge).is_err());
    let dep = Dependency {
        upstream: fail.atom_id,
        downstream: other.atom_id,
        kind: DependencyKind::DependsOn,
        upstream_content_hash: None,
    };
    assert!(s.add_dependency(&dep).is_err());
    assert_eq!(s.verify()?, 6);
    Ok(())
}

#[test]
fn legacy_implicit_stream_cannot_renumber_away_an_offline_collision() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let s = Store::open(dir.path())?;
    for n in [1, 2] {
        let src = tempfile::tempdir()?;
        let mut f = fields(n);
        f.coordinates = StreamCoordinates::default();
        Store::open(src.path())?.append(&f.seal()?)?;
        let log = fs::read_to_string(src.path().join("atoms.chain.jsonl"))?;
        let result = s.merge_stream(&log);
        if n == 1 {
            assert_eq!(result?, 1)
        } else {
            assert!(result.unwrap_err().to_string().contains("LedgerCorrupt"))
        }
    }
    assert_eq!(s.verify()?, 1);
    Ok(())
}

#[test]
fn migration_keeps_original_chain_and_rejects_a_truncated_prefix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("index.sqlite");
    let path = dir.path().join("atoms.chain.jsonl");
    let mut f = Fields::new("lane", "trial", Substrate::HostWorktree);
    f.verification.verdict = Verdict::Pass;
    let mut wire = json!(f);
    wire.as_object_mut().unwrap().remove("owner_id");
    let a = serde_json::from_value::<Fields>(wire)?.seal()?;
    Store::open(dir.path())?.append(&a)?;
    let bytes = fs::read(&path)?;
    let original: serde_json::Value = serde_json::from_slice(&bytes)?;
    fs::remove_file(&db_path)?;
    let db = rusqlite::Connection::open(&db_path)?;
    db.execute_batch("PRAGMA user_version=2;
        CREATE TABLE anchor(indexed_seq INTEGER PRIMARY KEY,indexed_head_sha256 TEXT,bytes INTEGER,mtime INTEGER,nanos INTEGER);
        CREATE TABLE records(seq INTEGER);CREATE TABLE atoms(seq INTEGER);
        CREATE TABLE rules(seq INTEGER);CREATE TABLE links(seq INTEGER);")?;
    db.execute(
        "INSERT INTO anchor VALUES(1,?,?,0,0)",
        rusqlite::params![original["record_sha256"].as_str().unwrap(), bytes.len()],
    )?;
    drop(db);
    fs::write(&path, [])?;
    assert!(Store::open(dir.path()).is_err());
    fs::write(&path, &bytes)?;
    let s = Store::open(dir.path())?;
    assert_eq!(s.verify()?, 1);
    assert_eq!(fs::read(&path)?, bytes);
    assert!(s.ask(&Caller::new("lane", "lane"), &[])?.stacks.is_empty());
    Ok(())
}
