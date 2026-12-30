// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use ivm_experience::*;
use std::fs;

fn shared_atoms() -> Result<[Atom; 2]> {
    let mut fields = Fields::new("work", "check", Substrate::HostWorktree);
    fields.reuse.eligible = true;
    fields.reuse_policy.scope = ReuseScope::SameProjectCrossRunner;
    fields.provenance = Provenance::CourtVerified;
    fields.verification.verdict = Verdict::Pass;
    fields.verification.oracle_digest = sha256("oracle");
    fields.verification.evidence_digest = sha256("receipt");
    let noisy = fields.clone().seal()?;
    fields.touched_paths.push("archive/mod.rs".into());
    Ok([noisy, fields.seal()?])
}

fn chain(dir: &tempfile::TempDir) -> Result<String> {
    Ok(fs::read_to_string(dir.path().join("atoms.chain.jsonl"))?)
}

fn flag_and_demote(store: &Store, [noisy, old]: &[Atom; 2]) -> Result<()> {
    let spec = CanonSpec {
        archived_roots: vec!["archive".into()],
        ..Default::default()
    };
    let flags = store.check_canon("work", "work", &spec)?;
    assert_eq!(flags.len(), 1);
    assert_eq!(flags[0].atom_id, old.atom_id);
    assert!(store.record_run(&noisy.atom_id, "shared", true)?);
    assert!(store.record_firing("shared", "sample")?);
    assert!(store.grade_firing("sample", false)?);
    let unchanged = store.apply_precision_demotion("work", "work", 1, 0.0)?;
    assert!(unchanged.is_empty());
    // One sample is below the default threshold. Emit a distinct Demote row.
    assert_eq!(
        store.apply_precision_demotion("work", "work", 1, 0.5)?,
        std::slice::from_ref(&noisy.atom_id)
    );
    Ok(())
}

#[test]
fn bidirectional_merge_deduplicates_graph_canon_and_precision_by_value() -> Result<()> {
    let atoms = shared_atoms()?;
    let [noisy, old] = &atoms;
    let edge = CausalEdge {
        id: "fault".into(),
        owner_id: "work".into(),
        project_lane: "work".into(),
        cause: "change".into(),
        effect: "rejection".into(),
        polarity: Polarity::Promotes,
        condition: None,
        breaker: Some("revert".into()),
        counterfactual: None,
        arm_with_cause: None,
        arm_without_cause: None,
        evidence_refs: vec![sha256("report")],
        approved: true,
        reuse_policy: noisy.reuse_policy.clone(),
        training_policy: TrainingPolicy::default(),
    };
    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    for (dir, run) in [(&a, "node-a"), (&b, "node-b")] {
        let store = Store::open(dir.path())?;
        assert_eq!(store.append_batch(&atoms)?, 2);
        // Diverge first so the shared events have different record hashes.
        assert!(store.record_run(&noisy.atom_id, run, false)?);
        assert!(store.add_dependency(&Dependency {
            upstream: noisy.atom_id.clone(),
            downstream: old.atom_id.clone(),
            kind: DependencyKind::DependsOn,
            upstream_content_hash: None,
        })?);
        assert!(store.add_causal_edge(&edge)?);
        flag_and_demote(&store, &atoms)?;
        assert!(store.ack_topology(&old.atom_id, "history")?);
        assert_eq!(store.verify()?, 11);
    }

    for (src, dst) in [(&a, &b), (&b, &a)] {
        let store = Store::open(dst.path())?;
        assert_eq!(store.merge_stream(&chain(src)?)?, 1);
        let before = chain(dst)?;
        fs::remove_file(dst.path().join("index.sqlite"))?;
        assert_eq!(store.verify()?, 12);
        assert_eq!(store.merge_stream(&chain(src)?)?, 0);
        assert_eq!(chain(dst)?, before);
        let reports = store.precision_report("work", "work")?;
        let find = |atom: &Atom| reports.iter().find(|r| r.subject == atom.atom_id).unwrap();
        assert_eq!(find(old).disposition, ReuseDisposition::Invalidated);
        assert_eq!(find(noisy).disposition, ReuseDisposition::ReferenceOnly);
        assert_eq!(
            find(noisy).counts,
            PrecisionCounts {
                runs_total: 3,
                runs_automatic: 1,
                firings: 1,
                fp: 1,
                tp: 0,
            }
        );
        assert_eq!(
            store.causal_check(&Caller::new("work", "work"))?.edges,
            std::slice::from_ref(&edge)
        );
    }

    for conflict in ["edge", "ack", "run", "firing", "grade", "threshold"] {
        let dir = tempfile::tempdir()?;
        let other = Store::open(dir.path())?;
        other.append_batch(&atoms)?;
        other.record_run(&noisy.atom_id, "rollback", false)?;
        match conflict {
            "edge" => {
                let mut changed = edge.clone();
                changed.effect = "other".into();
                other.add_causal_edge(&changed)?;
            }
            "ack" => {
                other.ack_topology(&old.atom_id, "different")?;
            }
            "run" => {
                other.record_run(&noisy.atom_id, "shared", false)?;
            }
            "firing" => {
                other.record_firing("rollback", "sample")?;
            }
            _ => {
                other.record_run(&noisy.atom_id, "shared", true)?;
                other.record_firing("shared", "sample")?;
                if conflict == "grade" {
                    other.grade_firing("sample", true)?;
                } else {
                    other.grade_firing_with_thresholds("sample", false, 1, 0.9)?;
                }
            }
        }
        let store = Store::open(a.path())?;
        let before = chain(&a)?;
        assert!(store.merge_stream(&chain(&dir)?).is_err(), "{conflict}");
        assert_eq!(chain(&a)?, before);
        assert_eq!(store.verify()?, 12);
    }
    Ok(())
}

#[test]
fn source_replay_counts_repeated_precision_events_once() -> Result<()> {
    let src = tempfile::tempdir()?;
    let s = Store::open(src.path())?;
    let atoms = shared_atoms()?;
    s.append_batch(&atoms)?;
    flag_and_demote(&s, &atoms)?;
    let original = chain(&src)?;
    let mut log = original.clone();
    // Preserve canonical object order when repeating each physical event.
    let mut prev = serde_json::from_str::<serde_json::Value>(original.lines().last().unwrap())?
        ["record_sha256"].as_str().unwrap().to_owned();
    let mut seq = original.lines().count();
    // Rehash the local Demote at a floor equal to measured precision (zero).
    let (prefix, last) = original.trim_end().rsplit_once('\n').unwrap();
    let prior = &serde_json::from_str::<serde_json::Value>(last)?["prev_sha256"];
    let last = last.replace("\"0.5\"", "\"0\"");
    let (_, row) = last.split_once(",\"row\":").unwrap();
    let hash = sha256(format!("[{seq},{prior},{}]", &row[..row.len() - 1]));
    let bad = format!("{prefix}\n{}\n", last.replace(&prev, &hash));
    let err = s.merge_stream(&bad).unwrap_err();
    assert_eq!(err.to_string(), "unjustified precision demotion");
    for line in original.lines().skip(2) {
        let (_, row) = line.split_once(",\"row\":").unwrap();
        let row = row.strip_suffix('}').unwrap();
        seq += 1;
        let hash = sha256(format!(r#"[{seq},"{prev}",{row}]"#));
        log.push_str(&format!(
            "{{\"seq\":{seq},\"prev_sha256\":\"{prev}\",\"record_sha256\":\"{hash}\",\"row\":{row}}}\n"
        ));
        prev = hash;
    }
    fs::write(src.path().join("atoms.chain.jsonl"), &log)?;
    fs::remove_file(src.path().join("index.sqlite"))?;
    assert_eq!(s.verify()?, seq as u64);
    let dst = tempfile::tempdir()?;
    let d = Store::open(dst.path())?;
    assert_eq!(d.merge_stream(&log)?, 7);
    assert_eq!(d.merge_stream(&log)?, 0);
    assert_eq!(d.verify()?, 7);
    let reports = d.precision_report("work", "work")?;
    let noisy = reports
        .iter()
        .find(|r| r.subject == atoms[0].atom_id)
        .unwrap();
    assert_eq!(noisy.disposition, ReuseDisposition::ReferenceOnly);
    assert_eq!(
        (
            noisy.counts.runs_total,
            noisy.counts.firings,
            noisy.counts.fp
        ),
        (1, 1, 1)
    );
    Ok(())
}

#[test]
fn known_legacy_atom_cannot_mask_a_different_atom_at_its_source_slot() -> Result<()> {
    let atoms = shared_atoms()?;
    let src = tempfile::tempdir()?;
    let dst = tempfile::tempdir()?;
    let s = Store::open(src.path())?;
    let d = Store::open(dst.path())?;
    d.append_batch(&atoms)?;
    s.add_causal_alias(
        "work",
        "work",
        &CausalAlias {
            canonical: "build".into(),
            aliases: vec!["compile".into()],
        },
    )?;
    s.append(&atoms[0])?;
    let before = chain(&dst)?;
    let error = d.merge_stream(&chain(&src)?).unwrap_err();
    assert!(error.to_string().contains("LedgerCorrupt"));
    assert_eq!(chain(&dst)?, before);
    assert_eq!(d.verify()?, 2);
    Ok(())
}

#[test]
fn merged_resolution_uses_source_order_and_rejects_conflicts() -> Result<()> {
    let mut fields = Fields::new("work", "check", Substrate::HostWorktree);
    fields.reuse_policy.scope = ReuseScope::SameProjectCrossRunner;
    fields.coordinates.local_seq = 1;
    fields.verification.verdict = Verdict::Fail;
    fields.verification.reason = "gate".into();
    let failed = fields.clone().seal()?;
    fields.coordinates.local_seq = 2;
    fields.verification.verdict = Verdict::Pass;
    fields.verification.classification = Some("Class A".into());
    let clean = fields.seal()?;
    let lanes = ["work".into()];
    let commit = sha256("fix");
    let resolve = |s: &Store, sha: &str| s.resolve(&lanes, &failed.atom_id, &clean.atom_id, sha);

    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    let earlier = tempfile::tempdir()?;
    let src = Store::open(a.path())?;
    let dst = Store::open(b.path())?;
    Store::open(earlier.path())?.append(&clean)?;
    assert_eq!(dst.merge_stream(&chain(&earlier)?)?, 1);
    src.append(&failed)?;
    src.append(&clean)?;
    assert!(resolve(&src, &commit)?);
    assert!(!resolve(&src, &commit)?);
    assert_eq!(dst.merge_stream(&chain(&a)?)?, 2);
    assert!(resolve(&dst, &commit).is_err());
    fs::remove_file(b.path().join("index.sqlite"))?;
    assert_eq!(dst.verify()?, 3);
    let history = dst.why(&lanes, "check", 2)?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].atom.atom_id, failed.atom_id);
    let link = history[0].causal_links.clean_resolution.as_ref().unwrap();
    assert_eq!(link.subsequent_clean_commit_sha, commit);

    let c = tempfile::tempdir()?;
    let other = Store::open(c.path())?;
    other.append(&failed)?;
    other.append(&clean)?;
    other.record_run(&clean.atom_id, "rollback", false)?;
    assert!(resolve(&other, &sha256("other fix"))?);
    let before = chain(&b)?;
    let err = dst.merge_stream(&chain(&c)?).unwrap_err();
    assert_eq!(err.to_string(), "conflicting resolution link");
    assert_eq!(chain(&b)?, before);
    assert_eq!(dst.merge_stream(&chain(&a)?)?, 0);
    // The same legacy failure lands in epoch 0 on src and epoch 1 on dst.
    let mut failure = failed.fields;
    failure.coordinates = StreamCoordinates::default();
    let failure = failure.seal()?;
    let mut fix = shared_atoms()?[0].fields.clone();
    fix.verification.classification = clean.verification.classification.clone();
    fix.supersedes_atom_id = Some(failure.atom_id.clone());
    let fix = fix.seal()?;
    dst.rollover_epoch()?;
    dst.append(&failure)?;
    src.append_batch(&[failure.clone(), fix.clone()])?;
    assert!(src.resolve(&lanes, &failure.atom_id, &fix.atom_id, &commit)?);
    assert_eq!(dst.merge_stream(&chain(&a)?)?, 2);
    assert_eq!(dst.verify()?, 7);
    Ok(())
}

#[test]
fn merged_demotion_is_a_noop_at_the_combined_precision_floor() -> Result<()> {
    let [atom, _] = shared_atoms()?;
    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    for (dir, id, tp) in [(&a, "miss", false), (&b, "hit", true)] {
        let store = Store::open(dir.path())?;
        store.append(&atom)?;
        store.record_run(&atom.atom_id, id, true)?;
        store.record_firing(id, id)?;
        store.grade_firing(id, tp)?;
    }
    let src = Store::open(a.path())?;
    assert_eq!(
        src.apply_precision_demotion("work", "work", 1, 0.5)?,
        std::slice::from_ref(&atom.atom_id)
    );
    for (from, to, count, disposition) in [
        (&a, &b, 4, ReuseDisposition::ValidReuse),
        (&b, &a, 3, ReuseDisposition::ReferenceOnly),
    ] {
        let dst = Store::open(to.path())?;
        assert_eq!(dst.merge_stream(&chain(from)?)?, count);
        fs::remove_file(to.path().join("index.sqlite"))?;
        assert_eq!(dst.verify()?, 8);
        let report = &dst.precision_report("work", "work")?[0];
        assert_eq!((report.counts.tp, report.counts.fp), (1, 1));
        assert_eq!(report.precision, Some(0.5));
        assert_eq!(report.disposition, disposition);
        assert_eq!(dst.merge_stream(&chain(from)?)?, 0);
    }
    Ok(())
}
