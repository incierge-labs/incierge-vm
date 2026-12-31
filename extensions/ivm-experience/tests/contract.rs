// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use ivm_experience::*;
use serde_json::json;

fn fields(lane: &str) -> Fields {
    let mut f = Fields::new(lane, "trial", Substrate::HostWorktree);
    f.verification.verdict = Verdict::Fail;
    f.verification.reason = "gate".into();
    f.verification.violated_rules.push("coverage".into());
    f.reuse_policy.scope = ReuseScope::SameProjectCrossRunner;
    f.reuse.eligible = true;
    f
}

#[test]
fn content_address_and_rights() -> Result<()> {
    let mut f = fields("alpha");
    let a = f.clone().seal()?;
    assert_eq!(a.atom_id.len(), 67);
    assert_eq!(a, serde_json::from_value(json!(a))?);
    for (key, x) in [
        ("atom_id", json!(sha256(""))),
        ("project_lane", json!("beta")),
        ("unknown", json!(1)),
        ("rights_class", json!("ModelProse")),
    ] {
        let mut v = json!(a);
        v[key] = x;
        assert!(serde_json::from_value::<Atom>(v).is_err(), "{key}");
    }
    let mut v = json!(a);
    v["verification"]["verdict"] = json!("NotRun");
    assert!(serde_json::from_value::<Atom>(v).is_err());
    assert!(fields(" ").seal().is_err());
    f.verification.reason.clear();
    assert!(f.clone().seal().is_err());
    f.verification.reason = "test".into();
    f.verification.scrubbed_hunks.push("+ adjusted".into());
    assert!(f.clone().seal().is_err());
    f.rights_class = RightsClass::ScrubbedDiffHunk;
    f.clone().seal()?;
    f.source = Some(json!({"prompt":"unreviewed"}));
    assert!(f.clone().seal().is_err());
    f.source = Some(
        json!({"schema":"incierge.metrology.experience_atom.v1","project":"beta",(TASK_FIELD):"trial","atom_id":"external"}),
    );
    assert!(f.clone().seal().is_err());
    f.source = None;
    f.verification.verdict = Verdict::Unmeasurable;
    let mut invalid = f.seal()?;
    assert!(!invalid.reuse.eligible);
    invalid.fields.reuse.eligible = true;
    assert!(invalid.validate().is_err());
    Ok(())
}

#[test]
fn scrub_before_character_bound() {
    let markers = [
        "sk-",
        "ghp_",
        "github_pat_",
        "AKIA",
        "AIza",
        "eyJ",
        "Bearer ",
        "key=",
    ];
    for start in markers {
        let text = format!("π {start}{}", "x".repeat(200));
        assert_eq!(scrub_and_bound(&text, 8), "π [redac");
    }
    let pem = format!(
        "-----BEGIN {}-----\nabc\n-----END {}-----",
        "PRIVATE KEY", "PRIVATE KEY"
    );
    for value in [
        pem,
        format!("https://{}@site", "user:pass"),
        format!("{}@{}", "name", "sample.test"),
        format!("{}.{}.{}.{}", 192, 0, 2, 2),
        format!("/{}/demo", "home"),
        format!("/{}/demo", "Users"),
    ] {
        assert_eq!(scrub_and_bound(&value, 100), "[redacted]");
    }
    assert_eq!(scrub_and_bound("πλx", 2), "πλ");
}

#[test]
fn all_preconditions_and_resolution_authority() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let s = Store::open(tmp.path())?;
    let a = fields("one").seal()?;
    let mut b = fields("one");
    b.verification.verdict = Verdict::Pass;
    b.verification.classification = Some("Class B".into());
    let other = b.clone().seal()?;
    b.verification.classification = Some("Class A".into());
    let clean = b.clone().seal()?;
    b.project_lane = "two".into();
    let wrong = b.seal()?;
    let lanes = ["one".into()];
    s.append_batch(&[a.clone(), other.clone(), clean.clone(), wrong.clone()])?;
    let commit = "b".repeat(40);
    assert!(
        s.resolve(&lanes, &a.atom_id, &other.atom_id, &commit)
            .is_err()
    );
    assert!(
        s.resolve(&lanes, &a.atom_id, &wrong.atom_id, &commit)
            .is_err()
    );
    assert!(s.resolve(&lanes, &a.atom_id, &clean.atom_id, &commit)?);
    assert!(
        s.resolve(&["two".into()], &a.atom_id, &wrong.atom_id, &commit)
            .is_err()
    );
    assert!(
        s.reuse(&[], &a.purpose_digest, &a.preconditions, 1)
            .is_err()
    );
    let mut target = a.preconditions.clone();
    target.tree_digest = Some(sha256("tree"));
    target.lockfile_digest = Some(sha256("lock"));
    target.policy_version = "next".into();
    target.env_constraints.insert("os".into(), "guest".into());
    let selection = s.reuse(&lanes, &a.purpose_digest, &target, 1)?;
    assert!(selection.valid.is_empty());
    let drift = &selection.rejected[0];
    assert_eq!(drift.status, "REJECT_DRIFTED");
    assert_eq!(drift.delta.len(), 4);
    assert_eq!(drift.delta["tree_digest"], [None, target.tree_digest]);
    assert_eq!(s.verify()?, 5);
    Ok(())
}

#[test]
fn concurrent_writers_and_corrupted_index() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let s = Store::open(dir.path())?;
    let workers = (0..4)
        .map(|i| {
            let store = s.clone();
            std::thread::spawn(move || {
                for n in 0..5 {
                    let mut f = fields("one");
                    f.execution_telemetry.epoch = i * 5 + n;
                    store.append(&f.seal().unwrap()).unwrap();
                }
            })
        })
        .collect::<Vec<_>>();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(s.verify()?, 20);
    let index = dir.path().join("index.sqlite");
    let db = rusqlite::Connection::open(&index)?;
    db.execute("DELETE FROM rules", [])?;
    assert!(s.verify().is_err());
    drop(db);
    std::fs::remove_file(&index)?;
    assert_eq!(s.verify()?, 20);
    let db = rusqlite::Connection::open(&index)?;
    db.execute("UPDATE anchor SET indexed_head_sha256='broken'", [])?;
    assert!(s.why(&["one".into()], "trial", 1).is_err());
    Ok(())
}

#[test]
fn spine_handoffs_do_not_advance_the_store_epoch() -> Result<()> {
    use std::fs;
    let dir = tempfile::tempdir()?;
    let ledger = dir.path().join("ledger");
    let cold = dir.path().join("ledger.control/spine/cold");
    let cas = dir.path().join("ledger.control/cas/blobs");
    fs::create_dir_all(&cold)?;
    fs::create_dir_all(&cas)?;
    let evidence = sha256("verified");
    fs::write(cas.join(&evidence), "verified")?;
    let zero = "0".repeat(64);
    let event = json!({"op":"genesis"});
    let budget = json!({"seq":0,"prev":zero,"event":event,
        "hash":sha256(json!([0,zero,event]).to_string())});
    fs::write(&ledger, format!("{budget}\n"))?;
    let flight = |task: &str, epoch: u64| {
        json!({"stream":"flight","key":task,"body":{"task":task,"epoch":epoch,
            "verdict":"pass","event":"task.verify","blobs":{"verdict":{"sha256":evidence}}}})
    };
    let write = |epoch| -> Result<()> {
        let mut prev = zero.clone();
        let mut lines = String::new();
        for (seq, put) in [flight("fresh", 1), flight("many", epoch)]
            .into_iter()
            .enumerate()
        {
            let mut record = json!({"seq":seq,"prev":prev,"puts":[put]});
            if seq == 0 {
                record["start"] = json!({"segment":1});
            }
            prev = sha256(record.to_string());
            let line = json!({"record":record,"hash":prev,"sig":"00"});
            lines.push_str(&format!("{line}\n"));
        }
        fs::write(cold.join("000001.jsonl"), lines)?;
        Ok(())
    };
    let s = Store::open(dir.path().join("db"))?;
    let import = || import_ivm_spine(&s, &ledger, "one");
    s.append(&fields("one").seal()?)?;
    let anchor = s.rollover_epoch()?;
    write(u64::MAX)?;
    assert_eq!(import()?, 2);
    assert_eq!(import()?, 0);
    let answer = s.ask(&Caller::new("one", "one"), &[])?;
    assert_eq!(answer.as_of.current_epoch, 1);
    let [many, fresh, older] = answer.stacks.as_slice() else {
        panic!("expected both flights and the pre-rollover observation")
    };
    assert_eq!(many.atom.execution_telemetry.epoch, u64::MAX);
    assert_eq!(fresh.atom.execution_telemetry.epoch, 1);
    for hit in [many, fresh] {
        assert_eq!(hit.epoch_lag, 0);
        assert_eq!(hit.atom.coordinates.epoch_id, anchor.epoch_id);
        assert_eq!(
            hit.atom.coordinates.prev_epoch_tail_sha256.as_ref(),
            Some(&anchor.prev_epoch_tail_sha256)
        );
    }
    assert_eq!(older.epoch_lag, 1);

    // V3 imported the task handoff count as an unanchored coordinate.
    // Rebuild and re-import without changing sealed bytes or aging new work.
    let old_root = dir.path().join("old");
    let old = Store::open(&old_root)?;
    let mut legacy = fresh.atom.fields.clone();
    legacy.coordinates.epoch_id = 1;
    legacy.coordinates.prev_epoch_tail_sha256 = None;
    old.append(&legacy.seal()?)?;
    let mut legacy = many.atom.fields.clone();
    legacy.execution_telemetry.epoch = 99;
    legacy.coordinates.epoch_id = 99;
    legacy.coordinates.prev_epoch_tail_sha256 = None;
    old.append(&legacy.seal()?)?;
    let path = old_root.join("atoms.chain.jsonl");
    let before = fs::read(&path)?;
    rusqlite::Connection::open(old_root.join("index.sqlite"))?
        .execute_batch("PRAGMA user_version=3;")?;
    write(99)?;
    assert_eq!(import_ivm_spine(&old, &ledger, "one")?, 0);
    assert_eq!(fs::read(&path)?, before);
    old.append(&fields("one").seal()?)?;
    let view = old.ask(&Caller::new("one", "one"), &[])?;
    assert_eq!(view.as_of.current_epoch, 0);
    assert!(view.stacks.iter().all(|hit| hit.epoch_lag == 0));
    assert_eq!(old.rollover_epoch()?.epoch_id, 1);
    assert_eq!(old.verify()?, 4);

    write(u64::MAX)?;
    assert_eq!(s.rollover_epoch()?.epoch_id, 2);
    assert_eq!(import()?, 0);
    write(2)?;
    assert!(import().is_err());
    assert_eq!(s.verify()?, 5);
    Ok(())
}

#[test]
fn stale_clean_epoch_cannot_resolve_failure() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let s = Store::open(dir.path())?;
    let mut f = fields("one");
    f.execution_telemetry.epoch = u64::MAX;
    let failure = f.clone().seal()?;
    f.execution_telemetry.epoch -= 1;
    f.verification.verdict = Verdict::Pass;
    f.verification.classification = Some("Class A".into());
    let stale = f.seal()?;
    s.append_batch(&[failure.clone(), stale.clone()])?;
    assert!(
        s.resolve(
            &["one".into()],
            &failure.atom_id,
            &stale.atom_id,
            &"a".repeat(40)
        )
        .is_err()
    );
    assert_eq!(s.verify()?, 2);
    assert_eq!(s.by_rule(&["one".into()], "coverage", 5)?.len(), 2);
    assert!(s.by_rule(&["two".into()], "coverage", 5)?.is_empty());
    Ok(())
}

#[test]
fn metrology_rejects_raw_prose_and_keeps_first_attestation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let s = Store::open(dir.path())?;
    let mut row = json!({"schema":"incierge.metrology.experience_atom.v1","project":"blue",
        (TASK_FIELD):"trial","atom_id":"original","reason":"lint","verdict":"Fail"});
    let load = |v: &serde_json::Value| import_metrology_jsonl(&s, "blue", &v.to_string());
    row["raw_model_prose"] = json!({"body":"no"});
    assert!(load(&row).is_err());
    row.as_object_mut().unwrap().remove("raw_model_prose");
    row["scrubbed_hunks"] = json!([format!("+ Bearer {}", "x".repeat(5000))]);
    assert_eq!(load(&row)?, 1);
    let link = json!({"schema":"incierge.metrology.experience_atom_link.v1","atom_id":"original",
        "subsequent_clean_commit_sha":"1".repeat(40),"clean_diff_sha256":sha256("first")});
    let mut changed = link.clone();
    changed["clean_diff_sha256"] = json!(sha256("second"));
    let batch =
        |next: &serde_json::Value| import_metrology_jsonl(&s, "blue", &format!("{link}\n{next}"));
    assert_eq!(
        batch(&changed).unwrap_err().to_string(),
        "conflicting resolution link"
    );
    assert_eq!(s.verify()?, 1);
    assert_eq!(batch(&link)?, 1);
    assert_eq!(load(&link)?, 0);
    assert_eq!(
        load(&changed).unwrap_err().to_string(),
        "conflicting resolution link"
    );
    let pairs = export_metrology_must_block(&s, &["blue".into()])?;
    assert_eq!(pairs[0]["link"]["clean_diff_sha256"], sha256("first"));
    assert_eq!(pairs[0]["atom"]["scrubbed_hunks"][0], "+ [redacted]");
    assert_eq!(s.verify()?, 2);
    Ok(())
}

#[test]
fn edges_are_salted_bounded_and_checked_after_serialization() -> Result<()> {
    let mut f = fields("amber");
    f.slice_id = Some("partition".into());
    f.touched_paths = vec!["amber/source.RS".into(), "notes".into()];
    f.verification.scrubbed_hunks.push("+ amber".into());
    f.verification.reason = "not a structural code".into();
    f.source = Some(json!({"prose": "amber"}));
    f.execution_telemetry.runner = "amber".into();
    f.preconditions
        .env_constraints
        .insert("place".into(), "amber".into());
    f.causal_links.unk0_edge_ids.push("amber".into());
    let mut config = EdgeProjectionConfig {
        salt: "saltone".into(),
        allowed_lanes: vec!["amber".into()],
        forbidden_terms: vec!["AMBER".into(), "trial".into(), "partition".into()],
    };
    let a = project_anonymized_structural_edge(&f, &config)?;
    let short = |s: &str| sha256(format!("saltone:{s}"))[..16].to_owned();
    assert_eq!(a.project_lane, format!("edge_lane:{}", short("amber")));
    assert_eq!(a.task, format!("edge_task:{}", short("trial")));
    assert_eq!(
        a.slice_id,
        Some(format!("edge_slot:{}:slice", short("partition")))
    );
    assert_eq!(
        a.touched_paths,
        [
            format!("edge_slot:{}:rs", short("amber/source.RS")),
            format!("edge_slot:{}:none", short("notes")),
        ]
    );
    assert_eq!(a.rights_class, RightsClass::AnonymizedStructuralEdge);
    assert_eq!(a.verification.reason, "gate_failed");
    assert!(a.source.is_none() && a.verification.scrubbed_hunks.is_empty());
    assert!(!serde_json::to_string(&a)?.contains("saltone"));
    assert_eq!(a, project_anonymized_structural_edge(&f, &config)?);
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    assert!(store.append(&a)?);
    let mut forged = a.fields.clone();
    forged.execution_telemetry.runner = "amber".into();
    assert!(forged.seal().is_err());
    config.salt = "salttwo".into();
    assert_ne!(
        a.project_lane,
        project_anonymized_structural_edge(&f, &config)?.project_lane
    );
    config.allowed_lanes = vec!["blue".into()];
    assert!(project_anonymized_structural_edge(&f, &config).is_err());
    config.allowed_lanes.clear();
    config.forbidden_terms.push("GaTe_FaIlEd".into());
    assert!(project_anonymized_structural_edge(&f, &config).is_err());
    config.forbidden_terms.clear();
    f.touched_paths.push(format!("file.{}xyz", "AKIA"));
    assert!(project_anonymized_structural_edge(&f, &config).is_err());
    assert_eq!(store.verify()?, 1);
    Ok(())
}

#[test]
fn verification_direction_recall_and_supersession_survive_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let s = Store::open(dir.path())?;
    let mut f = fields("one");
    f.verification.verdict = Verdict::Pass;
    let observed = f.clone().seal()?;
    assert!(json!(observed).get("provenance").is_none());
    assert_eq!(
        serde_json::from_value::<Atom>(json!(observed))?.provenance,
        Provenance::Observed
    );
    f.verification.oracle_digest = sha256("verification gate");
    f.verification.evidence_digest = sha256(format!("{}:{:?}", f.task, f.execution_telemetry));
    f.provenance = Provenance::CourtVerified;
    let positive = f.clone().seal()?;
    f.verification.verdict = Verdict::Fail;
    let mismatch = f.clone().seal()?;
    f.atom_kind = AtomKind::NegativeConstraint;
    let negative = f.clone().seal()?;
    f.provenance = Provenance::Unmeasurable;
    let unknown = f.clone().seal()?;
    f.provenance = Provenance::Claimed;
    f.supersedes_atom_id = Some(positive.atom_id.clone());
    let claim = f.clone().seal()?;
    f.is_recalled_context = true;
    assert_eq!(
        f.clone().seal().unwrap_err().to_string(),
        "recalled memory re-extraction forbidden"
    );
    let mut recalled = claim.clone();
    recalled.fields.is_recalled_context = true;
    assert_eq!(
        s.append_batch(&[positive.clone(), recalled])
            .unwrap_err()
            .to_string(),
        "recalled memory re-extraction forbidden"
    );
    assert_eq!(s.verify()?, 0);
    s.append_batch(&[
        observed.clone(),
        positive.clone(),
        mismatch,
        negative.clone(),
        unknown,
        claim.clone(),
    ])?;
    let lanes = ["one".into()];
    let query = |p: &PreconditionSet, k| s.reuse(&lanes, &positive.purpose_digest, p, k);
    let r = query(&positive.preconditions, 10)?;
    assert_eq!(
        r.valid.iter().map(|c| &c.atom).collect::<Vec<_>>(),
        [&negative, &positive]
    );
    assert_eq!(
        r.reference_only.iter().map(|c| &c.atom).collect::<Vec<_>>(),
        [&claim, &observed]
    );
    assert_eq!(r.rejected.len(), 2);
    assert!(
        r.valid
            .iter()
            .all(|c| c.disposition == Some(ReuseDisposition::ValidReuse))
    );
    assert_eq!(query(&positive.preconditions, 1)?.valid[0].atom, negative);
    f.is_recalled_context = false;
    f.provenance = Provenance::CourtVerified;
    f.project_lane = "two".into();
    assert!(s.append(&f.clone().seal()?).is_err());
    f.project_lane = "one".into();
    f.execution_telemetry.epoch = 1;
    let replacement = f.seal()?;
    s.append(&replacement)?;
    std::fs::remove_file(dir.path().join("index.sqlite"))?;
    let r = query(&positive.preconditions, 10)?;
    assert_eq!(r.valid.len(), 2);
    assert_eq!(r.valid[0].atom, replacement);
    assert!(
        r.rejected
            .iter()
            .any(|c| c.atom == positive && c.disposition == Some(ReuseDisposition::Invalidated))
    );
    let mut target = positive.preconditions.clone();
    target.policy_version = "changed".into();
    let r = query(&target, 10)?;
    assert!(r.valid.is_empty() && r.reference_only.is_empty());
    assert_eq!(r.rejected.len(), 7);
    assert!(r.rejected.iter().all(|c| !c.delta.is_empty()));
    assert_eq!(s.verify()?, 7);
    Ok(())
}

#[test]
fn host_metadata_is_installed_and_missing_protection_is_detected() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let marker = root.join(".metadata_never_index");
    assert!(!store_protection_present(root));
    Store::open(root)?;
    assert!(marker.is_file() && store_protection_present(root));
    #[cfg(target_os = "macos")]
    {
        assert!(
            std::process::Command::new("/usr/bin/xattr")
                .args(["-d", "com.apple.metadata:com_apple_backup_excludeItem"])
                .arg(root)
                .status()?
                .success()
        );
        assert!(!store_protection_present(root));
        protect_store_directory(root)?;
        assert!(store_protection_present(root));
    }
    std::fs::remove_file(&marker)?;
    assert!(!store_protection_present(root));
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("index.sqlite"), marker)?;
    #[cfg(windows)]
    std::fs::create_dir(marker)?;
    assert!(Store::open(root).is_err());
    Ok(())
}

#[test]
fn index_symlinks_cannot_create_or_modify_an_external_database() -> Result<()> {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    #[cfg(windows)]
    use std::os::windows::fs::symlink_file as symlink;

    let dir = tempfile::tempdir()?;
    let root = dir.path().join("store");
    let index = root.join("index.sqlite");
    let outside = dir.path().join("outside.sqlite");
    let store = Store::open(&root)?;
    assert!(store.append(&fields("one").seal()?)?);
    fs::remove_file(&index)?;
    symlink(&outside, &index)?;
    assert!(Store::open(&root).is_err());
    assert!(!outside.try_exists()?);

    // Use a valid database so following the link would succeed and write schema.
    rusqlite::Connection::open(&outside)?.execute_batch("CREATE TABLE sentinel(x);")?;
    let before = fs::read(&outside)?;
    assert!(Store::open(&root).is_err());
    assert!(store.append(&fields("two").seal()?).is_err());
    assert_eq!(fs::read(&outside)?, before);
    fs::remove_file(&index)?;
    assert_eq!(Store::open(&root)?.verify()?, 1);
    Ok(())
}

#[test]
fn hot_journal_restores_the_index_before_anchor_validation() -> Result<()> {
    use std::fs;

    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let index = root.join("index.sqlite");
    let journal = root.join("index.sqlite-journal");
    let store = Store::open(root)?;
    assert!(store.append(&fields("one").seal()?)?);

    // Capture an actual uncommitted SQLite page spill, then restore the
    // interrupted file pair after the writer has released its locks.
    let db = rusqlite::Connection::open(&index)?;
    db.execute_batch(
        "PRAGMA cache_size=4;
         BEGIN IMMEDIATE;
         UPDATE anchor SET indexed_head_sha256='interrupted';
         CREATE TABLE spill(data);
         INSERT INTO spill VALUES(zeroblob(262144));",
    )?;
    let dirty = fs::read(&index)?;
    let hot = fs::read(&journal)?;
    let marker = b"interrupted";
    assert!(dirty.windows(marker.len()).any(|s| s == marker));
    assert!(!hot.is_empty());
    db.execute_batch("ROLLBACK")?;
    drop(db);
    fs::write(&index, dirty)?;
    fs::write(&journal, hot)?;

    let recovered = Store::open(root)?;
    assert_eq!(recovered.verify()?, 1);
    #[cfg(windows)]
    assert_eq!(fs::metadata(&journal)?.len(), 0);
    assert!(recovered.append(&fields("two").seal()?)?);
    assert_eq!(recovered.verify()?, 2);
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_index_rejects_shared_files_and_pins_until_close() -> Result<()> {
    use std::fs;

    let dir = tempfile::tempdir()?;
    let root = dir.path().join("store");
    let alias = dir.path().join("alias.sqlite");
    let store = Store::open(&root)?;
    for name in ["index.sqlite", "index.sqlite-journal"] {
        let path = root.join(name);
        fs::hard_link(&path, &alias)?;
        assert!(store.verify().is_err());
        fs::remove_file(&alias)?;
        assert_eq!(store.verify()?, 0);

        // Exercise the actual Store connection, including the interval before
        // SQLite opens the journal for a write.
        store.read_snapshot(|_| {
            assert!(fs::rename(&path, &alias).is_err());
            Ok(())
        })?;
        fs::rename(&path, &alias)?;
        fs::rename(&alias, &path)?;
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_journal_links_are_rejected_before_recovery_or_append() -> Result<()> {
    use std::fs;
    use std::os::windows::fs::symlink_file;

    let dir = tempfile::tempdir()?;
    let root = dir.path().join("store");
    let journal = root.join("index.sqlite-journal");
    let outside = dir.path().join("outside");
    let chain = root.join("atoms.chain.jsonl");
    let store = Store::open(&root)?;
    assert!(store.append(&fields("one").seal()?)?);
    let before = fs::read(&chain)?;
    let next = fields("two").seal()?;
    assert_eq!(fs::metadata(&journal)?.len(), 0);
    fs::remove_file(&journal)?;
    symlink_file(&outside, &journal)?;
    assert!(Store::open(&root).is_err());
    assert!(!outside.try_exists()?);

    for contents in ["", "preserve these bytes"] {
        fs::write(&outside, contents)?;
        assert!(Store::open(&root).is_err());
        assert!(store.append(&next).is_err());
        assert_eq!(fs::read(&outside)?, contents.as_bytes());
        assert_eq!(fs::read(&chain)?, before);
        assert!(journal.is_symlink());
    }

    fs::remove_file(&journal)?;
    assert!(store.append(&next)?);
    assert_eq!(fs::metadata(&journal)?.len(), 0);
    assert_eq!(Store::open(&root)?.verify()?, 2);
    Ok(())
}

#[test]
fn damaged_middle_and_torn_tail_leave_all_bytes_in_place() -> Result<()> {
    use std::fs;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let store = Store::open(root)?;
    for epoch in 0..3 {
        let mut f = fields("one");
        f.execution_telemetry.epoch = epoch;
        store.append(&f.seal()?)?;
    }
    assert_eq!(store.verify()?, 3);
    let log = root.join("atoms.chain.jsonl");
    let original = fs::read_to_string(&log)?;
    let lines: Vec<_> = original.lines().collect();
    let mut broken: serde_json::Value = serde_json::from_str(lines[1])?;
    broken["record_sha256"] = json!(sha256("wrong"));
    for (bytes, err) in [
        (format!("{}\n{{\n{}\n", lines[0], lines[2]), "LedgerCorrupt"),
        (
            format!("{}\n{}\n{}\n", lines[0], broken, lines[2]),
            "LedgerCorrupt",
        ),
        (format!("{original}{{"), "TornTail"),
    ] {
        fs::remove_file(root.join("index.sqlite"))?;
        fs::write(&log, &bytes)?;
        assert!(Store::open(root).unwrap_err().to_string().contains(err));
        assert!(store.verify().is_err());
        assert_eq!(fs::read_to_string(&log)?, bytes);
        fs::write(&log, &original)?;
        assert_eq!(Store::open(root)?.verify()?, 3);
    }
    Ok(())
}

#[test]
fn reimport_preserves_legacy_metrology_identity_and_rejects_changed_source() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let mut source = json!({"schema":"incierge.metrology.experience_atom.v1","project":"blue",
        (TASK_FIELD):"trial","atom_id":"original","reason":"lint","verdict":"Fail","note":"v1"});
    let mut fields = Fields::new("blue", "trial", Substrate::HistoricalReplay);
    fields.purpose_digest = sha256("blue:trial");
    fields.verification.verdict = Verdict::Fail;
    fields.verification.reason = "lint".into();
    fields.source = Some(source.clone());
    let mut wire = json!(fields);
    wire.as_object_mut().unwrap().remove("owner_id");
    let v1 = serde_json::from_value::<Fields>(wire)?.seal()?;
    store.append(&v1)?;
    let path = dir.path().join("atoms.chain.jsonl");
    let original = std::fs::read(&path)?;
    let load = |v: &serde_json::Value| import_metrology_jsonl(&store, "blue", &v.to_string());
    assert_eq!(load(&source)?, 0);
    assert_eq!(std::fs::read(&path)?, original);
    assert!(store.why(&["blue".into()], "trial", 1)?.is_empty());
    let link = json!({"schema":"incierge.metrology.experience_atom_link.v1","atom_id":"original",
        "subsequent_clean_commit_sha":"a".repeat(40),"clean_diff_sha256":sha256("diff")});
    let both = format!("{source}\n{link}");
    assert_eq!(import_metrology_jsonl(&store, "blue", &both)?, 1);
    assert_eq!(import_metrology_jsonl(&store, "blue", &both)?, 0);
    let log = std::fs::read_to_string(&path)?;
    let last: serde_json::Value = serde_json::from_str(log.lines().last().unwrap())?;
    assert_eq!(last["row"]["ResolutionLinkRow"]["atom_id"], v1.atom_id);
    source["note"] = json!("altered metadata");
    assert!(
        load(&source)
            .unwrap_err()
            .to_string()
            .contains("LedgerCorrupt")
    );
    source["note"] = json!("v1");
    source["reason"] = json!("different");
    assert!(
        load(&source)
            .unwrap_err()
            .to_string()
            .contains("LedgerCorrupt")
    );
    assert_eq!(std::fs::read_to_string(path)?, log);
    assert_eq!(store.verify()?, 2);
    Ok(())
}
