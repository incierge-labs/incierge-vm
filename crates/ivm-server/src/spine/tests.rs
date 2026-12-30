// SPDX-License-Identifier: Apache-2.0
use std::fs;
use std::io::Write;
use std::thread;
use std::time::Instant;

use ivm_proto::WagLedger;
use serde_json::json;
use tempfile::TempDir;

use super::hot::Reader;
use super::*;

fn spine() -> (TempDir, Spine) {
    let dir = tempfile::tempdir().unwrap();
    let spine = Spine::create(dir.path().join("spine")).unwrap();
    (dir, spine)
}

fn put(spine: &Spine, key: &str, body: Value) {
    spine
        .transact(|tx| tx.put("s", key, &body))
        .unwrap_or_else(|e| panic!("{e}"));
}

fn get(spine: &Spine, key: &str) -> Option<Value> {
    spine.get("s", key).unwrap()
}

fn segment(spine: &Spine, n: u32) -> PathBuf {
    spine.dir().join(format!("cold/{n:06}.jsonl"))
}

#[test]
fn over_budget_rebuild_requires_a_fresh_replay() {
    let (_dir, writer) = spine();
    put(&writer, "a", json!(1));
    let dir = writer.dir().to_path_buf();
    let head = writer.head();
    drop(writer);
    fs::remove_file(dir.join("hot.sqlite")).unwrap();
    for _ in 0..2 {
        let error = Spine::open_with_budget(&dir, Duration::ZERO).err().unwrap();
        assert!(error.0.contains("Cold replay exceeded"), "{error}");
        for name in ["hot.sqlite", "hot.sqlite-wal", "hot.sqlite-shm"] {
            assert!(!dir.join(name).try_exists().unwrap());
        }
    }
    let reopened = Spine::open(&dir).unwrap();
    assert!(reopened.last_hot_rebuild_ms.is_some());
    assert_eq!(verify_index(&dir).unwrap(), head);
    assert_eq!(get(&reopened, "a"), Some(json!(1)));
}

#[test]
fn a_duplicate_descriptor_does_not_extend_the_writer_lock() {
    let (_dir, writer) = spine();
    let dir = writer.dir().to_owned();
    // A child between fork and exec can still hold the same open file description.
    let duplicate = writer._lock.0.try_clone().unwrap();
    let assert_in_use = || {
        let error = Spine::open(&dir).err().unwrap();
        assert!(error.0.contains("in use by another process"), "{error}");
    };
    assert_in_use();
    drop(writer);

    let successor = Spine::open(&dir).unwrap();
    drop(duplicate);
    assert_in_use();
    drop(successor);
    Spine::open(&dir).unwrap();
}

#[test]
fn state_survives_reopening_and_the_index_agrees() {
    let (_dir, spine) = spine();
    // Includes what JSON libraries like to get wrong.
    let odd = json!({"f": 0.1, "big": u64::MAX, "e": 1e300, "s": "\u{0}é\u{2028}"});
    put(&spine, "a", json!(1));
    put(&spine, "b", odd.clone());
    put(&spine, "a", json!(2));
    put(&spine, "gone", json!(3));
    spine
        .transact(|tx| {
            tx.delete("s", "gone");
            assert_eq!(tx.get::<Value>("s", "gone")?, None);
            assert_eq!(tx.list::<Value>("s")?.len(), 2);
            Ok::<_, Unmeasurable>(())
        })
        .unwrap();
    let (head, digest) = (spine.head(), spine.state_digest());
    let dir = spine.dir().to_path_buf();
    assert!(Spine::open(&dir).is_err(), "there can only be one writer");
    drop(spine);

    let spine = Spine::open(&dir).unwrap();
    assert_eq!((spine.head(), spine.state_digest()), (head, digest));
    assert_eq!(get(&spine, "a"), Some(json!(2)));
    assert_eq!(get(&spine, "b"), Some(odd.clone()));
    assert_eq!(get(&spine, "gone"), None);

    let reader = Reader::open(&dir).unwrap();
    assert_eq!(reader.head().unwrap(), head);
    let rows = reader.list("s").unwrap();
    let rows: Vec<_> = rows.into_iter().map(|r| (r.key, r.body)).collect();
    assert_eq!(rows, [("a".into(), json!(2)), ("b".into(), odd)]);
    assert_eq!(reader.get("s", "gone").unwrap(), None);
    // The history is still in there.
    let changes = reader.changes(0, 100).unwrap();
    let keys: Vec<_> = changes.rows.iter().map(|r| &*r.key).collect();
    assert_eq!(keys, ["a", "b", "a", "gone", "gone"]);
    assert_eq!((changes.next_seq, changes.incomplete), (5, false));
    assert_eq!(reader.changes(0, 2).unwrap().next_seq, 2);
}

#[test]
fn whoever_waits_gets_past_a_record_that_only_carries_rows() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    let before = spine.head().seq;
    spine.rotate().unwrap();
    let reader = Reader::open(spine.dir()).unwrap();
    let changes = reader.changes(before, 100).unwrap();
    assert!(changes.rows.is_empty() && !changes.incomplete);
    assert_eq!(
        (changes.next_seq, spine.head().seq),
        (before + 1, before + 1)
    );
    assert!(!spine.wait_beyond(changes.next_seq, Duration::from_millis(20)));
    // There is nothing beyond the end yet, so whoever has seen that has seen another log.
    let foreign = reader.changes(before + 2, 100).unwrap();
    assert!(foreign.rows.is_empty() && foreign.incomplete);
    assert_eq!(foreign.next_seq, before + 1);
    // Control: what comes next is not passed over, also if there is no room for all of it.
    put(&spine, "b", json!(2));
    put(&spine, "c", json!(3));
    let next = reader.changes(changes.next_seq, 1).unwrap();
    assert_eq!((next.rows.len(), next.next_seq), (1, before + 2));
}

#[test]
fn failed_transactions_leave_no_trace() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    let before = (spine.head(), fs::read(segment(&spine, 1)).unwrap());
    let failed = spine.transact(|tx| {
        tx.put("s", "a", &2)?;
        assert_eq!(tx.get::<u64>("s", "a")?, Some(2));
        Err::<(), _>(Unmeasurable("no".into()))
    });
    assert!(failed.is_err());
    assert_eq!(get(&spine, "a"), Some(json!(1)));
    let after = (spine.head(), fs::read(segment(&spine, 1)).unwrap());
    assert_eq!(after, before);
}

#[test]
fn readers_cannot_write() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    let path = spine.dir().join("hot.sqlite");
    let write = "UPDATE rows SET body = '9'";
    let reader = Reader::open(spine.dir()).unwrap();
    assert!(reader.execute(write).is_err());

    // Control: the statement is fine. And it does not impress the writer.
    let other = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(other.execute(write, []).unwrap(), 1);
    assert_eq!(get(&spine, "a"), Some(json!(1)));
    let dir = spine.dir().to_path_buf();
    drop((spine, other));
    let spine = Spine::open(&dir).unwrap();
    let row = Reader::open(&dir).unwrap().get("s", "a").unwrap().unwrap();
    assert_eq!(row.body, json!(1), "opening repairs the index");
    drop(spine);
}

/// Reopen a spine with three records after `edit` has changed its files.
fn reopened(edit: impl FnOnce(&Path)) -> Result<(TempDir, Spine)> {
    let (dir, spine) = spine();
    for n in 0..3 {
        put(&spine, "n", json!(n));
    }
    let path = spine.dir().to_path_buf();
    drop(spine);
    edit(&path);
    Ok((dir, Spine::open(&path)?))
}

fn edit_lines(dir: &Path, edit: impl FnOnce(&mut Vec<String>)) {
    let path = dir.join("cold/000001.jsonl");
    let text = fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = text.split_inclusive('\n').map(Into::into).collect();
    edit(&mut lines);
    fs::write(&path, lines.concat()).unwrap();
}

#[test]
fn any_alteration_of_the_log_is_unmeasurable() {
    assert!(reopened(|_| ()).is_ok());
    type Edit = fn(&mut Vec<String>);
    let edits: [(&str, Edit); 7] = [
        ("altered", |l| {
            l[2] = l[2].replace("\"body\":1", "\"body\":7")
        }),
        ("removed", |l| drop(l.remove(2))),
        ("reordered", |l| l.swap(1, 2)),
        ("cut off", |l| drop(l.pop())),
        ("repeated", |l| l.push(l[3].clone())),
        ("reformatted", |l| l[2] = l[2].replacen(':', ": ", 1)),
        ("emptied", Vec::clear),
    ];
    for (name, edit) in edits {
        let result = reopened(|dir| edit_lines(dir, edit));
        assert!(result.is_err(), "{name} was not noticed");
    }
    // Even if the hash was made to match, as the signature cannot be.
    let rehashed = reopened(|dir| {
        edit_lines(dir, |lines| {
            let line = lines[3].replace("\"body\":2", "\"body\":7");
            let record = line.split_once(",\"hash\"").unwrap().0;
            let record = record.strip_prefix("{\"record\":").unwrap();
            let old = Sha256Digest::of(record.replace("\"body\":7", "\"body\":2").as_bytes());
            let new = Sha256Digest::of(record.as_bytes());
            assert!(line.contains(&old.to_string()));
            lines[3] = line.replace(&old.to_string(), &new.to_string());
        });
    });
    assert!(
        rehashed
            .err()
            .unwrap()
            .0
            .contains("signatures: ML-DSA-65 Ed25519 Secure Enclave")
    );
}

#[test]
fn missing_parts_are_not_taken_for_a_new_spine() {
    for name in ["cold/000001.jsonl", "cold", "signing.sealed", "LOCK"] {
        let result = reopened(|dir| {
            let path = dir.join(name);
            fs::rename(&path, dir.join("away")).unwrap();
        });
        assert!(result.is_err(), "{name}");
    }
    let readable = reopened(|dir| {
        let key = dir.join("signing.sealed");
        fs::set_permissions(key, Permissions::from_mode(0o644)).unwrap();
    });
    assert!(readable.is_err(), "the key was readable by others");
    assert!(reopened(|dir| fs::remove_file(dir.join("hot.sqlite")).unwrap()).is_ok());
    let (_dir, repaired) = reopened(|dir| {
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(dir.join(format!("hot.sqlite{suffix}")));
        }
        fs::write(dir.join("hot.sqlite"), "garbage").unwrap();
    })
    .unwrap();
    assert_eq!(get(&repaired, "n"), Some(json!(2)));

    let (_dir, spine) = spine();
    assert!(Spine::create(spine.dir()).is_err());
}

#[test]
fn a_record_torn_by_a_crash_blocks_open_without_truncating_the_log() {
    let (_dir, spine) = spine();
    put(&spine, "n", json!(2));
    let dir = spine.dir().to_owned();
    let path = segment(&spine, 1);
    drop(spine);
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(br#"{"record":{"seq":2,"prev"#).unwrap();
    drop(file);
    let torn = fs::read(&path).unwrap();
    assert!(Spine::open(&dir).err().unwrap().0.contains("torn"));
    assert!(verify_history(&dir).is_err());
    assert_eq!(fs::read(path).unwrap(), torn);
}

#[test]
fn rotation_carries_every_current_row_and_keeps_the_history() {
    let (_dir, spine) = spine();
    for n in 0..50 {
        put(&spine, &format!("k{}", n % 10), json!(n));
    }
    spine
        .transact(|tx| {
            tx.delete("s", "k0");
            Ok::<_, Unmeasurable>(())
        })
        .unwrap();
    let (digest, seq) = (spine.state_digest(), spine.head().seq);
    let reader = Reader::open(spine.dir()).unwrap();
    let written_at = reader.list("s").unwrap();
    spine.rotate().unwrap();
    assert_eq!(spine.state_digest(), digest);
    assert_eq!(spine.head().seq, seq + 1);
    let small = fs::metadata(segment(&spine, 2)).unwrap().len();
    assert!(small < fs::metadata(segment(&spine, 1)).unwrap().len() / 2);

    // An open reader sees the same rows, and that there is a gap before them.
    let bodies = |rows: Vec<hot::IndexedRow>| -> Vec<_> {
        rows.into_iter().map(|r| (r.key, r.body)).collect()
    };
    assert_eq!(bodies(reader.list("s").unwrap()), bodies(written_at));
    let changes = reader.changes(3, 100).unwrap();
    assert!(changes.incomplete && changes.rows.is_empty());
    put(&spine, "k1", json!("new"));
    let changes = reader.changes(seq + 1, 100).unwrap();
    assert_eq!((changes.rows.len(), changes.incomplete), (1, false));

    let dir = spine.dir().to_path_buf();
    let head = spine.head();
    let digest = spine.state_digest();
    drop(spine);
    let spine = Spine::open(&dir).unwrap();
    assert_eq!((spine.head(), spine.state_digest()), (head, digest));
    assert_eq!(verify_history(&dir).unwrap(), head);

    // The old segment is part of the history, though not needed to go on.
    let old = segment(&spine, 1);
    let text = fs::read_to_string(&old).unwrap();
    fs::set_permissions(&old, Permissions::from_mode(0o600)).unwrap();
    fs::write(&old, text.replacen("\"body\":7", "\"body\":8", 1)).unwrap();
    assert!(verify_history(&dir).is_err());
    fs::write(&old, &text).unwrap();
    verify_history(&dir).unwrap();
    // Cutting complete records off its end does not break its own chain.
    let shorter = text.trim_end().rsplit_once('\n').unwrap().0;
    fs::write(&old, format!("{shorter}\n")).unwrap();
    assert!(verify_history(&dir).is_err());
}

#[test]
fn a_lost_segment_is_noticed() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    spine.rotate().unwrap();
    put(&spine, "a", json!(2));
    let (dir, last, first) = (
        spine.dir().to_path_buf(),
        segment(&spine, 2),
        segment(&spine, 1),
    );
    drop(spine);
    for path in [last, first] {
        fs::rename(&path, dir.join("away")).unwrap();
        assert!(Spine::open(&dir).is_err(), "{} is gone", path.display());
        fs::rename(dir.join("away"), &path).unwrap();
    }
    assert_eq!(get(&Spine::open(&dir).unwrap(), "a"), Some(json!(2)));
}

#[test]
fn an_index_that_is_behind_does_not_answer() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    let reader = Reader::open(spine.dir()).unwrap();
    reader.get("s", "a").unwrap().unwrap();
    // As if the writer had died between the two files.
    let mut file = OpenOptions::new()
        .append(true)
        .open(segment(&spine, 1))
        .unwrap();
    file.write_all(b"x").unwrap();
    assert!(reader.get("s", "a").unwrap_err().0.contains("behind"));
}

#[test]
fn whoever_has_no_time_does_not_wait_for_an_index_that_is_behind() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    let reader = Reader::open(spine.dir()).unwrap();
    // Control: it is not behind yet.
    let changes = reader.changes_by(0, 10, Instant::now()).unwrap().unwrap();
    assert_eq!(changes, reader.changes(0, 10).unwrap());
    assert_eq!(changes.rows.len(), 1);
    let mut file = OpenOptions::new()
        .append(true)
        .open(segment(&spine, 1))
        .unwrap();
    file.write_all(b"x").unwrap();
    let start = Instant::now();
    assert_eq!(reader.changes_by(0, 10, start).unwrap(), None);
    assert!(start.elapsed() < Duration::from_secs(1));
    // Having time does not make up for an index that stays behind.
    let later = Instant::now() + Duration::from_secs(60);
    let error = reader.changes_by(0, 10, later).unwrap_err();
    assert!(error.0.contains("behind"), "{error}");
}

#[test]
fn changes_come_with_what_was_deleted_even_if_the_log_goes_on() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!("mine"));
    put(&spine, "b", json!("kept"));
    let before = spine.head().seq;
    spine
        .transact(|tx| {
            tx.delete("s", "a");
            Ok::<_, Unmeasurable>(())
        })
        .unwrap();
    let reader = Reader::open(spine.dir()).unwrap();
    let read = |after| {
        let read = reader.changes_with_last_bodies_by(after, 10, Instant::now());
        read.unwrap().unwrap()
    };
    let (changes, bodies) = read(before);
    assert_eq!(changes.rows.len(), 1);
    assert_eq!(changes.rows[0].body, Value::Null);
    assert_eq!(bodies, [Some(json!("mine"))]);
    // Control: what is still there speaks for itself.
    let (changes, bodies) = read(before - 1);
    assert_eq!(changes.rows[0].body, json!("kept"));
    assert_eq!(bodies, [None, Some(json!("mine"))]);

    // A new segment has neither the row nor its body, and says that something is missing.
    let deleted = spine.head().seq;
    spine.rotate().unwrap();
    assert_eq!(reader.last_body("s", "a", deleted).unwrap(), None);
    let (changes, bodies) = read(before);
    assert!(changes.incomplete);
    assert_eq!((changes.rows.len(), bodies.len()), (0, 0));
}

#[test]
fn an_index_with_another_view_or_other_tables_is_made_anew() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    put(&spine, "a", json!(2));
    let dir = spine.dir().to_path_buf();
    drop(spine);
    let bodies = |dir: &Path| -> Vec<_> {
        let rows = Reader::open(dir).unwrap().list("s").unwrap();
        rows.into_iter().map(|row| row.body).collect()
    };
    let everything = "DROP VIEW latest;
         CREATE VIEW latest AS SELECT seq, at_unix_ms, stream, key, body, carried_from FROM rows;";
    let ignores_rows = "CREATE TRIGGER t BEFORE INSERT ON rows BEGIN SELECT RAISE(IGNORE); END;";
    for change in [everything, ignores_rows] {
        let index = rusqlite::Connection::open(dir.join("hot.sqlite")).unwrap();
        index.execute_batch(change).unwrap();
        let count = "SELECT count(*) FROM latest WHERE stream = 's'";
        let seen: i64 = index.query_row(count, [], |row| row.get(0)).unwrap();
        // Control: the changed view has a row that was replaced.
        assert_eq!(seen, if change == everything { 2 } else { 1 });
        drop(index);
        let spine = Spine::open(&dir).unwrap();
        assert_eq!(bodies(&dir), [json!(2)], "{change}");
        drop(spine);
    }
}

#[test]
fn bodies_that_could_not_be_read_again_are_not_written() {
    let nested = |levels: usize| (0..levels).fold(json!(0), |inner, _| json!([inner]));
    let (_dir, spine) = spine();
    let before = spine.head();
    for levels in [MAX_DEPTH + 1, 128] {
        let result = spine.transact(|tx| tx.put("s", "a", &nested(levels)));
        assert!(result.unwrap_err().0.contains("levels"));
    }
    assert_eq!(spine.head(), before);
    // Control: whatever is accepted is found again.
    put(&spine, "a", nested(MAX_DEPTH));
    let dir = spine.dir().to_path_buf();
    drop(spine);
    verify_history(&dir).unwrap();
    let spine = Spine::open(&dir).unwrap();
    assert_eq!(get(&spine, "a"), Some(nested(MAX_DEPTH)));
}

#[test]
fn waiting_ends_with_a_transaction_or_on_request() {
    let (_dir, spine) = spine();
    let long = Duration::from_secs(60);
    let seq = spine.head().seq;
    assert!(!spine.wait_beyond(seq, Duration::from_millis(20)));
    thread::scope(|scope| {
        let waiting = scope.spawn(|| spine.wait_beyond(seq, long));
        put(&spine, "a", json!(1));
        assert!(waiting.join().unwrap());
        let waiting = scope.spawn(|| spine.wait_beyond(seq + 1, long));
        spine.end_waits();
        assert!(!waiting.join().unwrap());
    });
    // Not even a wait that starts afterwards.
    assert!(!spine.wait_beyond(seq + 1, long));
}

#[test]
fn a_backup_succeeds_while_artifacts_are_being_stored() {
    let (dir, spine) = spine();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    let artifacts = crate::artifacts::Artifacts::open(dir.path().join("artifacts")).unwrap();
    let first = artifacts.put(b"first").unwrap();
    let is_done = std::sync::atomic::AtomicBool::new(false);
    thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut n = 0u32;
            while !is_done.load(std::sync::atomic::Ordering::SeqCst) {
                artifacts.put(&n.to_le_bytes()).unwrap();
                n += 1;
            }
            n
        });
        let backups: Vec<_> = (0..10)
            .map(|n| {
                let dest = dir.path().join(format!("backup-{n}"));
                backup::create(&spine, &ledger, artifacts.dir(), &dest)
            })
            .collect();
        is_done.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(writer.join().unwrap() > 0);
        for made in backups {
            let files = made.unwrap().files;
            assert!(files.contains_key(&format!("artifacts/{first}")));
        }
    });
}

#[test]
fn backups_are_complete_or_refused() {
    let (dir, spine) = spine();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    let artifacts = dir.path().join("artifacts");
    fs::create_dir(&artifacts).unwrap();
    fs::write(artifacts.join("a"), "artifact").unwrap();
    put(&spine, "a", json!(1));
    spine.rotate().unwrap();
    put(&spine, "a", json!(2));

    let dest = dir.path().join("backup");
    // One that is being stored: it can be renamed, or go away, at any moment.
    let staged = tempfile::NamedTempFile::new_in(&artifacts).unwrap();
    let manifest = backup::create(&spine, &ledger, &artifacts, &dest).unwrap();
    drop(staged);
    let copied = manifest.files.keys().filter(|f| f.starts_with("artifacts"));
    assert_eq!(copied.collect::<Vec<_>>(), ["artifacts/a"]);
    assert_eq!(manifest.spine_head, spine.head());
    assert_eq!(backup::verify(&dest, manifest.root).unwrap(), manifest);
    assert!(backup::create(&spine, &ledger, &artifacts, &dest).is_err());
    // The original goes on, and the backup does not.
    put(&spine, "a", json!(3));

    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let paths = ["spine", "artifacts", "wag.jsonl"].map(|name| out.join(name));
    let [to_spine, to_artifacts, to_ledger] = &paths;
    backup::copy_out(
        &dest,
        manifest.root,
        backup::Keys::Same,
        to_spine,
        to_artifacts,
        to_ledger,
    )
    .unwrap();
    assert!(
        backup::copy_out(
            &dest,
            manifest.root,
            backup::Keys::Same,
            to_spine,
            to_artifacts,
            to_ledger
        )
        .is_err()
    );
    let restored = Spine::open(to_spine).unwrap();
    assert_eq!(get(&restored, "a"), Some(json!(2)));
    assert_eq!(fs::read(to_artifacts.join("a")).unwrap(), b"artifact");

    for name in [
        "spine/cold/000001.jsonl",
        "spine/cold/000002.jsonl",
        "wag.jsonl",
        "artifacts/a",
        "manifest.json",
    ] {
        let path = dest.join(name);
        let good = fs::read(&path).unwrap();
        let mut bad = good.clone();
        bad[good.len() / 2] ^= 1;
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, bad).unwrap();
        assert!(
            backup::verify(&dest, manifest.root).is_err(),
            "{name} altered"
        );
        fs::remove_file(&path).unwrap();
        assert!(
            backup::verify(&dest, manifest.root).is_err(),
            "{name} missing"
        );
        fs::write(&path, good).unwrap();
        backup::verify(&dest, manifest.root).unwrap();
    }
    fs::write(dest.join("artifacts/extra"), "x").unwrap();
    assert!(
        backup::verify(&dest, manifest.root).is_err(),
        "a file was added"
    );
}

#[test]
fn a_backup_can_be_opened_although_the_original_has_lost_the_name_of_its_lock() {
    let (dir, spine) = spine();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    let artifacts = dir.path().join("none");
    put(&spine, "a", json!(1));
    // The daemon still has it open.
    fs::remove_file(spine.dir().join("LOCK")).unwrap();
    let dest = dir.path().join("backup");
    let manifest = backup::create(&spine, &ledger, &artifacts, &dest).unwrap();
    assert!(manifest.files.contains_key("spine/LOCK"));
    let out = tempfile::tempdir().unwrap();
    let to = |name: &str| out.path().join(name);
    let (log, ledger) = (to("spine"), to("wag.jsonl"));
    let keys = backup::Keys::Same;
    backup::copy_out(&dest, manifest.root, keys, &log, &to("artifacts"), &ledger).unwrap();
    assert_eq!(get(&Spine::open(&log).unwrap(), "a"), Some(json!(1)));
}

#[test]
fn reload_preserves_the_cursor_and_fences_a_divergent_log() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    spine.rotate().unwrap();
    let log = segment(&spine, 2);
    let stale = fs::read(&log).unwrap();
    put(&spine, "a", json!(2));
    let head = spine.head();
    assert_eq!(spine.reload().unwrap(), head);
    assert_eq!(get(&spine, "a"), Some(json!(2)));
    put(&spine, "b", json!(3));
    let reader = Reader::open(spine.dir()).unwrap();
    assert_eq!(reader.changes(head.seq, 10).unwrap().rows[0].key, "b");
    let good = fs::read(&log).unwrap();
    fs::write(&log, stale).unwrap();
    assert!(spine.reload().is_err());
    assert!(spine.transact(|tx| tx.put("s", "c", &4)).is_err());
    fs::write(&log, good).unwrap();
    spine.reload().unwrap();
    assert_eq!(get(&spine, "b"), Some(json!(3)));
    assert_eq!(get(&spine, "c"), None);
}

#[test]
fn hot_reads_refuse_unknown_schema_and_a_truncated_cold_log() {
    let (_dir, spine) = spine();
    let log = segment(&spine, 1);
    let previous = fs::read(&log).unwrap();
    put(&spine, "a", json!(1));
    let reader = Reader::open(spine.dir()).unwrap();
    assert!(reader.changes(u64::MAX, 1).unwrap().rows.is_empty());
    let db = rusqlite::Connection::open(spine.dir().join("hot.sqlite")).unwrap();
    db.execute(
        "UPDATE meta SET value='incompatible' WHERE key='schema'",
        [],
    )
    .unwrap();
    assert!(reader.get("s", "a").is_err());
    spine.reload().unwrap();
    assert_eq!(reader.get("s", "a").unwrap().unwrap().body, 1);
    fs::write(log, previous).unwrap();
    assert!(reader.head().is_err());
}

#[test]
fn the_last_body_is_refused_whenever_the_current_row_is() {
    let (_dir, spine) = spine();
    let log = segment(&spine, 1);
    let previous = fs::read(&log).unwrap();
    put(&spine, "a", json!(1));
    let seq = spine.head().seq;
    let reader = Reader::open(spine.dir()).unwrap();
    // Control: as long as the index is current, it answers.
    assert_eq!(reader.last_body("s", "a", seq).unwrap(), Some(json!(1)));
    let db = rusqlite::Connection::open(spine.dir().join("hot.sqlite")).unwrap();
    let change = "UPDATE meta SET value = 'incompatible' WHERE key = 'schema'";
    assert_eq!(db.execute(change, []).unwrap(), 1);
    assert!(reader.get("s", "a").is_err());
    assert!(
        reader
            .last_body("s", "a", seq)
            .unwrap_err()
            .0
            .contains("schema")
    );
    spine.reload().unwrap();
    assert_eq!(reader.last_body("s", "a", seq).unwrap(), Some(json!(1)));
    fs::write(log, previous).unwrap();
    assert!(reader.get("s", "a").is_err());
    assert!(
        reader
            .last_body("s", "a", seq)
            .unwrap_err()
            .0
            .contains("ahead")
    );
}

#[test]
fn nothing_is_acknowledged_on_a_log_that_was_cut_or_replaced() {
    for is_replaced in [false, true] {
        let (_dir, spine) = spine();
        let log = segment(&spine, 1);
        put(&spine, "a", json!(1));
        let shorter = fs::read(&log).unwrap();
        put(&spine, "a", json!(2));
        let (head, good) = (spine.head(), fs::read(&log).unwrap());
        if is_replaced {
            // The same contents, but not the file that the writer has open.
            let other = spine.dir().join("other");
            fs::write(&other, &good).unwrap();
            fs::rename(&other, &log).unwrap();
        } else {
            fs::write(&log, &shorter).unwrap();
        }
        let left = fs::read(&log).unwrap();
        let write = || spine.transact(|tx| tx.put("s", "b", &3));
        assert!(write().is_err(), "{is_replaced}");
        assert!(spine.rotate().is_err(), "{is_replaced}");
        assert_eq!(fs::read(&log).unwrap(), left);
        assert!(!segment(&spine, 2).exists());
        assert_eq!(spine.head(), head);
        // Only a verified log is written to again.
        fs::write(&log, &good).unwrap();
        assert!(write().is_err(), "{is_replaced}");
        assert_eq!(spine.reload().unwrap(), head);
        write().unwrap();
        assert_eq!(get(&spine, "b"), Some(json!(3)));
        assert_eq!(verify_history(spine.dir()).unwrap(), spine.head());
    }
}

#[test]
fn a_log_that_was_cut_does_not_get_another_segment() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    let log = segment(&spine, 1);
    let good = fs::read(&log).unwrap();
    fs::write(&log, &good[..good.len() - 1]).unwrap();
    assert!(spine.rotate().is_err());
    assert!(!segment(&spine, 2).exists());
    // Control: once it is what it was, it goes on.
    fs::write(&log, &good).unwrap();
    spine.reload().unwrap();
    spine.rotate().unwrap();
    assert_eq!(verify_history(spine.dir()).unwrap(), spine.head());
}

/// The keys in the segments 1 and 2, as they claim.
fn claimed_keys(dir: &Path) -> [String; 2] {
    [1, 2].map(|n| {
        let text = fs::read_to_string(dir.join(format!("cold/{n:06}.jsonl"))).unwrap();
        let line: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        let key = &line["record"]["start"]["verifying_key"];
        key.as_str().unwrap().to_owned()
    })
}

#[test]
fn a_log_goes_on_elsewhere_with_new_keys_that_name_the_old_ones() {
    let (dir, spine) = spine();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    put(&spine, "a", json!(1));
    let dest = dir.path().join("backup");
    let manifest = backup::create(&spine, &ledger, &dir.path().join("none"), &dest).unwrap();
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let to = out.join("spine");
    let (artifacts, ledger) = (out.join("artifacts"), out.join("wag.jsonl"));
    backup::copy_out(
        &dest,
        manifest.root,
        backup::Keys::New,
        &to,
        &artifacts,
        &ledger,
    )
    .unwrap();

    let restored = Spine::open(&to).unwrap();
    assert_eq!(restored.state_digest(), manifest.state_sha256);
    assert_eq!(restored.head().seq, manifest.spine_head.seq + 1);
    let [old, new] = claimed_keys(&to);
    assert_ne!(old, new);
    put(&restored, "a", json!(2));
    restored.rotate().unwrap();
    assert_eq!(restored.reload().unwrap(), verify_history(&to).unwrap());
    drop(restored);

    // The old segment still needs the old keys, and those have to be the ones named.
    let first = to.join("cold/000001.jsonl");
    let good = fs::read_to_string(&first).unwrap();
    fs::set_permissions(&first, Permissions::from_mode(0o600)).unwrap();
    fs::write(&first, good.replace(&old, &new)).unwrap();
    assert!(verify_history(&to).unwrap_err().0.contains("its keys"));
    fs::write(&first, good).unwrap();
    verify_history(&to).unwrap();
}

#[test]
fn there_is_no_plaintext_key_and_the_one_of_an_old_version_is_refused() {
    let (_dir, spine) = spine();
    let mut names: Vec<_> = fs::read_dir(spine.dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| !name.starts_with("hot.sqlite"))
        .collect();
    names.sort();
    assert_eq!(names, ["LOCK", "cold", "signing.sealed"]);

    let old = reopened(|dir| fs::write(dir.join("signing.key"), [7; 32]).unwrap());
    assert!(old.err().unwrap().0.contains("not sealed"));
    let altered = reopened(|dir| {
        let path = dir.join("signing.sealed");
        let mut bytes = fs::read(&path).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        fs::write(&path, bytes).unwrap();
    });
    assert!(altered.err().unwrap().0.contains("altered"));
    // The keys of another log are intact, but not the ones that have signed this one.
    let foreign = reopened(|dir| {
        fs::copy(
            spine.dir().join("signing.sealed"),
            dir.join("signing.sealed"),
        )
        .unwrap();
    });
    assert!(foreign.is_err());
}

#[test]
fn internally_valid_foreign_backup_is_rejected_before_rotation() {
    let (_trusted, original) = spine();
    let pin = original.sealer().public_keys().digest();
    let (dir, foreign) = spine();
    let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
    let dest = dir.path().join("backup");
    let manifest = backup::create(&foreign, &ledger, &dir.path().join("none"), &dest).unwrap();
    assert_ne!(pin, manifest.root);
    backup::verify(&dest, manifest.root).unwrap();
    assert!(backup::verify(&dest, pin).is_err());
    let out = dir.path().join("restored");
    assert!(
        backup::copy_out(
            &dest,
            pin,
            backup::Keys::New,
            &out,
            &dir.path().join("a"),
            &dir.path().join("b")
        )
        .is_err()
    );
    assert!(!out.exists());
}

#[test]
fn backup_named_spine_or_artifacts_verifies_and_restores() {
    use crate::engine::{Layout, restore};
    let (dir, spine) = spine();
    let artifacts = dir.path().join("stored");
    fs::create_dir(&artifacts).unwrap();
    fs::write(artifacts.join("x"), "contents").unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    put(&spine, "k", json!("v"));
    for name in ["spine", "artifacts"] {
        let dest = dir.path().join("backups").join(name);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let manifest = backup::create(&spine, &ledger, &artifacts, &dest).unwrap();
        let verified = backup::verify(&dest, manifest.root).unwrap();
        assert_eq!(verified.state_sha256, manifest.state_sha256);

        let to = dir.path().join(format!("restored-{name}.jsonl"));
        let layout = Layout::beside(&to);
        let report = restore(&dest, manifest.root, backup::Keys::Same, &layout, &to).unwrap();
        assert_eq!(report.state_sha256, manifest.state_sha256);
        let restored = Spine::open(layout.spine()).unwrap();
        assert_eq!(get(&restored, "k"), Some(json!("v")));
        assert_eq!(fs::read(layout.artifacts().join("x")).unwrap(), b"contents");
        assert_eq!(
            WagLedger::open(&to).unwrap().head().unwrap(),
            manifest.ledger_head
        );
    }
}

#[test]
fn an_index_that_says_something_else_than_the_log_is_noticed() {
    let (dir, spine) = spine();
    put(&spine, "a", json!({"engaged": true}));
    let path = dir.path().join("spine");
    let head = spine.head();
    assert_eq!(verify_index(&path).unwrap(), head);
    let edit = |statement: &str| {
        let index = rusqlite::Connection::open(path.join("hot.sqlite")).unwrap();
        assert_eq!(index.execute(statement, []).unwrap(), 1);
    };
    // Whoever only asks the index and the log for themselves sees nothing wrong.
    let other = Sha256Digest::of(b"other");
    edit(&format!(
        "UPDATE meta SET value = '{other}' WHERE key = 'head_hash'"
    ));
    Reader::open(&path).unwrap().head().unwrap();
    verify_history(&path).unwrap();
    assert!(verify_index(&path).is_err());
    edit(&format!(
        "UPDATE meta SET value = '{}' WHERE key = 'head_hash'",
        head.hash
    ));
    assert_eq!(verify_index(&path).unwrap(), head);
    edit("UPDATE rows SET body = '{\"engaged\":false}' WHERE key = 'a'");
    assert!(verify_index(&path).is_err());
}

#[test]
fn an_index_that_has_a_row_at_another_position_is_noticed() {
    let (_dir, spine) = spine();
    let path = spine.dir().to_path_buf();
    put(&spine, "a", json!(1));
    let head = spine.head();
    assert_eq!(verify_index(&path).unwrap(), head);
    let edit = |statement: &str| {
        let index = rusqlite::Connection::open(path.join("hot.sqlite")).unwrap();
        assert_eq!(index.execute(statement, []).unwrap(), 1, "{statement}");
    };
    // The current rows are the same, but whoever follows the changes never sees this one.
    edit("UPDATE rows SET seq = 0 WHERE key = 'a'");
    let reader = Reader::open(&path).unwrap();
    assert_eq!(reader.get("s", "a").unwrap().unwrap().body, json!(1));
    let changes = reader.changes(0, 100).unwrap();
    assert_eq!((changes.rows.len(), changes.next_seq), (0, head.seq));
    assert!(verify_index(&path).is_err());
    edit(&format!(
        "UPDATE rows SET seq = {} WHERE key = 'a'",
        head.seq
    ));
    assert_eq!(verify_index(&path).unwrap(), head);

    // The same for one that was replaced since.
    put(&spine, "a", json!(2));
    edit(&format!("DELETE FROM rows WHERE seq = {}", head.seq));
    assert!(verify_index(&path).is_err());
    // Control: rows that a new segment has carried over are at their place.
    spine.rotate().unwrap();
    put(&spine, "b", json!(3));
    assert_eq!(verify_index(&path).unwrap(), spine.head());
    edit("UPDATE rows SET carried_from = NULL WHERE key = 'a'");
    assert!(verify_index(&path).is_err());
}

#[test]
fn latest_must_report_the_writing_transaction_even_when_history_is_correct() {
    let (_dir, spine) = spine();
    put(&spine, "a", json!(1));
    let path = spine.dir();
    let index = rusqlite::Connection::open(path.join("hot.sqlite")).unwrap();
    for columns in [
        "0 AS seq, at_unix_ms",
        "seq, 0 AS at_unix_ms",
        "seq, at_unix_ms",
    ] {
        index
            .execute_batch(&format!(
                "DROP VIEW latest;
            CREATE VIEW latest AS SELECT {columns}, stream, key, body, carried_from FROM rows;"
            ))
            .unwrap();
        let row = Reader::open(path).unwrap().get("s", "a").unwrap().unwrap();
        assert_eq!(row.body, json!(1));
        if columns.contains('0') {
            assert!(verify_index(path).is_err(), "{columns}");
        } else {
            assert_eq!(verify_index(path).unwrap(), spine.head());
        }
    }
}
