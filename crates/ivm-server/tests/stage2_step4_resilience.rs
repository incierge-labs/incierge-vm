// SPDX-License-Identifier: Apache-2.0
//! Exercise signed history, recovery, and concurrent read-only views on disk.
mod common;

use std::{fs, sync::Barrier, thread};

use common::{Host, refused};
use ivm_proto::{RefusalCode, Sha256Digest, Verdict};
use ivm_server::{
    cas::FlightRecord,
    engine::{Layout, model::stream},
    spine::{Spine, hot::Reader, verify_history, verify_index},
};
use serde_json::json;

#[test]
fn rt06_torn_tail_and_committed_bit_change_preserve_all_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("spine");
    let spine = Spine::create(&dir).unwrap();
    for n in 0..4 {
        spine.transact(|tx| tx.put("data", "value", &n)).unwrap();
    }
    let last_good = spine.head();
    let file = dir.join("cold/000001.jsonl");
    let original = fs::read(&file).unwrap();
    let mut flipped = original.clone();
    let pos = flipped
        .windows(8)
        .position(|w| w == br#""body":1"#)
        .unwrap();
    flipped[pos + 7] ^= 1;
    let mut partial = original.clone();
    partial.extend_from_slice(b"{\"record\":{\xC3");
    for damage in [partial, flipped] {
        fs::write(&file, &damage).unwrap();
        assert!(spine.transact(|tx| tx.put("data", "value", &9)).is_err());
        assert!(spine.reload().is_err());
        assert_eq!(spine.head(), last_good);
        assert!(spine.transact(|tx| tx.put("data", "value", &9)).is_err());
        assert!(verify_history(&dir).is_err());
        assert_eq!(fs::read(&file).unwrap(), damage);
        fs::write(&file, &original).unwrap();
        assert_eq!(spine.reload().unwrap(), last_good);
    }
    drop(spine);
    for damage in [original[..original.len() - 1].to_vec(), {
        let mut data = original.clone();
        data[pos + 7] ^= 1;
        data
    }] {
        fs::write(&file, &damage).unwrap();
        assert!(Spine::open(&dir).is_err());
        assert_eq!(fs::read(&file).unwrap(), damage);
    }
    fs::write(file, original).unwrap();
    assert_eq!(Spine::open(&dir).unwrap().head(), last_good);
}

#[test]
fn epochs_survive_rotation_and_bound_replay_after_index_loss() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("spine");
    let spine = Spine::create(&dir).unwrap();
    let old = spine.epoch();
    for n in 0..12 {
        spine
            .transact_at_epoch(old, |tx| tx.put("active", "key", &n))
            .unwrap();
    }
    let state = spine.state_digest();
    let tail = spine.head();
    let receipt = spine.continue_as_new_epoch().unwrap();
    assert_eq!(receipt.prev_epoch_tail, tail.hash);
    assert_eq!(receipt.epoch, old + 1);
    let start: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("cold/000002.jsonl")).unwrap()).unwrap();
    assert_eq!(
        start["record"]["start"]["prev_epoch_tail"],
        json!(tail.hash)
    );
    spine.rotate().unwrap();
    assert_eq!(spine.epoch(), old + 1);
    let last = spine.continue_as_new_epoch().unwrap();
    assert_eq!(last.epoch, old + 2);
    assert_eq!(verify_index(&dir).unwrap(), last.head);
    drop(spine);
    fs::remove_file(dir.join("hot.sqlite")).unwrap();
    let spine = Spine::open(&dir).unwrap();
    assert_eq!(spine.hot_rebuild_rows, 1);
    assert_eq!(spine.state_digest(), state);
    assert_eq!(spine.epoch(), last.epoch);
    assert!(
        spine
            .transact_at_epoch(old, |_| -> ivm_server::spine::Result<()> {
                panic!("stale writer was invoked")
            })
            .is_err()
    );
    spine
        .transact_at_epoch(last.epoch, |tx| tx.put("active", "key", &20))
        .unwrap();
    assert_eq!(verify_index(&dir).unwrap(), spine.head());
}

#[test]
fn rollover_cancels_implicit_work_and_only_requeues_registered_work() {
    let mut h = Host::new();
    let vm = h.create("standalone");
    let implicit = vm.created.identity.task.as_str();
    assert_eq!(h.task(implicit)["state"], "running");
    h.work("registered", "worker");
    h.operator("spine.rollover_epoch", json!({})).unwrap();
    let canceled = h.task(implicit);
    assert_eq!(canceled["state"], "canceled");
    assert_eq!(canceled["epoch"], vm.epoch.0 + 1);
    assert_eq!(canceled["executions"], json!([]));
    assert_eq!(h.task("registered")["state"], "queued");
    h.restart().unwrap();
    assert_eq!(h.task(implicit)["state"], "canceled");
    assert!(!h.wag("root").settled);
    assert_eq!(h.ok("task.claim", json!({}))["id"], "registered");
    assert!(h.ok("task.claim", json!({})).is_null());
}

#[test]
fn rollover_fences_verified_submissions_and_preserves_wag_and_pins() {
    let mut h = Host::new();
    let layout = Layout::beside(h.ledger.path());
    let token = fs::read_to_string(layout.operator_token()).unwrap();
    let mut old = h.work("t", "old");
    old.invoke(&mut h, "notes.read", "query").unwrap();
    let wanted = old.submit(&mut h, "good previous");
    assert_eq!(old.verify(&mut h, &wanted), Verdict::Pass);
    let spend = h.wag("task-grant:t").spent_micro_usd;
    assert!(spend > 0);
    h.ledger
        .issue_root(common::grant("closed", None, 10), 0)
        .unwrap();
    h.ledger.settle("closed").unwrap();
    for method in ["spine.rollover_epoch", "spine.restore_drill"] {
        refused(h.call(method, json!({})), RefusalCode::OperatorRequired);
    }
    let before = verify_index(&layout.spine()).unwrap();
    let next = h.client.rollover_epoch(&token).unwrap();
    assert_eq!(next.prev_epoch_tail, before.hash);
    assert_eq!(next.epoch, 2);
    assert_eq!(h.wag("task-grant:t").spent_micro_usd, spend);
    assert!(h.wag("closed").settled);
    assert_eq!(h.task("t")["epoch"], old.epoch.0 + 1);
    refused(old.commit(&mut h, &wanted), RefusalCode::StaleEpoch);
    refused(
        h.operator("gate.commit", json!({"task":"t","result":wanted})),
        RefusalCode::StaleEpoch,
    );
    let drill = h.client.restore_drill(&token).unwrap();
    assert_eq!(drill.status, "Verified");
    assert_eq!(drill.verified_epochs, 2);
    assert!(drill.verified_blobs > 0);
    let head = verify_index(&layout.spine()).unwrap();
    assert_eq!(drill.head_digest, head.hash);
    assert_eq!(drill.verified_transactions, head.seq + 1);
    h.restart().unwrap();
    assert_eq!(h.ok("task.claim", json!({}))["id"], "t");
    let mut current = h.create_for("t", "current");
    let fresh = current.submit(&mut h, "good current");
    assert_eq!(current.verify(&mut h, &fresh), Verdict::Pass);
    current.commit(&mut h, &fresh).unwrap();
    assert_eq!(h.client.restore_drill(&token).unwrap().verified_epochs, 2);
}

#[test]
fn a_signed_log_does_not_substitute_for_the_inner_receipt_signature() {
    let mut h = Host::new();
    let mut agent = h.work("t", "worker");
    let submission = agent.submit(&mut h, "good");
    assert_eq!(agent.verify(&mut h, &submission), Verdict::Pass);
    agent.commit(&mut h, &submission).unwrap();
    h.stop();
    let layout = Layout::beside(h.ledger.path());
    let spine = Spine::open(layout.spine()).unwrap();
    let drill = || spine.restore_drill(&h.ledger, &layout.artifacts());
    assert_eq!(drill().unwrap().head_digest, spine.head().hash);
    let mut receipt = spine
        .get::<ivm_proto::Sealed<ivm_proto::Receipt>>(stream::RECEIPT, "t")
        .unwrap()
        .unwrap();
    receipt.seal.0[1] ^= 1;
    spine
        .transact(|tx| tx.put(stream::RECEIPT, "t", &receipt))
        .unwrap();
    spine.continue_as_new_epoch().unwrap();
    assert_eq!(verify_history(spine.dir()).unwrap(), spine.head());
    assert!(drill().is_err());
}

#[test]
fn restore_drill_rejects_a_changed_archive_or_missing_pin() {
    let mut h = Host::new();
    let layout = Layout::beside(h.ledger.path());
    let backup = h.path("copy");
    h.register("t", json!({}));
    h.operator("spine.rollover_epoch", json!({})).unwrap();
    h.operator("admin.backup", json!({"dest":backup})).unwrap();
    h.stop();
    let spine = Spine::open(layout.spine()).unwrap();
    let original = spine.state_digest();
    let good = spine.restore_drill_from(&backup).unwrap();
    assert_eq!(good.verified_epochs, 2);
    assert!(good.verified_blobs > 0);
    let log = backup.join("spine/cold/000001.jsonl");
    let saved = fs::read(&log).unwrap();
    let mut changed = saved.clone();
    changed[4] ^= 1;
    fs::remove_file(&log).unwrap();
    fs::write(&log, changed).unwrap();
    assert!(spine.restore_drill_from(&backup).is_err());
    fs::write(&log, saved).unwrap();
    assert_eq!(
        spine.restore_drill_from(&backup).unwrap().head_digest,
        good.head_digest
    );
    let blob = fs::read_dir(backup.join("cas/blobs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_file(blob).unwrap();
    assert!(spine.restore_drill_from(&backup).is_err());
    assert_eq!(spine.state_digest(), original);
}

#[test]
fn flight_viewer_reads_pinned_bodies_while_gc_reclaims_scratch() {
    let mut h = Host::new();
    let layout = Layout::beside(h.ledger.path());
    h.register("t", json!({}));
    let start = Barrier::new(2);
    thread::scope(|scope| {
        scope.spawn(|| {
            let reader = Reader::open(layout.spine()).unwrap();
            let row = reader.list(stream::FLIGHT).unwrap().remove(0);
            let flight: FlightRecord = serde_json::from_value(row.body).unwrap();
            let pin = &flight.blobs["prompt"].body;
            start.wait();
            for _ in 0..128 {
                let bytes = reader.flight_blob(&row.key, "prompt").unwrap();
                assert_eq!(Sha256Digest::of(&bytes), pin.sha256);
                assert_eq!(bytes.len() as u64, pin.size_bytes);
            }
            assert!(reader.flight_blob(&row.key, "absent").is_err());
        });
        start.wait();
        for n in 0..16 {
            let bytes = format!("scratch-{n}");
            let id = Sha256Digest::of(bytes.as_bytes());
            fs::write(layout.cas().join("blobs").join(id.to_string()), bytes).unwrap();
            let gc = h.operator("cas.gc", json!({})).unwrap();
            assert_eq!(gc["removed"], json!([id]));
        }
    });
}
