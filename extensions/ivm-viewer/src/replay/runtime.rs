// SPDX-License-Identifier: Apache-2.0
//! The standalone viewer has no signing keys or VM authority. Ask the installed
//! runtime to authenticate exactly the history we read and, optionally, probe a base.
use super::timeline::valid_id;
use crate::ledger::{Chain, Put, Rows, Spine};
use crate::model::{Event, Model};
use crate::store::{Store, is_digest};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::process::Command;

fn response(cmd: &mut Command) -> Option<Value> {
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    serde_json::from_slice(&output.stdout).ok()
}

fn matches_head(report: &Value, chain: &Chain) -> bool {
    report["seq"].as_u64().and_then(|n| n.checked_add(1)) == Some(chain.records)
        && report["hash"] == chain.head.as_str()
}

pub(super) fn authenticate(store: &Store, model: &Model) -> Result<(), String> {
    let report = response(Command::new("ivm").args(["doctor", "--json"]).arg(&store.ledger))
        .ok_or("signed history unavailable or rejected by ivm doctor")?;
    let checks = &report["checks"];
    let log = &checks["log_from_the_beginning"];
    let wag = &checks["ledger"];
    if report["healthy"] != true
        || log["ok"] != true
        || wag["ok"] != true
        || !matches_head(&log["found"], &model.spine)
        || !matches_head(&wag["found"], &model.budget.chain)
    {
        return Err("runtime verification failed or the ledger changed".into());
    }
    Ok(())
}

/// Snapshot ownership is mutable. Keep only the final, undeleted assignment
/// and remember the transaction in which it was made, ignoring rotation copies.
#[derive(Default)]
pub(super) struct Inventory<'a> {
    snapshots: BTreeMap<u64, Vec<&'a Put>>,
    rows: Rows,
}

impl<'a> Inventory<'a> {
    pub(super) fn read(spine: &'a Spine) -> Self {
        let mut inventory = Self::default();
        let mut active = BTreeMap::new();
        for record in &spine.records {
            for put in &record.puts {
                match put.stream.as_str() {
                    "snapshot" if !put.carried => {
                        if put.body.is_null() {
                            active.remove(&put.key);
                        } else {
                            active.insert(&put.key, (record.seq, put));
                        }
                    }
                    "task" | "vm" | "execution" | "control" => inventory.rows.apply(put),
                    _ => {}
                }
            }
        }
        for (seq, put) in active.into_values() {
            inventory.snapshots.entry(seq).or_default().push(put);
        }
        inventory
    }

    pub(super) fn checkpoint(&self, e: &Event, socket: &str) -> Option<&str> {
        if !matches!(
            (e.kind.as_str(), e.state.as_str()),
            ("vm.snapshot", "captured") | ("vm.create" | "vm.fork", "live")
        ) {
            return None;
        }
        let vm = e.vm.as_deref()?;
        let execution = e.execution.as_deref()?;
        let current = self.rows.get("vm", vm);
        let task = self.rows.get("task", &e.task);
        let agent = current["agent"].as_str()?;
        // A diff may be readable even when Core would refuse a fork. Check
        // the current parent separately from the execution that made the
        // snapshot, since rollback assigns a new execution to the same VM.
        let parent = current["execution"].as_str()?;
        let active = self.rows.get("execution", parent);
        let identity = &active["identity"];
        if ![vm, execution, parent, agent, &e.task].into_iter().all(valid_id)
            || current["state"] != "live"
            || current["vm"] != vm
            || current["task"] != e.task.as_str()
            || current["epoch"].as_u64().is_some_and(|epoch| epoch != e.epoch)
            || active["state"] != "active"
            || active["rolling_back"] == true
            || identity["branch"]["vm"] != vm
            || identity["branch"]["execution"] != parent
            || identity["agent"] != agent
            || identity["task"] != e.task.as_str()
            || identity["epoch"].as_u64() != Some(e.epoch)
            || task["id"] != e.task.as_str()
            || task["agent"] != agent
            || task["epoch"].as_u64() != Some(e.epoch)
            || !matches!(task["state"].as_str(), Some("running" | "waiting" | "verifying"))
            || task["reuse_mode"] == "clean-room"
            || task["handoff"]["base_reuse_mode"] == "clean-room"
            || self.rows.get("control", "kill_switch")["engaged"] == true
        {
            return None;
        }
        let mut matching = self.snapshots.get(&e.seq)?.iter().filter(|p| {
            let b = &p.body;
            b["execution"] == execution && b["task"] == e.task.as_str() && b["agent"] == agent
        });
        let put = matching.next()?;
        let id = put.body["snapshot"].as_str()?;
        if matching.next().is_some()
            || !valid_id(id)
            || !is_digest(put.body["log_head"].as_str()?)
            || put.key != format!("{id}/{}/{agent}", e.task)
        {
            return None;
        }
        let params = json!({"vm": vm, "base": id}).to_string();
        let result = response(Command::new("ivm").args(["call", socket, "vm.diff", &params]))?;
        result.is_array().then_some(id)
    }
}
