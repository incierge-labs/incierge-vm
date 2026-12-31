// SPDX-License-Identifier: Apache-2.0
//! An authenticated, read-only flight replay. No output is opened until the
//! entire history, evidence set and (for public copies) final bytes pass.
mod output;
mod runtime;
mod timeline;

use crate::ledger::Spine;
use crate::model::{Blob, Model};
use crate::store::Store;
use serde_json::{Value, json};
use std::collections::BTreeMap;

use output::BANNER;

const PREVIEW: usize = 16 * 1024;

#[derive(Default)]
struct Names(BTreeMap<String, usize>);

impl Names {
    fn label(&mut self, prefix: &str, id: &str, public: bool) -> String {
        if !public {
            return id.to_owned();
        }
        let next = self.0.len() + 1;
        let index = self.0.entry(id.to_owned()).or_insert(next);
        format!("{prefix}{index}")
    }
}

// Suppress free text wholesale in public copies. In particular, a bare machine
// name is indistinguishable from an ordinary word in compiler output.
fn evidence(store: &Store, blob: &Blob, public: bool) -> Result<Value, String> {
    let role = blob.role.as_str();
    let known = matches!(
        role,
        "diff" | "stdout" | "stderr" | "error" | "verdict" | "court" | "verifier"
            | "source" | "tree" | "exit_code" | "prompt" | "unmeasurable"
            | "syntax_diagnostics" | "rejected"
    );
    let mut item = json!({
        "role": if public && !known { "other" } else { role },
        "sha256": blob.sha256, "bytes": blob.recorded_bytes, "redacted": blob.redacted
    });
    if !public && known && !matches!(role, "tree" | "exit_code") {
        // Hash the exact buffer we quote, even though the model checked the file.
        let bytes = store.verified(&blob.sha256).ok_or("CAS changed during replay")?;
        let end = bytes.len().min(PREVIEW);
        item["preview"] = json!(String::from_utf8_lossy(&bytes[..end]));
        item["truncated"] = json!(end < bytes.len());
    }
    Ok(item)
}

fn document(
    store: &Store,
    spine: &Spine,
    model: &Model,
    public: bool,
    socket: Option<&str>,
) -> Result<Value, String> {
    let inventory = socket.map(|_| runtime::Inventory::read(spine));
    let mut tasks = Names::default();
    let mut branches = Names::default();
    let mut machines = Names::default();
    let mut clock = timeline::Clock::default();
    let mut steps = BTreeMap::new();
    let mut forks = BTreeMap::<(String, u64, String), Vec<String>>::new();
    let mut entries = Vec::new();
    for event in &model.events {
        let kind = event.kind.as_str();
        let state = event.state.as_str();
        if kind.is_empty() || event.task.is_empty() {
            return Err("malformed flight record".into());
        }
        let task = tasks.label("T", &event.task, public);
        let execution = event.execution.as_ref().map(|id| branches.label("E", id, public));
        let parent = event.parent.as_ref().map(|id| branches.label("E", id, public));
        let vm = event.vm.as_ref().map(|id| machines.label("V", id, public));
        let failed = timeline::failure(kind, state, event.exit_code, event.verdict.as_deref());
        let transition = timeline::transition(kind, state, failed);
        if let ("fork", Some(base), Some(child)) = (transition, &parent, &execution) {
            let siblings = forks.entry((task.clone(), event.epoch, base.clone())).or_default();
            if child != base && !siblings.contains(child) {
                siblings.push(child.clone());
            }
        }
        let at = if event.at_ms == 0 {
            spine.records[event.seq as usize].at_ms
        } else {
            event.at_ms
        };
        if at == 0 {
            return Err("missing flight and transaction timestamps".into());
        }
        let (step, elapsed, interval) = clock.tick(at);
        let branch_step = execution.as_ref().map(|id| {
            let count = steps.entry(id.clone()).or_insert(0_u64);
            *count += 1;
            *count
        });
        let evidence = event.blobs.iter().map(|b| evidence(store, b, public))
            .collect::<Result<Vec<_>, _>>()?;
        let mut entry = json!({
            "seq": event.seq, "task": task, "epoch": event.epoch,
            "execution": execution, "parent": parent, "vm": vm,
            "transition": transition, "failure": failed, "exit_code": event.exit_code,
            "wall_aligned": {"at_unix_ms": at, "elapsed_ms": elapsed, "interval_ms": interval},
            "step_aligned": {"step": step, "branch_step": branch_step},
            "position": "display_only_cursor", "evidence": evidence,
            "has_diff": event.blob("diff").is_some_and(|b| b.recorded_bytes != Some(0)),
            "diff_omitted": event.diff_omitted.is_some()
        });
        if public {
            entry["event"] = json!(match kind {
                "vm.exec" | "vm.create" | "vm.fork" | "vm.snapshot" | "vm.rollback"
                | "vm.submit" | "vm.destroy" | "vm.patch_lines" | "vm.write_chunk"
                | "task.register" | "task.claim" | "task.verify" | "task.complete"
                | "task.fail" | "task.cancel" | "task.handoff" | "task.resume" => kind,
                _ => transition,
            });
            entry["state"] = json!(match state {
                "captured" | "live" | "applied" | "rejected_syntax" | "committed"
                | "failed" | "rejected" | "refused" | "passed" | "timed_out"
                | "unmeasurable" | "uncommitted_normal_exit" | "interrupted"
                | "canceled" | "recorded" | "submitted" | "suspended" => state,
                _ => "withheld",
            });
            entry["verdict"] = json!(event.verdict.as_deref().filter(|v| {
                matches!(*v, "pass" | "fail" | "unmeasurable" | "not_run")
            }));
        } else {
            entry["event"] = json!(kind);
            entry["state"] = json!(state);
            entry["verdict"] = json!(event.verdict);
            entry["reason"] = json!(event.reason);
            entry["diff_omission_reason"] = json!(event.diff_omitted);
        }
        if let Some(id) = inventory.as_ref().zip(socket)
            .and_then(|(inv, socket)| inv.checkpoint(event, socket))
        {
            entry["position"] = json!("restorable_checkpoint");
            // The same offline player serves both editions. Only the private
            // data contract exposes an ID for use with the runtime.
            entry["checkpoint"] = json!({
                "label": if public { "ID withheld" } else { id },
                "checked_by": "vm.diff",
                "operations": ["vm.fork", "vm.rollback"]
            });
            if !public {
                entry["checkpoint"]["snapshot_id"] = json!(id);
            }
        }
        entries.push(entry);
    }
    let siblings: Vec<_> = forks.into_iter()
        .filter(|(_, children)| children.len() >= 2)
        .map(|((task, epoch, parent), children)| {
            json!({"task":task, "epoch":epoch, "parent":parent, "executions":children})
        })
        .collect();
    Ok(json!({
        "schema": "ivm-replay-v1", "disclosure": BANNER, "public_mask": public,
        "spine_head": model.spine.head, "wag_head": model.budget.chain.head,
        "cursor": {"kind":"display_only_cursor", "can_fork":false, "mutates_vm":false},
        "snapshot_probe_requested": socket.is_some(),
        "timeline": entries, "sibling_branches": siblings
    }))
}

pub fn render(
    store: &Store,
    html: bool,
    public: bool,
    socket: Option<&str>,
) -> Result<String, String> {
    let spine = Spine::read(store);
    let model = Model::from_spine(store, &spine);
    if !model.chains_intact() || model.events.is_empty() {
        return Err("incomplete or invalid ledger, anchors or flight history".into());
    }
    if model.references().any(|(_, _, b)| !b.health.is_sound() || b.recorded_bytes.is_none()) {
        return Err("missing, pruned or corrupt CAS evidence".into());
    }
    runtime::authenticate(store, &model)?;
    let data = document(store, &spine, &model, public, socket)?.to_string();
    output::encode(&data, html, public)
}
