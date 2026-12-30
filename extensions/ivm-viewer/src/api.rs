// SPDX-License-Identifier: Apache-2.0
//! The same readings as JSON, for a person who wants to take them somewhere else.

use crate::integrity::Health;
use crate::judge::{self, Fit};
use crate::ledger::Chain;
use crate::model::{Blob, Model};
use serde_json::{Value, json};

pub(crate) fn chain(c: &Chain) -> Value {
    json!({"records": c.records, "segments": c.segments, "head": c.head,
           "intact": c.broken.is_none() && c.torn==0, "broken": c.broken, "unfinished_bytes": c.torn})
}

pub(crate) fn blob(b: &Blob) -> Value {
    let mut out = json!({"role": b.role, "sha256": b.sha256, "recorded_bytes": b.recorded_bytes,
                         "health": b.health.code(), "redacted": b.redacted});
    match &b.health {
        Health::Corrupt { sha256, bytes } => {
            out["found_sha256"] = json!(sha256);
            out["found_bytes"] = json!(bytes);
        }
        Health::Pruned(seq) => out["pruned_by_record"] = json!(seq),
        Health::Unreadable(why) => out["why"] = json!(why),
        _ => {}
    }
    out
}

pub fn summary(m: &Model, revision: &str) -> Value {
    let tasks: Vec<Value> = m
        .tasks
        .iter()
        .map(|t| {
            json!({"id": t.id, "objective": t.objective, "owner": t.owner, "worker": t.agent,
                   "state": t.state, "reason": t.reason, "epoch": t.epoch, "reuse_mode": t.mode,
                   "accepted_execution": t.accepted.as_ref().map(|a| &a.0),
                   "accepted_artifact": t.accepted.as_ref().map(|a| &a.1)})
        })
        .collect();
    let executions: Vec<Value> = m
        .executions
        .iter()
        .map(|e| {
            json!({"id": e.id, "task": e.task, "vm": e.vm, "worker": e.agent, "epoch": e.epoch,
                   "origin": format!("{:?}", e.origin).to_lowercase(), "parent": e.parent,
                   "checkpoint": e.checkpoint, "may_commit": e.may_commit, "ended": e.ended,
                   "spent_micro_usd": e.spent})
        })
        .collect();
    let attempts: Vec<Value> = m
        .attempts
        .iter()
        .map(|a| {
            json!({"task": a.task, "execution": a.execution, "artifact": a.artifact,
                   "file": a.path, "verdict": a.verdict, "accepted": a.accepted,
                   "cause": m.cause(a), "symptoms": m.symptoms(a),
                   "court": a.court.as_ref().map(|f| json!({
                       "verdict": f.verdict, "reason": f.reason,
                       "read_from": "cas"})),
                   "host_verifier": a.host,
                   "evidence": a.evidence.iter().map(blob).collect::<Vec<_>>()})
        })
        .collect();
    let atoms: Vec<Value> = m
        .atoms
        .iter()
        .map(|a| {
            let fits: serde_json::Map<String, Value> = m
                .tasks
                .iter()
                .map(|t| {
                    let fit = match m.fit(a, t) {
                        Fit::Origin => json!("origin"),
                        Fit::Holds => json!("holds"),
                        Fit::OtherWorker => json!("other_worker"),
                        Fit::OtherObjective => json!("other_objective"),
                        Fit::Unknown => json!("unknown"),
                        Fit::Drifted(d) => json!({"drifted": d.iter().map(|d| json!({
                            "condition": d.what, "sealed": d.then, "now": d.now}))
                            .collect::<Vec<_>>()}),
                    };
                    (t.id.clone(), fit)
                })
                .collect();
            let doubts = m.attempt_of(a).map(|t| m.doubts(t)).unwrap_or_default();
            json!({"id": a.id, "task": a.task, "verdict": a.verdict, "fits": fits,
                   "evidence_reliable": doubts.is_empty(), "eligible": a.eligible,
                   "duration_us": a.duration_us, "cost_micro_usd": a.cost})
        })
        .collect();
    let mut unreliable: Vec<Value> = Vec::new();
    let counts = counts(m);
    for (seq, task, b) in m.references() {
        if b.health.is_alarming() {
            let mut entry = blob(b);
            entry["record"] = json!(seq);
            entry["task"] = json!(task);
            entry["explanation"] = json!(judge::damage(b));
            unreliable.push(entry);
        }
    }
    let decisions: Vec<Value> = m
        .decisions()
        .iter()
        .map(|d| json!({"kind": d.kind, "question": d.question, "facts": d.facts}))
        .collect();
    let grants: Vec<Value> = m
        .budget
        .grants
        .iter()
        .map(|g| {
            json!({"jti": g.jti, "parent": g.parent, "cap_micro_usd": g.cap,
                   "spent_micro_usd": g.spent, "reserved_micro_usd": g.reserved,
                   "left_micro_usd": g.left(), "settled": g.settled})
        })
        .collect();
    json!({
        "schema": "ivm-viewer.ledger.v1", "ledger": m.ledger, "revision": revision,
        "charged_micro_usd":m.budget.charged, "last_activity_unix_ms": m.last_ms, "decisions": decisions, "tasks": tasks,
        "executions": executions, "attempts": attempts, "atoms": atoms, "grants": grants,
        "integrity": {"execution_log": chain(&m.spine), "budget_ledger": chain(&m.budget.chain),
                      "signatures": "not checked by this viewer",
                      "anchors_checked":m.anchors, "anchor_mismatch":m.anchor_missing,
                      "references": counts, "never_measured": m.gaps().count(),
                      "unreferenced_bodies": m.unreferenced, "unreliable": unreliable},
    })
}

pub(crate) fn counts(m: &Model) -> Value {
    let mut counts = serde_json::Map::new();
    for code in [
        "verified",
        "empty_measured",
        "corrupted",
        "missing",
        "unreadable",
        "pruned",
    ] {
        counts.insert(code.into(), json!(0));
    }
    for (_, _, b) in m.references() {
        let n = counts[b.health.code()].as_u64().unwrap_or(0);
        counts[b.health.code()] = json!(n + 1);
    }
    counts.insert("unmeasured".into(), json!(m.gaps().count()));
    Value::Object(counts)
}
