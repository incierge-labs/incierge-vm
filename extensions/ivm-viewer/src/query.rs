// SPDX-License-Identifier: Apache-2.0
//! One question engine for command line, HTTP and MCP. Each call gets a fresh model.
use crate::model::{Attempt, Event, Model};
use crate::{
    api, budget, judge,
    store::{Store, hex, is_digest},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Default, Debug)]
pub struct Query {
    pub name: String,
    pub target: Option<String>,
    pub role: Option<String>,
    pub full: bool,
    pub budget: Option<usize>,
}

impl Query {
    pub fn parse(name: &str, args: &[&str]) -> Result<Self, String> {
        let mut q = Self {
            name: name.into(),
            ..Self::default()
        };
        let mut args = args.iter().copied();
        while let Some(arg) = args.next() {
            match arg {
                "--full" => q.full = true,
                "--json" => {}
                "--budget" => {
                    q.budget = Some(
                        args.next()
                            .and_then(|s| s.parse().ok())
                            .ok_or("expected a byte budget")?,
                    )
                }
                "--for" if name == "reuse" && q.target.is_none() => {
                    q.target = Some(args.next().ok_or("expected a task")?.into())
                }
                a if a.starts_with('-') => return Err(format!("unknown option {a}")),
                a if q.target.is_none() => q.target = Some(a.into()),
                a if name == "blob" && q.role.is_none() => q.role = Some(a.into()),
                _ => return Err("unexpected argument".into()),
            }
        }
        Ok(q)
    }

    pub fn run(&self, store: &Store) -> Result<Value, String> {
        let m = Model::read(store);
        let target = self.target.as_deref();
        let mut out = match self.name.as_str() {
            "verify" | "audit" if target.is_none() => verify(&m),
            "brief" | "now" if target.is_none() => brief(&m),
            "summary" if target.is_none() => api::summary(&m, &m.spine.head),
            "unified" => match target {
                Some(task) => unified(&m, task)?,
                None => {
                    let mut views = serde_json::Map::new();
                    for task in &m.tasks {
                        views.insert(task.id.clone(), unified(&m, &task.id)?);
                    }
                    json!({"tasks":views})
                }
            },
            "why" => json!({"failures":failures(&m,target,false)?}),
            "reuse" => reuse(&m, target, self.full)?,
            "changes" => {
                let after = target
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or("expected AFTER_SEQ")?;
                json!({"changes":m.events.iter().filter(|e|e.seq>after).map(event).collect::<Vec<_>>()})
            }
            "graph" => graph(&m, target)?,
            "blob" => self.blob(&m)?.0,
            _ => return Err("invalid query, see --help".into()),
        };
        out["head"] = json!(m.spine.records.checked_sub(1));
        out["warnings"] = warnings(&m);
        Ok(budget::fit(out, self.budget))
    }

    /// Raw CLI output uses the same selection and re-verification as JSON.
    pub fn blob(&self, m: &Model) -> Result<(Value, Option<Vec<u8>>), String> {
        let key = self.target.as_deref().ok_or("expected SHA256 or SEQ")?;
        let seq = if is_digest(key) {
            None
        } else {
            key.parse::<u64>().ok()
        };
        if !is_digest(key) && seq.is_none() {
            return Err("expected SHA256 or SEQ".into());
        }
        let mut choices: Vec<_> = m
            .references()
            .filter(|(s, _, b)| {
                (seq == Some(*s) || b.sha256 == key)
                    && self.role.as_ref().is_none_or(|r| *r == b.role)
            })
            .collect();
        choices.sort_by_key(|(_, _, b)| {
            ["source", "stdout", "stderr", "diff", "court", "tree"]
                .iter()
                .position(|r| *r == b.role)
                .unwrap_or(6)
        });
        let &(s, _, b) = choices.first().ok_or("no matching reference")?;
        let mut out = api::blob(b);
        out["seq"] = json!(s);
        let bytes = m.verified(&b.sha256);
        if let Some(bytes) = &bytes {
            let len = if self.full {
                bytes.len()
            } else {
                bytes.len().min(1200)
            };
            match std::str::from_utf8(bytes) {
                Ok(text) => {
                    let mut n = len;
                    while !text.is_char_boundary(n) {
                        n -= 1;
                    }
                    out["text"] = json!(&text[..n]);
                }
                Err(_) => out["hex"] = json!(hex(&bytes[..len])),
            }
            if len < bytes.len() {
                out["truncated"] = json!(true);
            }
        } else if b.health.is_sound() {
            out["health"] = json!("unreadable");
        }
        Ok((out, bytes))
    }
}

fn warnings(m: &Model) -> Value {
    let mut warnings = vec![];
    if !m.chains_intact() {
        warnings.push(json!({"status":"broken_chain","check":"verify"}));
    }
    let mut seen = BTreeSet::new();
    for (seq, _, b) in m.references().filter(|(_, _, b)| !b.health.is_sound()) {
        if seen.insert((&b.sha256, b.health.code())) {
            warnings
                .push(json!({"seq":seq,"role":b.role,"status":b.health.code(),"sha256":b.sha256}));
        }
    }
    for e in m.gaps() {
        warnings.push(json!({"seq":e.seq,"status":"unmeasured"}));
    }
    Value::Array(warnings)
}

fn verify(m: &Model) -> Value {
    let counts = api::counts(m);
    let ok = m.chains_intact() && !m.references().any(|(_, _, b)| b.health.is_alarming());
    json!({"ok":ok,"spine":api::chain(&m.spine),"wag":api::chain(&m.budget.chain),
        "anchors_checked":m.anchors,"anchor_mismatch":m.anchor_missing,"charged_micro_usd":m.budget.charged,
        "references":counts,
        "withheld":["LEDGER.control/artifacts/ (private Court inputs)","operator.token","sealed signing keys"],
        "unchecked":["signatures (use ivm doctor)","removal of an unanchored tail"]})
}

fn event(e: &Event) -> Value {
    json!({"seq":e.seq,"event":e.kind,"task":e.task,"execution":e.execution,"epoch":e.epoch,
        "state":e.state,"exit":e.exit_code,"verdict":e.verdict})
}

fn graph(m: &Model, task: Option<&str>) -> Result<Value, String> {
    if task.is_some_and(|id| m.task(id).is_none()) {
        return Err("unknown task".into());
    }
    let mut nodes = Vec::new();
    for e in m
        .executions
        .iter()
        .filter(|e| task.is_none_or(|t| e.task == t))
    {
        let events = m
            .events
            .iter()
            .filter(|f| f.execution.as_ref() == Some(&e.id))
            .map(|f| json!([f.seq, f.kind]))
            .collect::<Vec<_>>();
        let parent = e
            .parent
            .as_ref()
            .and_then(|id| m.execution(id))
            .map(|p| p.start_seq);
        nodes.push(json!({
            "seq":e.start_seq, "task":e.task, "worker":e.agent, "vm":e.vm, "epoch":e.epoch,
            "execution":e.id, "parent":parent, "checkpoint":e.checkpoint,
            "may_commit":e.may_commit, "events":events
        }));
    }
    let transfers = m
        .handoffs
        .iter()
        .filter(|h| task.is_none_or(|t| h.task == t))
        .map(|h| json!({"seq":h.seq,"from":h.from,"to":h.to,"successor":h.successor}))
        .collect::<Vec<_>>();
    Ok(json!({"nodes":nodes,"handoffs":transfers}))
}

fn pointer(e: &Event, role: &str) -> Option<Value> {
    let b = e.blob(role)?;
    Some(json!({"seq":e.seq,"sha256":b.sha256,"health":b.health.code(),"redacted":b.redacted}))
}

fn explain(m: &Model, a: Option<&Attempt>, e: &Event, run: Option<&Event>) -> Value {
    let claim = m
        .handoffs
        .iter()
        .find(|h| Some(&h.successor) == e.execution.as_ref() && h.seq < e.seq);
    let court = a.and_then(|a| a.court.as_ref());
    let mut row = json!({"task":e.task,"seq":e.seq,"verdict":e.verdict,
        "court":court.map(|f|&f.verdict),"source":pointer(e,"source"),"diff":pointer(e,"diff")});
    // A read-only command immediately before submit can have an empty diff.
    // Find the last edit with this exact tree on this same execution.
    if e.blob("diff")
        .is_none_or(|b| matches!(b.health, crate::integrity::Health::Empty))
        && let Some(tree) = e.blob("tree").filter(|b| b.health.is_sound())
        && let Some(edit) = m.events.iter().rev().find(|f| {
            f.seq < e.seq
                && f.execution == e.execution
                && f.task == e.task
                && f.blob("tree").is_some_and(|b| b.sha256 == tree.sha256)
                && f.blob("diff")
                    .is_some_and(|b| b.recorded_bytes.is_some_and(|n| n > 0))
        })
    {
        row["diff"] = json!(pointer(edit, "diff"));
    }
    let mut observations = Vec::new();
    if let Some(r) = run {
        row["run"] = json!(r.seq);
        row["exit"] = json!(r.exit_code);
        for role in ["stdout", "stderr"] {
            let Some(b) = r.blob(role) else { continue };
            let Some(data) = m.verified(&b.sha256) else {
                continue;
            };
            observations.extend(judge::key_lines(&String::from_utf8_lossy(&data)));
        }
    }
    if let Some(verifier) = a
        .and_then(|a| a.host.as_ref())
        .filter(|text| text.contains("AssertionError") || text.contains("error: "))
    {
        observations.extend(judge::key_lines(verifier));
    }
    let (basis, cause) = if !m.chains_intact() || e.verdict.as_deref() == Some("unmeasurable") {
        ("unmeasurable", "Incomplete record".into())
    } else if !observations.is_empty() {
        observations.sort_by_key(|line| {
            !["assert", "error", "panic", "fail"]
                .iter()
                .any(|s| line.to_lowercase().contains(s))
        });
        ("observed", observations.join(" · "))
    } else if let Some(r) = run {
        if r.blobs
            .iter()
            .any(|b| matches!(b.role.as_str(), "stdout" | "stderr") && !b.health.is_sound())
        {
            ("unmeasurable", "Command output unavailable".into())
        } else {
            (
                "observed",
                format!(
                    "Command ended with {}",
                    r.exit_code
                        .map_or_else(|| r.state.clone(), |n| format!("exit {n}"))
                ),
            )
        }
    } else if let Some(h) = claim.filter(|h| !h.next.is_empty() || !h.summary.is_empty()) {
        row["handoff"] = json!(h.seq);
        ("claimed", format!("{} {}", h.summary, h.next))
    } else if let Some(f) = court {
        (
            "court_only",
            format!("{} {}", a.map(|a| m.cause(a)).unwrap_or_default(), f.reason),
        )
    } else {
        ("unmeasurable", "No readable diagnostic".into())
    };
    row["basis"] = json!(basis);
    row["cause"] = json!(cause.split_whitespace().collect::<Vec<_>>().join(" "));
    row
}

fn failures(m: &Model, target: Option<&str>, links: bool) -> Result<Vec<Value>, String> {
    let describe = |a: Option<&Attempt>, event: &Event, run: Option<&Event>| {
        let mut row = explain(m, a, event, run);
        if links {
            row["execution"] = json!(event.execution);
            row["artifact"] = json!(event.artifact);
            row["verifier"] = json!(pointer(event, "verifier"));
        }
        row
    };
    let seq = target
        .filter(|t| m.task(t).is_none())
        .map(|s| s.parse::<u64>().map_err(|_| "unknown task or sequence"))
        .transpose()?;
    if seq.is_some_and(|s| !m.events.iter().any(|e| e.seq == s)) {
        return Err("unknown flight sequence".into());
    }
    let matches = |e: &Event| seq.is_some() || target.is_none_or(|t| t == e.task);
    let mut rows = vec![];
    let mut linked = BTreeSet::new();
    for e in m
        .events
        .iter()
        .filter(|e| matches(e) && e.kind == "task.verify" && e.verdict.as_deref() != Some("pass"))
    {
        let a = m
            .attempts
            .iter()
            .find(|a| a.judged_seq == Some(e.seq) && Some(&a.execution) == e.execution.as_ref());
        let run = a.and_then(|a| m.telling(a)).map(|i| &m.events[i]);
        if let Some(r) = run {
            linked.insert(r.seq);
        }
        if seq.is_none_or(|s| {
            s == e.seq || a.is_some_and(|a| a.submitted_seq == s) || run.is_some_and(|r| r.seq == s)
        }) {
            rows.push(describe(a, e, run));
        }
    }
    for e in m.events.iter().filter(|e| {
        matches(e)
            && e.kind == "vm.exec"
            && (e.timed_out || e.exit_code.is_some_and(|n| n != 0) || e.state == "failed")
    }) {
        if !linked.contains(&e.seq) && seq.is_none_or(|s| s == e.seq) {
            rows.push(describe(None, e, Some(e)));
        }
    }
    rows.sort_by_key(|row| row["seq"].as_u64());
    Ok(rows)
}

/// Keep the status, diagnostics, prior matches and transfer on one replayed
/// head. The latest submission and a recorded acceptance are distinct facts.
fn unified(m: &Model, id: &str) -> Result<Value, String> {
    let task = m.task(id).ok_or("unknown task")?;
    let latest = m.attempts.iter().rfind(|a| a.task == id).map(|a| {
        json!({"execution":a.execution,"artifact":a.artifact,"verdict":a.verdict,
               "submitted_seq":a.submitted_seq,"judged_seq":a.judged_seq})
    });
    let transfer = m.handoffs.iter().rfind(|h| h.task == id).map(|h| {
        json!({"seq":h.seq,"from":h.from,"to":h.to,"successor":h.successor,
               "execution":h.execution,"summary":h.summary,"next_hypothesis":h.next})
    });
    let why = failures(m, Some(id), true)?;
    let start = m.executions.iter().find(|e| e.task == id);
    Ok(json!({
        "status":{"task":id,"state":task.state,"worker":task.agent,"epoch":task.epoch,
            "accepted":task.accepted.as_ref().map(|(execution, artifact)| json!({
                "execution":execution,"artifact":artifact})), "latest":latest},
        "why":why,"handoff":transfer,"reuse":reuse(m,Some(id),false)?,
        "preconditions":start.map(|e| json!({"assumptions_digest":e.conditions.digest,
            "constraints":e.conditions.constraints,"mode":e.mode}))
    }))
}

fn brief(m: &Model) -> Value {
    let rows = failures(m, None, false).unwrap_or_default();
    let tasks = m
        .tasks
        .iter()
        .map(|t| {
            let failure = rows.iter().rev().find(|r| r["task"] == t.id);
            let mut item = json!({"task":t.id,"state":t.state,"committed":t.accepted.is_some()});
            if let Some(row) = failure {
                for key in ["seq", "cause", "basis"] {
                    item[key] = row[key].clone();
                }
            }
            item
        })
        .collect::<Vec<_>>();
    json!({"tasks":tasks,"charged_micro_usd":m.budget.charged,"stopped":m.kill_switch.is_some()})
}

fn reuse(m: &Model, target: Option<&str>, full: bool) -> Result<Value, String> {
    if target.is_some_and(|t| m.task(t).is_none()) {
        return Err("unknown task".into());
    }
    let mut valid = vec![];
    let mut rejected = vec![];
    let mut targets = vec![];
    for task in &m.tasks {
        let Some(start) = m.executions.iter().find(|e| e.task == task.id) else {
            continue;
        };
        if !target.map_or(start.mode.as_deref() == Some("experience-reuse"), |id| {
            id == task.id
        }) {
            continue;
        }
        targets.push(&task.id);
        let decision = m.reuse.iter().find(|d| d.execution == start.id);
        for a in m
            .atoms
            .iter()
            .filter(|a| a.seq < start.start_seq && a.task != task.id)
        {
            let fit = m.fit(a, task);
            if !full && matches!(fit, judge::Fit::OtherObjective) {
                continue;
            }
            let to = &start.conditions;
            let from = m.execution(&a.execution).map(|e| &e.conditions);
            let authority = from.is_some_and(|f| judge::authority(f, to) && f.agent == a.worker);
            let selected = decision.is_some_and(|d| d.selected.iter().any(|(id, _)| id == &a.id));
            let excluded = decision.and_then(|d| d.excluded.iter().find(|(id, _, _)| id == &a.id));
            let start_intact = |id: &str| {
                m.events
                    .iter()
                    .find(|e| e.execution.as_deref() == Some(id))
                    .is_some_and(|e| e.blobs.iter().all(|b| b.health.is_sound()))
            };
            let evidence = start_intact(&a.execution)
                && start_intact(&start.id)
                && m.attempt_of(a).is_some_and(|attempt| {
                    attempt.verdict.as_ref() == Some(&a.verdict)
                        && attempt.court.is_some()
                        && attempt.recorded_source.is_some()
                        && attempt.evidence.iter().any(|b| b.role == "verdict")
                        && m.doubts(attempt).is_empty()
                });
            let inputs = match fit {
                judge::Fit::Holds | judge::Fit::OtherWorker => "match",
                judge::Fit::Unknown => "unknown",
                _ => "drift",
            };
            let mut row = json!({"from":a.task,"target":task.id,"seq":a.seq,"atom":a.id,"verdict":a.verdict,
                "inputs":inputs,"authority_match":authority,"eligible":a.eligible,"evidence_intact":evidence,
                "delta":from.map(|f|judge::delta(f,to)),"selected":selected,"excluded":excluded.map(|(_,why,_)|why)});
            if let Some(f) = from {
                if f.owner != to.owner {
                    row["delta"]["owner"] = json!([f.owner, to.owner]);
                }
                if a.worker != to.agent {
                    row["delta"]["worker"] = json!([a.worker, to.agent]);
                }
                if a.assumptions != f.digest {
                    row["delta"]["atom_assumptions"] = json!([a.assumptions, to.digest]);
                }
                if full {
                    row["conditions"] = json!({"constraints":[f.constraints,to.constraints],
                        "assumptions":[a.assumptions,to.digest],"policy":a.policy,"oracle":a.oracle,
                        "invalidated_by":a.invalidated_by,"owner":[f.owner,to.owner],"worker":[a.worker,to.agent]});
                }
            }
            if matches!(fit, judge::Fit::Holds)
                && evidence
                && authority
                && a.eligible
                && m.chains_intact()
                && excluded.is_none()
                && matches!(a.verdict.as_str(), "pass" | "fail")
            {
                valid.push(row);
            } else {
                rejected.push(row);
            }
        }
    }
    Ok(json!({"targets":targets,"valid":valid,"rejected":rejected}))
}
