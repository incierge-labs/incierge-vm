// SPDX-License-Identifier: Apache-2.0
//! Turns the records of a ledger into what a person asks about: tasks, lines of work,
//! attempts, sealed experience, and how far the evidence for each can be relied on.
//!
//! Everything here is worked out anew from the files on each reading. Where a fact is
//! not in the log, the field is `None`, and the pages say "not recorded". It is never 0.

use crate::integrity::{Expected, Found, Health, classify};
use crate::ledger::{Budget, Chain, Rows, Spine};
use crate::store::{Store, is_digest};
use crate::wire::{self, Finding};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;

/// A body that the log refers to, and what was found when it was read just now.
#[derive(Debug, Clone)]
pub struct Blob {
    pub role: String,
    pub sha256: String,
    pub recorded_bytes: Option<u64>,
    pub media: String,
    pub redacted: bool,
    pub health: Health,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub seq: u64,
    pub at_ms: u64,
    pub task: String,
    pub epoch: u64,
    pub kind: String,
    pub state: String,
    pub vm: Option<String>,
    pub execution: Option<String>,
    pub parent: Option<String>,
    pub agent: Option<String>,
    pub exit_code: Option<i64>,
    pub timed_out: bool,
    pub cost: Option<u64>,
    pub verdict: Option<String>,
    pub artifact: Option<String>,
    pub reason: Option<String>,
    /// Why there is no diff, if the recorder has given one up.
    pub diff_omitted: Option<String>,
    pub blobs: Vec<Blob>,
}

impl Event {
    pub fn blob(&self, role: &str) -> Option<&Blob> {
        self.blobs.iter().find(|b| b.role == role)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Created,
    Forked,
    Rewound,
    Resumed,
}

/// What an execution has started from. Two that agree in all of this can learn from
/// each other.
#[derive(Debug, Clone, Default)]
pub struct Conditions {
    /// The digest that `ivm` compares. It covers the environment too.
    pub digest: Option<String>,
    pub owner: String,
    pub agent: String,
    pub objective: String,
    pub constraints: Value,
    pub scopes: Vec<String>,
    pub reversibility: String,
    /// Path and digest of each file, if the starting tree can still be read.
    pub files: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone)]
pub struct Execution {
    pub id: String,
    pub task: String,
    pub vm: String,
    pub agent: String,
    pub epoch: u64,
    pub origin: Origin,
    pub parent: Option<String>,
    /// Only a root may commit. A copy is there to try something.
    pub may_commit: bool,
    pub start_seq: u64,
    pub end_seq: Option<u64>,
    pub ended: bool,
    pub reason: String,
    pub spent: Option<u64>,
    /// The checkpoint it started from, matched by the position in the log of its VM, or
    /// after a rollback by the files.
    pub checkpoint: Option<String>,
    pub conditions: Conditions,
    pub mode: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Checkpoint {
    pub id: String,
    pub seq: u64,
    pub execution: String,
    pub log_head: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Handoff {
    pub seq: u64,
    pub task: String,
    pub execution: String,
    pub successor: String,
    pub from: String,
    pub to: String,
    pub summary: String,
    pub done: Vec<String>,
    pub next: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChange {
    Added,
    Changed,
    Removed,
}

/// One result that was handed in, and how it was judged.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub task: String,
    pub execution: String,
    pub artifact: String,
    /// The CAS digest can differ from the private original after redaction.
    pub recorded_source: Option<String>,
    pub submitted_seq: u64,
    pub judged_seq: Option<u64>,
    pub at_ms: u64,
    pub verdict: Option<String>,
    pub accepted: bool,
    pub host: Option<String>,
    pub court: Option<Finding>,
    pub evidence: Vec<Blob>,
    /// Index of the last command that this execution ran before it handed in.
    pub run: Option<usize>,
    /// The same of the executions it descends from, if it ran none itself.
    pub earlier_run: Option<usize>,
    /// The last command that failed on exactly the files that were handed in, although
    /// a later one, perhaps of another kind, ended normally.
    pub warned: Option<usize>,
    pub path: Option<String>,
    /// The file as it was when the task began.
    pub original: Option<String>,
    pub changes: Vec<(String, FileChange)>,
    pub duration_us: Option<u64>,
    pub atom: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Atom {
    pub id: String,
    pub seq: u64,
    pub at_ms: u64,
    pub task: String,
    pub execution: String,
    pub verdict: String,
    pub cost: Option<u64>,
    pub duration_us: Option<u64>,
    pub policy: String,
    pub oracle: String,
    pub eligible: bool,
    pub assumptions: Option<String>,
    pub worker: String,
    pub invalidated_by: Vec<String>,
}

/// What `ivm` has decided about the use of earlier experience, as recorded.
#[derive(Debug, Clone)]
pub struct Reuse {
    pub execution: String,
    pub task: String,
    pub mode: String,
    pub outcome: String,
    pub selected: Vec<(String, String)>,
    pub excluded: Vec<(String, String, bool)>,
}

#[derive(Debug, Clone)]
pub struct Task {
    pub id: String,
    pub objective: String,
    pub owner: String,
    pub agent: Option<String>,
    pub state: String,
    pub reason: String,
    pub epoch: u64,
    pub mode: Option<String>,
    pub grant: String,
    pub first_seq: u64,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub failed_attempts: Option<u64>,
    pub max_attempts: Option<u64>,
    pub options: Vec<String>,
    pub accepted: Option<(String, String)>,
    pub unconfirmed: bool,
}

impl Task {
    pub fn is_final(&self) -> bool {
        matches!(self.state.as_str(), "done" | "canceled")
    }
}

#[derive(Debug, Default)]
pub struct Model {
    pub ledger: String,
    pub store: Option<Store>,
    pub spine: Chain,
    pub budget: Budget,
    pub anchor_missing: bool,
    pub anchors: usize,
    pub last_ms: Option<u64>,
    pub events: Vec<Event>,
    pub tasks: Vec<Task>,
    pub executions: Vec<Execution>,
    pub checkpoints: Vec<Checkpoint>,
    pub handoffs: Vec<Handoff>,
    pub attempts: Vec<Attempt>,
    pub atoms: Vec<Atom>,
    pub reuse: Vec<Reuse>,
    /// Bodies on the disk that no record refers to.
    pub unreferenced: usize,
    pub live_vms: Vec<(String, String)>,
    pub kill_switch: Option<(String, String)>,
    pub lost_vms: Vec<String>,
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(text)
        .collect()
}

/// Reads each body once per model, however often it is referred to.
struct Shelves<'a> {
    store: &'a Store,
    found: HashMap<String, Found>,
    /// Digest to the last signed record that let it go.
    pruned: HashMap<String, u64>,
}

impl Shelves<'_> {
    fn check(&mut self, blob: &mut Blob, seq: u64, permanent: bool) {
        let key = blob.sha256.clone();
        let found = self
            .found
            .entry(key)
            .or_insert_with(|| self.store.find(&blob.sha256))
            .clone();
        // A later reference pins the body again, and one that carries a verdict is
        // never let go. For those, absence has no excuse.
        let pruned_by = self
            .pruned
            .get(&blob.sha256)
            .copied()
            .filter(|&at| at >= seq && !permanent);
        blob.health = classify(
            found,
            &Expected {
                sha256: blob.sha256.clone(),
                bytes: blob.recorded_bytes,
                pruned_by,
            },
        );
    }
}

fn blobs(body: &Value) -> Vec<Blob> {
    body["blobs"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(role, b)| Blob {
            role: role.clone(),
            sha256: text(&b["sha256"]).unwrap_or_default(),
            recorded_bytes: b["size_bytes"].as_u64(),
            media: text(&b["media_type"]).unwrap_or_default(),
            redacted: b["redacted"] == true,
            health: Health::Missing,
        })
        .collect()
}

/// Path and digest of each file of a recorded tree.
fn tree(store: &Store, event: &Event) -> Option<BTreeMap<String, String>> {
    let blob = event.blob("tree").filter(|b| b.health.is_sound())?;
    let bytes = store.verified(&blob.sha256)?;
    let tree: Value = serde_json::from_slice(&bytes).ok()?;
    Some(
        tree.as_object()?
            .iter()
            .filter(|(_, e)| e["kind"] != "directory")
            .map(|(path, e)| {
                let what = text(&e["contents"]).unwrap_or_else(|| "withheld".into());
                (path.clone(), what)
            })
            .collect(),
    )
}

/// Files that tools leave behind say nothing about the work.
pub fn is_cache(path: &str) -> bool {
    path.split('/')
        .any(|part| matches!(part, ".pytest_cache" | "__pycache__" | "target" | ".git"))
}

fn without_cache(tree: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let work = tree.iter().filter(|(p, _)| !is_cache(p));
    work.map(|(p, sha)| (p.clone(), sha.clone())).collect()
}

pub fn changes(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Vec<(String, FileChange)> {
    let paths: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    paths
        .into_iter()
        .filter_map(|p| {
            let change = match (before.get(p), after.get(p)) {
                (None, Some(_)) => FileChange::Added,
                (Some(_), None) => FileChange::Removed,
                (a, b) if a != b => FileChange::Changed,
                _ => return None,
            };
            Some((p.clone(), change))
        })
        .collect()
}

impl Model {
    pub fn read(store: &Store) -> Self {
        Self::from_spine(store, &Spine::read(store))
    }

    pub(crate) fn from_spine(store: &Store, spine: &Spine) -> Self {
        let budget = Budget::read(store);
        let mut model = Self {
            ledger: store.ledger.display().to_string(),
            store: Some(store.clone()),
            last_ms: spine.records.last().map(|r| r.at_ms),
            spine: spine.chain.clone(),
            budget,
            ..Self::default()
        };
        let mut pruned = HashMap::new();
        for record in &spine.records {
            for put in &record.puts {
                if put.stream == "flight_pruning" {
                    let at = put.body["sequence"].as_u64().unwrap_or(record.seq);
                    for digest in texts(&put.body["digests"]) {
                        let last = pruned.entry(digest).or_insert(at);
                        *last = at.max(*last);
                    }
                }
            }
        }
        let mut shelves = Shelves {
            store,
            found: HashMap::new(),
            pruned,
        };
        let mut rows = Rows::default();
        for record in &spine.records {
            for put in &record.puts {
                if put.stream == "control" && put.key == "ledger_anchor" {
                    let anchor = &put.body;
                    model.anchors += 1;
                    model.anchor_missing |= !anchor["seq"]
                        .as_u64()
                        .and_then(|i| model.budget.hashes.get(i as usize))
                        .is_some_and(|expected| anchor["hash"] == *expected);
                }
                // A new trust root can start at SEQ 0 with carried rows. On normal
                // rotation a carried flight must be an exact copy, never new evidence.
                if put.carried
                    && put.stream == "flight"
                    && record.seq != 0
                    && rows.get("flight", &put.key) != &put.body
                {
                    model.spine.broken =
                        Some(format!("Invalid carried flight at SEQ {}", record.seq));
                    model.finish(&rows, &mut shelves);
                    return model;
                }
                rows.apply(put);
            }
            for put in record.puts.iter().filter(|p| record.seq == 0 || !p.carried) {
                match put.stream.as_str() {
                    "flight" => model.note_event(&rows, &mut shelves, record.seq, &put.body),
                    "snapshot" => model.checkpoints.extend(checkpoint(record.seq, &put.body)),
                    "handoff" => model.handoffs.extend(handoff(record.seq, &put.body)),
                    "experience" => model
                        .atoms
                        .extend(atom(record.seq, record.at_ms, &put.body)),
                    _ => {}
                }
            }
            for put in record.puts.iter().filter(|p| record.seq == 0 || !p.carried) {
                if put.stream == "execution" {
                    model.note_execution(&rows, record.seq, &put.key, &put.body);
                }
            }
        }
        model.finish(&rows, &mut shelves);
        model
    }

    fn note_event(&mut self, rows: &Rows, shelves: &mut Shelves, seq: u64, body: &Value) {
        let task = text(&body["task"]).unwrap_or_default();
        let execution = text(&body["execution"]);
        let row = rows.get("task", &task);
        let agent = execution
            .as_ref()
            .and_then(|e| text(&rows.get("execution", e)["identity"]["agent"]))
            .or_else(|| text(&row["agent"]))
            .or_else(|| text(&row["owner"]));
        let kind = text(&body["event"]).unwrap_or_default();
        let evidence = execution
            .as_ref()
            .filter(|_| kind == "vm.exec")
            .map_or(&Value::Null, |e| rows.get("evidence", e));
        let permanent = !body["artifact"].is_null() || !body["experience_id"].is_null();
        let mut blobs = blobs(body);
        for blob in &mut blobs {
            shelves.check(blob, seq, permanent);
        }
        self.events.push(Event {
            seq,
            at_ms: body["at_unix_ms"].as_u64().unwrap_or(0),
            epoch: body["epoch"].as_u64().unwrap_or(0),
            state: text(&body["state"]).unwrap_or_default(),
            vm: text(&body["vm"]),
            parent: text(&body["parent"]),
            exit_code: body["exit_code"].as_i64(),
            timed_out: evidence["timed_out"] == true || body["state"] == "timed_out",
            cost: evidence["cost_micro_usd"].as_u64(),
            verdict: text(&body["verdict"]),
            artifact: text(&body["artifact"]),
            reason: text(&body["reason"]),
            diff_omitted: text(&body["diff_omitted"]["reason"]),
            task,
            execution,
            agent,
            kind,
            blobs,
        });
    }

    fn note_execution(&mut self, rows: &Rows, seq: u64, id: &str, body: &Value) {
        if let Some(known) = self.executions.iter_mut().find(|e| e.id == id) {
            if body["state"] == "ended" && !known.ended {
                known.ended = true;
                known.end_seq = Some(seq);
            }
            known.reason = text(&body["reason"]).unwrap_or_default();
            known.spent = body["spent_micro_usd"].as_u64();
            return;
        }
        let identity = &body["identity"];
        let task = text(&identity["task"]).unwrap_or_default();
        let row = rows.get("task", &task);
        let start = self
            .events
            .iter()
            .rev()
            .find(|e| e.execution.as_deref() == Some(id));
        let origin = match start.map(|e| e.kind.as_str()) {
            Some("vm.fork") => Origin::Forked,
            Some("vm.rollback") => Origin::Rewound,
            Some("vm.create") => Origin::Created,
            _ if body["parent"].is_null() => Origin::Created,
            _ => Origin::Resumed,
        };
        let jti = text(&body["grant_jti"]).unwrap_or_default();
        let grant = self.budget.grant(&jti).cloned().unwrap_or_default();
        let parent = text(&body["parent"]);
        let checkpoint = text(&body["before"]).and_then(|head| {
            self.checkpoints
                .iter()
                .rev()
                .find(|c| {
                    Some(&c.execution) == parent.as_ref() && c.log_head.as_ref() == Some(&head)
                })
                .map(|c| c.id.clone())
        });
        // A rollback does not say in the log where it went back to. The files tell: they
        // are those of the last checkpoint of the machine that looked the same.
        let checkpoint = checkpoint.or_else(|| {
            let files = &start
                .filter(|_| origin == Origin::Rewound)?
                .blob("tree")?
                .sha256;
            let same = self.events.iter().rev().find(|e| {
                e.kind == "vm.snapshot"
                    && e.execution == parent
                    && e.blob("tree").is_some_and(|b| &b.sha256 == files)
            })?;
            let taken = self.checkpoints.iter().find(|c| c.seq == same.seq)?;
            Some(taken.id.clone())
        });
        let agent = text(&identity["agent"]).unwrap_or_default();
        self.executions.push(Execution {
            id: id.into(),
            vm: text(&identity["branch"]["vm"]).unwrap_or_default(),
            epoch: identity["epoch"].as_u64().unwrap_or(0),
            origin,
            parent,
            may_commit: identity["branch"]["authority"] == "root",
            start_seq: seq,
            end_seq: None,
            ended: body["state"] == "ended",
            reason: text(&body["reason"]).unwrap_or_default(),
            spent: body["spent_micro_usd"].as_u64(),
            checkpoint,
            conditions: Conditions {
                digest: text(&rows.get("reuse", id)["assumptions_digest"]),
                owner: text(&row["owner"]).unwrap_or_default(),
                agent: agent.clone(),
                objective: text(&row["objective"]).unwrap_or_default(),
                constraints: row["constraints"].clone(),
                scopes: grant.scopes,
                reversibility: grant.reversibility,
                files: start.and_then(|e| tree(self.store.as_ref()?, e)),
            },
            mode: text(&rows.get("reuse", id)["mode"]),
            task,
            agent,
        });
    }

    fn finish(&mut self, rows: &Rows, shelves: &mut Shelves) {
        for (id, row) in rows.all("task") {
            let of_task = || self.events.iter().filter(|e| &e.task == id);
            let unix = |v: &Value| v.as_u64().unwrap_or(0).saturating_mul(1000);
            self.tasks.push(Task {
                id: id.clone(),
                objective: text(&row["objective"]).unwrap_or_default(),
                owner: text(&row["owner"]).unwrap_or_default(),
                agent: text(&row["agent"]),
                state: text(&row["state"]).unwrap_or_else(|| "unknown".into()),
                reason: text(&row["reason"]).unwrap_or_default(),
                epoch: row["epoch"].as_u64().unwrap_or(0),
                mode: of_task()
                    .find(|e| e.kind == "task.claim")
                    .and(text(&row["reuse_mode"])),
                grant: text(&row["grant_jti"]).unwrap_or_default(),
                first_seq: of_task().next().map_or(u64::MAX, |e| e.seq),
                created_ms: of_task()
                    .next()
                    .map_or_else(|| unix(&row["created_unix"]), |e| e.at_ms),
                updated_ms: of_task()
                    .next_back()
                    .map_or_else(|| unix(&row["updated_unix"]), |e| e.at_ms),
                failed_attempts: row["failed_attempts"].as_u64(),
                max_attempts: row["constraints"]["max_attempts"].as_u64(),
                options: texts(&row["options"]),
                accepted: text(&row["accepted"]["execution"])
                    .zip(text(&row["accepted"]["artifact"])),
                unconfirmed: row["unconfirmed"] == true,
            });
        }
        self.tasks.sort_by_key(|t| t.first_seq);
        for (id, row) in rows.all("reuse") {
            let list = |name: &str| row[name].as_array().cloned().unwrap_or_default();
            self.reuse.push(Reuse {
                execution: id.clone(),
                task: text(&row["task"]).unwrap_or_default(),
                mode: text(&row["mode"]).unwrap_or_default(),
                outcome: text(&row["outcome"]).unwrap_or_default(),
                selected: list("selected")
                    .iter()
                    .filter_map(|s| text(&s["atom_id"]).zip(text(&s["why_selected"])))
                    .collect(),
                excluded: list("excluded")
                    .iter()
                    .filter_map(|s| {
                        let why = text(&s["why_excluded"])?;
                        Some((
                            text(&s["candidate_id"])?,
                            why,
                            s["precondition_drift"] == true,
                        ))
                    })
                    .collect(),
            });
        }
        self.collect_attempts(shelves.store);
        for (vm, row) in rows.all("vm") {
            if row["state"] == "live" {
                self.live_vms
                    .push((vm.clone(), text(&row["task"]).unwrap_or_default()));
            }
        }
        let kill = rows.get("control", "kill_switch");
        if kill["engaged"] == true {
            self.kill_switch = Some((
                text(&kill["reason"]).unwrap_or_default(),
                text(&kill["by"]).unwrap_or_default(),
            ));
        }
        self.lost_vms = texts(&rows.get("control", "last_start")["vms_lost"]);
        if let Some(store) = self
            .store
            .as_ref()
            .filter(|s| s.directory(&s.cas()).is_ok())
        {
            let known: BTreeSet<&str> = self
                .events
                .iter()
                .flat_map(|e| &e.blobs)
                .map(|b| b.sha256.as_str())
                .collect();
            self.unreferenced = fs::read_dir(store.cas())
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| {
                    let name = e.file_name();
                    name.to_str()
                        .is_some_and(|n| is_digest(n) && !known.contains(n))
                })
                .count();
        }
    }

    fn collect_attempts(&mut self, store: &Store) {
        for (i, submit) in self.events.iter().enumerate() {
            let (Some(execution), Some(artifact)) = (&submit.execution, &submit.artifact) else {
                continue;
            };
            let same = |e: &&Event| {
                e.execution.as_ref() == Some(execution) && e.artifact.as_ref() == Some(artifact)
            };
            if submit.kind != "vm.submit"
                || self
                    .attempts
                    .iter()
                    .any(|a| &a.execution == execution && &a.artifact == artifact)
            {
                continue;
            }
            let judged = self
                .events
                .iter()
                .filter(|e| e.kind == "task.verify")
                .rfind(same);
            let mut evidence: Vec<_> = submit
                .blobs
                .iter()
                .filter(|b| b.role == "source" || b.health.is_alarming())
                .cloned()
                .collect();
            let mut host = None;
            let mut court = None;
            if let Some(judged) = judged {
                let body = |role: &str| {
                    let blob = judged.blob(role).filter(|b| b.health.is_sound())?;
                    store.verified(&blob.sha256)
                };
                evidence.extend(
                    judged
                        .blobs
                        .iter()
                        .filter(|b| {
                            matches!(b.role.as_str(), "verdict" | "verifier" | "court")
                                || b.health.is_alarming()
                        })
                        .cloned(),
                );
                host = body("verifier").map(|b| String::from_utf8_lossy(&b).into_owned());
                court = body("court")
                    .and_then(|b| wire::finding(&b))
                    .filter(|f| f.execution == *execution);
            }
            let run_of = |id: &str| {
                self.events[..i]
                    .iter()
                    .rposition(|e| e.kind == "vm.exec" && e.execution.as_deref() == Some(id))
            };
            let after = tree(store, submit);
            let work = after.as_ref().map(without_cache);
            let mut earlier_run = None;
            let mut lineage = vec![execution.clone()];
            let mut ancestor = self.execution(execution).and_then(|e| e.parent.clone());
            while let Some(id) = ancestor.filter(|_| earlier_run.is_none()) {
                if lineage.contains(&id) {
                    break;
                }
                earlier_run = run_of(&id);
                ancestor = self.execution(&id).and_then(|e| e.parent.clone());
                lineage.push(id);
            }
            let warned = self.events[..i].iter().rposition(|e| {
                e.kind == "vm.exec"
                    && e.exit_code.is_some_and(|c| c != 0)
                    && e.execution.as_ref().is_some_and(|x| lineage.contains(x))
                    && work.is_some()
                    && tree(store, e).as_ref().map(without_cache) == work
            });
            let before = self
                .executions
                .iter()
                .find(|e| e.task == submit.task)
                .and_then(|e| e.conditions.files.as_ref());
            let path = after.as_ref().and_then(|t| {
                let digest = submit.blob("source").map_or(artifact, |b| &b.sha256);
                let mut named = t.iter().filter(|(_, sha)| *sha == digest);
                named.next().map(|(p, _)| p.clone())
            });
            let atom = self
                .atoms
                .iter()
                .rev()
                .find(|a| &a.execution == execution && Some(a.seq) == judged.map(|j| j.seq));
            self.attempts.push(Attempt {
                task: submit.task.clone(),
                execution: execution.clone(),
                artifact: artifact.clone(),
                recorded_source: submit.blob("source").map(|b| b.sha256.clone()),
                submitted_seq: submit.seq,
                judged_seq: judged.map(|j| j.seq),
                at_ms: judged.unwrap_or(submit).at_ms,
                verdict: judged.and_then(|j| j.verdict.clone()),
                accepted: self
                    .tasks
                    .iter()
                    .any(|t| t.accepted == Some((execution.clone(), artifact.clone()))),
                host: host.map(|h| h.trim().trim_end_matches(';').to_owned()),
                court,
                evidence,
                run: run_of(execution),
                earlier_run,
                warned,
                original: path.as_ref().and_then(|p| before?.get(p)).cloned(),
                changes: before
                    .zip(after.as_ref())
                    .map(|(a, b)| changes(a, b))
                    .unwrap_or_default(),
                path,
                duration_us: atom.and_then(|a| a.duration_us),
                atom: atom.map(|a| a.id.clone()),
            });
        }
    }

    pub fn execution(&self, id: &str) -> Option<&Execution> {
        self.executions.iter().find(|e| e.id == id)
    }

    pub fn task(&self, id: &str) -> Option<&Task> {
        self.tasks.iter().find(|t| t.id == id)
    }

    /// All references of the log to bodies, with the sequence number and the task.
    pub fn references(&self) -> impl Iterator<Item = (u64, &str, &Blob)> {
        self.events
            .iter()
            .flat_map(|e| e.blobs.iter().map(move |b| (e.seq, e.task.as_str(), b)))
    }

    pub fn chains_intact(&self) -> bool {
        !self.anchor_missing
            && [&self.spine, &self.budget.chain]
                .iter()
                .all(|c| c.broken.is_none() && c.torn == 0)
    }

    pub fn verified(&self, sha: &str) -> Option<Vec<u8>> {
        let mut references = self
            .references()
            .filter(|(_, _, b)| b.sha256 == sha)
            .peekable();
        references.peek()?;
        if !references.all(|(_, _, b)| b.health.is_sound()) {
            return None;
        }
        self.store.as_ref()?.verified(sha)
    }
    /// Records that say themselves that something could not be captured.
    pub fn gaps(&self) -> impl Iterator<Item = &Event> {
        self.events.iter().filter(|e| {
            e.state == "unmeasurable"
                || e.diff_omitted.is_some()
                || e.blob("unmeasurable").is_some()
        })
    }
}

fn checkpoint(seq: u64, body: &Value) -> Option<Checkpoint> {
    Some(Checkpoint {
        id: text(&body["snapshot"])?,
        seq,
        execution: text(&body["execution"])?,
        log_head: text(&body["log_head"]),
    })
}

fn handoff(seq: u64, body: &Value) -> Option<Handoff> {
    Some(Handoff {
        seq,
        task: text(&body["task"])?,
        execution: text(&body["execution"])?,
        successor: text(&body["successor"]["branch"]["execution"])?,
        from: text(&body["from_agent"])?,
        to: text(&body["to_agent"])?,
        summary: text(&body["summary"]).unwrap_or_default(),
        done: texts(&body["completed_steps"]),
        next: text(&body["next_hypothesis"]).unwrap_or_default(),
    })
}

fn atom(seq: u64, at_ms: u64, body: &Value) -> Option<Atom> {
    let v = &body["value"];
    Some(Atom {
        id: text(&v["experience_id"])?,
        seq,
        at_ms,
        task: text(&body["task"])?,
        execution: text(&v["execution"]["branch_id"])?,
        verdict: text(&v["verification"]["verdict"])?,
        cost: v["execution"]["cost_micro_usd"].as_u64(),
        duration_us: v["execution"]["duration_us"].as_u64(),
        policy: text(&v["decision"]["policy_version"]).unwrap_or_default(),
        oracle: text(&v["verification"]["oracle_digest"]).unwrap_or_default(),
        worker: text(&v["execution"]["agent_id"]).unwrap_or_default(),
        assumptions: text(&v["decision"]["assumptions_digest"]),
        eligible: v["reuse"]["eligible"] == true,
        invalidated_by: texts(&v["reuse"]["invalidation_conditions"]),
    })
}
