// SPDX-License-Identifier: Apache-2.0
//! Read a consistent, offline copy of the two ivm logs. Integrity here covers the
//! recorded bytes. For signed segments, require ivm doctor to verify the same head.

#![forbid(unsafe_code)]
use crate::{
    ActorRole, Atom, AtomKind, BranchDisposition, Fields, Provenance, Result, ReuseScope, Store,
    Substrate, Verdict, VisibilityPlane, sha256,
};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, BufRead, BufReader},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

// Exact JSON shape of the v1 binary record. Unknown fields cannot become a
// second, uncommitted channel alongside the content-addressed experience.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ivm<'a> {
    experience_id: &'a str,
    #[serde(borrow)]
    parent_id: Option<&'a str>,
    purpose_id: &'a str,
    state: State<'a>,
    decision: Decision<'a>,
    execution: Execution<'a>,
    verification: Verification<'a>,
    reuse: Reuse<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State<'a> {
    before_digest: &'a str,
    after_digest: &'a str,
    delta_digest: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision<'a> {
    intent_op: &'a str,
    assumptions_digest: &'a str,
    policy_version: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution<'a> {
    agent_id: &'a str,
    branch_id: &'a str,
    epoch: u64,
    duration_us: u64,
    cost_micro_usd: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification<'a> {
    verdict: &'a str,
    oracle_digest: &'a str,
    evidence_digest: &'a str,
    reason: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reuse<'a> {
    eligible: bool,
    scope: &'a str,
    invalidation_conditions: Vec<&'a str>,
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn digest(bytes: &mut Vec<u8>, s: &str) -> Result<()> {
    if !is_digest(s) {
        return Err("malformed IVMX digest".into());
    }
    for i in (0..64).step_by(2) {
        bytes.push(u8::from_str_radix(&s[i..i + 2], 16)?);
    }
    Ok(())
}

fn text(bytes: &mut Vec<u8>, s: &str) -> Result<()> {
    bytes.extend(u32::try_from(s.len())?.to_le_bytes());
    bytes.extend(s.as_bytes());
    Ok(())
}

fn verdict(s: &str) -> Result<(Verdict, u8)> {
    Ok(match s {
        "pass" => (Verdict::Pass, 1),
        "fail" => (Verdict::Fail, 2),
        "unmeasurable" => (Verdict::Unmeasurable, 3),
        _ => return Err("missing or invalid ivm verdict".into()),
    })
}

impl Ivm<'_> {
    // Hash the defined IVMX wire encoding, never a JSON reserialization.
    fn check(&self) -> Result<Verdict> {
        let mut bytes = b"IVMX\x01\x00".to_vec();
        bytes.push(self.parent_id.is_some().into());
        if let Some(parent) = self.parent_id {
            digest(&mut bytes, parent)?;
        }
        for s in [
            self.purpose_id,
            self.state.before_digest,
            self.state.after_digest,
            self.state.delta_digest,
        ] {
            digest(&mut bytes, s)?;
        }
        let op = [
            "discover",
            "invoke",
            "delegate",
            "authorize",
            "observe",
            "suspend",
            "resume",
            "cancel",
            "submit",
            "verify",
            "commit",
            "reconcile",
        ]
        .iter()
        .position(|op| *op == self.decision.intent_op)
        .ok_or("invalid IVMX operation")?;
        bytes.push(op as u8 + 1);
        digest(&mut bytes, self.decision.assumptions_digest)?;
        let ex = &self.execution;
        let v = &self.verification;
        let conditions = &self.reuse.invalidation_conditions;
        if conditions.len() > 64
            || [self.decision.policy_version, v.reason, self.reuse.scope]
                .iter()
                .chain(conditions)
                .any(|s| s.len() > 4096)
        {
            return Err("out-of-bounds IVMX text".into());
        }
        text(&mut bytes, self.decision.policy_version)?;
        for id in [ex.agent_id, ex.branch_id] {
            if !(1..=128).contains(&id.len())
                || id.starts_with(['.', '-'])
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            {
                return Err("invalid IVMX identifier".into());
            }
            text(&mut bytes, id)?;
        }
        for n in [ex.epoch, ex.duration_us, ex.cost_micro_usd] {
            bytes.extend(n.to_le_bytes());
        }
        let (judgment, code) = verdict(v.verdict)?;
        if (code != 1 && v.reason.trim().is_empty()) || (code == 3 && self.reuse.eligible) {
            return Err("inconsistent IVMX judgment".into());
        }
        bytes.push(code);
        digest(&mut bytes, v.oracle_digest)?;
        digest(&mut bytes, v.evidence_digest)?;
        text(&mut bytes, v.reason)?;
        bytes.push(self.reuse.eligible.into());
        text(&mut bytes, self.reuse.scope)?;
        bytes.extend((conditions.len() as u16).to_le_bytes());
        for condition in conditions {
            text(&mut bytes, condition)?;
        }
        if self.experience_id != sha256(bytes) {
            return Err("IVMX experience_id mismatch".into());
        }
        Ok(judgment)
    }
}

pub(crate) fn check_origin(v: &Value) -> Result<()> {
    if v.get("decision").is_some() {
        Ivm::deserialize(v)?;
    } else {
        if !matches!(v["stream"].as_str(), Some("task" | "flight"))
            || v.as_object().ok_or("invalid source")?.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "stream"
                        | "key"
                        | "sequence"
                        | "event"
                        | "state"
                        | "tokens_used"
                        | "at_unix_ms"
                        | "exit_code"
                        | "vm"
                        | "parent"
                        | "verdict"
                        | "experience_id"
                        | "blobs"
                )
            })
        {
            return Err("unsupported mechanical source".into());
        }
        for blob in v["blobs"]
            .as_object()
            .ok_or("invalid blob metadata")?
            .values()
        {
            if !blob["sha256"].as_str().is_some_and(is_digest)
                || blob.as_object().unwrap().keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "sha256" | "size_bytes" | "media_type" | "redacted"
                    )
                })
            {
                return Err("invalid blob metadata".into());
            }
        }
    }
    Ok(())
}

fn ivm_fields(project: &str, task: &str, value: &Value) -> Result<Fields> {
    let x = Ivm::deserialize(value)?;
    let mut f = Fields::new(project, task, Substrate::IvmMicroVm);
    f.verification.verdict = x.check()?;
    f.parent_atom_id = x.parent_id.map(str::to_owned);
    f.purpose_digest = x.purpose_id.into();
    f.preconditions.assumptions_digest = x.decision.assumptions_digest.into();
    f.preconditions.policy_version = x.decision.policy_version.into();
    f.state_change.before_digest = x.state.before_digest.into();
    f.state_change.after_digest = x.state.after_digest.into();
    f.state_change.delta_digest = x.state.delta_digest.into();
    f.actor.runner_id = x.execution.agent_id.into();
    f.lineage.branch_id = x.execution.branch_id.into();
    f.execution_telemetry.runner = x.execution.agent_id.into();
    f.execution_telemetry.branch_id = x.execution.branch_id.into();
    f.execution_telemetry.epoch = x.execution.epoch;
    f.execution_telemetry.duration_us = x.execution.duration_us;
    f.execution_telemetry.cost_micro_usd = x.execution.cost_micro_usd;
    f.verification.oracle_digest = x.verification.oracle_digest.into();
    f.verification.evidence_digest = x.verification.evidence_digest.into();
    f.verification.reason = x.verification.reason.into();
    f.reuse.eligible = x.reuse.eligible;
    f.reuse.scope = x.reuse.scope.into();
    // The v1 selector required the same worker. Only an owner issuing a
    // separate grant may widen that scope after import.
    f.reuse_policy.scope = ReuseScope::SameRunnerOnly;
    f.reuse.invalidation_conditions = x
        .reuse
        .invalidation_conditions
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut source = value.clone();
    source["verification"]["reason"] = json!(crate::scrub_and_bound(x.verification.reason, 4096));
    f.source = Some(source);
    Ok(f)
}

/// Verify the v1 ID and project a single JSON value. Use import_ivm_spine to
/// additionally verify its evidence against the ledger's live CAS.
pub fn from_ivm_experience_json(project: &str, task: &str, value: &Value) -> Result<Atom> {
    ivm_fields(project, task, value)?.seal()
}

/// Only export an unchanged, still reproducible IVMX record.
pub fn export_ivm_experience_json(atom: &Atom) -> Result<Value> {
    atom.validate()?;
    let value = atom.source.as_ref().ok_or("missing IVMX source")?;
    let mut original = ivm_fields(&atom.project_lane, &atom.task, value)?;
    // The IVMX source does not encode the containing transaction's
    // coordinates, custodian, model, handoff or verification provenance.
    original.coordinates.clone_from(&atom.coordinates);
    original.owner_id.clone_from(&atom.owner_id);
    original.actor.model_id.clone_from(&atom.actor.model_id);
    original
        .execution_telemetry
        .handoff_from
        .clone_from(&atom.execution_telemetry.handoff_from);
    if atom.provenance == Provenance::CourtVerified {
        attest(&mut original);
    }
    if original.seal()?.atom_id != atom.atom_id {
        return Err("IVMX record was redacted or downgraded".into());
    }
    Ok(value.clone())
}

fn open(path: &Path) -> Result<File> {
    let name = path
        .file_name()
        .ok_or("missing filename")?
        .to_string_lossy()
        .to_ascii_lowercase();
    if name.starts_with("signing.") || name == "operator.token" {
        return Err("private ledger input".into());
    }
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err("expected a regular ledger file".into());
    }
    Ok(f)
}

fn check_dir(path: &Path) -> Result<()> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err("expected a ledger directory without links".into());
    }
    Ok(())
}

fn check_blob(cas: &Path, id: &str, size: Option<u64>) -> Result<()> {
    if !is_digest(id) {
        return Err("invalid CAS digest".into());
    }
    check_dir(cas.parent().ok_or("invalid CAS root")?)?;
    check_dir(cas)?;
    let mut file = open(&cas.join(id))?;
    let mut hash = Sha256::new();
    let n = io::copy(&mut file, &mut hash)?;
    if size.is_some_and(|expected| n != expected) || format!("{:x}", hash.finalize()) != id {
        return Err("CAS integrity mismatch".into());
    }
    Ok(())
}

// Keep the exact byte stream for each segment hash, including line endings.
fn read_log(
    path: &Path,
    last_segment: bool,
    mut visit: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<String> {
    let mut file = BufReader::new(open(path)?);
    let mut line = Vec::new();
    let mut hash = Sha256::new();
    let mut n = 0;
    while file.read_until(b'\n', &mut line)? > 0 {
        if !line.ends_with(b"\n") {
            return Err(if last_segment {
                "TornTail: incomplete record at EOF"
            } else {
                "LedgerCorrupt: incomplete nonfinal segment"
            }
            .into());
        }
        hash.update(&line);
        visit(n, &line).map_err(|e| {
            if e.to_string() == crate::RECALLED {
                e
            } else {
                format!("LedgerCorrupt: invalid record at line {}", n + 1).into()
            }
        })?;
        n += 1;
        line.clear();
    }
    if n == 0 {
        return Err("LedgerCorrupt: empty ivm ledger segment".into());
    }
    Ok(format!("{:x}", hash.finalize()))
}

#[derive(Deserialize)]
struct Budget<'a> {
    seq: u64,
    prev: &'a str,
    #[serde(borrow)]
    event: &'a RawValue,
    hash: &'a str,
}

fn check_budget(path: &Path) -> Result<()> {
    let mut head = "0".repeat(64);
    read_log(path, true, |n, line| {
        let row: Budget = serde_json::from_slice(line)?;
        let hash = sha256(format!(r#"[{n},"{head}",{}]"#, row.event.get()));
        if row.seq != n as u64
            || head != row.prev
            || hash != row.hash
            || (n == 0 && serde_json::from_str::<Value>(row.event.get())?["op"] != "genesis")
        {
            return Err("corrupt budget ledger".into());
        }
        head = hash;
        Ok(())
    })?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line<'a> {
    sig: &'a str,
    #[serde(borrow)]
    record: &'a RawValue,
    hash: &'a str,
}

#[derive(Deserialize)]
struct Record {
    seq: u64,
    prev: String,
    start: Option<Start>,
    puts: Vec<Put>,
}

#[derive(Deserialize)]
struct Start {
    schema: Option<String>,
    verifying_key: Option<String>,
    segment: u64,
    previous_sha256: Option<String>,
}

#[derive(Deserialize)]
struct Put {
    stream: String,
    key: String,
    body: Value,
    carried_from: Option<u64>,
}

fn attest(f: &mut Fields) {
    f.provenance = Provenance::CourtVerified;
    f.preconditions.court_policy_sha256 = Some(f.verification.oracle_digest.clone());
    if f.verification.verdict == Verdict::Fail {
        f.atom_kind = AtomKind::NegativeConstraint;
    }
}

fn downgrade(f: &mut Fields) {
    f.provenance = Provenance::Unmeasurable;
    f.lineage.disposition = BranchDisposition::UnmeasurableAbort;
    f.verification.verdict = Verdict::Unmeasurable;
    f.verification.reason = "missing or corrupt CAS evidence".into();
    f.reuse.eligible = false;
}

#[derive(Default)]
struct Attempt {
    purpose: Option<String>,
    runner: Option<String>,
    handoff_from: Option<String>,
    model: Option<String>,
}

#[derive(PartialEq, Eq)]
struct Judgment {
    task: String,
    branch: String,
    epoch: u64,
    artifact: String,
    evidence: String,
    verdict: Verdict,
    court: bool,
}

#[derive(Default)]
struct Replay {
    pending: Vec<Fields>,
    owners: BTreeMap<String, String>,
    latest_epochs: BTreeMap<String, u64>,
    attempts: BTreeMap<(String, u64), Attempt>,
    executions: BTreeMap<String, (String, u64, String)>,
    judgments: BTreeMap<String, Judgment>,
    stream: String,
}

impl Replay {
    // A Spine transaction may write a flight before its task or execution.
    // Bind the entire transaction first. Keep old attempts for late flights.
    fn bind(&mut self, puts: &[Put]) -> Result<()> {
        for p in puts {
            let b = &p.body;
            if b.is_null() || p.carried_from.is_some() {
                continue;
            }
            if p.stream == "execution" {
                let i = &b["identity"];
                let id = i["branch"]["execution"].as_str().ok_or("missing branch")?;
                let key = (
                    i["task"].as_str().ok_or("missing task")?.to_owned(),
                    i["epoch"].as_u64().ok_or("missing epoch")?,
                    i["agent"].as_str().ok_or("missing agent")?.to_owned(),
                );
                if id != p.key
                    || self
                        .executions
                        .insert(id.into(), key.clone())
                        .is_some_and(|old| old != key)
                {
                    return Err("inconsistent execution identity".into());
                }
                continue;
            }
            if p.stream != "task" {
                continue;
            }
            let id = b["id"].as_str().unwrap_or(&p.key);
            if id != p.key {
                return Err("inconsistent task key".into());
            }
            let epoch = b["epoch"].as_u64().unwrap_or(0);
            let prior_epoch = self.latest_epochs.insert(id.into(), epoch);
            if prior_epoch.is_some_and(|prior| prior > epoch) {
                return Err("task epoch regressed".into());
            }
            let previous = prior_epoch
                .and_then(|n| self.attempts.get(&(id.into(), n)))
                .and_then(|a| a.purpose.clone());
            let attempt = self.attempts.entry((id.into(), epoch)).or_default();
            if attempt.purpose.is_none() {
                attempt.purpose = previous;
            }
            if let Some(value) = b.get("owner") {
                let owner = value
                    .as_str()
                    .filter(|v| !v.trim().is_empty())
                    .ok_or("invalid owner")?;
                if self
                    .owners
                    .insert(id.into(), owner.into())
                    .is_some_and(|prior| prior != owner)
                {
                    return Err("task owner changed".into());
                }
            }
            if let (Some(owner), Some(objective)) = (self.owners.get(id), b.get("objective")) {
                let mut bytes = Vec::new();
                text(&mut bytes, owner)?;
                text(&mut bytes, objective.as_str().ok_or("invalid objective")?)?;
                let purpose = sha256(bytes);
                // A v1 task.update changes the objective in a new epoch and
                // records a prompt flight in the same signed transaction.
                let changed = attempt
                    .purpose
                    .as_ref()
                    .is_some_and(|prior| prior != &purpose);
                if changed
                    && !(prior_epoch.is_some_and(|n| n < epoch)
                        && puts.iter().any(|put| {
                            put.stream == "flight"
                                && put.carried_from.is_none()
                                && put.body["event"] == "task.update"
                                && put.body["task"] == id
                                && put.body["epoch"] == epoch
                        }))
                {
                    return Err("task purpose changed without an update".into());
                }
                attempt.purpose = Some(purpose);
            }
            if let Some(agent) = b["agent"]
                .as_str()
                .or_else(|| b["handoff"]["successor"]["agent"].as_str())
                .or_else(|| b["handoff"]["to_agent"].as_str())
            {
                if attempt.runner.as_ref().is_some_and(|prior| prior != agent) {
                    return Err("task runner changed within an epoch".into());
                }
                attempt.runner = Some(agent.into());
            }
            if let Some(from) = b["handoff"]["from_agent"].as_str() {
                attempt.handoff_from = Some(from.into());
            }
            if let Some(index) = b["model_index"].as_u64() {
                attempt.model = b["constraints"]["models"][usize::try_from(index)?]
                    .as_str()
                    .map(str::to_owned);
            }
        }
        Ok(())
    }

    fn stage(&mut self, mut f: Fields) -> Result<()> {
        let t = &mut f.execution_telemetry;
        let key = (f.task.clone(), t.epoch);
        let attempt = self.attempts.get(&key);
        if attempt.is_none()
            && self
                .latest_epochs
                .get(&f.task)
                .and_then(|epoch| self.attempts.get(&(f.task.clone(), *epoch)))
                .is_some_and(|prior| prior.purpose.is_some())
        {
            return Err("unbound task epoch".into());
        }
        let experience = f
            .source
            .as_ref()
            .is_some_and(|s| s.get("decision").is_some());
        if let Some(owner) = self.owners.get(&f.task) {
            f.owner_id.clone_from(owner);
        } else if !self.owners.is_empty() {
            return Err("unbound task in owned Spine".into());
        }
        if let Some(purpose) = attempt.and_then(|a| a.purpose.as_ref()) {
            if experience && f.purpose_digest != *purpose {
                return Err("experience purpose does not match owner and objective".into());
            }
            f.purpose_digest.clone_from(purpose);
        } else if !experience {
            f.purpose_digest = sha256(&f.task);
        }
        if let Some((task, epoch, agent)) = self.executions.get(&t.branch_id) {
            if task != &f.task || *epoch != t.epoch || (!t.runner.is_empty() && &t.runner != agent)
            {
                return Err("foreign execution".into());
            }
            t.runner.clone_from(agent);
        }
        if let Some(a) = attempt {
            if let Some(agent) = &a.runner {
                if !t.runner.is_empty() && &t.runner != agent {
                    return Err("foreign runner".into());
                }
                t.runner.clone_from(agent);
            }
            t.handoff_from.clone_from(&a.handoff_from);
            f.actor.model_id.clone_from(&a.model);
        }
        if t.runner.is_empty() {
            f.actor.role = ActorRole::Orchestrator;
            t.runner = "ivm".into();
        }
        f.actor.runner_id.clone_from(&t.runner);
        if t.branch_id.is_empty() {
            t.branch_id.clone_from(&f.task);
        }
        f.lineage.branch_id.clone_from(&t.branch_id);
        // Task handoffs stay in telemetry. The store binds its own epoch
        // and previous tail when publishing these projections.
        // Several puts can share one transaction sequence. Count original
        // projected puts from genesis, ignoring rollover copies and deletes.
        f.coordinates.local_seq = self.pending.len() as u64 + 1;
        f.coordinates.stream_id.clone_from(&self.stream);
        self.pending.push(f);
        Ok(())
    }

    fn put(&mut self, project: &str, cas: &Path, seq: u64, p: Put) -> Result<()> {
        let b = p.body;
        crate::reject_recalled(&b)?;
        if b.is_null() || p.carried_from.is_some() {
            return Ok(());
        }
        if matches!(p.stream.as_str(), "task" | "flight" | "experience")
            && ["project", "project_lane"]
                .iter()
                .any(|key| b.get(key).is_some_and(|x| x != project))
        {
            return Err("Spine project mismatch".into());
        }
        let task = || b["task"].as_str().ok_or("missing ivm task id");
        match p.stream.as_str() {
            "experience" => {
                let mut f = ivm_fields(project, task()?, &b["value"])?;
                if check_blob(cas, &f.verification.evidence_digest, None).is_err() {
                    downgrade(&mut f);
                }
                self.stage(f)?;
            }
            "task" | "flight" => {
                let is_task = p.stream == "task";
                let id = if is_task {
                    b["id"].as_str().unwrap_or(&p.key)
                } else {
                    task()?
                };
                let mut f = Fields::new(project, id, Substrate::IvmMicroVm);
                f.reuse_policy.scope = ReuseScope::SameProjectCrossRunner;
                f.execution_telemetry.retry_index =
                    u32::try_from(b["failed_attempts"].as_u64().unwrap_or(0))?;
                f.execution_telemetry.epoch = b["epoch"]
                    .as_u64()
                    .or_else(|| self.latest_epochs.get(id).copied())
                    .unwrap_or(0);
                f.execution_telemetry.runner = b["agent"].as_str().unwrap_or_default().into();
                f.execution_telemetry.branch_id =
                    b["execution"].as_str().unwrap_or_default().into();
                if b["event"] == "task.complete" && b["state"] == "committed" {
                    f.lineage.disposition = BranchDisposition::Committed;
                }
                if let Some(digest) = b["artifact"].as_str() {
                    f.state_change.delta_digest = digest.into();
                }
                if !b["verdict"].is_null() {
                    f.verification.verdict =
                        verdict(b["verdict"].as_str().ok_or("invalid verdict")?)?.0;
                }
                f.verification.reason = b["reason"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| b["event"].as_str().unwrap_or("task state without judgment"))
                    .into();
                let mut blobs = BTreeMap::new();
                let mut missing = false;
                if !b["blobs"].is_null() {
                    for (role, blob) in b["blobs"].as_object().ok_or("invalid ivm blob map")? {
                        let digest = blob["sha256"].as_str().unwrap_or_default();
                        let size = blob["size_bytes"].as_u64();
                        if check_blob(cas, digest, size).is_err()
                            || role == "unmeasurable"
                            || (!blob["size_bytes"].is_null() && size.is_none())
                        {
                            missing = true;
                        }
                        if is_digest(digest) {
                            blobs.insert(role.clone(), json!({
                                "sha256":digest, "size_bytes":size,
                                "media_type":blob["media_type"].as_str(), "redacted":blob["redacted"].as_bool()
                            }));
                            if role == "verdict" {
                                f.verification.evidence_digest = digest.into();
                            }
                        }
                    }
                }
                if missing || (!b["verdict"].is_null() && !blobs.contains_key("verdict")) {
                    downgrade(&mut f);
                }
                if let Some(x) = b["experience_id"].as_str() {
                    let evidence = Judgment {
                        task: id.to_owned(),
                        branch: f.execution_telemetry.branch_id.clone(),
                        epoch: f.execution_telemetry.epoch,
                        artifact: f.state_change.delta_digest.clone(),
                        evidence: f.verification.evidence_digest.clone(),
                        verdict: f.verification.verdict,
                        court: blobs.contains_key("court"),
                    };
                    if self
                        .judgments
                        .get(x)
                        .is_some_and(|prior| prior != &evidence)
                    {
                        return Err("inconsistent flight verdicts".into());
                    }
                    self.judgments.insert(x.into(), evidence);
                }
                if blobs.contains_key("court") || blobs.contains_key("verifier") {
                    f.visibility = VisibilityPlane::CourtSecret;
                }
                // No raw objective, prompt, outputs, signatures or CAS bytes.
                f.source = Some(json!({
                    "stream":p.stream, "key":p.key, "sequence":seq, "tokens_used":b["tokens_used"].as_u64(),
                    "event":b["event"].as_str(), "state":b["state"].as_str(),
                    "at_unix_ms":b["at_unix_ms"].as_u64(), "exit_code":b["exit_code"].as_i64(),
                    "vm":b["vm"].as_str(), "parent":b["parent"].as_str(), "verdict":b["verdict"].as_str(),
                    "experience_id":b["experience_id"].as_str(), "blobs":blobs,
                }));
                self.stage(f)?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// Validate both logs before publishing any rows. Segment rollover copies and
/// tombstones are not new experience. The return value counts new atoms.
pub fn import_ivm_spine(store: &Store, ledger: &Path, project: &str) -> Result<usize> {
    if project.trim().is_empty() {
        return Err("missing ivm project".into());
    }
    check_budget(ledger)?;
    let mut name = ledger.as_os_str().to_owned();
    name.push(".control");
    let control = PathBuf::from(name);
    let cold = control.join("spine/cold");
    let cas = control.join("cas/blobs");
    for dir in [&control, &control.join("spine"), &cold] {
        check_dir(dir)?;
    }
    let mut segments = Vec::new();
    for entry in fs::read_dir(&cold)? {
        let path = entry?.path();
        if path.extension().is_some_and(|s| s == "jsonl") {
            segments.push(path);
        }
    }
    if segments.is_empty() {
        return Err("missing Spine segments".into());
    }
    segments.sort();
    let mut previous = None;
    let mut head = "0".repeat(64);
    let mut seq = 0;
    let mut replay = Replay::default();
    let mut signed = false;
    for (i, path) in segments.iter().enumerate() {
        let segment = i as u64 + 1;
        if *path != cold.join(format!("{segment:06}.jsonl")) {
            return Err("LedgerCorrupt: missing or invalid Spine segment".into());
        }
        previous = Some(read_log(path, i + 1 == segments.len(), |n, line| {
            let row: Line = serde_json::from_slice(line)?;
            // Validate the wire encoding. Only the trusted host can authenticate the seal.
            if row.sig.is_empty() || row.sig.len() % 2 != 0 || !crate::hex(row.sig, row.sig.len()) {
                return Err("invalid Spine seal".into());
            }
            let r: Record = serde_json::from_str(row.record.get())?;
            // Legacy unsigned mechanical traces have no key or schema and
            // use a single zero byte. Never infer verification from them.
            signed |= row.sig != "00"
                || r.start
                    .as_ref()
                    .is_some_and(|s| s.schema.is_some() || s.verifying_key.is_some());
            if r.seq != seq || r.prev != head || row.hash != sha256(row.record.get()) {
                return Err("broken Spine chain".into());
            }
            match r.start {
                Some(s) if n == 0 && s.segment == segment && s.previous_sha256 == previous => {}
                None if n > 0 => {}
                _ => return Err("broken Spine segment link".into()),
            }
            if seq == 0 {
                replay.stream = format!("spine-{}", row.hash);
            }
            replay.bind(&r.puts)?;
            for p in r.puts {
                if p.carried_from.is_some_and(|from| n != 0 || from >= seq) {
                    return Err("invalid carried Spine row".into());
                }
                replay.put(project, &cas, seq, p)?;
            }
            head = row.hash.into();
            seq += 1;
            Ok(())
        })?);
    }
    if signed {
        let ivm = std::env::var_os("IVM_BIN").unwrap_or_else(|| "ivm".into());
        let output = std::process::Command::new(ivm)
            .args(["doctor", "--json"])
            .arg(ledger)
            .output()
            .map_err(|_| "LedgerCorrupt: cannot verify signed Spine without ivm doctor")?;
        let report: Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| "LedgerCorrupt: invalid host verification report")?;
        let history = &report["checks"]["log_from_the_beginning"];
        if !output.status.success()
            || report["healthy"] != true
            || history["ok"] != true
            || history["found"]["seq"] != seq - 1
            || history["found"]["hash"] != head
        {
            return Err("LedgerCorrupt: Spine seal or verified head mismatch".into());
        }
    }
    for f in &mut replay.pending {
        if !replay.owners.is_empty() && replay.owners.get(&f.task) != Some(&f.owner_id) {
            return Err("LedgerCorrupt: unresolved Spine task owner".into());
        }
        // A verdict blob alone cannot rescue a damaged linked source tree.
        if let Some(source) = &f.source
            && source.get("decision").is_some()
            && let Some(j) = source["experience_id"]
                .as_str()
                .and_then(|x| replay.judgments.get(x))
        {
            let t = &f.execution_telemetry;
            if j.task != f.task
                || j.evidence != f.verification.evidence_digest
                || j.verdict != f.verification.verdict
            {
                downgrade(f);
            } else if signed
                && j.court
                && j.branch == t.branch_id
                && j.epoch == t.epoch
                && j.artifact == f.state_change.delta_digest
                && replay
                    .attempts
                    .get(&(f.task.clone(), t.epoch))
                    .and_then(|a| a.purpose.as_ref())
                    == Some(&f.purpose_digest)
                && f.verification.verdict != Verdict::Unmeasurable
            {
                attest(f);
            }
        }
        if f.provenance == Provenance::Unmeasurable {
            // Re-checks after CAS loss are new observations, not rewrites.
            f.coordinates.stream_id.push_str("-quarantine");
        }
    }
    store.append_spine(replay.pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixed independently encoded IVMX vector including a parent and a condition.
    fn ivmx() -> Value {
        json!({
            "experience_id":"fe724cb168a8e79cc3b5bc51f15ce966c8e23f7018793844281dcf3585a2a880",
            "parent_id":"11".repeat(32), "purpose_id":"22".repeat(32),
            "state":{"before_digest":"33".repeat(32),"after_digest":"44".repeat(32),"delta_digest":"55".repeat(32)},
            "decision":{"intent_op":"submit","assumptions_digest":"66".repeat(32),"policy_version":"v3"},
            "execution":{"agent_id":"ag","branch_id":"branch","epoch":2,"duration_us":123,"cost_micro_usd":45},
            "verification":{"verdict":"pass","oracle_digest":"77".repeat(32),"evidence_digest":sha256(b"confirmed"),"reason":"done"},
            "reuse":{"eligible":true,"scope":"local","invalidation_conditions":["drift"]}
        })
    }

    #[test]
    fn ivmx_known_answer_roundtrip_and_mismatched_id() -> Result<()> {
        let mut x = ivmx();
        let atom = from_ivm_experience_json("p", "work", &x)?;
        assert_eq!(atom.execution_telemetry.duration_us, 123);
        assert_eq!(atom.preconditions.assumptions_digest, "66".repeat(32));
        assert_eq!(atom.verification.verdict, Verdict::Pass);
        assert_eq!(export_ivm_experience_json(&atom)?, x);
        x["execution"]["duration_us"] = json!(124);
        assert!(from_ivm_experience_json("p", "work", &x).is_err());
        x["verification"]["verdict"] = json!("not_run");
        assert!(from_ivm_experience_json("p", "work", &x).is_err());
        Ok(())
    }

    #[test]
    fn owner_and_objective_are_bound_before_flights_even_across_handoffs() -> Result<()> {
        let put = |stream: &str, key: &str, body| Put {
            stream: stream.into(),
            key: key.into(),
            body,
            carried_from: None,
        };
        let task = |agent: &str, epoch: u64, goal: &str| {
            put(
                "task",
                "work",
                json!({
                    "id": "work", "owner": "alpha", "objective": goal, "epoch": epoch, "agent": agent,
                }),
            )
        };
        let begin = || -> Result<Replay> {
            let mut replay = Replay::default();
            replay.bind(&[task("first", 1, "build")])?;
            Ok(replay)
        };
        assert!(begin()?.bind(&[task("next", 1, "build")]).is_err());
        assert!(begin()?.bind(&[task("next", 2, "changed")]).is_err());
        let mut replay = begin()?;
        replay.bind(&[task("ag", 2, "build")])?;
        replay.bind(&[
            put(
                "flight",
                "update",
                json!({"task":"work","epoch":3,"event":"task.update"}),
            ),
            task("next", 3, "changed"),
        ])?;
        let mut flight = Fields::new("lane", "work", Substrate::IvmMicroVm);
        for epoch in [3, 1, 2] {
            flight.execution_telemetry.epoch = epoch;
            replay.stage(flight.clone())?;
        }
        let [current, first, second] = replay.pending.as_slice() else {
            panic!("missing flight")
        };
        assert_eq!(first.owner_id, "alpha");
        assert_eq!(first.actor.runner_id, "first");
        assert_eq!(second.actor.runner_id, "ag");
        assert_eq!(first.purpose_digest, second.purpose_digest);
        assert_ne!(current.purpose_digest, first.purpose_digest);
        // A well-formed IVMX address cannot override another task's purpose.
        let wrong = ivm_fields("lane", "work", &ivmx())?;
        let err = replay.stage(wrong).unwrap_err();
        assert!(err.to_string().contains("purpose"));
        assert!(
            replay
                .stage(Fields::new("lane", "orphan", Substrate::IvmMicroVm))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn recheck_ivmx_evidence_including_same_length_change() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cas = dir.path().join("cas/blobs");
        fs::create_dir_all(&cas)?;
        let path = cas.join(sha256(b"confirmed"));
        let read = || -> Result<Atom> {
            let mut replay = Replay {
                stream: "test".into(),
                ..Default::default()
            };
            replay.put(
                "p",
                &cas,
                0,
                Put {
                    stream: "experience".into(),
                    key: "k".into(),
                    carried_from: None,
                    body: json!({"task":"work","value":ivmx()}),
                },
            )?;
            replay.pending.pop().unwrap().seal()
        };
        let missing = read()?;
        assert_eq!(missing.verification.verdict, Verdict::Unmeasurable);
        assert!(!missing.reuse.eligible);
        assert!(export_ivm_experience_json(&missing).is_err());
        fs::write(&path, b"confirmed")?;
        assert!(read()?.reuse.eligible);
        fs::write(&path, b"confirmEd")?;
        assert_eq!(read()?, missing);
        Ok(())
    }

    #[test]
    fn reimport_quarantines_previous_pass_on_missing_linked_tree() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ledger = dir.path().join("ledger");
        let cold = dir.path().join("ledger.control/spine/cold");
        let cas = dir.path().join("ledger.control/cas/blobs");
        fs::create_dir_all(&cold)?;
        fs::create_dir_all(&cas)?;
        let zero = "0".repeat(64);
        let genesis = json!({"op":"genesis"});
        let hash = sha256(json!([0, zero, genesis]).to_string());
        let budget = json!({"seq":0,"prev":zero,"event":genesis,"hash":hash});
        fs::write(&ledger, format!("{budget}\n"))?;
        let x = ivmx();
        let expected = from_ivm_experience_json("p", "work", &x)?;
        let tree = sha256("src");
        fs::write(cas.join(&tree), "src")?;
        fs::write(cas.join(sha256("confirmed")), "confirmed")?;
        let record = json!({"seq":0,"prev":zero,"start":{"segment":1,"previous_sha256":null},
        "puts":[
            {"stream":"experience","key":"e","body":{"task":"work","value":x}},
            {"stream":"flight","key":"v","body":{"task":"work","event":"task.verify",
                "verdict":"pass","experience_id":x["experience_id"],
                "blobs":{"verdict":{"sha256":sha256("confirmed")},"tree":{"sha256":tree}}}}
        ]});
        let line = json!({"record":record, "hash":sha256(record.to_string()), "sig":"00"});
        let segment = cold.join("000001.jsonl");
        fs::write(&segment, format!("{line}\n"))?;
        let store = Store::open(dir.path().join("new"))?;
        let import = || import_ivm_spine(&store, &ledger, "p");
        let reuse = || {
            store.reuse_as(
                &crate::Caller::new("p", "p").with_runner("ag"),
                &expected.purpose_digest,
                &expected.preconditions,
                5,
            )
        };
        assert_eq!(import()?, 2);
        assert_eq!(import()?, 0);
        assert!(reuse()?.valid.is_empty());
        let observed = &reuse()?.reference_only[0].atom;
        assert_eq!(observed.source, expected.source);
        assert_eq!(export_ivm_experience_json(observed)?, x);
        assert_eq!(observed.provenance, Provenance::Observed);
        fs::remove_file(cas.join(tree))?;
        assert_eq!(import()?, 2);
        assert!(reuse()?.valid.is_empty());
        assert!(reuse()?.reference_only.is_empty());
        assert_eq!(reuse()?.rejected.len(), 2);
        fs::write(&segment, format!("{line}\n{{"))?;
        assert!(import().is_err());
        assert_eq!(store.verify()?, 4);
        Ok(())
    }

    #[test]
    fn raw_hash_uses_original_whitespace_and_rejects_torn_tail() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ledger = dir.path().join("ledger");
        let genesis = r#"{"op": "genesis"}"#;
        let zero = "0".repeat(64);
        let digest = sha256(format!(r#"[0,"{zero}",{genesis}]"#));
        let row = format!(r#"{{"seq":0,"prev":"{zero}","event":{genesis},"hash":"{digest}"}}"#);
        fs::write(&ledger, format!("{row}\n"))?;
        check_budget(&ledger)?;
        fs::write(&ledger, format!("{}\n", row.replace(": ", ":")))?;
        assert!(check_budget(&ledger).is_err());
        fs::write(&ledger, row)?;
        assert!(check_budget(&ledger).is_err());
        Ok(())
    }
}
