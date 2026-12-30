// SPDX-License-Identifier: Apache-2.0
//! Capture while the VM is quiescent, then publish bodies before their
//! references. No backend operation runs while the Spine writer is held.
use super::{
    Caller, Change, Engine, Refusable, internal, model::*, require_operator, tasks::check_controls,
};
use crate::cas::{self, Batch, Blob, FlightRecord};
use crate::state::since_epoch;
use ivm_proto::{
    ActionableRefusal, ExecutionId, MediaType, RefusalCode, Sha256Digest, TaskId, VmId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) mode: u32,
    pub(super) kind: String,
    pub(super) contents: Option<Sha256Digest>,
    // A scrubbed path or body cannot meet an exact file pin. Preserve
    // original manifest bytes for unchanged files.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) redacted: bool,
}
pub(super) type Tree = BTreeMap<String, Entry>;

fn json(bytes: &impl Serialize) -> Refusable<Vec<u8>> {
    serde_json::to_vec(bytes).map_err(|e| internal(e.to_string()))
}

fn io(e: std::io::Error) -> ActionableRefusal {
    ActionableRefusal::unmeasurable(format!("cannot capture workspace: {e}"))
}

impl FlightRecord {
    pub(super) fn new(task: &Task, event: &str, state: &str) -> Self {
        Self {
            sequence: 0,
            at_unix_ms: since_epoch().as_millis() as u64,
            task: task.id.clone(),
            epoch: task.epoch,
            vm: None,
            execution: None,
            parent: None,
            event: event.into(),
            state: state.into(),
            reason: None,
            exit_code: None,
            diff_omitted: None,
            artifact: None,
            experience_id: None,
            verdict: None,
            blobs: BTreeMap::new(),
            external_lineage_refs: Vec::new(),
        }
    }

    pub(super) fn branch(mut self, execution: &Execution) -> Self {
        self.vm = Some(execution.identity.branch.vm().clone());
        self.execution = Some(execution.identity.branch.execution().clone());
        self.epoch = execution.identity.epoch;
        self.parent.clone_from(&execution.parent);
        self
    }

    pub(super) fn append(mut self, c: &mut Change<'_, '_>) -> Refusable<()> {
        let (seq, n) = c.tx.next_position();
        self.sequence = seq;
        Ok(c.tx.put(stream::FLIGHT, &format!("{seq:020}/{n:020}"), &self)?)
    }
}

const DIFF_TIME: Duration = Duration::from_millis(50);
// Count all nodes, including empty directories, symlinks and withheld files.
const MAX_TREE_FILES: usize = 4096;
// Match the diff tokenizer, including lone CR and unterminated final lines.
fn exceeds_line_limit(text: &str) -> bool {
    let mut lines = 0;
    let mut prev = None;
    for b in text.bytes() {
        if b == b'\r' || (b == b'\n' && prev != Some(b'\r')) {
            lines += 1;
            if lines > 4000 {
                return true;
            }
        }
        prev = Some(b);
    }
    lines == 4000 && !matches!(prev, Some(b'\r' | b'\n'))
}

struct LimitedDiff(String);
impl std::fmt::Write for LimitedDiff {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.0.len() + s.len() > 1 << 20 {
            return Err(std::fmt::Error);
        }
        self.0.push_str(s);
        Ok(())
    }
}

pub(super) struct PreparedTree {
    pub batch: Batch,
    staged: cas::Staged,
    prior: Option<cas::Latest>,
    omission: Option<&'static str>,
}

impl Engine {
    pub fn flights(&self, caller: &Caller, task: Option<&TaskId>) -> Refusable<Vec<FlightRecord>> {
        let (end, allowed, clean) = self.change(|c| {
            if let Some(id) = task {
                check_controls(&c.task(id)?, caller)?;
            }
            let clean = c.clean_worker(caller)?;
            let allowed: BTreeMap<_, _> =
                c.tx.list::<Task>(stream::TASK)?
                    .into_iter()
                    .filter(|t| check_controls(t, caller).is_ok())
                    .filter(|t| !clean || t.clean_claim(caller))
                    .map(|t| (t.id.clone(), (t.clean_room(), t.epoch)))
                    .collect();
            Ok((format!("{:020}", c.tx.next_position().0), allowed, clean))
        })?;
        let mut records = Vec::new();
        let mut first = String::new();
        loop {
            let page = self.spine.transact(|tx| tx.flight_page(&first, &end))?;
            let Some((last, _)) = page.last() else { break };
            first = format!("{last}\0");
            for (_, mut row) in page {
                if task.is_some_and(|id| *id != row.task) {
                    continue;
                }
                if !caller.operator {
                    let Some((mode, epoch)) = allowed.get(&row.task) else {
                        continue;
                    };
                    if (clean || *mode) && *epoch != row.epoch {
                        continue;
                    }
                    row.blobs.retain(|name, _| cas::public_role(name));
                    row.experience_id = None;
                }
                records.push(row);
            }
        }
        Ok(records)
    }

    pub fn cas_get(&self, caller: &Caller, id: Sha256Digest) -> Refusable<Vec<u8>> {
        self.change(|c| {
            if !caller.operator {
                let index = c.tx.flights()?;
                let clean = c.clean_worker(caller)?;
                let permitted = index.references.iter().any(|(task, refs)| {
                    let Some(r) = refs.get(&id).filter(|r| index.retained(&id, r)) else {
                        return false;
                    };
                    c.task(task).is_ok_and(|t| {
                        check_controls(&t, caller).is_ok()
                            && (!clean || t.clean_claim(caller))
                            && r.public_epoch
                                .is_some_and(|epoch| !t.clean_room() || epoch == t.epoch)
                    })
                });
                if !permitted {
                    return Err(ActionableRefusal::new(
                        RefusalCode::NotFound,
                        "no accessible blob",
                    ));
                }
            }
            let bytes = self.cas.get(id)?;
            self.cas.touch(id)?;
            Ok(bytes)
        })
    }

    /// Scratch data has no durable owner. A later flight using the same
    /// contents promotes it to an immutable root in its signing transaction.
    pub fn cas_put(&self, caller: &Caller, bytes: &[u8]) -> Refusable<Blob> {
        self.stage_scratch(caller, bytes)?()
    }

    /// Prepare an operator upload off the writer lock. Calling the returned
    /// function publishes it against the then-current inventory and pins.
    /// Dropping the function cancels the upload and releases its reservation.
    pub fn stage_scratch<'a>(
        &'a self,
        caller: &Caller,
        bytes: &[u8],
    ) -> Refusable<impl FnOnce() -> Refusable<Blob> + 'a> {
        use std::sync::Mutex;

        struct Reservation<'a>(&'a Mutex<u64>, u64);
        impl Drop for Reservation<'_> {
            fn drop(&mut self) {
                *self.0.lock().unwrap_or_else(|e| e.into_inner()) -= self.1;
            }
        }
        require_operator(caller)?;
        let size = bytes.len() as u64;
        {
            let mut pending = self
                .staged_scratch
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *pending = pending
                .checked_add(size)
                .filter(|total| *total <= self.cas.max)
                .ok_or_else(cas::exhausted)?;
        }
        let reservation = Reservation(&self.staged_scratch, size);
        let mut batch = Batch::default();
        self.cas.capture(&mut batch, "scratch", bytes);
        let staged = self.cas.stage(&batch)?;
        Ok(move || {
            let _reservation = reservation;
            self.change(|c| {
                self.cas.publish_staged(c.tx, &batch, staged)?;
                batch
                    .refs
                    .remove("scratch")
                    .ok_or_else(|| internal("missing staged scratch reference"))
            })
        })
    }

    pub fn cas_gc(&self, caller: &Caller) -> Refusable<cas::Collection> {
        require_operator(caller)?;
        // Commit the pruning decision first. Re-read roots under the writer
        // before unlinking: another flight may have pinned a digest again.
        self.change(|c| self.cas.prune(c.tx, self.flight_retention_ms))?;
        self.change(|c| self.cas.gc(c.tx))
    }

    pub fn cas_status(&self) -> Refusable<cas::Status> {
        self.change(|c| {
            self.cas.status(
                c.tx,
                self.spine.last_hot_rebuild_ms,
                self.spine.hot_rebuild_rows,
                self.flight_retention_ms,
            )
        })
    }

    pub(super) fn publish(
        &self,
        c: &mut Change<'_, '_>,
        mut record: FlightRecord,
        batch: Batch,
    ) -> Refusable<()> {
        self.cas.publish(c.tx, &batch)?;
        record.blobs.extend(batch.refs);
        record.append(c)
    }

    pub(super) fn scrub_constraints(&self, constraints: &mut Constraints) -> bool {
        let mut changed = false;
        for model in &mut constraints.models {
            let clean = self.cas.text(model);
            changed |= *model != clean;
            *model = clean;
        }
        changed
    }

    pub(super) fn prompt(
        &self,
        c: &mut Change<'_, '_>,
        task: &mut Task,
        event: &str,
    ) -> Refusable<()> {
        let clean = self.cas.text(&task.objective);
        let mut redacted = self.scrub_constraints(&mut task.constraints);
        redacted |= clean != task.objective;
        task.objective = clean;
        if matches!(event, "task.claim" | "task.update") {
            redacted |=
                c.tx.flights()?
                    .prompts
                    .get(&task.id)
                    .copied()
                    .unwrap_or(false);
        }
        let mut batch = Batch::default();
        batch.add(
            "prompt",
            json(&serde_json::json!({"objective":task.objective,"constraints":task.constraints}))?,
            MediaType::json(),
            redacted,
        );
        self.publish(c, FlightRecord::new(task, event, "recorded"), batch)
    }

    pub(super) fn workspace(&self, root: &Path) -> Refusable<Batch> {
        // Reserve a bounded working set even if a file grows between stat and read.
        let mut left = self.cas.max.min(64 << 20);
        let mut batch = Batch::default();
        let mut tree = Tree::new();
        let mut pending = vec![(PathBuf::new(), String::new())];
        let mut suffixes = BTreeMap::new();
        let mut redacted = false;
        let mut withheld = Vec::new();
        while let Some((dir, recorded_dir)) = pending.pop() {
            let base = root.join(&dir);
            if !base.symlink_metadata().map_err(io)?.is_dir() {
                return Err(ActionableRefusal::unmeasurable(
                    "workspace directory changed",
                ));
            }
            // Preserve a command's real exit status and the opaque node's
            // original mode. No permission changes or claims of an empty tree.
            let entries = match fs::read_dir(base) {
                Ok(entries) => entries,
                Err(e)
                    if e.kind() == std::io::ErrorKind::PermissionDenied
                        && !dir.as_os_str().is_empty() =>
                {
                    withheld.push(recorded_dir);
                    continue;
                }
                Err(e) => return Err(io(e)),
            };
            // Reserve literal sibling names first. Among redactions, raw path
            // order determines suffixes independently of read_dir order.
            let mut siblings = BTreeMap::new();
            let clean_dir = self.cas.text(&dir.to_string_lossy());
            for entry in entries {
                if tree.len() + siblings.len() >= MAX_TREE_FILES {
                    return Err(ActionableRefusal::new(
                        RefusalCode::ResourceExhausted,
                        format!("workspace exceeds {MAX_TREE_FILES} entry capture limit"),
                    ));
                }
                let entry = entry.map_err(io)?;
                let relative = dir.join(entry.file_name());
                let raw = relative
                    .to_str()
                    .ok_or_else(|| ActionableRefusal::unmeasurable("non-UTF-8 workspace name"))?;
                let mut name = self.cas.text(raw);
                // Carry a disambiguated directory through to its descendants.
                // Scrub the full path first for secrets spanning components.
                if clean_dir != recorded_dir && name.starts_with(&clean_dir) {
                    name.replace_range(..clean_dir.len(), &recorded_dir);
                }
                let changed = name != raw;
                redacted |= changed;
                siblings.insert((changed, relative), (name, entry));
            }
            for ((mut entry_redacted, relative), (mut name, entry)) in siblings {
                if tree.contains_key(&name) {
                    let n = suffixes.entry(name.clone()).or_insert(1);
                    loop {
                        *n += 1;
                        let candidate = format!("{name}#{n}");
                        if !tree.contains_key(&candidate) {
                            name = candidate;
                            break;
                        }
                    }
                }
                let meta = entry.metadata().map_err(io)?;
                let mode = meta.permissions().mode();
                let (kind, bytes) = if meta.is_dir() {
                    pending.push((relative, name.clone()));
                    ("directory", None)
                } else if meta.is_symlink() {
                    (
                        "symlink",
                        Some(
                            fs::read_link(entry.path())
                                .map_err(io)?
                                .into_os_string()
                                .into_encoded_bytes(),
                        ),
                    )
                } else if meta.is_file() {
                    let mut bytes = Vec::new();
                    let read = fs::File::options()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                        .open(entry.path())
                        .and_then(|f| {
                            if meta.len() > left {
                                return Ok(0);
                            }
                            f.take(left + 1).read_to_end(&mut bytes)
                        });
                    match read {
                        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                            withheld.push(name.clone());
                            ("file", None)
                        }
                        Err(e) => return Err(io(e)),
                        Ok(_) if meta.len() > left => {
                            return Err(ActionableRefusal::new(
                                RefusalCode::ResourceExhausted,
                                format!(
                                    "workspace exceeds {} byte capture limit",
                                    self.cas.max.min(64 << 20)
                                ),
                            ));
                        }
                        Ok(n) if n as u64 != meta.len() => {
                            return Err(ActionableRefusal::unmeasurable(
                                "file changed while recording",
                            ));
                        }
                        Ok(_) => ("file", Some(bytes)),
                    }
                } else {
                    // Device nodes, pipes and sockets must never be opened.
                    ("special", None)
                };
                let contents = if let Some(raw) = bytes {
                    left = left
                        .checked_sub(raw.len() as u64)
                        .ok_or_else(cas::exhausted)?;
                    let bytes = self.cas.scrub(&raw);
                    let changed = bytes != raw;
                    entry_redacted |= changed;
                    redacted |= changed;
                    let id = Sha256Digest::of(&bytes);
                    let media = if std::str::from_utf8(&bytes).is_ok() {
                        MediaType::text()
                    } else {
                        MediaType::octets()
                    };
                    Some(batch.add(&format!("file/{id}"), bytes, media, changed))
                } else {
                    None
                };
                tree.insert(
                    name,
                    Entry {
                        mode,
                        kind: kind.into(),
                        contents,
                        redacted: entry_redacted,
                    },
                );
            }
        }
        if !withheld.is_empty() {
            withheld.sort();
            batch.add(
                "unmeasurable",
                json(&withheld)?,
                MediaType::json(),
                redacted,
            );
        }
        batch.add("tree", json(&tree)?, MediaType::json(), redacted);
        Ok(batch)
    }

    pub(super) fn prepare_tree(&self, vm: &VmId) -> Refusable<PreparedTree> {
        let root = self
            .backend
            .workspace_root(vm)
            .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        let mut batch = self.workspace(&root)?;
        let prior = self.spine.transact(|tx| {
            Ok::<_, crate::spine::Unmeasurable>(tx.flights()?.latest.get(vm).cloned())
        })?;
        let omission = self.diff_workspace(&mut batch, prior.as_ref())?;
        let staged = self.cas.stage(&batch)?;
        Ok(PreparedTree {
            batch,
            staged,
            prior,
            omission,
        })
    }

    fn diff_workspace(
        &self,
        batch: &mut Batch,
        prior: Option<&cas::Latest>,
    ) -> Refusable<Option<&'static str>> {
        use std::fmt::Write;
        let tree = &batch.refs["tree"];
        let decode = |bytes: &[u8]| {
            serde_json::from_slice::<Tree>(bytes)
                .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))
        };
        let now = decode(&batch.bodies[&tree.body.sha256])?;
        let before = match prior {
            Some(p) => decode(&self.cas.get(p.tree.body.sha256)?)?,
            None => Tree::new(),
        };
        let mut diff = LimitedDiff(String::new());
        let started = Instant::now();
        for name in before
            .keys()
            .chain(now.keys().filter(|k| !before.contains_key(*k)))
        {
            let (old, new) = (before.get(name), now.get(name));
            if old == new {
                continue;
            }
            if started.elapsed() >= DIFF_TIME {
                return Ok(Some("diff time limit"));
            }
            let a = old
                .and_then(|e| e.contents)
                .map(|id| self.cas.get(id))
                .transpose()?
                .unwrap_or_default();
            let b = new
                .and_then(|e| e.contents)
                .map(|id| batch.bodies[&id].as_slice())
                .unwrap_or_default();
            if a.len().max(b.len()) > 256 << 10 {
                return Ok(Some("file exceeds 256 KiB"));
            }
            let from = old.map_or_else(|| "/dev/null".into(), |_| format!("a/{name}"));
            let to = new.map_or_else(|| "/dev/null".into(), |_| format!("b/{name}"));
            let written = match (std::str::from_utf8(&a), std::str::from_utf8(b)) {
                (Ok(a), Ok(b)) => {
                    if exceeds_line_limit(a) || exceeds_line_limit(b) {
                        return Ok(Some("file exceeds 4000 lines"));
                    }
                    let diff_lines = similar::TextDiff::configure()
                        .timeout(DIFF_TIME.saturating_sub(started.elapsed()))
                        .diff_lines(a, b);
                    write!(diff, "{}", diff_lines.unified_diff().header(&from, &to))
                }
                _ => writeln!(diff, "Binary files {from} and {to} differ"),
            };
            if written.is_err() {
                return Ok(Some("diff exceeds 1 MiB"));
            }
            if started.elapsed() >= DIFF_TIME {
                return Ok(Some("diff time limit"));
            }
        }
        let redacted = tree.redacted || prior.is_some_and(|p| p.tree.redacted);
        batch.add("diff", diff.0.into_bytes(), MediaType::text(), redacted);
        Ok(None)
    }

    pub(super) fn stage_tree(
        &self,
        c: &Change<'_, '_>,
        mut record: FlightRecord,
        mut prepared: PreparedTree,
    ) -> Refusable<FlightRecord> {
        let index = c.tx.flights()?;
        let current = record.vm.as_ref().and_then(|vm| index.latest.get(vm));
        if current != prepared.prior.as_ref() {
            prepared.omission = Some("concurrent update");
            prepared.batch.remove("diff");
        }
        record.diff_omitted = prepared.omission.map(|reason| cas::DiffOmission {
            reason: reason.into(),
            before_tree: current.map(|p| p.tree.body.sha256),
            after_tree: prepared.batch.refs["tree"].body.sha256,
        });
        self.cas
            .publish_staged(c.tx, &prepared.batch, prepared.staged)?;
        record.blobs = prepared.batch.refs;
        Ok(record)
    }

    fn last_tree(c: &Change<'_, '_>, vm: &VmId) -> Refusable<Option<FlightRecord>> {
        let Some(pointer) = c.tx.flights()?.latest.get(vm) else {
            return Ok(None);
        };
        Ok(c.tx.get(stream::FLIGHT, &pointer.key)?)
    }

    pub(super) fn submission_record(
        &self,
        c: &mut Change<'_, '_>,
        task: &Task,
        id: &ExecutionId,
        artifact: Sha256Digest,
    ) -> Refusable<()> {
        let execution = c.execution(id)?;
        let mut record = FlightRecord::new(task, "vm.submit", "submitted").branch(&execution);
        record.artifact = Some(artifact);
        if let Some(tree) = Self::last_tree(c, execution.identity.branch.vm())?
            && tree.execution.as_ref() == Some(id)
        {
            record.diff_omitted = tree.diff_omitted;
            record.blobs = tree.blobs;
            record.blobs.retain(|name, _| {
                matches!(name.as_str(), "tree" | "diff" | "unmeasurable")
                    || name.starts_with("file/")
            });
        }
        let mut batch = Batch::default();
        self.cas
            .capture(&mut batch, "source", &self.artifacts.get(&artifact)?);
        self.publish(c, record, batch)
    }

    pub(super) fn verified_source(
        &self,
        c: &Change<'_, '_>,
        submission: &Submission,
    ) -> Refusable<FlightRecord> {
        let index = c.tx.flights()?;
        if index.incomplete.contains(&submission.execution) {
            return Err(ActionableRefusal::unmeasurable(
                "incomplete command recording",
            ));
        }
        if let Some(refs) = index.references.get(&submission.task) {
            for (id, reference) in refs {
                if index.retained(id, reference) {
                    self.cas.get(*id)?;
                }
            }
        }
        let (event, experience) = if submission.verdict == ivm_proto::Verdict::Pass {
            ("task.verify", submission.experience)
        } else {
            ("vm.submit", None)
        };
        let manifest = (
            submission.execution.clone(),
            submission.artifact,
            experience,
        );
        let missing = || ActionableRefusal::unmeasurable("missing signed source manifest");
        let key = index.sources.get(&manifest).ok_or_else(missing)?;
        let record =
            c.tx.get::<FlightRecord>(stream::FLIGHT, key)?
                .filter(|r| r.task == submission.task && r.event == event)
                .ok_or_else(missing)?;
        if record.blobs.contains_key("unmeasurable") {
            return Err(ActionableRefusal::unmeasurable(
                "incomplete workspace evidence",
            ));
        }
        Ok(record)
    }

    pub(super) fn end_record(
        &self,
        c: &mut Change<'_, '_>,
        row: &VmRow,
        event: &str,
    ) -> Refusable<()> {
        let Some(id) = &row.execution else {
            return Ok(());
        };
        let task = c.task(&row.task)?;
        let execution = c.execution(id)?;
        let last = Self::last_tree(c, &row.vm)?;
        let state = if task.state == TaskState::Canceled {
            "canceled"
        } else if task.accepted.as_ref().is_some_and(|a| a.execution == *id) {
            "committed"
        } else if event == "recovery" {
            "interrupted"
        } else if let Some(prev) = c.tx.flights()?.outcome.get(&row.vm) {
            match prev.as_str() {
                "passed" => "uncommitted_normal_exit",
                other => other,
            }
        } else {
            "uncommitted_normal_exit"
        };
        let mut record = FlightRecord::new(&task, event, state).branch(&execution);
        if let Some(last) = last {
            record.blobs = last.blobs;
            record.diff_omitted = last.diff_omitted;
            if event == "recovery" {
                // A partial restore has no live VM to supply missing bodies.
                // Copying those references would create new, unsatisfied pins.
                let index = c.tx.flights()?;
                let count = record.blobs.len();
                record
                    .blobs
                    .retain(|_, b| index.omitted_size(&b.body.sha256).is_none());
                if count != record.blobs.len() {
                    record.reason = Some("restored export omitted binary bodies".into());
                }
            }
        }
        record.append(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;
    #[test]
    fn diff_limits_include_cr_lines_and_exact_byte_boundary() {
        for ending in ["\n", "\r", "\r\n"] {
            let lines = format!("a{ending}").repeat(4000);
            assert!(!exceeds_line_limit(&lines));
            assert!(exceeds_line_limit(&format!("{lines}b")));
            assert!(exceeds_line_limit(&format!("{lines}{ending}")));
        }
        let mut diff = LimitedDiff(String::new());
        for _ in 0..4 {
            diff.write_str(&"x".repeat(256 << 10)).unwrap();
        }
        assert!(diff.write_str("!").is_err());
        assert_eq!(diff.0.len(), 1 << 20);
    }
}
