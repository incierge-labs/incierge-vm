// SPDX-License-Identifier: Apache-2.0
//! Starting: bring what is recorded in line with what is there.
//!
//! VMs do not outlive the process that runs them. Tasks do, as do results that
//! were submitted, and effects that were asked for.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use ivm_proto::{
    ActionableRefusal, AgentId, Epoch, ExecutionId, LedgerHead, RefusalCode, Sha256Digest, TaskId,
    VmId, WagLedger,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::intents::DERIVED_PREFIX;
use super::model::*;
use super::tasks::{Ending, GRANT_PREFIX};
use super::{Engine, HOST, Layout, Refusable, effects};
use crate::spine::{Spine, backup};
use crate::state::since_epoch;

const INTERRUPTED: &str = "the host was restarted";

/// What a start has found, and done about it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StartReport {
    pub at_unix_ms: u64,
    pub duration_ms: u64,
    /// Existed when the host went down, and do not any more.
    pub vms_lost: Vec<VmId>,
    /// Can be claimed again.
    pub tasks_requeued: Vec<TaskId>,
    /// Have failed too often, and wait for a human.
    pub tasks_held: Vec<TaskId>,
    /// Were only there for VMs that are lost.
    pub tasks_dropped: Vec<TaskId>,
    /// Were under way when the host went down, so nobody knows.
    pub effects_unknown: Vec<String>,
    /// Had a result accepted, whose effects were still to be performed.
    pub commits_resumed: Vec<TaskId>,
}

/// What a restored host does and does not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RestoreReport {
    /// Whatever happened between these two times is lost.
    pub backup_unix_ms: u64,
    pub restored_unix_ms: u64,
    /// How long restoring took, with all verification.
    pub duration_ms: u64,
    /// The state right after the copy, which is that of the backup.
    pub state_sha256: Sha256Digest,
    pub spine_head: LedgerHead,
    pub ledger_head: LedgerHead,
    /// The log goes on with keys of this computer that are not those of the backup.
    pub new_keys: bool,
    /// May have been performed after the backup.
    pub effects_unknown: Vec<String>,
}

impl StartReport {
    fn interrupted(&mut self, task: &Task) {
        match task.state {
            TaskState::Queued => self.tasks_requeued.push(task.id.clone()),
            _ => self.tasks_held.push(task.id.clone()),
        }
    }
}

impl Engine {
    pub(super) fn start(&self) -> Refusable<()> {
        let start = Instant::now();
        // First of all: is the budget the one we left?
        check_ledger(
            &self.ledger,
            self.spine
                .get::<LedgerHead>(stream::CONTROL, LEDGER_ANCHOR)?
                .as_ref(),
            &self.spine.list::<Task>(stream::TASK)?,
            &self.spine.list::<Operation>(stream::OPERATION)?,
            &self.spine.list::<Execution>(stream::EXECUTION)?,
        )?;
        let engaged = self.kill_switch()?.is_some_and(|k| k.engaged);
        if engaged {
            self.call_gate
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .halt();
        }
        self.backend
            .set_halted(engaged)
            .map_err(|e| ActionableRefusal::new(RefusalCode::Internal, e.to_string()))?;

        let mut report = StartReport {
            at_unix_ms: since_epoch().as_millis() as u64,
            ..StartReport::default()
        };
        self.change(|c| {
            for mut op in c.tx.list::<Operation>(stream::OPERATION)? {
                if op.state == OperationState::Firing {
                    op.state = OperationState::Unknown;
                    op.note = "the host went down while it was being performed".into();
                    c.tx.put(stream::OPERATION, &op.op_id, &op)?;
                    report.effects_unknown.push(op.op_id);
                }
            }
            // The backend may give the name of an old snapshot to a new one,
            // which must not belong to whom the old one has belonged to.
            for key in c.tx.keys(stream::SNAPSHOT, "") {
                c.tx.delete(stream::SNAPSHOT, &key);
            }
            type Lost = (Option<ExecutionId>, Option<Epoch>);
            let mut affected: BTreeMap<TaskId, Vec<Lost>> = BTreeMap::new();
            for mut row in c.tx.list::<VmRow>(stream::VM)? {
                if row.state == VmState::Gone || self.backend.identity(&row.vm).is_ok() {
                    continue;
                }
                self.end_record(c, &row, "recovery")?;
                row.state = VmState::Gone;
                c.tx.put(stream::VM, row.vm.as_str(), &row)?;
                let lost = (row.execution, row.epoch);
                affected.entry(row.task).or_default().push(lost);
                report.vms_lost.push(row.vm);
            }
            for (id, lost) in affected {
                // Earlier versions could remove the task of a VM that was still being made.
                let Some(mut task) = c.tx.get::<Task>(stream::TASK, id.as_str())? else {
                    continue;
                };
                if task.state.is_final() || task.accepted.is_some() {
                    continue;
                }
                // The outgoing execution ended when the checkpoint was queued.
                // Its row still identifies the pending successor until activation.
                if lost
                    .iter()
                    .any(|(id, _)| id.as_ref().is_some_and(|id| task.pending_handoff(id)))
                {
                    c.fail_attempt(&mut task, INTERRUPTED)?;
                    report.interrupted(&task);
                    continue;
                }
                // VMs of an earlier attempt say nothing about the current one. One that was
                // still being made has only the epoch to tell, unless its row is too old.
                let is_current = |(execution, epoch): &Lost| match execution {
                    Some(id) => task.executions.contains(id),
                    None => epoch.is_none_or(|epoch| epoch == task.epoch),
                };
                if task.owns_grant && !lost.iter().any(is_current) {
                    continue;
                }
                self.interrupt(c, &mut task, &mut report)?;
            }
            // Of agents without a VM, nobody knows whether they are still there.
            for mut task in c.tx.list::<Task>(stream::TASK)? {
                if !task.owns_grant || task.accepted.is_some() || !task.executions.is_empty() {
                    continue;
                }
                match task.state {
                    // The result can be judged for whoever claims it next.
                    TaskState::Verifying => self.interrupt(c, &mut task, &mut report)?,
                    TaskState::Running if !task.unconfirmed => {
                        task.unconfirmed = true;
                        c.put_task(&mut task)?;
                    }
                    _ => {}
                }
            }
            Ok(())
        })?;

        let tasks: Vec<Task> = self.spine.list(stream::TASK)?;
        if !engaged {
            let unfinished = |t: &&Task| t.accepted.is_some() && !t.state.is_final();
            for task in tasks.iter().filter(unfinished) {
                self.perform_accepted(&task.id)?;
                report.commits_resumed.push(task.id.clone());
            }
        }
        self.settle_orphans()?;
        report.duration_ms = start.elapsed().as_millis() as u64;
        self.change(|c| Ok(c.tx.put(stream::CONTROL, LAST_START, &report)?))?;
        self.anchor_ledger()
    }

    /// Decide how a task goes on whose VMs are lost.
    fn interrupt(
        &self,
        c: &mut super::Change<'_, '_>,
        task: &mut Task,
        report: &mut StartReport,
    ) -> Refusable<()> {
        for id in task.executions.clone() {
            // Its machine was put back, or was about to be, so what it has asked for does not
            // count any more.
            if c.execution(&id)?.rolling_back {
                c.end_execution(task, &id, INTERRUPTED, Ending::Discard)?;
            }
        }
        if !task.owns_grant && task.state.is_active() {
            c.end_all_executions(task, INTERRUPTED, Ending::Discard)?;
            c.transition(task, TaskState::Canceled, INTERRUPTED)?;
            report.tasks_dropped.push(task.id.clone());
            return Ok(());
        }
        if !task.state.is_active() {
            c.end_all_executions(task, INTERRUPTED, Ending::Keep)?;
            return c.put_task(task);
        }
        let submissions = c.submissions(task)?;
        let has_result = submissions
            .iter()
            .any(|s| s.verdict != ivm_proto::Verdict::Fail);
        let mut awaits = false;
        for op in c.tx.list::<Operation>(stream::OPERATION)? {
            let is_current = op.task == task.id && op.epoch == task.epoch;
            // One that needs input has sent its message already.
            if is_current && op.state == OperationState::Awaiting && !op.needs_input {
                awaits |= !c.execution(&op.execution)?.discarded;
            }
        }
        if has_result {
            // Work that is done need not be done again, only judged.
            Self::keep_results(c, task)?;
            task.agent = None;
            task.clear_handoff();
            c.transition(task, TaskState::Queued, "a result waits for its verdict")?;
            report.tasks_requeued.push(task.id.clone());
        } else if task.state == TaskState::Waiting && awaits {
            // The other agent works on, and its message queues the task.
            Self::keep_results(c, task)?;
            c.put_task(task)?;
        } else {
            c.fail_attempt(task, INTERRUPTED)?;
            report.interrupted(task);
        }
        Ok(())
    }

    /// End all executions of a task whose VMs are lost, and drop those of which nothing can be
    /// accepted any more, or what they have set aside would stay that until the task is over.
    fn keep_results(c: &mut super::Change<'_, '_>, task: &mut Task) -> Refusable<()> {
        let ended = task.executions.clone();
        c.end_all_executions(task, INTERRUPTED, Ending::Keep)?;
        for id in &ended {
            c.drop_if_refuted(task, id, INTERRUPTED)?;
        }
        Ok(())
    }

    /// Close grants that a crash has kept from being closed, or from being recorded.
    fn settle_orphans(&self) -> Refusable<()> {
        self.retry_settlements()?;
        let tasks: Vec<Task> = self.spine.list(stream::TASK)?;
        // Others have the grant of somebody else, about which they say nothing.
        let owners = tasks.iter().filter(|t| t.owns_grant);
        let tasks: BTreeMap<&str, &Task> = owners.map(|t| (t.grant_jti.as_str(), t)).collect();
        let ops: Vec<Operation> = self.spine.list(stream::OPERATION)?;
        let ops: BTreeMap<&str, OperationState> =
            ops.iter().map(|o| (o.op_id.as_str(), o.state)).collect();
        let derived = self.change(|c| c.derived_and_over())?;
        let executions: Vec<Execution> = self.spine.list(stream::EXECUTION)?;
        let recorded: BTreeSet<&str> = executions
            .iter()
            .flat_map(|e| e.authorized.iter().map(String::as_str))
            .collect();
        for status in self.ledger.grants()?.iter().filter(|g| !g.settled) {
            // The control plane takes each of its grants out of another one. Whatever its name
            // is, one without a parent was issued by somebody else.
            if status.grant.parent_jti.is_none() {
                continue;
            }
            let jti = status.grant.jti.as_str();
            let is_orphan = if jti.starts_with(GRANT_PREFIX) {
                tasks.get(jti).is_none_or(|t| t.state.is_final())
            } else if is_name_of_call(jti) {
                matches!(
                    ops.get(jti),
                    None | Some(OperationState::Performed | OperationState::Discarded)
                )
            } else {
                let made = jti
                    .strip_prefix(DERIVED_PREFIX)
                    .is_some_and(is_name_of_call);
                // Without a record, nobody has ever been told its name.
                derived.contains(jti) || (made && !recorded.contains(jti))
            };
            if is_orphan {
                self.settle_or_note(jti);
            }
        }
        Ok(())
    }

    /// Copy the whole state to the new directory `dest`, and verify the copy.
    pub fn backup(&self, dest: &Path) -> Refusable<backup::Manifest> {
        self.anchor_ledger()?;
        let artifacts = self.artifacts.dir();
        Ok(backup::create(&self.spine, &self.ledger, artifacts, dest)?)
    }

    pub fn rollover_epoch(&self) -> Refusable<crate::spine::EpochReceipt> {
        Ok(self.spine.rollover(Some(&self.ledger))?)
    }

    pub fn restore_drill(&self) -> Refusable<crate::spine::RestoreDrillReceipt> {
        Ok(self
            .spine
            .restore_drill(&self.ledger, self.artifacts.dir())?)
    }

    /// VMs that a restart would destroy.
    pub fn live_vms(&self) -> Refusable<Vec<VmId>> {
        let rows: Vec<VmRow> = self.spine.list(stream::VM)?;
        let live = rows.into_iter().filter(|r| r.state != VmState::Gone);
        Ok(live.map(|r| r.vm).collect())
    }
}

/// Fence outstanding execution identities in the same publication as the
/// new epoch. Accepted decisions are final and remain reconcilable.
pub(crate) fn fence_epoch(
    tx: &mut crate::spine::Tx<'_>,
    ledger: Option<&WagLedger>,
) -> Refusable<()> {
    let mut c = super::Change::new(tx, true);
    if let Some(ledger) = ledger {
        if let Some(anchor) = c.tx.get(stream::CONTROL, LEDGER_ANCHOR)? {
            ledger.verify_extends(&anchor)?;
        }
        c.tx.put(stream::CONTROL, LEDGER_ANCHOR, &ledger.head()?)?;
    }
    let reason = "Spine epoch advanced";
    for mut task in c.tx.list::<Task>(stream::TASK)? {
        if task.state.is_final() || task.accepted.is_some() {
            continue;
        }
        if task.epoch.0 == u64::MAX {
            return Err(ActionableRefusal::unmeasurable("task epoch exhausted"));
        }
        c.end_all_executions(&mut task, reason, Ending::Discard)?;
        task.advance_epoch();
        task.agent = None;
        if !task.state.is_active() {
            c.put_task(&mut task)?;
        } else if task.owns_grant {
            c.queue_or_hold(&mut task, reason)?;
        } else {
            // Implicit work belonged only to the executions just discarded.
            c.transition(&mut task, TaskState::Canceled, reason)?;
        }
    }
    // Reuse the durable retry queue so a restart immediately after publication
    // cannot strand reservations belonging to discarded work.
    for jti in c.settle {
        let row = Settlement {
            jti: jti.clone(),
            since_unix: c.now,
            error: reason.into(),
        };
        c.tx.put(stream::SETTLEMENT, &jti, &row)?;
    }
    Ok(())
}

/// Check that a ledger is not older than the state of the control plane: that it still has
/// the record `anchor`, and every grant that is recorded as made. The control plane makes them
/// first, and the ledger never forgets one, so without one of them this is an older ledger,
/// even if it still has the anchor.
pub(crate) fn check_ledger(
    ledger: &WagLedger,
    anchor: Option<&LedgerHead>,
    tasks: &[Task],
    operations: &[Operation],
    executions: &[Execution],
) -> Refusable<()> {
    if let Some(anchor) = anchor {
        ledger.verify_extends(anchor)?;
    }
    let grants = ledger.grants()?;
    let grants: BTreeSet<&str> = grants.iter().map(|g| g.grant.jti.as_str()).collect();
    let check = |jti: &str, what: &str| {
        if grants.contains(jti) {
            return Ok(());
        }
        let why = format!("the ledger has no grant {jti}, which was made for {what}");
        Err(ActionableRefusal::unmeasurable(why))
    };
    for task in tasks.iter().filter(|task| task.owns_grant) {
        check(&task.grant_jti, &format!("task {}", task.id))?;
    }
    for op in operations {
        if let Some(jti) = &op.reserved_jti {
            check(jti, &format!("operation {}", op.op_id))?;
        }
    }
    for execution in executions {
        let id = execution.identity.branch.execution();
        for jti in &execution.authorized {
            check(jti, &format!("execution {id}"))?;
        }
    }
    Ok(())
}

/// Check that the ledger in the file `ledger` has every grant that the control plane of
/// `layout` has recorded as made, without which it would not start. Changes nothing, and also
/// works while a daemon runs.
pub fn check_grants(layout: &Layout, ledger: &Path) -> Refusable<()> {
    fn all<T: serde::de::DeserializeOwned>(
        reader: &crate::spine::hot::Reader,
        stream: &str,
    ) -> Refusable<Vec<T>> {
        let rows = reader.list(stream)?.into_iter().map(|row| {
            serde_json::from_value(row.body)
                .map_err(|e| ActionableRefusal::unmeasurable(format!("{stream} {}: {e}", row.key)))
        });
        rows.collect()
    }
    let reader = crate::spine::hot::Reader::open(layout.spine())?;
    let tasks: Vec<Task> = all(&reader, stream::TASK)?;
    let operations: Vec<Operation> = all(&reader, stream::OPERATION)?;
    let executions: Vec<Execution> = all(&reader, stream::EXECUTION)?;
    // Read last: a grant is there before anything refers to it.
    check_ledger(
        &WagLedger::open(ledger)?,
        None,
        &tasks,
        &operations,
        &executions,
    )
}

/// Whether the control plane has made this name for a call, and its grant with it.
fn is_name_of_call(jti: &str) -> bool {
    let is_digit = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    jti.strip_prefix(effects::PREFIX)
        .is_some_and(|digits| digits.len() == 32 && digits.bytes().all(is_digit))
}

/// Engage the kill switch of a daemon that is not running, before it starts.
pub fn engage_offline(layout: &Layout, reason: &str) -> Refusable<KillSwitch> {
    let spine = Spine::open(layout.spine())?;
    let switch = KillSwitch {
        engaged: true,
        reason: reason.into(),
        by: AgentId::new(HOST)
            .map_err(|_| ActionableRefusal::unmeasurable("invalid host identity"))?,
        at_unix: since_epoch().as_secs(),
    };
    spine.transact(|tx| tx.put(stream::CONTROL, KILL_SWITCH, &switch))?;
    Ok(switch)
}

/// Make a control plane from a backup, where there is none yet. It starts with
/// the kill switch engaged: the original may still be running, or may have done
/// things after the backup that this one knows nothing of.
pub fn restore(
    from: &Path,
    trusted_root: ivm_proto::Sha256Digest,
    keys: backup::Keys,
    layout: &Layout,
    ledger: &Path,
) -> Refusable<RestoreReport> {
    publication::restore_pair(from, trusted_root, keys, layout, ledger, |_| Ok(()))
}

mod publication;
pub use publication::resume_restore;

fn restore_staged(
    from: &Path,
    trusted_root: ivm_proto::Sha256Digest,
    keys: backup::Keys,
    layout: &Layout,
    ledger: &Path,
    start: Instant,
) -> Refusable<(RestoreReport, backup::Manifest)> {
    let manifest = backup::copy_out(
        from,
        trusted_root,
        keys,
        &layout.spine(),
        &layout.artifacts(),
        ledger,
    )?;
    let spine = Spine::open(layout.spine())?;
    super::check_rows(&spine)?;
    if WagLedger::open(ledger)?.head()? != manifest.ledger_head {
        return Err(ActionableRefusal::unmeasurable(
            "the copied budget ledger changed",
        ));
    }
    let state_sha256 = spine.state_digest();
    let new_keys = keys == backup::Keys::New;
    let rerooted = new_keys && crate::spine::root(&layout.spine())? != trusted_root;
    // New keys on the same host add a rotation record; on a foreign host they start segment 1 at seq 0.
    let is_next = if rerooted {
        spine.head().seq == 0
    } else {
        spine.head().seq == manifest.spine_head.seq + u64::from(new_keys)
    };
    let same_head = spine.head() == manifest.spine_head;
    if state_sha256 != manifest.state_sha256 || !is_next || !(new_keys || same_head) {
        let why = "the restored state is not that of the backup";
        return Err(ActionableRefusal::unmeasurable(why));
    }

    let report = spine.transact(|tx| {
        let mut c = super::Change {
            tx,
            stopped: true,
            now: since_epoch().as_secs(),
            settle: Vec::new(),
            // There are none on this host.
            idle: Vec::new(),
        };
        let switch = KillSwitch {
            engaged: true,
            reason: "restored from a backup; make sure that the original is off".into(),
            by: AgentId::new(HOST)
                .map_err(|_| ActionableRefusal::unmeasurable("invalid host identity"))?,
            at_unix: c.now,
        };
        c.tx.put(stream::CONTROL, KILL_SWITCH, &switch)?;
        // Before the executions end, which would drop what they have staged.
        let mut effects_unknown = Vec::new();
        for mut op in c.tx.list::<Operation>(stream::OPERATION)? {
            use OperationState::*;
            // One that has failed can have been tried again.
            let is_retryable = op.state == Failed
                && !op.delegate
                && c.tx
                    .get::<Task>(stream::TASK, op.task.as_str())?
                    .is_some_and(|task| !task.state.is_final());
            if matches!(op.state, Staged | Released | Firing) || is_retryable {
                op.state = Unknown;
                op.note = "it may have been performed after the backup".into();
                c.tx.put(stream::OPERATION, &op.op_id, &op)?;
                effects_unknown.push(op.op_id);
            }
        }
        for mut task in c.tx.list::<Task>(stream::TASK)? {
            if task.state.is_final() || task.accepted.is_some() {
                continue;
            }
            // Rights that were given out may be in use elsewhere.
            c.end_all_executions(&mut task, "restored from a backup", Ending::Discard)?;
            task.advance_epoch();
            task.agent = None;
            if task.state.is_active() {
                let next = if task.owns_grant {
                    TaskState::Queued
                } else {
                    TaskState::Canceled
                };
                c.transition(&mut task, next, "restored from a backup")?;
            } else {
                c.put_task(&mut task)?;
            }
        }
        let restored_unix_ms = since_epoch().as_millis() as u64;
        let report = RestoreReport {
            backup_unix_ms: manifest.created_at_unix_ms,
            restored_unix_ms,
            duration_ms: start.elapsed().as_millis() as u64,
            state_sha256,
            spine_head: manifest.spine_head,
            ledger_head: manifest.ledger_head,
            new_keys,
            effects_unknown,
        };
        if !manifest.complete
            || c.tx
                .get::<crate::cas::RestoredOmissions>(stream::CONTROL, crate::cas::OMISSIONS)?
                .is_some()
        {
            let omissions = crate::cas::RestoredOmissions {
                through: c.tx.flights()?.last,
                sizes: manifest
                    .omitted_binary_blobs
                    .iter()
                    .map(|b| (b.sha256, b.size_bytes))
                    .collect(),
            };
            c.tx.put(stream::CONTROL, crate::cas::OMISSIONS, &omissions)?;
        }
        c.tx.put(stream::CONTROL, LAST_RESTORE, &report)?;
        c.tx.put(stream::CONTROL, LEDGER_ANCHOR, &manifest.ledger_head)?;
        // The grants that this leaves behind are closed by the next start.
        Ok::<_, ActionableRefusal>(report)
    })?;
    Ok((report, manifest))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::DirBackend;
    use crate::engine::{Caller, Config};

    #[test]
    fn a_vm_that_an_earlier_attempt_was_waiting_for_does_not_count_against_the_current_one() {
        // Whether the row has the epoch of the attempt that is under way, or none at all.
        for (epoch_of, failed) in [(Some(false), 0), (Some(true), 1), (None, 1)] {
            let dir = tempfile::tempdir().unwrap();
            let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
            let grant = json!({"jti": "root", "parent_jti": null, "tool_scopes": ["shell"],
                               "reversibility": "reversible", "exp_unix": u64::MAX,
                               "cost_cap_micro_usd": 10});
            ledger
                .issue_root(serde_json::from_value(grant).unwrap(), 0)
                .unwrap();
            let open = |state: &str| {
                let backend = DirBackend::new(dir.path().join(state), ledger.clone()).unwrap();
                let layout = Layout::beside(ledger.path());
                Engine::open(layout, Arc::new(backend), ledger.clone(), Config::default()).unwrap()
            };
            let me = Caller {
                agent: AgentId::new("me").unwrap(),
                operator: false,
            };
            let engine = open("before");
            let request = json!({"id": "t", "objective": "o", "grant": {
                "parent_jti": "root", "tool_scopes": ["shell"], "exp_unix": u64::MAX,
                "reversibility": "reversible", "cost_cap_micro_usd": 1}});
            engine
                .register_task(&me, serde_json::from_value(request).unwrap())
                .unwrap();
            let earlier = engine.claim_task(&me).unwrap().unwrap();
            let id = earlier.id;
            engine
                .update_task(&me, &id, Some("p".into()), None)
                .unwrap();
            let current = engine.claim_task(&me).unwrap().unwrap();
            assert_ne!(earlier.epoch, current.epoch);
            // As the crash leaves it.
            let row = VmRow {
                vm: VmId::new("a").unwrap(),
                task: id.clone(),
                agent: me.agent.clone(),
                state: VmState::Creating,
                initial_snapshot: None,
                execution: None,
                epoch: epoch_of.map(|is_current| match is_current {
                    true => current.epoch,
                    false => earlier.epoch,
                }),
            };
            engine
                .change(|c| Ok(c.tx.put(stream::VM, "a", &row)?))
                .unwrap();
            drop(engine);

            let engine = open("after");
            let task = engine.task(&id).unwrap();
            assert_eq!(task.failed_attempts, failed, "{epoch_of:?}");
            let is_going_on = task.state == TaskState::Running && task.epoch == current.epoch;
            assert_eq!(is_going_on, failed == 0, "{epoch_of:?}");
            assert!(engine.live_vms().unwrap().is_empty());
        }
    }
}
