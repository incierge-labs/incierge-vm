// SPDX-License-Identifier: Apache-2.0
//! Transfer a checkpoint, never its live execution authority. The outgoing
//! epoch ends in the same signed transaction as the designated successor.
use super::{
    Caller, Change, Engine, Refusable, invalid,
    model::*,
    refusal_of,
    tasks::{Ending, check_deadline, check_epoch},
    vms::check_access,
};
use crate::{cas::FlightRecord, state::since_epoch};
use ivm_proto::{ActionableRefusal, ExecutionIdentity, RefusalCode, SnapshotId, TaskId, VmId};

fn unavailable() -> ActionableRefusal {
    ActionableRefusal::new(
        RefusalCode::WrongState,
        "the requested checkpoint is no longer current",
    )
}

impl Change<'_, '_> {
    fn current_vm(&self, vm: &VmId) -> Refusable<VmRow> {
        self.tx
            .get::<VmRow>(stream::VM, vm.as_str())?
            .filter(|v| v.state == VmState::Live)
            .ok_or_else(unavailable)
    }

    fn sender(
        &self,
        caller: &Caller,
        packet: &HandoffPacket,
    ) -> Refusable<(Task, Execution, VmRow)> {
        self.check_running()?;
        let task = self.task(&packet.task)?;
        check_epoch(&task, packet.epoch)?;
        check_deadline(&task, self.now)?;
        let execution = self.execution(&packet.execution)?;
        let vm = execution.identity.branch.vm();
        let row = self.current_vm(vm)?;
        check_access(&row, caller)?;
        if task.agent.as_ref() != Some(&caller.agent) || execution.identity.agent != caller.agent {
            return Err(ActionableRefusal::new(
                RefusalCode::IdentityMismatch,
                "only the current worker may transfer a VM",
            ));
        }
        if task.executions.len() != 1
            || !task.executions.contains(&packet.execution)
            || task.accepted.is_some()
            || !task.owns_grant
            || !task.state.is_active()
            || (packet.to_agent == caller.agent
                && (task.state != TaskState::Waiting
                    || execution.state != ExecutionState::Suspended
                    || execution.wake_on.is_some()))
            || execution.rolling_back
            || execution.state == ExecutionState::Ended
            || execution.identity.task != task.id
            || execution.identity.epoch != task.epoch
            || row.execution.as_ref() != Some(&packet.execution)
            || row.task != task.id
            || !execution.identity.branch.may_commit()
            || execution.grant_jti != task.grant_jti
        {
            return Err(unavailable());
        }
        if packet.snapshot_or_vm != vm.as_str() {
            let snapshot = SnapshotId::new(&packet.snapshot_or_vm).map_err(|_| unavailable())?;
            let key = format!("{snapshot}/{}/{}", task.id, caller.agent);
            let saved = self
                .tx
                .get::<SnapshotRow>(stream::SNAPSHOT, &key)?
                .ok_or_else(unavailable)?;
            if saved.execution.as_ref() != Some(&packet.execution)
                || saved.log_head != Some(self.log_head(&packet.execution)?)
            {
                return Err(unavailable());
            }
        }
        Ok((task, execution, row))
    }
}

impl Engine {
    pub fn handoff(&self, caller: &Caller, packet: HandoffPacket) -> Refusable<Handoff> {
        if packet.to_agent == caller.agent {
            return Err(invalid("a handoff needs a different recipient"));
        }
        self.queue_continuation(caller, packet)
    }

    fn queue_continuation(&self, caller: &Caller, mut packet: HandoffPacket) -> Refusable<Handoff> {
        if packet.summary.trim().is_empty()
            || packet.next_hypothesis.trim().is_empty()
            || packet.completed_steps.iter().any(|s| s.trim().is_empty())
        {
            return Err(invalid(
                "name another agent, the completed work and the next hypothesis",
            ));
        }
        packet.summary = self.cas.text(&packet.summary);
        packet.next_hypothesis = self.cas.text(&packet.next_hypothesis);
        for step in &mut packet.completed_steps {
            *step = self.cas.text(step);
        }
        let (_, current, row) = self.change(|c| c.sender(caller, &packet))?;
        let vm = &row.vm;
        self.with_vm(vm, || {
            self.change(|c| c.sender(caller, &packet))?;
            if self.backend.identity(vm).map_err(|e| refusal_of(&e))? != current.identity.branch {
                return Err(unavailable());
            }
            // Suspend is a required barrier here, even if the earlier
            // advisory suspend had to leave the machine resident.
            self.backend.suspend(vm).map_err(|e| refusal_of(&e))?;
            let tree = self.prepare_tree(vm)?;
            self.change(|c| {
                let (mut task, previous, mut row) = c.sender(caller, &packet)?;
                self.ledger.status(&task.grant_jti)?.check_usable(c.now)?;
                let record =
                    FlightRecord::new(&task, "task.handoff", "suspended").branch(&previous);
                let record = self.stage_tree(c, record, tree)?;
                let workspace_digest = record.blobs["tree"].body.sha256;
                if record.blobs.contains_key("unmeasurable") {
                    return Err(ActionableRefusal::unmeasurable(
                        "incomplete handoff workspace",
                    ));
                }
                let flight_cursor = c.tx.next_position().0;
                record.append(c)?;
                c.end_all_executions(&mut task, "worker handoff", Ending::Discard)?;
                task.advance_epoch();
                task.agent = None;
                row.agent = packet.to_agent.clone();
                row.epoch = Some(task.epoch);
                c.tx.put(stream::VM, vm.as_str(), &row)?;
                let handoff = Handoff {
                    base_reuse_mode: task.reuse_mode,
                    successor: ExecutionIdentity {
                        task: task.id.clone(),
                        agent: packet.to_agent.clone(),
                        epoch: task.epoch,
                        branch: previous.identity.branch.resume(),
                    },
                    packet,
                    from_agent: caller.agent.clone(),
                    workspace_digest,
                    flight_cursor,
                };
                c.tx.put(stream::HANDOFF, handoff.packet.execution.as_str(), &handoff)?;
                task.handoff = Some(handoff.clone());
                c.transition(
                    &mut task,
                    TaskState::Queued,
                    "checkpoint awaits its designated worker",
                )?;
                Ok(handoff)
            })
        })
    }

    /// A named resume can also reclaim this worker's own suspended VM.
    /// Holds the per-VM lock through activation, never the Spine writer
    /// while waiting for backend I/O. A failed rebind can be retried with
    /// exactly the same successor identity.
    pub(super) fn claim_checkpoint(
        &self,
        caller: &Caller,
        wanted: Option<&TaskId>,
        mode: Option<ReuseMode>,
    ) -> Refusable<Option<Task>> {
        if mode.is_some_and(|m| m != ReuseMode::Resume) {
            return Ok(None);
        }
        let (mut pending, own) = self.change(|c| {
            c.check_running()?;
            let mut candidates = Vec::new();
            for task in c.tx.list::<Task>(stream::TASK)? {
                if wanted.is_some_and(|id| *id != task.id) {
                    continue;
                }
                if task.state == TaskState::Queued
                    && let Some(h) = &task.handoff
                    && h.successor.agent == caller.agent
                    && h.successor.epoch == task.epoch
                {
                    candidates.push(h.clone());
                    continue;
                }
                if wanted.is_some()
                    && mode == Some(ReuseMode::Resume)
                    && task.state == TaskState::Waiting
                    && task.agent.as_ref() == Some(&caller.agent)
                    && task.executions.len() == 1
                {
                    let id = task.executions.first().unwrap().clone();
                    let execution = c.execution(&id)?;
                    if execution.state != ExecutionState::Suspended
                        || execution.wake_on.is_some()
                        || execution.rolling_back
                    {
                        return Err(unavailable());
                    }
                    return Ok((
                        candidates,
                        Some(HandoffPacket {
                            task: task.id,
                            epoch: task.epoch,
                            execution: id,
                            to_agent: caller.agent.clone(),
                            summary: "suspended session".into(),
                            completed_steps: vec![],
                            next_hypothesis: "resume checkpoint".into(),
                            snapshot_or_vm: execution.identity.branch.vm().to_string(),
                        }),
                    ));
                }
            }
            Ok((candidates, None))
        })?;
        if let Some(packet) = own {
            pending.push(self.queue_continuation(caller, packet)?);
        }
        for handoff in pending {
            if let Some(task) = self.activate_checkpoint(caller, handoff, wanted.is_some())? {
                return Ok(Some(task));
            }
        }
        Ok(None)
    }

    fn activate_checkpoint(
        &self,
        caller: &Caller,
        handoff: Handoff,
        targeted: bool,
    ) -> Refusable<Option<Task>> {
        let identity = handoff.successor.clone();
        let parent = handoff.packet.execution.clone();
        let vm = identity.branch.vm();
        self.with_vm(vm, || {
            let check = |c: &Change<'_, '_>| {
                c.check_running()?;
                let now = c.task(&handoff.packet.task)?;
                check_epoch(&now, identity.epoch)?;
                check_deadline(&now, c.now)?;
                let row = c.current_vm(vm)?;
                check_access(&row, caller)?;
                if now.state != TaskState::Queued
                    || now.handoff.as_ref() != Some(&handoff)
                    || now.accepted.is_some()
                    || row.task != now.id
                    || row.execution.as_ref() != Some(&parent)
                {
                    return Err(unavailable());
                }
                let previous = c.execution(&parent)?;
                self.ledger
                    .status(&previous.grant_jti)?
                    .check_usable(c.now)?;
                Ok((now, previous, row))
            };
            let prepare = || {
                let (task, old, _) = self.change(|c| check(c))?;
                let actual = self.backend.identity(vm).map_err(|e| refusal_of(&e))?;
                if actual != old.identity.branch && actual != identity.branch {
                    return Err(unavailable());
                }
                let tree = self.prepare_tree(vm)?;
                if handoff.workspace_digest != tree.batch.refs["tree"].body.sha256 {
                    return Err(ActionableRefusal::unmeasurable(
                        "checkpoint workspace changed",
                    ));
                }
                let tap_start = task.clean_room().then(|| self.tap_cursor(vm)).transpose()?;
                self.backend
                    .reassign(&identity)
                    .map_err(|e| refusal_of(&e))?;
                self.backend.resume(vm).map_err(|e| refusal_of(&e))?;
                if self.backend.identity(vm).map_err(|e| refusal_of(&e))? != identity.branch {
                    return Err(unavailable());
                }
                Ok((tree, tap_start))
            };
            let skip = |e: &ActionableRefusal| {
                !targeted && e.refusal_code != RefusalCode::KillSwitchEngaged
            };
            let (tree, tap_start) = match prepare() {
                Ok(tree) => tree,
                // A named claim reports its precise refusal. A queue scan can
                // try the next checkpoint until activation has begun to commit.
                Err(e) if skip(&e) => return Ok(None),
                Err(e) => return Err(e),
            };
            self.change(|c| {
                // The grant or deadline may have expired during restoration.
                let (mut task, _, mut row) = match check(c) {
                    Err(e) if skip(&e) => return Ok(None),
                    other => other?,
                };
                task.agent = Some(caller.agent.clone());
                task.reuse_mode = Some(ReuseMode::Resume);
                self.prompt(c, &mut task, "task.claim")?;
                let execution = Execution {
                    identity: identity.clone(),
                    tap_start,
                    parent: Some(parent.clone()),
                    before: Some(c.log_head(&parent)?),
                    grant_jti: task.grant_jti.clone(),
                    state: ExecutionState::Active,
                    reason: "resumed by successor".into(),
                    wake_on: None,
                    last_seq: 0,
                    started_unix_ms: since_epoch().as_millis() as u64,
                    experience: None,
                    inherited: Default::default(),
                    authorized: Default::default(),
                    spent_micro_usd: 0,
                    discarded: false,
                    canceled: Default::default(),
                    rolling_back: false,
                };
                c.start_execution(&mut task, &mut row, execution.clone())?;
                let record = FlightRecord::new(&task, "task.resume", "live").branch(&execution);
                let record = self.stage_tree(c, record, tree)?;
                self.record_reuse(c, &task, &execution, ReuseMode::Resume, &record)?;
                record.append(c)?;
                c.transition(&mut task, TaskState::Running, "resumed checkpoint")?;
                Ok(Some(task))
            })
        })
    }
}
