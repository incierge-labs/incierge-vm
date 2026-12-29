// SPDX-License-Identifier: Apache-2.0
//! Goals, their limits, and attempts at them.

use std::collections::BTreeSet;
use std::time::Duration;

use ivm_proto::{
    ActionableRefusal, EffectClass, Epoch, ExecutionId, NextAction, RefusalCode, TaskId, Verdict,
    WagGrant, random_hex,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::intents::DERIVED_PREFIX;
use super::model::*;
use super::{Caller, Change, Engine, Refusable, invalid, not_found, require_operator};
use crate::state::now_unix;

/// How long the clock thread sleeps if nothing is due.
const IDLE: Duration = Duration::from_secs(3600);
/// After how many seconds it tries again to close grants that could not be closed.
const SETTLE_AGAIN: u64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterTask {
    #[serde(default)]
    pub reuse_mode: Option<ReuseMode>,
    /// Made up if missing.
    #[serde(default)]
    pub id: Option<TaskId>,
    pub objective: String,
    #[serde(default)]
    pub constraints: Constraints,
    pub grant: TaskGrant,
}

/// What a human decides about a task that is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResolveTask {
    /// Start over, with as many attempts as at first.
    Retry,
    Abandon,
}

/// The first grant name for this task. The issued version is stored in the task.
pub(super) fn grant_of(task: &TaskId) -> String {
    format!("{GRANT_PREFIX}{task}")
}

pub(super) const GRANT_PREFIX: &str = "task-grant:";

pub(super) fn check_controls(task: &Task, caller: &Caller) -> Refusable<()> {
    if caller.operator || caller.agent == task.owner || Some(&caller.agent) == task.agent.as_ref() {
        return Ok(());
    }
    let why = format!("task {} belongs to another agent", task.id);
    Err(ActionableRefusal::new(RefusalCode::IdentityMismatch, why))
}

pub(super) fn check_epoch(task: &Task, epoch: Epoch) -> Refusable<()> {
    if epoch == task.epoch {
        return Ok(());
    }
    let why = format!("task {} is in epoch {}, not {epoch}", task.id, task.epoch);
    Err(ActionableRefusal::new(RefusalCode::StaleEpoch, why).at(task.epoch))
}

impl Engine {
    /// Register a goal, and set its budget aside. Fails if that is not there.
    pub fn register_task(&self, caller: &Caller, request: RegisterTask) -> Refusable<Task> {
        self.register(caller, request, None)
    }

    /// Schedule advancement and the task it creates share the same log record.
    fn register(
        &self,
        caller: &Caller,
        request: RegisterTask,
        occurrence: Option<(&Schedule, u64)>,
    ) -> Refusable<Task> {
        if request.objective.trim().is_empty() {
            return Err(invalid("a task needs an objective"));
        }
        if request.constraints.max_attempts == 0 {
            return Err(invalid("max_attempts must be positive"));
        }
        let id = request.id.unwrap_or_else(TaskId::mint);
        let lineage = self.lineage(&request.grant.parent_jti)?;
        let mut allocated = None;
        let result = self.change(|c| {
            // Or a budget could be set aside twice out of what an older ledger says is left.
            self.check_anchor(c)?;
            if let Some((schedule, _)) = occurrence
                && c.tx
                    .get::<Schedule>(stream::SCHEDULE, &schedule.id)?
                    .as_ref()
                    != Some(schedule)
            {
                return Err(invalid("the schedule has changed"));
            }
            if c.tx.get::<Task>(stream::TASK, id.as_str())?.is_some()
                || c.tx
                    .get::<u64>(stream::FINALIZED_MS, id.as_str())?
                    .is_some()
            {
                let why = format!("there already is a task {id}");
                return Err(ActionableRefusal::new(RefusalCode::AlreadyExists, why));
            }
            // A crash may have left the original name permanently settled.
            // Never adopt its rights or reuse its identity, even with identical terms.
            let mut grant_jti = grant_of(&id);
            if self
                .ledger
                .grants()?
                .iter()
                .any(|g| g.grant.jti == grant_jti && g.settled)
            {
                grant_jti = format!("{grant_jti}:{}", random_hex());
            }
            let mut task = Task {
                reuse_mode: request.reuse_mode,
                handoff: None,
                grant_jti,
                owns_grant: true,
                id,
                owner: caller.agent.clone(),
                agent: None,
                objective: request.objective,
                constraints: request.constraints,
                state: TaskState::Queued,
                reason: "registered".into(),
                options: Vec::new(),
                epoch: Epoch::FIRST,
                failed_attempts: 0,
                model_index: 0,
                tokens_used: 0,
                tokens_reserved: 0,
                accepted: None,
                executions: Default::default(),
                unconfirmed: false,
                created_unix: c.now,
                updated_unix: c.now,
            };
            self.check_may_spend(c, caller, &lineage)?;
            self.prompt(c, &mut task, "task.register")?;
            c.put_task(&mut task)?;
            if let Some((schedule, now)) = occurrence {
                Self::note_registration(c, schedule, now, Ok(&task))?;
            }
            // Last, as nothing undoes it. If the task cannot be recorded after
            // this, the next start closes the grant.
            let grant = request.grant;
            let grant = WagGrant {
                jti: task.grant_jti.clone(),
                parent_jti: Some(grant.parent_jti),
                tool_scopes: grant.tool_scopes,
                reversibility: grant.reversibility,
                exp_unix: grant.exp_unix,
                cost_cap_micro_usd: grant.cost_cap_micro_usd,
            };
            self.ledger.allocate_child(grant, c.now)?;
            allocated = Some((task.id.clone(), task.grant_jti.clone()));
            Ok(task)
        });
        // A failed index update may have committed the task. Only compensate
        // when the writer can confirm that no task owns this allocation.
        if result.is_err()
            && let Some((id, jti)) = allocated
            && matches!(self.spine.get::<Task>(stream::TASK, id.as_str()), Ok(None))
        {
            self.settle_or_note(&jti);
        }
        result
    }

    pub(super) fn task(&self, id: &TaskId) -> Refusable<Task> {
        self.change(|c| c.task(id))
    }

    /// Change the goal or the limits, which is up to the owner: they bind whoever has claimed
    /// the task. What was started for the old ones may not have effects any more, and the task
    /// has to be claimed again. If it is held, a human has to look at it, whatever the goal.
    pub fn update_task(
        &self,
        caller: &Caller,
        id: &TaskId,
        objective: Option<String>,
        constraints: Option<Constraints>,
    ) -> Refusable<Task> {
        if objective.is_none() && constraints.is_none() {
            return Err(invalid("neither the goal nor the limits are to change"));
        }
        self.change(|c| {
            let mut task = c.task(id)?;
            check_controls(&task, caller)?;
            if !caller.operator && caller.agent != task.owner {
                let why = format!("only the owner of task {id} can change it");
                return Err(ActionableRefusal::new(RefusalCode::IdentityMismatch, why));
            }
            if task.state == TaskState::Held {
                require_operator(caller).map_err(|refusal| refusal.at(task.epoch))?;
            }
            if task.accepted.is_some() || task.state.is_final() {
                let why = format!("task {id} is {:?}, and its result final", task.state);
                return Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch));
            }
            if let Some(objective) = objective {
                if objective.trim().is_empty() {
                    return Err(invalid("a task needs an objective"));
                }
                task.objective = objective;
            }
            if let Some(constraints) = constraints {
                if constraints.max_attempts == 0 {
                    return Err(invalid("max_attempts must be positive"));
                }
                task.constraints = constraints;
                task.model_index = 0;
            }
            c.end_all_executions(&mut task, "the goal has changed", Ending::Discard)?;
            task.advance_epoch();
            task.agent = None;
            self.prompt(c, &mut task, "task.update")?;
            c.queue_or_hold(&mut task, "the goal has changed")?;
            Ok(task)
        })
    }

    pub fn cancel_task(&self, caller: &Caller, id: &TaskId, reason: &str) -> Refusable<Task> {
        self.change(|c| {
            let mut task = c.task(id)?;
            check_controls(&task, caller)?;
            if task.accepted.is_some() && task.state != TaskState::Canceled {
                let why = "a result was accepted, which cannot be taken back";
                return Err(
                    ActionableRefusal::new(RefusalCode::AlreadyCommitted, why).at(task.epoch)
                );
            }
            let reason = self.cas.text(reason);
            c.end_all_executions(&mut task, &reason, Ending::Discard)?;
            crate::cas::FlightRecord::new(&task, "task.cancel", "canceled").append(c)?;
            if task.state != TaskState::Canceled {
                task.advance_epoch();
            }
            c.transition(&mut task, TaskState::Canceled, reason)?;
            c.close_grant(&task);
            Ok(task)
        })
    }

    /// Give the caller the most important task that is waiting, if any.
    pub fn claim_task(&self, caller: &Caller) -> Refusable<Option<Task>> {
        self.claim_with_mode(caller, None, None)
    }

    pub fn claim_with_mode(
        &self,
        caller: &Caller,
        wanted: Option<&TaskId>,
        mode: Option<ReuseMode>,
    ) -> Refusable<Option<Task>> {
        if let Some(task) = self.claim_checkpoint(caller, wanted, mode)? {
            return Ok(Some(task));
        }
        self.change(|c| {
            c.check_running()?;
            let mut queued = Vec::new();
            for mut task in c.tx.list::<Task>(stream::TASK)? {
                // An abandoned continuation can be reclaimed as a fresh attempt.
                let base = task
                    .handoff
                    .as_ref()
                    .map_or(task.reuse_mode, |h| h.base_reuse_mode);
                if mode.or(base) == Some(ReuseMode::Resume)
                    || wanted.is_some_and(|id| id != &task.id)
                    || (task.state == TaskState::Queued
                        && task
                            .handoff
                            .as_ref()
                            .is_some_and(|h| h.successor.epoch == task.epoch))
                {
                    continue;
                }
                let is_free = task.state == TaskState::Queued || is_abandoned(&task);
                let is_offered = task.owns_grant || task.owner == caller.agent;
                if !is_free || !is_offered || is_overdue(&task, c.now) {
                    continue;
                }
                // Older logs can already contain exhausted queue entries.
                if task.failed_attempts >= task.constraints.max_attempts {
                    task.agent = None;
                    c.hold_exhausted(&mut task, "the attempt limit was reached")?;
                    continue;
                }
                queued.push(task);
            }
            let order = |t: &Task| {
                let priority = std::cmp::Reverse(t.constraints.priority);
                (priority, is_abandoned(t), t.created_unix)
            };
            let Some(mut task) = queued.into_iter().min_by_key(order) else {
                return Ok(None);
            };
            if is_abandoned(&task) {
                // Whoever had it may still be there, and must not interfere.
                let why = "somebody else has claimed the task";
                c.end_all_executions(&mut task, why, Ending::Discard)?;
                task.advance_epoch();
            }
            task.agent = Some(caller.agent.clone());
            task.clear_handoff();
            if mode.is_some() {
                task.reuse_mode = mode;
            }
            self.prompt(c, &mut task, "task.claim")?;
            c.transition(&mut task, TaskState::Running, "claimed")?;
            Ok(Some(task))
        })
    }

    /// Report that the current attempt has failed. The task is queued again, or
    /// held if that has happened too often.
    pub fn fail_task(
        &self,
        caller: &Caller,
        id: &TaskId,
        epoch: Epoch,
        reason: &str,
    ) -> Refusable<Task> {
        self.change(|c| {
            let mut task = c.task(id)?;
            check_controls(&task, caller)?;
            check_epoch(&task, epoch)?;
            check_active(&task)?;
            crate::cas::FlightRecord::new(&task, "task.fail", "failed").append(c)?;
            c.fail_attempt(&mut task, &self.cas.text(reason))?;
            Ok(task)
        })
    }

    /// Decide about a task that is held.
    pub fn resolve_task(
        &self,
        caller: &Caller,
        id: &TaskId,
        decision: ResolveTask,
        reason: &str,
    ) -> Refusable<Task> {
        require_operator(caller)?;
        self.change(|c| {
            let mut task = c.task(id)?;
            if task.state != TaskState::Held || task.accepted.is_some() {
                let why = format!("task {id} does not wait for this decision");
                return Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch));
            }
            match decision {
                ResolveTask::Retry => {
                    if !task.executions.is_empty() {
                        // Whoever claims it next must not share it with them.
                        c.end_all_executions(&mut task, reason, Ending::Discard)?;
                        task.advance_epoch();
                    }
                    task.agent = None;
                    task.failed_attempts = 0;
                    c.transition(&mut task, TaskState::Queued, reason)?;
                }
                ResolveTask::Abandon => {
                    c.end_all_executions(&mut task, reason, Ending::Discard)?;
                    c.transition(&mut task, TaskState::Canceled, reason)?;
                    c.close_grant(&task);
                }
            }
            Ok(task)
        })
    }

    /// Continue with the next model that the task permits, for instance because
    /// the provider of the current one is at its limit. If there is none, the
    /// task is held.
    pub fn switch_model(
        &self,
        caller: &Caller,
        id: &TaskId,
        epoch: Epoch,
        reason: &str,
    ) -> Refusable<Task> {
        self.change(|c| {
            let mut task = c.task(id)?;
            check_controls(&task, caller)?;
            check_epoch(&task, epoch)?;
            check_active(&task)?;
            if task.model_index + 1 < task.constraints.models.len() {
                task.model_index += 1;
                task.unconfirmed = false;
                c.put_task(&mut task)?;
            } else {
                let why = format!("no other model is permitted: {reason}");
                // Somebody else may go on after this, so the attempt is over.
                c.end_all_executions(&mut task, &why, Ending::Discard)?;
                task.advance_epoch();
                task.agent = None;
                c.hold_task(
                    &mut task,
                    &why,
                    &[NextAction::Wait, NextAction::SwitchModel],
                )?;
            }
            Ok(task)
        })
    }

    /// Set tokens aside before a model is called. Returns the name of the
    /// reservation.
    pub fn reserve_tokens(
        &self,
        caller: &Caller,
        id: &TaskId,
        epoch: Epoch,
        tokens: u64,
    ) -> Refusable<String> {
        self.change(|c| {
            c.check_running()?;
            let mut task = c.task(id)?;
            check_controls(&task, caller)?;
            check_epoch(&task, epoch)?;
            check_active(&task)?;
            check_deadline(&task, c.now)?;
            let committed = task.tokens_used.saturating_add(task.tokens_reserved);
            let left = task
                .constraints
                .token_cap
                .unwrap_or(u64::MAX)
                .saturating_sub(committed);
            if tokens > left {
                let why = format!("{tokens} tokens requested, {left} available");
                return Err(ActionableRefusal::new(RefusalCode::ResourceLimit, why).at(task.epoch));
            }
            task.tokens_reserved += tokens;
            task.unconfirmed = false;
            c.put_task(&mut task)?;
            let name = random_hex();
            let reservation = TokenReservation {
                task: task.id,
                reserved: tokens,
                used: None,
                by: Some(caller.agent.clone()),
            };
            c.tx.put(stream::TOKENS, &name, &reservation)?;
            Ok(name)
        })
    }

    /// Say what a model call has really used. Counts in full, also if that is
    /// more than was reserved. Repeating this changes nothing. Whoever has made the
    /// reservation can do this also after the attempt has ended.
    pub fn settle_tokens(&self, caller: &Caller, name: &str, used: u64) -> Refusable<Task> {
        self.change(|c| {
            let found = c.tx.get(stream::TOKENS, name)?;
            let mut reservation: TokenReservation =
                found.ok_or_else(|| not_found(format!("there is no reservation {name}")))?;
            let mut task = c.task(&reservation.task)?;
            let controls = check_controls(&task, caller);
            if reservation.by.as_ref() != Some(&caller.agent) {
                controls.clone()?;
            }
            if reservation.used.is_none() {
                reservation.used = Some(used);
                c.tx.put(stream::TOKENS, name, &reservation)?;
                task.tokens_reserved -= reservation.reserved;
                task.tokens_used = task.tokens_used.saturating_add(used);
                c.put_task(&mut task)?;
            }
            Ok(match controls {
                Ok(()) => task,
                Err(_) => outline(task),
            })
        })
    }

    // Schedules.

    pub fn put_schedule(
        &self,
        caller: &Caller,
        id: &str,
        request: RegisterTask,
        first_unix: u64,
        every_secs: Option<u64>,
    ) -> Refusable<Schedule> {
        if id.is_empty() || every_secs == Some(0) {
            return Err(invalid("a schedule needs a name and a positive interval"));
        }
        if request.id.is_some() {
            return Err(invalid("tasks of a schedule cannot all have the same id"));
        }
        let lineage = self.lineage(&request.grant.parent_jti)?;
        self.change(|c| {
            let existing: Option<Schedule> = c.tx.get(stream::SCHEDULE, id)?;
            if let Some(existing) = &existing {
                check_owns(existing, caller)?;
            }
            // When it is due, nobody is there any more to be checked. So the grant has to be
            // there now: later, it may be that of somebody else.
            if !caller.operator && self.ledger.status(&lineage[0]).is_err() {
                return Err(not_found(format!("there is no grant {}", lineage[0])));
            }
            self.check_may_spend(c, caller, &lineage)?;
            let mut request = request;
            self.scrub_constraints(&mut request.constraints);
            request.objective = self.cas.text(&request.objective);
            let schedule = Schedule {
                reuse_mode: request.reuse_mode,
                id: id.into(),
                owner: caller.agent.clone(),
                objective: request.objective,
                constraints: request.constraints,
                grant: request.grant,
                every_secs,
                next_unix: Some(first_unix),
                last_task: existing.and_then(|s| s.last_task),
                last_error: None,
                by_operator: caller.operator,
                revision: random_hex(),
            };
            c.tx.put(stream::SCHEDULE, id, &schedule)?;
            Ok(schedule)
        })
    }

    pub fn delete_schedule(&self, caller: &Caller, id: &str) -> Refusable<()> {
        self.change(|c| {
            let found = c.tx.get(stream::SCHEDULE, id)?;
            let schedule = found.ok_or_else(|| not_found(format!("there is no schedule {id}")))?;
            check_owns(&schedule, caller)?;
            c.tx.delete(stream::SCHEDULE, id);
            Ok(())
        })
    }

    /// Do what is due at `now`. Returns when something is due next.
    pub fn tick(&self, now: u64) -> Refusable<Option<u64>> {
        self.retry_failed_creations()?;
        let again = self
            .retry_settlements()?
            .then(|| now.saturating_add(SETTLE_AGAIN));
        for schedule in self.spine.list::<Schedule>(stream::SCHEDULE)? {
            if schedule.next_unix.is_some_and(|next| next <= now) {
                self.run_schedule(schedule, now)?;
            }
        }
        self.change(|c| {
            for mut task in c.tx.list::<Task>(stream::TASK)? {
                let waits = task.state == TaskState::Queued || task.state.is_active();
                if waits && task.accepted.is_none() && is_overdue(&task, now) {
                    crate::cas::FlightRecord::new(&task, "task.deadline", "timed_out").append(c)?;
                    c.end_all_executions(&mut task, "the deadline has passed", Ending::Discard)?;
                    task.advance_epoch();
                    let options = [NextAction::ReduceScope, NextAction::AskHuman];
                    c.hold_task(&mut task, "the deadline has passed", &options)?;
                }
            }
            let tasks = c.tx.list::<Task>(stream::TASK)?.into_iter();
            let deadlines = tasks
                .filter(|t| t.state == TaskState::Queued || t.state.is_active())
                .filter_map(|t| t.constraints.deadline_unix)
                .filter(|&deadline| deadline > now);
            let schedules = c.tx.list::<Schedule>(stream::SCHEDULE)?.into_iter();
            let due = deadlines.chain(schedules.filter_map(|s| s.next_unix));
            Ok(due.chain(again).min())
        })
    }

    fn run_schedule(&self, schedule: Schedule, now: u64) -> Refusable<()> {
        let caller = Caller {
            agent: schedule.owner.clone(),
            operator: schedule.by_operator,
        };
        let request = RegisterTask {
            reuse_mode: schedule.reuse_mode,
            id: Some(TaskId::mint()),
            objective: schedule.objective.clone(),
            constraints: schedule.constraints.clone(),
            grant: schedule.grant.clone(),
        };
        match self.register(&caller, request, Some((&schedule, now))) {
            Ok(_) => Ok(()),
            // A storage failure leaves the occurrence due for recovery.
            Err(e) if e.refusal_code == RefusalCode::Unmeasurable => Err(e),
            Err(e) => self.change(|c| Self::note_registration(c, &schedule, now, Err(e))),
        }
    }

    /// Revision and due time together identify this occurrence. A replacement
    /// or a concurrent tick cannot inherit its outcome.
    fn note_registration(
        c: &mut Change<'_, '_>,
        schedule: &Schedule,
        now: u64,
        registered: Refusable<&Task>,
    ) -> Refusable<()> {
        let current = c.tx.get::<Schedule>(stream::SCHEDULE, &schedule.id)?;
        let Some(mut current) = current.filter(|s| s == schedule) else {
            return Ok(());
        };
        // Skip missed intervals and stop on overflow.
        current.next_unix = schedule
            .every_secs
            .zip(schedule.next_unix)
            .and_then(|(every, due)| {
                let missed = (now - due) / every;
                missed.checked_add(1)?.checked_mul(every)?.checked_add(due)
            });
        match registered {
            Ok(task) => {
                current.last_task = Some(task.id.clone());
                current.last_error = None;
            }
            Err(refusal) => current.last_error = Some(refusal.to_string()),
        }
        Ok(c.tx.put(stream::SCHEDULE, &schedule.id, &current)?)
    }

    /// Do things when they are due, until [`Spine::end_waits`].
    ///
    /// [`Spine::end_waits`]: crate::spine::Spine::end_waits
    pub fn run_clock(&self, stopping: impl Fn() -> bool) {
        while !stopping() {
            let seq = self.spine.head().seq;
            let now = now_unix();
            let wait = match self.tick(now) {
                Ok(next) => next.map_or(IDLE, |next| {
                    Duration::from_secs(next.saturating_sub(now)).min(IDLE)
                }),
                // Whoever makes requests is told why. This cannot do any more.
                Err(_) => Duration::from_secs(1),
            };
            // A transaction can bring something that is due earlier. The minimum
            // only matters if the clock is between two seconds.
            self.spine
                .wait_beyond(seq, wait.max(Duration::from_millis(20)));
        }
    }
}

pub(super) fn check_owns(schedule: &Schedule, caller: &Caller) -> Refusable<()> {
    if caller.operator || caller.agent == schedule.owner {
        return Ok(());
    }
    let why = format!("schedule {} belongs to another agent", schedule.id);
    Err(ActionableRefusal::new(RefusalCode::IdentityMismatch, why))
}

/// What somebody gets to see of a task who has worked on it, and does not any more.
fn outline(task: Task) -> Task {
    Task {
        handoff: None,
        agent: None,
        objective: String::new(),
        constraints: Constraints::default(),
        reason: String::new(),
        options: Vec::new(),
        accepted: None,
        executions: BTreeSet::new(),
        ..task
    }
}

/// Check that somebody works on the task, and that its result is still open.
fn check_active(task: &Task) -> Refusable<()> {
    if task.accepted.is_some() {
        let why = format!("a result of task {} was accepted, which is final", task.id);
        return Err(ActionableRefusal::new(RefusalCode::AlreadyCommitted, why).at(task.epoch));
    }
    if task.state.is_active() {
        return Ok(());
    }
    let why = format!("task {} is {:?}: {}", task.id, task.state, task.reason);
    Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch))
}

/// Whether the task was claimed before the host was restarted, and nobody has worked on it
/// since.
fn is_abandoned(task: &Task) -> bool {
    task.unconfirmed && task.state == TaskState::Running && task.executions.is_empty()
}

fn is_overdue(task: &Task, now: u64) -> bool {
    task.constraints.deadline_unix.is_some_and(|d| d <= now)
}

/// The clock may not have come to the task yet, but its time is over all the same.
pub(super) fn check_deadline(task: &Task, now: u64) -> Refusable<()> {
    if !is_overdue(task, now) {
        return Ok(());
    }
    let why = format!("the deadline of task {} has passed", task.id);
    Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch))
}

/// What becomes of effects that an execution has asked for, once it ends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Ending {
    /// They are never performed.
    Discard,
    /// Its result can still be accepted.
    Keep,
}

/// Whether another agent can still send a result for `op` that counts for the current attempt
/// at `task`, unless the execution that has asked for it was dropped.
fn can_still_deliver(op: &Operation, task: &Task) -> bool {
    op.delegate
        && op.task == task.id
        && op.epoch == task.epoch
        && matches!(
            op.state,
            OperationState::Firing | OperationState::Awaiting | OperationState::Unknown
        )
}

impl Change<'_, '_> {
    pub(super) fn execution(&self, id: &ExecutionId) -> Refusable<Execution> {
        let execution = self.tx.get(stream::EXECUTION, id.as_str())?;
        execution.ok_or_else(|| not_found(format!("there is no execution {id}")))
    }

    /// Everything that was submitted for `task` in its current epoch and can be accepted, as
    /// far as its execution was not dropped.
    pub(super) fn submissions(&self, task: &Task) -> Refusable<Vec<Submission>> {
        let mut all: Vec<Submission> = self.tx.list(stream::SUBMISSION)?;
        all.retain(|s| s.task == task.id && s.epoch == task.epoch && !s.discarded);
        Ok(all)
    }

    /// Derive the state of a task that is being worked on, and store it.
    pub(super) fn refresh(&mut self, task: &mut Task, reason: &str) -> Refusable<()> {
        if !task.state.is_active() || task.accepted.is_some() {
            return self.put_task(task);
        }
        let submissions = self.submissions(task)?;
        let next = if submissions.iter().any(|s| s.verdict != Verdict::Fail) {
            TaskState::Verifying
        } else if task.executions.is_empty() && !task.owns_grant {
            // It has only existed for its VMs.
            TaskState::Canceled
        } else {
            let mut suspended = !task.executions.is_empty();
            for id in &task.executions {
                suspended &= self.execution(id)?.state == ExecutionState::Suspended;
            }
            if suspended {
                TaskState::Waiting
            } else {
                TaskState::Running
            }
        };
        if next == task.state {
            return self.put_task(task);
        }
        if next == TaskState::Canceled {
            // Nothing that was asked for can be accepted any more.
            self.end_all_executions(task, reason, Ending::Discard)?;
        }
        self.transition(task, next, reason)
    }

    pub(super) fn hold_task(
        &mut self,
        task: &mut Task,
        reason: &str,
        options: &[NextAction],
    ) -> Refusable<()> {
        self.transition(task, TaskState::Held, reason)?;
        task.options = options.to_vec();
        self.put_task(task)
    }

    /// End the current attempt. Whatever it was doing belongs to the past epoch.
    pub(super) fn fail_attempt(&mut self, task: &mut Task, reason: &str) -> Refusable<()> {
        self.end_all_executions(task, reason, Ending::Discard)?;
        task.advance_epoch();
        task.failed_attempts = task.failed_attempts.saturating_add(1);
        task.agent = None;
        if task.failed_attempts >= task.constraints.max_attempts {
            self.hold_exhausted(task, reason)
        } else {
            self.transition(task, TaskState::Queued, format!("to be retried: {reason}"))
        }
    }

    pub(super) fn queue_or_hold(&mut self, task: &mut Task, reason: &str) -> Refusable<()> {
        if task.failed_attempts >= task.constraints.max_attempts {
            self.hold_exhausted(task, reason)
        } else {
            self.transition(task, TaskState::Queued, reason)
        }
    }

    fn hold_exhausted(&mut self, task: &mut Task, reason: &str) -> Refusable<()> {
        let (failed, max) = (task.failed_attempts, task.constraints.max_attempts);
        let why = format!("{failed} failed attempts (limit {max}): {reason}");
        let options = [
            NextAction::AskHuman,
            NextAction::ReduceScope,
            NextAction::SwitchModel,
        ];
        self.hold_task(task, &why, &options)
    }

    /// The caller has to store `task` afterwards.
    pub(super) fn end_all_executions(
        &mut self,
        task: &mut Task,
        reason: &str,
        ending: Ending,
    ) -> Refusable<()> {
        for id in task.executions.clone() {
            self.end_execution(task, &id, reason, ending)?;
        }
        if ending == Ending::Discard {
            // Also of those that have ended before.
            self.discard_staged(|op| op.task == task.id, reason)?;
            self.close_derived(&task.id)?;
        }
        Ok(())
    }

    /// The caller has to store `task` afterwards.
    pub(super) fn end_execution(
        &mut self,
        task: &mut Task,
        id: &ExecutionId,
        reason: &str,
        ending: Ending,
    ) -> Refusable<()> {
        let mut execution = self.execution(id)?;
        task.executions.remove(id);
        if execution.state == ExecutionState::Ended {
            return Ok(());
        }
        self.reuse_result(id, None)?;
        execution.state = ExecutionState::Ended;
        execution.reason = reason.into();
        execution.wake_on = None;
        execution.discarded = ending == Ending::Discard;
        self.tx.put(stream::EXECUTION, id.as_str(), &execution)?;
        if ending == Ending::Discard {
            self.drop_results(task, &execution, reason)?;
        }
        self.close_derived(&task.id)
    }

    /// Drop what an execution that was discarded has submitted and asked for.
    fn drop_results(&mut self, task: &Task, execution: &Execution, reason: &str) -> Refusable<()> {
        let id = execution.identity.branch.execution();
        // Its results would be accepted without the effects that belong to them.
        for mut submission in self.submissions(task)? {
            if submission.execution == *id {
                submission.discarded = true;
                let key = Submission::key(id, &submission.artifact);
                self.tx.put(stream::SUBMISSION, &key, &submission)?;
            }
        }
        // What others have in their history as well is up to them, as long as they
        // run or their results can be accepted. The last one drops it.
        let others = self.others(task, id)?;
        self.discard_staged(
            |op| execution.has(op) && !others.iter().any(|other| other.has(op)),
            reason,
        )?;
        // Nobody can repeat its calls any more.
        for key in self.tx.keys(stream::CALL, &format!("{id}/")) {
            self.tx.delete(stream::CALL, &key);
        }
        Ok(())
    }

    /// Whether nothing of an execution can be accepted once it has ended: it has submitted
    /// nothing, or the verifier has refused all of that, which is final, and nobody else can
    /// send a result for it.
    pub(super) fn is_refuted(&self, task: &Task, id: &ExecutionId) -> Refusable<bool> {
        let submissions = self.submissions(task)?;
        if submissions
            .iter()
            .any(|s| s.execution == *id && s.verdict != Verdict::Fail)
        {
            return Ok(false);
        }
        let ops: Vec<Operation> = self.tx.list(stream::OPERATION)?;
        Ok(!ops
            .iter()
            .any(|op| op.execution == *id && can_still_deliver(op, task)))
    }

    /// Drop an execution that was only kept for its results once none of them can be accepted,
    /// or what it has set aside would stay that until the task is over.
    pub(super) fn drop_if_refuted(
        &mut self,
        task: &Task,
        id: &ExecutionId,
        reason: &str,
    ) -> Refusable<()> {
        let mut execution = self.execution(id)?;
        if execution.state != ExecutionState::Ended
            || execution.discarded
            || !self.is_refuted(task, id)?
        {
            return Ok(());
        }
        execution.discarded = true;
        self.put_execution(&execution)?;
        self.drop_results(task, &execution, reason)?;
        self.close_derived(&task.id)
    }

    /// The executions of `task` besides `id` that run or whose results can be accepted, also
    /// those that another agent has still to send.
    pub(super) fn others(&self, task: &Task, id: &ExecutionId) -> Refusable<Vec<Execution>> {
        let mut others = task.executions.clone();
        others.extend(self.submissions(task)?.into_iter().map(|s| s.execution));
        for op in self.tx.list::<Operation>(stream::OPERATION)? {
            if can_still_deliver(&op, task) && !self.execution(&op.execution)?.discarded {
                others.insert(op.execution);
            }
        }
        others.remove(id);
        others.iter().map(|other| self.execution(other)).collect()
    }

    /// The execution that a grant was derived for, if it is a derived one.
    pub(super) fn maker(&self, jti: &str) -> Refusable<Option<Execution>> {
        if !jti.starts_with(DERIVED_PREFIX) {
            return Ok(None);
        }
        let executions: Vec<Execution> = self.tx.list(stream::EXECUTION)?;
        Ok(executions.into_iter().find(|e| e.authorized.contains(jti)))
    }

    /// Check that nothing has ended that `jti` was derived for. The ledger does not
    /// know: it may still be open there, but only for effects.
    pub(super) fn check_open(&self, jti: &str) -> Refusable<()> {
        let mut current = jti.to_owned();
        while let Some(maker) = self.maker(&current)? {
            if maker.state == ExecutionState::Ended {
                let id = maker.identity.branch.execution();
                let why = format!("grant {current} was closed with execution {id}");
                return Err(ActionableRefusal::new(RefusalCode::GrantSettled, why));
            }
            current = maker.grant_jti;
        }
        Ok(())
    }

    /// Grants that were derived for executions that have ended. Without those that effects
    /// need which can still be performed.
    pub(super) fn derived_and_over(&self) -> Refusable<BTreeSet<String>> {
        let mut over = BTreeSet::new();
        for execution in self.tx.list::<Execution>(stream::EXECUTION)? {
            if execution.state == ExecutionState::Ended {
                over.extend(execution.authorized);
            }
        }
        if over.is_empty() {
            return Ok(over);
        }
        for op in self.tx.list::<Operation>(stream::OPERATION)? {
            let is_pending = op.state == OperationState::Staged || op.state.is_open();
            if op.delegate || op.reversibility != EffectClass::Irreversible || !is_pending {
                continue;
            }
            let task: Option<Task> = self.tx.get(stream::TASK, op.task.as_str())?;
            if task.is_none_or(|task| task.state.is_final()) {
                continue;
            }
            // Closing one that this was taken out of would close it, too.
            let mut current = op.grant_jti;
            while let Some(maker) = self.maker(&current)? {
                over.remove(&current);
                current = maker.grant_jti;
            }
        }
        Ok(over)
    }

    /// Close the derived grants that nothing needs any more, as far as `task` has to do with
    /// them: those that were made for it, and those that it has used, which can come from
    /// another task that is long over.
    pub(super) fn close_derived(&mut self, task: &TaskId) -> Refusable<()> {
        let mut concerned = BTreeSet::new();
        let mut used = BTreeSet::new();
        for execution in self.tx.list::<Execution>(stream::EXECUTION)? {
            if execution.identity.task == *task {
                concerned.extend(execution.authorized);
                used.insert(execution.grant_jti);
            }
        }
        for op in self.tx.list::<Operation>(stream::OPERATION)? {
            if op.task == *task {
                used.insert(op.grant_jti);
            }
        }
        for mut current in used {
            while let Some(maker) = self.maker(&current)? {
                concerned.insert(current);
                current = maker.grant_jti;
            }
        }
        if concerned.is_empty() {
            return Ok(());
        }
        let over = self.derived_and_over()?;
        self.settle.extend(over.intersection(&concerned).cloned());
        Ok(())
    }

    pub(super) fn discard_staged(
        &mut self,
        of: impl Fn(&Operation) -> bool,
        reason: &str,
    ) -> Refusable<()> {
        for mut op in self.tx.list::<Operation>(stream::OPERATION)? {
            if op.state == OperationState::Staged && of(&op) {
                op.state = OperationState::Discarded;
                op.note = reason.into();
                self.tx.put(stream::OPERATION, &op.op_id, &op)?;
                self.settle.extend(op.reserved_jti);
            }
        }
        Ok(())
    }

    /// Return what is left of the budget of a task that is over.
    pub(super) fn close_grant(&mut self, task: &Task) {
        if task.owns_grant {
            self.settle.push(task.grant_jti.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ivm_proto::{AgentId, WagLedger};
    use serde_json::json;

    use super::*;
    use crate::DirBackend;
    use crate::engine::{Config, Layout};

    #[test]
    fn lowering_the_attempt_limit_holds_existing_failures_until_review() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti":"root","parent_jti":null,"tool_scopes":["shell"],
            "reversibility":"reversible","exp_unix":u64::MAX,"cost_cap_micro_usd":10});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(layout, Arc::new(backend), ledger, Config::default()).unwrap();
        let me = Caller {
            agent: AgentId::new("worker").unwrap(),
            operator: false,
        };
        let request = json!({"objective":"work","grant":{"parent_jti":"root",
            "tool_scopes":["shell"],"exp_unix":u64::MAX,
            "reversibility":"reversible","cost_cap_micro_usd":5}});
        let task = engine
            .register_task(&me, serde_json::from_value(request).unwrap())
            .unwrap();
        let claim = || engine.claim_task(&me).unwrap();
        for failed in 1..=2 {
            let active = claim().unwrap();
            let queued = engine
                .fail_task(&me, &task.id, active.epoch, "failed")
                .unwrap();
            assert_eq!(
                (queued.state, queued.failed_attempts),
                (TaskState::Queued, failed)
            );
        }
        let update = |max_attempts| {
            engine
                .update_task(
                    &me,
                    &task.id,
                    None,
                    Some(Constraints {
                        max_attempts,
                        ..Constraints::default()
                    }),
                )
                .unwrap()
        };
        assert_eq!(update(3).state, TaskState::Queued);
        let mut held = update(2);
        assert_eq!((held.state, held.failed_attempts), (TaskState::Held, 2));
        assert!(held.options.contains(&NextAction::AskHuman));
        assert!(claim().is_none());
        // Control for a queued record from an earlier version.
        held.state = TaskState::Queued;
        engine.change(|c| c.put_task(&mut held)).unwrap();
        assert!(claim().is_none());
        assert_eq!(engine.task(&task.id).unwrap().state, TaskState::Held);
        let operator = Caller {
            operator: true,
            ..me.clone()
        };
        engine
            .resolve_task(&operator, &task.id, ResolveTask::Retry, "reviewed")
            .unwrap();
        let retry = claim().unwrap();
        assert_eq!((retry.id, retry.failed_attempts), (task.id, 0));
    }

    #[test]
    fn what_came_of_a_schedule_is_not_noted_in_one_that_has_replaced_it() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti": "root", "parent_jti": null, "tool_scopes": ["shell"],
                           "reversibility": "reversible", "exp_unix": u64::MAX,
                           "cost_cap_micro_usd": 10});
        let grant: WagGrant = serde_json::from_value(grant).unwrap();
        ledger.issue_root(grant, 0).unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(layout, Arc::new(backend), ledger, Config::default()).unwrap();
        let caller = Caller {
            agent: AgentId::new("a").unwrap(),
            operator: false,
        };
        let put = || {
            let request = json!({"objective": "o", "grant": {
                "parent_jti": "root", "tool_scopes": ["shell"], "exp_unix": u64::MAX,
                "reversibility": "reversible", "cost_cap_micro_usd": 1}});
            let request = serde_json::from_value(request).unwrap();
            engine.put_schedule(&caller, "s", request, 1, None).unwrap()
        };
        let note = |schedule: &Schedule| {
            let failed = Err(invalid("too late"));
            engine
                .change(|c| Engine::note_registration(c, schedule, 1, failed))
                .unwrap();
            engine.schedules(&caller).unwrap().remove(0).last_error
        };
        let old = put();
        engine.delete_schedule(&caller, "s").unwrap();
        let new = put();
        assert_eq!(note(&old), None);
        // Control: what came of this one is.
        assert!(note(&new).unwrap().contains("too late"));
    }

    #[test]
    fn interrupted_registrations_keep_the_task_id_and_the_due_occurrence_reusable() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti":"root","parent_jti":null,"tool_scopes":["shell"],
            "reversibility":"reversible","exp_unix":u64::MAX,"cost_cap_micro_usd":10});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let open = |name: &str| {
            let backend = DirBackend::new(dir.path().join(name), ledger.clone()).unwrap();
            Engine::open(
                Layout::beside(ledger.path()),
                Arc::new(backend),
                ledger.clone(),
                Config::default(),
            )
            .unwrap()
        };
        let caller = Caller {
            agent: AgentId::new("a").unwrap(),
            operator: false,
        };
        let mut request: RegisterTask = serde_json::from_value(json!({"objective":"o","grant":{
            "parent_jti":"root","tool_scopes":["shell"],"exp_unix":u64::MAX,
            "reversibility":"reversible","cost_cap_micro_usd":5}}))
        .unwrap();
        let engine = open("before");
        engine
            .put_schedule(&caller, "once", request.clone(), 1, None)
            .unwrap();
        engine.spine.fail_next_write();
        assert!(engine.tick(1).is_err());
        assert_eq!(engine.schedules(&caller).unwrap()[0].next_unix, Some(1));
        assert!(engine.tasks(&caller).unwrap().is_empty());
        // A direct allocation survived but its task was never published.
        let mut orphan = ledger.status("root").unwrap().grant;
        orphan.parent_jti = Some("root".into());
        orphan.cost_cap_micro_usd = 5;
        orphan.jti = "task-grant:t".into();
        ledger.allocate_child(orphan, 1).unwrap();
        drop(engine);
        let engine = open("after");
        assert!(ledger.status("task-grant:t").unwrap().settled);
        request.id = Some(TaskId::new("t").unwrap());
        let task = engine.register_task(&caller, request.clone()).unwrap();
        assert_ne!(task.grant_jti, "task-grant:t");
        assert!(!ledger.status(&task.grant_jti).unwrap().settled);
        assert_eq!(
            engine
                .register_task(&caller, request)
                .unwrap_err()
                .refusal_code,
            RefusalCode::AlreadyExists
        );
        // Only the new grant identifies this task for implicit VM creation.
        assert_eq!(engine.claim_task(&caller).unwrap().unwrap().id, task.id);
        let mut spec: ivm_proto::VmSpec = serde_json::from_value(json!({
            "id":"retry","grant_jti":"task-grant:t","vcpus":1,"memory_bytes":1 << 20,"source":null
        }))
        .unwrap();
        assert!(engine.create_vm(&caller, &spec, None).is_err());
        spec.grant_jti = task.grant_jti.clone();
        let created = engine.create_vm(&caller, &spec, None).unwrap();
        assert_eq!(created.identity.task, task.id);
        engine.tick(2).unwrap();
        let schedule = engine.schedules(&caller).unwrap().remove(0);
        assert_eq!(schedule.next_unix, None);
        let last = schedule.last_task.unwrap();
        assert_ne!(last, task.id);
        let reader = crate::spine::hot::Reader::open(engine.layout().spine()).unwrap();
        let seq = |stream, key| reader.get(stream, key).unwrap().unwrap().seq;
        assert_eq!(
            seq(stream::TASK, last.as_str()),
            seq(stream::SCHEDULE, "once")
        );
        engine.tick(3).unwrap();
        assert_eq!(engine.tasks(&caller).unwrap().len(), 2);
        assert_eq!(ledger.status("root").unwrap().reserved_micro_usd, 10);
    }

    #[test]
    fn a_schedule_ends_with_the_last_time_that_there_is() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti": "root", "parent_jti": null, "tool_scopes": ["shell"],
                           "reversibility": "reversible", "exp_unix": u64::MAX,
                           "cost_cap_micro_usd": 10});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(layout, Arc::new(backend), ledger, Config::default()).unwrap();
        let caller = Caller {
            agent: AgentId::new("a").unwrap(),
            operator: false,
        };
        let request = json!({"objective": "o", "grant": {
            "parent_jti": "root", "tool_scopes": ["shell"], "exp_unix": u64::MAX,
            "reversibility": "reversible", "cost_cap_micro_usd": 1}});
        let request: RegisterTask = serde_json::from_value(request).unwrap();
        let first = u64::MAX - 5;
        engine
            .put_schedule(&caller, "s", request, first, Some(5))
            .unwrap();
        let next = || engine.schedules(&caller).unwrap().remove(0).next_unix;
        let registered = || engine.tasks(&caller).unwrap().len();
        // Control: as long as there is a next time, it is due then.
        engine.tick(first).unwrap();
        assert_eq!((next(), registered()), (Some(u64::MAX), 1));
        for _ in 0..2 {
            engine.tick(u64::MAX).unwrap();
            assert_eq!((next(), registered()), (None, 2));
        }
    }
}
