// SPDX-License-Identifier: Apache-2.0
//! The 12 operations.
//!
//! Each call has a number. A call that is repeated with the same number has the
//! same outcome, and no further effect. Whatever takes time is done between two
//! transactions: the first records that the call is being made, and the second
//! what came of it.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{MutexGuard, PoisonError};

use ivm_proto::intent::{
    ArtifactPayload, AuthorizePayload, CancelPayload, CapabilityInfo, ObservePayload,
    SuspendPayload,
};
use ivm_proto::{
    ActionableRefusal, CapabilityId, EffectClass, ExecutionId, IntentFrame, IntentOp,
    IntentOutcome, RefusalCode, Reversibility, Sha256Digest, TaskId, Verdict, WagError, WagGrant,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::experience::Judgment;
use super::model::*;
use super::tasks::{Ending, check_deadline, check_epoch};
use super::{Caller, Change, Engine, Refusable, effects, internal, invalid, not_found};
use crate::capability::{CallPermit, Capability, ExternalCall, PerformError, Performed};
use crate::state::now_unix;

/// Calls whose outcomes are kept, for each execution.
const REMEMBERED_CALLS: u64 = 256;

/// Of the names of grants that executions have derived. The name of the call
/// follows, so this includes the prefix of those.
pub(super) const DERIVED_PREFIX: &str = "sub-";

/// A call that has passed all checks.
pub(super) struct Context {
    spine_epoch: u64,
    pub(super) execution: Execution,
    pub(super) task: Task,
    caller: Caller,
    request: Sha256Digest,
    /// The same for each repetition of the call.
    pub(super) op_id: String,
    /// What earlier attempts at the call were charged.
    paid_micro_usd: u64,
    /// What this attempt was charged without that being recorded with the call.
    unrecorded_micro_usd: Cell<u64>,
    payment_head: Cell<Option<ivm_proto::LedgerHead>>,
    /// Where the ledger was right before this attempt was charged, and what was spent of the
    /// grant by then. Tells whether it has the payment if the head after that is not known.
    payment_floor: Cell<Option<(ivm_proto::LedgerHead, u64)>>,
}

/// Retry the second transaction without repeating the external operation.
pub(super) struct Completion {
    spine_epoch: u64,
    request: Sha256Digest,
    result: Refusable<(IntentOutcome, Option<Sha256Digest>)>,
    paid_before: u64,
    unrecorded: u64,
    payment_head: Option<ivm_proto::LedgerHead>,
    payment_floor: Option<(ivm_proto::LedgerHead, u64)>,
}

enum Preparation {
    None,
    Submission(Refusable<super::recorder::PreparedTree>),
    ResumeChecked,
}

enum Step {
    CheckResume(ivm_proto::VmId),
    /// Nothing is left to do.
    Done(IntentOutcome),
    Replay(Call),
    /// The effect, or whatever takes time, comes after the transaction.
    Perform(Box<Context>),
}

fn payload<T: DeserializeOwned>(frame: &IntentFrame) -> Refusable<T> {
    serde_json::from_slice(&frame.payload_bytes)
        .map_err(|e| invalid(format!("payload of {}: {e}", frame.intent_op.name())))
}

fn call_key(execution: &ExecutionId, seq: u64) -> String {
    // Padded, so that keys are in the order of the numbers.
    format!("{execution}/{seq:020}")
}

/// Names a call, and with it its effect and its grant.
fn op_id(execution: &ExecutionId, seq: u64, request: &Sha256Digest) -> String {
    let digest = Sha256Digest::of(format!("{execution}/{seq}/{request}").as_bytes());
    format!("{}{}", effects::PREFIX, &digest.to_string()[..32])
}

impl Engine {
    /// Do what `frame` asks for.
    pub fn call(&self, caller: &Caller, frame: &IntentFrame) -> Refusable<IntentOutcome> {
        self.call_unexplained(caller, frame).map_err(|refusal| {
            if matches!(
                refusal.refusal_code,
                RefusalCode::IdentityMismatch | RefusalCode::PermissionDenied
            ) {
                return refusal;
            }
            let execution = self
                .spine
                .get::<Execution>(stream::EXECUTION, frame.execution_id.as_str());
            match execution {
                // Nobody else learns anything about it, whatever the frame was refused for.
                Ok(Some(e)) if caller.operator || e.identity.agent == caller.agent => {
                    self.explain(refusal, Some(&e.identity.task), Some(&e.grant_jti))
                }
                _ => refusal,
            }
        })
    }

    /// Add what the caller needs to decide what to do next: the epoch of the
    /// task, and what is left of the budget.
    pub(super) fn explain(
        &self,
        mut refusal: ActionableRefusal,
        task: Option<&TaskId>,
        grant_jti: Option<&str>,
    ) -> ActionableRefusal {
        let task = task.and_then(|id| self.spine.get::<Task>(stream::TASK, id.as_str()).ok()?);
        if let Some(task) = &task {
            refusal.current_epoch.get_or_insert(task.epoch);
        }
        let jti = grant_jti.or(task.as_ref().map(|t| t.grant_jti.as_str()));
        if refusal.remaining_budget_micro_usd.is_none()
            && let Some(status) = jti.and_then(|jti| self.ledger.status(jti).ok())
        {
            refusal.remaining_budget_micro_usd = Some(status.available_micro_usd());
        }
        refusal
    }

    fn call_unexplained(&self, caller: &Caller, frame: &IntentFrame) -> Refusable<IntentOutcome> {
        frame.check().map_err(|e| invalid(e.to_string()))?;
        let request = frame.digest().map_err(|e| invalid(e.to_string()))?;
        if !matches!(frame.intent_op, IntentOp::Discover | IntentOp::Observe) {
            // A repetition is only told that it was done, so what had to wait is done first.
            self.settle_left_over()?;
            self.retry_completion(caller, frame, request)?;
        }
        // Keep the state transition and backend work under the same VM lock.
        // Suspend must seal the workspace only after an edit has finished or
        // rolled back. Resume must leave a capacity refusal retryable.
        if matches!(frame.intent_op, IntentOp::Suspend | IntentOp::Resume) {
            let vm = self.change(|c| {
                Ok(c.execution(&frame.execution_id)?
                    .identity
                    .branch
                    .vm()
                    .clone())
            })?;
            return self.with_vm(&vm, || {
                self.dispatch_intent(caller, frame, request, Preparation::None)
            });
        }
        // A local submission captures the same quiescent tree as exec and
        // destroy. Never wait for the VM lock while holding the Spine writer.
        if frame.intent_op == IntentOp::Submit {
            let execution = self.change(|c| c.execution(&frame.execution_id))?;
            let vm = execution.identity.branch.vm();
            if caller.operator || caller.agent == execution.identity.agent {
                return self.with_vm(vm, || {
                    // Even a duplicate submission from before a handoff must
                    // be fenced before reading the successor's workspace.
                    self.change(|c| {
                        let task = c.task(&execution.identity.task)?;
                        c.check_clean_scope(caller, &task, &execution)?;
                        if task.handoff.is_some() {
                            check_epoch(&task, execution.identity.epoch)?;
                        }
                        Ok(())
                    })?;
                    let tree = self.prepare_tree(vm).map(|mut tree| {
                        self.cas
                            .capture(&mut tree.batch, "source", &frame.payload_bytes);
                        tree
                    });
                    self.dispatch_intent(caller, frame, request, Preparation::Submission(tree))
                });
            }
        }
        self.dispatch_intent(caller, frame, request, Preparation::None)
    }

    fn dispatch_intent(
        &self,
        caller: &Caller,
        frame: &IntentFrame,
        request: Sha256Digest,
        prepared: Preparation,
    ) -> Refusable<IntentOutcome> {
        let mut told = None;
        let name = op_id(&frame.execution_id, frame.call_seq, &request);
        let step = self.change_with_recovery(
            |c| self.begin(c, caller, frame, request, &mut told, prepared),
            |step| {
                self.forget_pending(&name);
                // A durable marker has no worker. Use the normal retryable
                // completion path, preserving paid credit and accepted commits.
                if let Step::Perform(context) = step {
                    let error = ActionableRefusal::unmeasurable("the call could not start");
                    let _ = self.finish(&context, frame, Err(error));
                }
            },
        )?;
        self.forget_pending(&name);
        if let Some((capability, external_ref)) = told
            && let Some(capability) = self.capabilities.get(&capability)
        {
            capability.cancel(&external_ref);
        }
        let context =
            match step {
                Step::CheckResume(vm) => {
                    // Backend I/O must run outside the Spine writer. Recheck the
                    // epoch, policy and sequence before publishing the outcome.
                    let parked = self.backend.persistent_suspension(&vm);
                    if parked {
                        self.backend
                            .resume(&vm)
                            .map_err(|e| super::refusal_of(&e))?;
                    }
                    let result =
                        self.dispatch_intent(caller, frame, request, Preparation::ResumeChecked);
                    if parked
                        && result.is_err()
                        && self
                            .change(|c| {
                                Ok(c.execution(&frame.execution_id)?.state
                                    == ExecutionState::Suspended)
                            })
                            .unwrap_or(false)
                    {
                        self.backend
                            .suspend(&vm)
                            .map_err(|e| super::refusal_of(&e))?;
                    }
                    return result;
                }
                Step::Done(outcome) => return Ok(outcome),
                Step::Replay(call) => return self.replay(call),
                Step::Perform(context) => context,
            };
        let result = catch_unwind(AssertUnwindSafe(|| self.perform(&context, frame)))
            .unwrap_or_else(|_| Err(internal(format!("{} panicked", frame.intent_op.name()))));
        self.finish(&context, frame, result)
    }

    /// The first transaction.
    fn begin(
        &self,
        c: &mut Change<'_, '_>,
        caller: &Caller,
        frame: &IntentFrame,
        request: Sha256Digest,
        told: &mut Option<(CapabilityId, String)>,
        prepared: Preparation,
    ) -> Refusable<Step> {
        use IntentOp::*;
        let op = frame.intent_op;
        let id = &frame.execution_id;
        let execution = c.execution(id)?;
        let task = c.task(&execution.identity.task)?;
        let epoch = task.epoch;
        let refuse = |code, why: String| Err(ActionableRefusal::new(code, why).at(epoch));
        if !caller.operator && execution.identity.agent != caller.agent {
            let why = format!("execution {id} belongs to another agent");
            return refuse(RefusalCode::IdentityMismatch, why);
        }
        c.check_clean_scope(caller, &task, &execution)?;
        if op == Discover {
            return self.discover(&execution).map(Step::Done);
        }
        if op == Observe {
            let state = self.observe(
                c,
                &execution,
                &task,
                payload(frame)?,
                !caller.operator && task.clean_claim(caller),
            )?;
            return Ok(Step::Done(IntentOutcome::Observed { state }));
        }

        // A repetition gets its answer whatever has changed since.
        let key = call_key(id, frame.call_seq);
        let mut interrupted = false;
        let mut paid_micro_usd = 0;
        if let Some(call) = c.tx.get::<Call>(stream::CALL, &key)? {
            if call.request != request {
                let why = format!("call {} was another request", frame.call_seq);
                return refuse(RefusalCode::SequenceConflict, why);
            }
            if call.outcome.is_some() || call.refusal.is_some() {
                return Ok(Step::Replay(call));
            }
            if call.run == self.run {
                let why = format!("call {} is being made", frame.call_seq);
                return refuse(RefusalCode::InProgress, why);
            }
            // The host went down in the middle of it, or it was refused by whoever was to do it.
            interrupted = true;
            paid_micro_usd = call.paid_micro_usd;
        }
        if op != Cancel {
            c.check_running()?;
        }
        if op == Commit && interrupted {
            let wanted: ArtifactPayload = payload(frame)?;
            let is_it = |accepted: &Accepted| {
                accepted.execution == wanted.execution && accepted.artifact == wanted.artifact
            };
            if task.accepted.as_ref().is_some_and(is_it) {
                // The first transaction has accepted the result, and has ended the execution
                // with it. Only the report on the effects is missing.
                let call = Call {
                    request,
                    run: self.run.clone(),
                    outcome: None,
                    output: None,
                    refusal: None,
                    paid_micro_usd,
                };
                c.tx.put(stream::CALL, &key, &call)?;
                return Ok(Step::Perform(Box::new(Context {
                    spine_epoch: c.tx.epoch(),
                    op_id: op_id(id, frame.call_seq, &request),
                    execution,
                    task,
                    caller: caller.clone(),
                    request,
                    paid_micro_usd,
                    unrecorded_micro_usd: Cell::new(0),
                    payment_head: Cell::new(None),
                    payment_floor: Cell::new(None),
                })));
            }
        }
        if op != Reconcile {
            check_epoch(&task, frame.epoch_id)?;
            check_epoch(&task, execution.identity.epoch)?;
        } else if !caller.operator {
            // It is about all that was asked for on behalf of the task, also by others.
            check_works_on(&execution, &task)?;
        }
        if execution.rolling_back && !matches!(op, Cancel | Reconcile) {
            let why = format!("the VM of execution {id} is being put back");
            return refuse(RefusalCode::WrongState, why);
        }
        match execution.state {
            ExecutionState::Active => {}
            ExecutionState::Suspended if matches!(op, Resume | Cancel | Reconcile) => {}
            ExecutionState::Suspended => {
                let why = format!("execution {id} is suspended: {}", execution.reason);
                return refuse(RefusalCode::Suspended, why);
            }
            ExecutionState::Ended if op == Reconcile => {}
            ExecutionState::Ended => {
                let why = format!("execution {id} has ended: {}", execution.reason);
                return refuse(RefusalCode::WrongState, why);
            }
        }
        if !task.state.is_active() && op != Reconcile {
            let why = format!("task {} is {:?}: {}", task.id, task.state, task.reason);
            return refuse(RefusalCode::WrongState, why);
        }
        // One that was paid for keeps its number until it has an outcome.
        if frame.call_seq <= execution.last_seq && paid_micro_usd == 0 {
            let last = execution.last_seq;
            let why = format!("the number has to be greater than {last}");
            return refuse(RefusalCode::SequenceConflict, why);
        }

        if matches!(op, Invoke | Delegate | Authorize) {
            check_deadline(&task, c.now)?;
            let lineage = self.lineage(&execution.grant_jti)?;
            self.check_may_spend(c, caller, &lineage)?;
        }
        let mut context = Context {
            spine_epoch: c.tx.epoch(),
            op_id: op_id(id, frame.call_seq, &request),
            execution,
            task,
            caller: caller.clone(),
            request,
            paid_micro_usd,
            unrecorded_micro_usd: Cell::new(0),
            payment_head: Cell::new(None),
            payment_floor: Cell::new(None),
        };
        let done = match op {
            Discover | Observe => return Err(internal("read intent reached dispatch")),
            Invoke => {
                let capability = self.capability(&context, frame, false)?;
                if capability.info().reversibility == EffectClass::Irreversible {
                    Some(self.stage(c, &context, frame, &*capability)?)
                } else {
                    None
                }
            }
            Delegate => {
                self.capability(&context, frame, true)?;
                None
            }
            Authorize => Some(self.derive_grant(c, &mut context, frame)?),
            Suspend => Some(suspend(c, &mut context, payload(frame)?)?),
            Resume
                if context.execution.state == ExecutionState::Suspended
                    && !matches!(prepared, Preparation::ResumeChecked) =>
            {
                return Ok(Step::CheckResume(
                    context.execution.identity.branch.vm().clone(),
                ));
            }
            Resume => Some(resume(c, &mut context)?),
            Cancel => Some(cancel(c, &mut context, payload(frame)?, told)?),
            Submit => {
                let Preparation::Submission(tree) = prepared else {
                    return Err(internal("submission has no workspace"));
                };
                let batch = tree?;
                let artifact = Sha256Digest::of(&frame.payload_bytes);
                let mut record =
                    crate::cas::FlightRecord::new(&context.task, "vm.submit", "submitted")
                        .branch(&context.execution);
                record.artifact = Some(artifact);
                self.stage_tree(c, record, batch)?.append(c)?;
                self.artifacts.put(&frame.payload_bytes)?;
                let source = Source::Execution;
                let task = &mut context.task;
                c.submit(task, id, artifact, source, "submitted")?;
                Some(IntentOutcome::Submitted { artifact })
            }
            Verify => {
                let wanted: ArtifactPayload = payload(frame)?;
                let submission = c.submission(&context.task, &wanted)?;
                // A judgment is final. Only the lack of one can be made up for.
                let judged = matches!(submission.verdict, Verdict::Pass | Verdict::Fail);
                judged.then_some(IntentOutcome::Verified {
                    artifact: submission.artifact,
                    verdict: submission.verdict,
                    evidence: submission.evidence,
                })
            }
            Commit => {
                if !context.execution.identity.branch.may_commit() {
                    let why = format!("execution {id} is a branch, which cannot commit");
                    return refuse(RefusalCode::UncommittedBranch, why);
                }
                let wanted: ArtifactPayload = payload(frame)?;
                c.accept(&mut context.task, &wanted, self)?;
                None
            }
            Reconcile => None,
        };
        let call = Call {
            request,
            run: self.run.clone(),
            outcome: done.as_ref().map(encode).transpose()?,
            output: None,
            refusal: None,
            paid_micro_usd,
        };
        c.tx.put(stream::CALL, &key, &call)?;
        match done {
            Some(outcome) => {
                c.advance(id, frame.call_seq)?;
                Ok(Step::Done(outcome))
            }
            None => Ok(Step::Perform(Box::new(context))),
        }
    }

    /// What happens between the two transactions.
    fn perform(
        &self,
        context: &Context,
        frame: &IntentFrame,
    ) -> Refusable<(IntentOutcome, Option<Sha256Digest>)> {
        let outcome = match frame.intent_op {
            IntentOp::Invoke => {
                let capability = self.capability(context, frame, false)?;
                let output = self.invoke(context, frame, &*capability)?;
                let stored = self
                    .artifacts
                    .put(&output)
                    .map_err(|e| unconfirmed(format!("its output was lost: {e}")))?;
                return Ok((IntentOutcome::Completed { output }, Some(stored)));
            }
            IntentOp::Delegate => {
                let capability = self.capability(context, frame, true)?;
                self.delegate(context, frame, &*capability)?;
                IntentOutcome::Delegated {
                    op_id: context.op_id.clone(),
                }
            }
            IntentOp::Verify => self.judge(&context.task, &payload(frame)?)?,
            IntentOp::Commit => {
                let wanted: ArtifactPayload = payload(frame)?;
                IntentOutcome::Committed {
                    artifact: wanted.artifact,
                    effects: self.perform_accepted(&context.task.id)?,
                }
            }
            IntentOp::Reconcile => IntentOutcome::Reconciled {
                effects: self.reconcile_task(&context.task.id)?,
            },
            _ => return Err(internal("unexpected deferred operation")),
        };
        Ok((outcome, None))
    }

    /// The second transaction.
    fn finish(
        &self,
        context: &Context,
        frame: &IntentFrame,
        result: Refusable<(IntentOutcome, Option<Sha256Digest>)>,
    ) -> Refusable<IntentOutcome> {
        let id = &frame.execution_id;
        let key = call_key(id, frame.call_seq);
        let mut completion = Completion {
            spine_epoch: context.spine_epoch,
            request: context.request,
            result,
            paid_before: context.paid_micro_usd,
            unrecorded: context.unrecorded_micro_usd.get(),
            payment_head: context.payment_head.get(),
            payment_floor: context.payment_floor.get(),
        };
        let mut committed = false;
        if let Err(e) = self.change_with_recovery(
            |c| self.record_completion(c, frame, &completion),
            |()| committed = true,
        ) {
            if committed || e.refusal_code == RefusalCode::StaleEpoch {
                return Err(e);
            }
            // The bytes themselves are already in the artifact store.
            if let Ok((IntentOutcome::Completed { output }, Some(_))) = &mut completion.result {
                *output = Vec::new();
            }
            self.completions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, completion);
            return Err(e);
        }
        completion.result.map(|(outcome, _)| outcome)
    }

    fn retry_completion(
        &self,
        caller: &Caller,
        frame: &IntentFrame,
        request: Sha256Digest,
    ) -> Refusable<()> {
        let key = call_key(&frame.execution_id, frame.call_seq);
        let mut pending = self.completions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(done) = pending.get(&key).filter(|done| done.request == request) else {
            return Ok(());
        };
        self.change(|c| {
            let execution = c.execution(&frame.execution_id)?;
            if !caller.operator && execution.identity.agent != caller.agent {
                return Err(ActionableRefusal::new(
                    RefusalCode::IdentityMismatch,
                    "the execution belongs to another agent",
                ));
            }
            c.check_clean_scope(caller, &c.task(&execution.identity.task)?, &execution)?;
            // A reload after an index failure can already have the completed row.
            let marker = c.tx.get::<Call>(stream::CALL, &key)?;
            if marker.is_some_and(|m| {
                m.run == self.run
                    && m.request == request
                    && m.outcome.is_none()
                    && m.refusal.is_none()
            }) {
                self.record_completion(c, frame, done)?;
            }
            Ok(())
        })?;
        pending.remove(&key);
        Ok(())
    }

    fn record_completion(
        &self,
        c: &mut Change<'_, '_>,
        frame: &IntentFrame,
        done: &Completion,
    ) -> Refusable<()> {
        let id = &frame.execution_id;
        let key = call_key(id, frame.call_seq);
        // Rollover can retire this execution while a capability is outside
        // the writer. Never recreate a discarded call from its late answer.
        // An unrecorded charge must still be reconciled on the error path.
        if c.tx.epoch() != done.spine_epoch
            && done.unrecorded == 0
            && !matches!(frame.intent_op, IntentOp::Commit | IntentOp::Reconcile)
        {
            let identity = c.execution(id)?.identity;
            check_epoch(&c.task(&identity.task)?, identity.epoch)?;
        }
        match &done.result {
            Ok((outcome, output)) => {
                let recorded = match outcome {
                    // It is stored as an artifact.
                    IntentOutcome::Completed { .. } => {
                        IntentOutcome::Completed { output: Vec::new() }
                    }
                    other => other.clone(),
                };
                let call = Call {
                    request: done.request,
                    run: self.run.clone(),
                    outcome: Some(encode(&recorded)?),
                    output: *output,
                    refusal: None,
                    paid_micro_usd: 0,
                };
                c.tx.put(stream::CALL, &key, &call)?;
                c.advance(id, frame.call_seq)
            }
            Err(refusal)
                if refusal.refusal_code == RefusalCode::OutcomeUnknown
                    && matches!(frame.intent_op, IntentOp::Invoke | IntentOp::Delegate) =>
            {
                // It may have had its effect, so a repetition is told the same.
                let call = Call {
                    request: done.request,
                    run: self.run.clone(),
                    outcome: None,
                    output: None,
                    refusal: Some(refusal.clone()),
                    paid_micro_usd: 0,
                };
                c.tx.put(stream::CALL, &key, &call)?;
                c.advance(id, frame.call_seq)
            }
            Err(_) => {
                // The call can be made again. If it was paid for, that is remembered with the
                // request that it was for.
                let mut call: Option<Call> = c.tx.get(stream::CALL, &key)?;
                if done.unrecorded > 0 {
                    let grant_jti = c.execution(id)?.grant_jti;
                    self.check_paid(done, &grant_jti)?;
                    self.note_ledger(c)?;
                    // The call credit and execution cost are one log record.
                    // Apply the delta only to the original credit balance.
                    let target = done
                        .paid_before
                        .checked_add(done.unrecorded)
                        .ok_or_else(|| internal("call credit overflow"))?;
                    let recorded = call
                        .as_ref()
                        .map_or(done.paid_before, |row| row.paid_micro_usd);
                    if recorded == done.paid_before {
                        c.add_cost(id, done.unrecorded)?;
                        if let Some(row) = &mut call {
                            row.paid_micro_usd = target;
                        }
                    } else if recorded != target {
                        return Err(ActionableRefusal::unmeasurable("unexpected call credit"));
                    }
                }
                // `begin` has accepted the result that a commit is about, and has ended the
                // execution with it. Only with this can the report still be asked for.
                let is_accepted = frame.intent_op == IntentOp::Commit;
                match call.filter(|call| is_accepted || call.paid_micro_usd > 0) {
                    Some(mut call) => {
                        call.run.clear();
                        c.tx.put(stream::CALL, &key, &call)?;
                        // Whoever counts on from here must not get that number.
                        c.advance(id, frame.call_seq)?;
                    }
                    None => c.tx.delete(stream::CALL, &key),
                }
                Ok(())
            }
        }
    }

    /// Check that the ledger still has the payment that `done` was charged under `grant_jti`.
    fn check_paid(&self, done: &Completion, grant_jti: &str) -> Refusable<()> {
        if let Some(paid) = &done.payment_head {
            return Ok(self.ledger.verify_extends(paid)?);
        }
        // It has permitted the charge, but could not be read right after that.
        let (before, spent) = done.payment_floor.as_ref().ok_or_else(|| {
            ActionableRefusal::unmeasurable("cannot confirm the payment position")
        })?;
        self.ledger.verify_extends(before)?;
        let expected = spent
            .checked_add(done.unrecorded)
            .ok_or_else(|| internal("payment overflow"))?;
        // What was spent never gets less.
        if self.ledger.status(grant_jti)?.spent_micro_usd < expected {
            let why = "the ledger does not have the payment any more";
            return Err(ActionableRefusal::unmeasurable(why));
        }
        Ok(())
    }

    fn replay(&self, call: Call) -> Refusable<IntentOutcome> {
        if let Some(refusal) = call.refusal {
            return Err(refusal);
        }
        let outcome = call.outcome.unwrap_or_default();
        let mut outcome: IntentOutcome = serde_json::from_value(outcome).map_err(|e| {
            ActionableRefusal::unmeasurable(format!("a recorded outcome is not understood: {e}"))
        })?;
        if let (IntentOutcome::Completed { output }, Some(stored)) = (&mut outcome, &call.output) {
            *output = self.artifacts.get(stored)?;
        }
        Ok(outcome)
    }

    // Reading.

    fn discover(&self, execution: &Execution) -> Refusable<IntentOutcome> {
        let grant = self.ledger.status(&execution.grant_jti)?.grant;
        let infos = self.capabilities.values().map(|c| c.info());
        let covered = infos.filter(|i| {
            grant
                .check_permits(i.id.as_str(), i.reversibility.into())
                .is_ok()
        });
        Ok(IntentOutcome::Discovered {
            capabilities: covered.collect(),
        })
    }

    fn observe(
        &self,
        c: &Change<'_, '_>,
        execution: &Execution,
        task: &Task,
        what: ObservePayload,
        clean: bool,
    ) -> Refusable<Value> {
        Ok(match what {
            ObservePayload::Execution => json!(execution),
            ObservePayload::Task => {
                check_works_on(execution, task)?;
                json!(task)
            }
            ObservePayload::Submissions => {
                check_works_on(execution, task)?;
                json!(c.submissions(task)?)
            }
            ObservePayload::Operation { op_id } => {
                let op = c.operation(task, &op_id)?;
                if clean && op.epoch != task.epoch {
                    return Err(super::reuse::withheld());
                }
                // What has become of its own ones is always for it.
                if op.execution != *execution.identity.branch.execution() {
                    check_works_on(execution, task)?;
                }
                let submission: Option<Submission> = match &op.result {
                    Some(artifact) => {
                        let key = Submission::key(&op.execution, artifact);
                        c.tx.get(stream::SUBMISSION, &key)?
                    }
                    None => None,
                };
                let verdict = submission.map(|s| s.verdict);
                let mut state = json!({"operation": op, "verdict": verdict});
                if self.egress.contains(&op.capability)
                    && op.state == OperationState::Performed
                    && op.origin == Origin::Agent
                    && !op.delegate
                    && op.execution == *execution.identity.branch.execution()
                    && let Some(result) = op.result
                {
                    let mut output = self.artifacts.get(&result)?;
                    // Check against the current host credentials too, in case
                    // the service changed since this result was recorded.
                    ivm_devices::redact(&mut output, self.egress.secrets());
                    state["output"] = Value::String(String::from_utf8(output).map_err(|_| {
                        ActionableRefusal::unmeasurable("invalid egress response text")
                    })?);
                }
                state
            }
            ObservePayload::Artifact { artifact } => {
                check_works_on(execution, task)?;
                let submissions: Vec<Submission> = c.tx.list(stream::SUBMISSION)?;
                let is_it = |s: &Submission| s.task == task.id && s.artifact == artifact;
                if clean
                    && !submissions
                        .iter()
                        .any(|s| is_it(s) && s.epoch == task.epoch)
                {
                    return Err(super::reuse::withheld());
                }
                if !submissions.iter().any(is_it) {
                    let why = format!("artifact {artifact} was not submitted for this task");
                    return Err(not_found(why));
                }
                json!(self.artifacts.get(&artifact)?)
            }
        })
    }

    // Using capabilities.

    /// The capability that `frame` names, if the execution may use it that way.
    fn capability(
        &self,
        context: &Context,
        frame: &IntentFrame,
        delegate: bool,
    ) -> Refusable<std::sync::Arc<dyn Capability>> {
        let id = frame
            .capability_id
            .as_ref()
            .ok_or_else(|| invalid("missing capability"))?;
        if self.egress.contains(id) {
            self.egress.check_request(
                &context.execution.identity,
                &context.caller.agent,
                &frame.payload_bytes,
            )?;
        }
        let found = self.capabilities.get(id);
        let found = found.ok_or_else(|| not_found(format!("there is no capability {id}")))?;
        let info = found.info();
        if info.delegate != delegate {
            let op = if info.delegate { "delegate" } else { "invoke" };
            return Err(invalid(format!("the operation for {id} is {op}")));
        }
        if frame.reversibility < info.reversibility {
            let why = format!(
                "{id} is {:?}, not {:?}",
                info.reversibility, frame.reversibility
            );
            return Err(ActionableRefusal::new(RefusalCode::EffectUnderstated, why));
        }
        let status = self.ledger.status(&context.execution.grant_jti)?;
        status.check_usable(now_unix())?;
        status
            .grant
            .check_permits(id.as_str(), info.reversibility.into())?;
        Ok(found.clone())
    }

    /// Record an irreversible effect, and set aside what it costs.
    fn stage(
        &self,
        c: &mut Change<'_, '_>,
        context: &Context,
        frame: &IntentFrame,
        capability: &dyn Capability,
    ) -> Refusable<IntentOutcome> {
        let info = capability.info();
        let op_id = &context.op_id;
        let request = self.artifacts.put(&frame.payload_bytes)?;
        let op = Operation {
            op_id: op_id.clone(),
            execution: frame.execution_id.clone(),
            task: context.task.id.clone(),
            epoch: context.task.epoch,
            capability: info.id.clone(),
            origin: Origin::Agent,
            delegate: false,
            reversibility: info.reversibility,
            cost_micro_usd: info.cost_micro_usd,
            grant_jti: context.execution.grant_jti.clone(),
            reserved_jti: Some(op_id.clone()),
            request,
            state: OperationState::Staged,
            external_ref: None,
            callback_sha256: None,
            result: None,
            note: "held until its execution is accepted".into(),
            attempts: 0,
            messages: 0,
            asked: 0,
            poll_wanted: false,
            needs_input: false,
        };
        c.tx.put(stream::OPERATION, op_id, &op)?;
        let grant = WagGrant {
            jti: op_id.clone(),
            parent_jti: Some(context.execution.grant_jti.clone()),
            tool_scopes: [info.id.as_str().to_owned()].into(),
            reversibility: Reversibility::Irreversible,
            exp_unix: self
                .ledger
                .status(&context.execution.grant_jti)?
                .grant
                .exp_unix,
            cost_cap_micro_usd: info.cost_micro_usd,
        };
        self.allocate(c, frame, grant)?;
        Ok(IntentOutcome::Staged {
            op_id: op_id.clone(),
        })
    }

    /// Allocate a grant that is named after the call `frame` it is for. If it exists, the
    /// call could not be recorded before. One that was closed since is of no use any more.
    fn allocate(&self, c: &Change<'_, '_>, frame: &IntentFrame, grant: WagGrant) -> Refusable<()> {
        // An older ledger does not know what was set aside since.
        self.check_anchor(c)?;
        let jti = grant.jti.clone();
        // The ledger has it before the log has the call, which can still fail.
        let made_for = (frame.execution_id.clone(), frame.call_seq);
        self.pending_grants().insert(jti.clone(), made_for);
        match self.ledger.allocate_child(grant.clone(), now_unix()) {
            Err(WagError::DuplicateGrant { .. })
                if self
                    .ledger
                    .status(&jti)
                    .is_ok_and(|found| found.grant == grant && !found.settled) =>
            {
                Ok(())
            }
            other => Ok(other?),
        }
    }

    fn pending_grants(&self) -> MutexGuard<'_, BTreeMap<String, (ExecutionId, u64)>> {
        self.pending_grants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Note that the log has the call `op_id`, and with it whatever grant was made for it.
    fn forget_pending(&self, op_id: &str) {
        let mut pending = self.pending_grants();
        pending.remove(op_id);
        pending.remove(&format!("{DERIVED_PREFIX}{op_id}"));
    }

    /// Give back what was set aside for calls that could not be recorded. As long as a call can
    /// still be repeated, it needs its grant. Returns whether there is one of these left.
    pub(super) fn settle_unrecorded(&self) -> Refusable<bool> {
        let pending = self.pending_grants().clone();
        if pending.is_empty() {
            return Ok(false);
        }
        let mut lost = Vec::new();
        let mut is_left = false;
        // Nobody is in the middle of making one meanwhile.
        self.change(|c| {
            let Ok(grants) = self.ledger.grants() else {
                // Nothing can be closed either.
                is_left = true;
                return Ok(());
            };
            for (jti, (id, seq)) in &pending {
                let execution: Option<Execution> = c.tx.get(stream::EXECUTION, id.as_str())?;
                let is_used = c.tx.get::<Operation>(stream::OPERATION, jti)?.is_some()
                    || execution
                        .as_ref()
                        .is_some_and(|e| e.authorized.contains(jti));
                let is_open = grants.iter().any(|g| g.grant.jti == *jti && !g.settled);
                if is_used || !is_open {
                    self.pending_grants().remove(jti);
                } else if execution
                    .is_none_or(|e| e.state == ExecutionState::Ended || e.last_seq >= *seq)
                {
                    lost.push(jti.clone());
                } else {
                    is_left = true;
                }
            }
            Ok(())
        })?;
        for jti in lost {
            // If it cannot be closed, that is noted.
            self.settle_or_note(&jti);
            self.pending_grants().remove(&jti);
        }
        Ok(is_left)
    }

    /// Have the ledger permit a call, and charge what earlier attempts at it were not charged.
    ///
    /// Whether the execution may still act is checked in the same transaction, as it can have
    /// been dropped since the call was admitted. Nothing is charged then.
    pub(super) fn charge(
        &self,
        context: &Context,
        frame: &IntentFrame,
        info: &CapabilityInfo,
    ) -> Refusable<CallPermit> {
        let due = info.cost_micro_usd.saturating_sub(context.paid_micro_usd);
        let id = &frame.execution_id;
        let key = call_key(id, frame.call_seq);
        let lineage = self.lineage(&context.execution.grant_jti)?;
        let permit = self.change_with_recovery(
            |c| {
                c.check_running()?;
                self.check_anchor(c)?;
                let (_, task) = c.check_acting_for(&context.caller, id)?;
                // It can have passed since the call was admitted.
                check_deadline(&task, c.now)?;
                self.check_may_spend(c, &context.caller, &lineage)?;
                let mut call = c
                    .tx
                    .get::<Call>(stream::CALL, &key)?
                    .filter(|row| {
                        row.request == context.request
                            && row.run == self.run
                            && row.outcome.is_none()
                            && row.refusal.is_none()
                            && row.paid_micro_usd == context.paid_micro_usd
                    })
                    .ok_or_else(|| ActionableRefusal::unmeasurable("the call marker changed"))?;
                let caller = context.caller.clone();
                let execution_id = id.clone();
                let epoch = task.epoch;
                let permit = self.call_permit(task.constraints.deadline_unix, move |engine, c| {
                    let (execution, task) = c.check_acting_for(&caller, &execution_id)?;
                    check_epoch(&task, epoch)?;
                    if execution.grant_jti != lineage[0] || execution.discarded {
                        return Err(internal("the execution lost its authority"));
                    }
                    c.check_open(&lineage[0])?;
                    engine.check_holds(c, &caller, &lineage)?;
                    engine
                        .ledger
                        .status(&lineage[0])?
                        .check_usable(now_unix())?;
                    Ok(())
                });
                if due > 0 {
                    // If this fails, nothing was paid yet.
                    let before = self.ledger.head()?;
                    let grant = self.ledger.status(&context.execution.grant_jti)?;
                    context
                        .payment_floor
                        .set(Some((before, grant.spent_micro_usd)));
                }
                // Also if nothing is due: the grant can have expired or been settled since.
                self.ledger.authorize(
                    &context.execution.grant_jti,
                    info.id.as_str(),
                    info.reversibility.into(),
                    due,
                    now_unix(),
                )?;
                // Whatever becomes of this, the money is gone. `finish` makes up for it.
                context.unrecorded_micro_usd.set(due);
                context.payment_head.set(Some(self.ledger.head()?));
                self.note_ledger(c)?;
                call.paid_micro_usd = call.paid_micro_usd.saturating_add(due);
                c.tx.put(stream::CALL, &key, &call)?;
                c.add_cost(id, due)?;
                Ok(permit)
            },
            |_| {
                // Cost and credit share the cold record. Only a failure before
                // that record is durable needs payment compensation.
                context.unrecorded_micro_usd.set(0);
            },
        )?;
        context.unrecorded_micro_usd.set(0);
        Ok(permit)
    }

    fn invoke(
        &self,
        context: &Context,
        frame: &IntentFrame,
        capability: &dyn Capability,
    ) -> Refusable<Vec<u8>> {
        let info = capability.info();
        let permit = self.charge(context, frame, &info)?;
        let call = ExternalCall {
            op_id: &context.op_id,
            payload: &frame.payload_bytes,
            callback_token: "",
        };
        let performed = catch_unwind(AssertUnwindSafe(|| {
            capability.perform_permitted(&call, &permit)
        }))
        .unwrap_or_else(|_| Err(PerformError::Unknown("it panicked".into())));
        match performed {
            Ok(Performed::Output(output)) => Ok(output),
            Ok(Performed::Accepted { .. }) => Err(unconfirmed(format!(
                "{} is not registered as an agent, but behaves like one",
                info.id
            ))),
            Err(PerformError::Refused(why)) => {
                Err(ActionableRefusal::new(RefusalCode::ExternalFailure, why))
            }
            Err(PerformError::Unknown(why)) => Err(unconfirmed(why)),
        }
    }

    fn derive_grant(
        &self,
        c: &mut Change<'_, '_>,
        context: &mut Context,
        frame: &IntentFrame,
    ) -> Refusable<IntentOutcome> {
        let wanted: AuthorizePayload = payload(frame)?;
        let jti = format!("{DERIVED_PREFIX}{}", context.op_id);
        let execution = &mut context.execution;
        execution.authorized.insert(jti.clone());
        c.put_execution(execution)?;
        let grant = WagGrant {
            jti: jti.clone(),
            parent_jti: Some(execution.grant_jti.clone()),
            tool_scopes: wanted.tool_scopes,
            reversibility: wanted.reversibility,
            exp_unix: wanted.exp_unix,
            cost_cap_micro_usd: wanted.cost_cap_micro_usd,
        };
        self.allocate(c, frame, grant)?;
        Ok(IntentOutcome::Authorized { grant_jti: jti })
    }

    // Judging.

    fn judge(&self, task: &Task, wanted: &ArtifactPayload) -> Refusable<IntentOutcome> {
        let source = self.change(|c| self.verified_source(c, &c.submission(task, wanted)?))?;
        let artifact = self.artifacts.get(&wanted.artifact)?;
        let mut output = crate::cas::Batch::default();
        let mut judgment = Judgment {
            verdict: Verdict::Unmeasurable,
            evidence: "the host has no verifier".into(),
            oracle: Sha256Digest::ZERO,
        };
        if let Some(verifier) = &self.verifier {
            let judged = catch_unwind(AssertUnwindSafe(|| {
                // Before and after, or it could have been exchanged in between.
                let oracle = verifier.digest()?;
                let (verdict, evidence) = verifier.judge(&task.objective, &artifact);
                self.cas
                    .capture(&mut output, "verifier", evidence.as_bytes());
                if verifier.digest()? != oracle {
                    return Err(std::io::Error::other("it was changed while it was running"));
                }
                if matches!(verdict, Verdict::Pass | Verdict::Fail) {
                    let host = Judgment {
                        verdict,
                        evidence,
                        oracle,
                    };
                    let (result, proof) = self
                        .corroborate(task, wanted, &artifact, &host, &source)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    self.cas.capture(&mut output, "court", &proof);
                    return Ok((result.verdict, result.evidence, result.oracle));
                }
                Ok((verdict, evidence, oracle))
            }));
            match judged {
                Ok(Ok((verdict, evidence, oracle))) => {
                    judgment = Judgment {
                        verdict,
                        evidence,
                        oracle,
                    };
                }
                Ok(Err(e)) => judgment.evidence = format!("the verifier is not known: {e}"),
                Err(_) => judgment.evidence = "the verifier panicked".into(),
            }
            if judgment.verdict == Verdict::NotRun {
                judgment.verdict = Verdict::Unmeasurable;
            }
        }
        // A verifier diagnostic can contain private case data. Keep its
        // scrubbed bytes in the flight log, but never in an atom or reply.
        if judgment.verdict == Verdict::Unmeasurable {
            if !output.refs.contains_key("verifier") {
                self.cas
                    .capture(&mut output, "verifier", judgment.evidence.as_bytes());
            }
            judgment.evidence = "the independent verdict is unmeasurable".into();
        }
        judgment.evidence = self.cas.text(&judgment.evidence);
        let (verdict, evidence) = self.change(|c| {
            let mut now = c.task(&task.id)?;
            // It was judged by an objective that may not be the current one.
            check_epoch(&now, task.epoch)?;
            let mut submission = c.submission(&now, wanted)?;
            // A concurrent verifier may have finished first.
            if matches!(submission.verdict, Verdict::Pass | Verdict::Fail) {
                return Ok((submission.verdict, submission.evidence));
            }
            let mut record = self.verified_source(c, &submission)?;
            if record.blobs.get("tree") != source.blobs.get("tree") {
                return Err(ActionableRefusal::unmeasurable(
                    "submission changed during verification",
                ));
            }
            record.event = "task.verify".into();
            record.at_unix_ms = crate::state::since_epoch().as_millis() as u64;
            record.state = match judgment.verdict {
                Verdict::Pass => "passed",
                Verdict::Fail => "rejected",
                _ => "unmeasurable",
            }
            .into();
            record.verdict = Some(judgment.verdict);
            let evidence =
                c.tx.get::<Evidence>(stream::EVIDENCE, submission.execution.as_str())?;
            let verdict = serde_json::json!({
                "verdict": judgment.verdict,
                "reason": judgment.evidence,
                "oracle": judgment.oracle,
                "execution": evidence,
                "source": record.blobs,
                "outputs": output.refs,
            });
            let bytes = serde_json::to_vec(&verdict).map_err(|e| internal(e.to_string()))?;
            let digest = output.add("verdict", bytes, ivm_proto::MediaType::json(), false);
            submission.experience = Some(c.learn(&now, &submission, &judgment, digest)?);
            c.reuse_result(&submission.execution, Some(judgment.verdict))?;
            record.experience_id = submission.experience;
            self.publish(c, record, output)?;
            submission.verdict = judgment.verdict;
            submission.evidence = judgment.evidence;
            let (verdict, evidence) = (submission.verdict, submission.evidence.clone());
            let key = Submission::key(&wanted.execution, &wanted.artifact);
            c.tx.put(stream::SUBMISSION, &key, &submission)?;
            let reason = format!("the verifier says {verdict}");
            // Its VM can be gone by now.
            c.drop_if_refuted(&now, &wanted.execution, &reason)?;
            c.refresh(&mut now, &reason)?;
            Ok((verdict, evidence))
        })?;
        Ok(IntentOutcome::Verified {
            artifact: wanted.artifact,
            verdict,
            evidence,
        })
    }

    /// Accept a result on behalf of the operator, for instance one of an
    /// execution whose VM is gone. A verdict is needed all the same.
    pub fn commit(
        &self,
        caller: &Caller,
        task: &TaskId,
        wanted: &ArtifactPayload,
    ) -> Refusable<IntentOutcome> {
        super::require_operator(caller)?;
        self.change(|c| {
            c.check_running()?;
            let mut task = c.task(task)?;
            c.accept(&mut task, wanted, self)
        })?;
        Ok(IntentOutcome::Committed {
            artifact: wanted.artifact,
            effects: self.perform_accepted(task)?,
        })
    }
}

/// What was invoked may have had its effect. Asking for it with another number is a decision
/// to have it twice, which is up to whoever has asked.
fn unconfirmed(why: String) -> ActionableRefusal {
    let why = effects::note(&why);
    let mut refusal = ActionableRefusal::new(RefusalCode::OutcomeUnknown, why);
    refusal.allowed_next_actions = vec![
        ivm_proto::NextAction::Observe,
        ivm_proto::NextAction::AskHuman,
    ];
    refusal
}

fn encode(outcome: &IntentOutcome) -> Refusable<Value> {
    serde_json::to_value(outcome).map_err(|e| internal(e.to_string()))
}

/// Check that an execution may still see what others do for its task: that its agent
/// works on the task, or that it is itself part of the current attempt.
fn check_works_on(execution: &Execution, task: &Task) -> Refusable<()> {
    let agent = &execution.identity.agent;
    if *agent == task.owner || Some(agent) == task.agent.as_ref() {
        return Ok(());
    }
    check_epoch(task, execution.identity.epoch)?;
    if execution.state == ExecutionState::Ended {
        let id = execution.identity.branch.execution();
        let why = format!("execution {id} has ended: {}", execution.reason);
        return Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch));
    }
    Ok(())
}

fn suspend(
    c: &mut Change<'_, '_>,
    context: &mut Context,
    wanted: SuspendPayload,
) -> Refusable<IntentOutcome> {
    if let Some(op_id) = &wanted.wake_on {
        let op = c.operation(&context.task, op_id)?;
        let is_pending = matches!(op.state, OperationState::Firing | OperationState::Awaiting);
        if !is_pending || op.needs_input {
            // The event was faster, and will not come again.
            return Ok(IntentOutcome::Resumed);
        }
        // What comes of an earlier attempt is of no use to this one.
        check_epoch(&context.task, op.epoch)?;
    }
    let execution = &mut context.execution;
    execution.state = ExecutionState::Suspended;
    execution.reason = wanted.reason;
    execution.wake_on = wanted.wake_on.clone();
    c.put_execution(execution)?;
    c.idle.push((execution.identity.branch.vm().clone(), true));
    c.refresh(&mut context.task, "all executions are suspended")?;
    Ok(IntentOutcome::Suspended {
        wake_on: wanted.wake_on,
    })
}

fn resume(c: &mut Change<'_, '_>, context: &mut Context) -> Refusable<IntentOutcome> {
    let execution = &mut context.execution;
    if execution.state == ExecutionState::Suspended {
        execution.state = ExecutionState::Active;
        execution.reason = "resumed".into();
        execution.wake_on = None;
        c.put_execution(execution)?;
        c.idle.push((execution.identity.branch.vm().clone(), false));
        c.refresh(&mut context.task, "resumed")?;
    }
    Ok(IntentOutcome::Resumed)
}

fn cancel(
    c: &mut Change<'_, '_>,
    context: &mut Context,
    wanted: CancelPayload,
    told: &mut Option<(CapabilityId, String)>,
) -> Refusable<IntentOutcome> {
    let id = context.execution.identity.branch.execution().clone();
    let Some(op_id) = wanted.op_id else {
        c.end_execution(&mut context.task, &id, &wanted.reason, Ending::Discard)?;
        c.refresh(&mut context.task, &wanted.reason)?;
        return Ok(IntentOutcome::Canceled);
    };
    let mut op = c.operation(&context.task, &op_id)?;
    match op.state {
        OperationState::Staged if op.execution == id => {
            let others = c.others(&context.task, &id)?;
            if others.iter().any(|other| other.has(&op)) {
                // Copies have it in their history, and it is up to them. The last one that
                // could be accepted with it drops it.
                context.execution.canceled.insert(op_id);
                c.put_execution(&context.execution)?;
                return Ok(IntentOutcome::Canceled);
            }
            c.settle.extend(op.reserved_jti.clone());
        }
        OperationState::Awaiting if op.execution == id => {
            *told = op.external_ref.clone().map(|r| (op.capability.clone(), r));
        }
        OperationState::Discarded => return Ok(IntentOutcome::Canceled),
        state => {
            let why = format!("operation {op_id} is {state:?}, or of another execution");
            let refusal = ActionableRefusal::new(RefusalCode::WrongState, why);
            return Err(refusal.at(context.task.epoch));
        }
    }
    op.state = OperationState::Discarded;
    op.note = wanted.reason;
    c.tx.put(stream::OPERATION, &op_id, &op)?;
    // Nothing can wake up those that wait for it any more.
    c.wake(&mut context.task, &op_id, "the operation was canceled")?;
    // It can have been the last thing that needed a grant of an execution that has ended.
    c.close_derived(&context.task.id)?;
    Ok(IntentOutcome::Canceled)
}

impl Change<'_, '_> {
    pub(super) fn put_execution(&mut self, execution: &Execution) -> Refusable<()> {
        let id = execution.identity.branch.execution();
        Ok(self.tx.put(stream::EXECUTION, id.as_str(), execution)?)
    }

    /// Note that call `seq` was completed.
    fn advance(&mut self, id: &ExecutionId, seq: u64) -> Refusable<()> {
        let mut execution = self.execution(id)?;
        execution.last_seq = execution.last_seq.max(seq);
        self.put_execution(&execution)?;
        let keys = self.tx.keys(stream::CALL, &format!("{id}/"));
        let limit = REMEMBERED_CALLS as usize;
        if keys.len() <= limit {
            return Ok(());
        }
        let mut done = Vec::new();
        for key in keys {
            // One without an outcome is still being made, or was paid for and can be repeated.
            let call: Option<Call> = self.tx.get(stream::CALL, &key)?;
            if call.is_some_and(|call| call.outcome.is_some() || call.refusal.is_some()) {
                done.push(key);
            }
        }
        // Calls need not end in the order of their numbers. Whoever has made this one may not
        // have heard of its outcome yet, however low its number is.
        let surplus = done.len().saturating_sub(limit);
        let current = call_key(id, seq);
        for key in done.iter().filter(|key| **key != current).take(surplus) {
            self.tx.delete(stream::CALL, key);
        }
        Ok(())
    }

    /// An operation, if it is one of `task`.
    pub(super) fn operation(&self, task: &Task, op_id: &str) -> Refusable<Operation> {
        let op: Option<Operation> = self.tx.get(stream::OPERATION, op_id)?;
        op.filter(|op| op.task == task.id)
            .ok_or_else(|| not_found(format!("this task has no operation {op_id}")))
    }

    fn submission(&self, task: &Task, wanted: &ArtifactPayload) -> Refusable<Submission> {
        let key = Submission::key(&wanted.execution, &wanted.artifact);
        let found: Option<Submission> = self.tx.get(stream::SUBMISSION, &key)?;
        let found = found
            .filter(|s| s.task == task.id)
            .ok_or_else(|| not_found(format!("{key} was not submitted for task {}", task.id)))?;
        check_epoch(task, found.epoch)?;
        if found.discarded {
            let why = format!("{key} was dropped with its execution, and its effects as well");
            return Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch));
        }
        Ok(found)
    }

    /// Hand in an artifact. Doing so again does not undo its verdict.
    pub(super) fn submit(
        &mut self,
        task: &mut Task,
        execution: &ExecutionId,
        artifact: Sha256Digest,
        source: Source,
        reason: &str,
    ) -> Refusable<()> {
        if self.execution(execution)?.discarded {
            let why = format!("execution {execution} was dropped, and its effects with it");
            return Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch));
        }
        let key = Submission::key(execution, &artifact);
        let earlier: Option<Submission> = self.tx.get(stream::SUBMISSION, &key)?;
        // One that was dropped stays that: the effects that belong to it are gone.
        if earlier.is_none() {
            let submission = Submission {
                task: task.id.clone(),
                epoch: task.epoch,
                execution: execution.clone(),
                artifact,
                source,
                verdict: Verdict::NotRun,
                evidence: "nobody has looked at it".into(),
                experience: None,
                discarded: false,
            };
            self.tx.put(stream::SUBMISSION, &key, &submission)?;
        }
        self.refresh(task, reason)
    }

    /// Whether `op` belongs to the execution whose result was accepted, see
    /// [`Execution::has`]. Nothing else may be performed for the task.
    pub(super) fn is_part_of(
        &self,
        op: &Operation,
        task: &Task,
        accepted: &Accepted,
    ) -> Refusable<bool> {
        if op.task != task.id {
            return Ok(false);
        }
        Ok(self.execution(&accepted.execution)?.has(op))
    }

    /// Make a verified result final. Its effects are released, and those of all
    /// other branches are dropped.
    fn accept(
        &mut self,
        task: &mut Task,
        wanted: &ArtifactPayload,
        engine: &Engine,
    ) -> Refusable<()> {
        let accepted = Accepted {
            execution: wanted.execution.clone(),
            artifact: wanted.artifact,
        };
        let refuse = |code, why: String| Err(ActionableRefusal::new(code, why).at(task.epoch));
        match &task.accepted {
            Some(earlier) if *earlier == accepted => return Ok(()),
            Some(earlier) => {
                let why = format!("{} was accepted already", earlier.artifact);
                return refuse(RefusalCode::AlreadyCommitted, why);
            }
            None => {}
        }
        let submission = self.submission(task, wanted)?;
        if self.execution(&wanted.execution)?.rolling_back {
            let why = format!("the VM of execution {} is being put back", wanted.execution);
            return refuse(RefusalCode::WrongState, why);
        }
        if submission.verdict != Verdict::Pass {
            let why = format!(
                "the verdict on {} is {}: {}",
                wanted.artifact, submission.verdict, submission.evidence
            );
            return refuse(RefusalCode::NotVerified, why);
        }
        if !task.state.is_active() && task.state != TaskState::Queued {
            let why = format!("task {} is {:?}: {}", task.id, task.state, task.reason);
            return refuse(RefusalCode::WrongState, why);
        }
        check_deadline(task, self.now)?;
        // A verdict covers these exact bytes. Never release the outbox
        // against a missing or replaced object, even for an operator.
        let artifacts = &engine.artifacts;
        artifacts.get(&wanted.artifact)?;
        let proof = submission
            .evidence
            .strip_prefix("court:")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ActionableRefusal::unmeasurable("missing Court evidence"))?;
        engine.check_contract(&artifacts.get(&proof)?)?;
        self.write_receipt(task, &submission)?;
        let mut record = engine.verified_source(self, &submission)?;
        record.event = "task.complete".into();
        record.state = "committed".into();
        record.at_unix_ms = crate::state::since_epoch().as_millis() as u64;
        record.append(self)?;
        for mut op in self.tx.list::<Operation>(stream::OPERATION)? {
            if op.state == OperationState::Staged && self.is_part_of(&op, task, &accepted)? {
                op.state = OperationState::Released;
                op.note = "its execution was accepted".into();
                self.tx.put(stream::OPERATION, &op.op_id, &op)?;
            }
        }
        self.discard_staged(|op| op.task == task.id, "another branch was accepted")?;
        self.end_all_executions(task, "a result was accepted", Ending::Keep)?;
        task.accepted = Some(accepted);
        if task.state == TaskState::Queued {
            // Its verdict was still to come when the host went down.
            self.transition(task, TaskState::Running, "a result was accepted")?;
        }
        self.transition(task, TaskState::Verifying, "a result was accepted")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ivm_proto::{AgentId, VmSpec, WagLedger};

    use super::*;
    use crate::DirBackend;
    use crate::engine::{Config, Layout};

    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Echo(Arc<AtomicUsize>);

    impl Capability for Echo {
        fn info(&self) -> CapabilityInfo {
            CapabilityInfo {
                id: CapabilityId::new("echo").unwrap(),
                description: String::new(),
                reversibility: EffectClass::Idempotent,
                cost_micro_usd: 10,
                delegate: false,
                input_schema: json!({"type": "object"}),
            }
        }

        fn perform(&self, call: &ExternalCall<'_>) -> Result<Performed, PerformError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Performed::Output(call.payload.to_vec()))
        }
    }

    struct Setup {
        calls: Arc<AtomicUsize>,
        ledger: WagLedger,
        engine: Arc<Engine>,
        me: Caller,
        /// Invokes `echo` on an execution that has made no call yet.
        frame: IntentFrame,
        _dir: tempfile::TempDir,
    }

    /// Cannot be undone, so it is only ever staged here.
    struct Mail;

    impl Capability for Mail {
        fn info(&self) -> CapabilityInfo {
            CapabilityInfo {
                id: CapabilityId::new("mail").unwrap(),
                description: String::new(),
                reversibility: EffectClass::Irreversible,
                cost_micro_usd: 10,
                delegate: false,
                input_schema: json!({"type": "object"}),
            }
        }

        fn perform(&self, _: &ExternalCall<'_>) -> Result<Performed, PerformError> {
            Err(PerformError::Refused("nothing was accepted".into()))
        }
    }

    impl Setup {
        fn new() -> Self {
            Self::granted(&["echo"], "reversible")
        }

        fn granted(tools: &[&str], reversibility: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
            let grant = json!({"jti": "root", "parent_jti": null, "tool_scopes": tools,
                               "reversibility": reversibility, "exp_unix": u64::MAX,
                               "cost_cap_micro_usd": 100});
            ledger
                .issue_root(serde_json::from_value(grant).unwrap(), 0)
                .unwrap();
            let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let config = Config {
                capabilities: vec![Arc::new(Echo(calls.clone())), Arc::new(Mail)],
                ..Config::default()
            };
            let layout = Layout::beside(ledger.path());
            let engine = Engine::open(layout, Arc::new(backend), ledger.clone(), config).unwrap();
            let me = Caller {
                agent: AgentId::new("me").unwrap(),
                operator: false,
            };
            let spec = json!({"id": "a", "grant_jti": "root", "vcpus": 1,
                              "memory_bytes": 1 << 20, "source": null});
            let spec: VmSpec = serde_json::from_value(spec).unwrap();
            let made = engine.create_vm(&me, &spec, None).unwrap();
            let frame = IntentFrame {
                epoch_id: made.identity.epoch,
                execution_id: made.identity.branch.execution().clone(),
                call_seq: 1,
                capability_id: Some(CapabilityId::new("echo").unwrap()),
                reversibility: EffectClass::Idempotent,
                intent_op: IntentOp::Invoke,
                payload_bytes: b"x".to_vec(),
            };
            Self {
                calls,
                ledger,
                engine,
                me,
                frame,
                _dir: dir,
            }
        }

        /// Make the first transaction of the call.
        fn begin(&self) -> Box<Context> {
            let Self {
                engine, me, frame, ..
            } = self;
            let request = frame.digest().unwrap();
            let step = engine
                .change(|c| engine.begin(c, me, frame, request, &mut None, Preparation::None))
                .unwrap();
            let Step::Perform(context) = step else {
                panic!("it is not done in one transaction");
            };
            context
        }
    }

    #[test]
    fn suspend_waits_for_the_workspace_before_changing_execution_state() {
        let s = Setup::new();
        let mut frame = s.frame.clone();
        frame.intent_op = IntentOp::Suspend;
        frame.capability_id = None;
        frame.payload_bytes = br#"{"reason":"pause","wake_on":null}"#.to_vec();
        let execution = || {
            s.engine
                .change(|c| c.execution(&frame.execution_id))
                .unwrap()
        };
        let vm = execution().identity.branch.vm().clone();
        std::thread::scope(|scope| {
            let pending = s.engine.with_vm(&vm, || {
                let pending = scope.spawn(|| s.engine.call(&s.me, &frame));
                // Wait for the caller to join the lock holder and the map.
                // An unlocked suspend would complete while the edit still owns the VM.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while Arc::strong_count(&s.engine.vm_locks.lock().unwrap()[&vm]) < 3 {
                    assert!(!pending.is_finished(), "suspended during the edit");
                    assert!(
                        std::time::Instant::now() < deadline,
                        "suspend did not queue"
                    );
                    std::thread::yield_now();
                }
                assert_eq!(execution().state, ExecutionState::Active);
                pending
            });
            assert_eq!(
                pending.join().unwrap().unwrap(),
                IntentOutcome::Suspended { wake_on: None }
            );
        });
        assert_eq!(execution().state, ExecutionState::Suspended);
    }

    #[test]
    fn grant_reassignment_fences_new_calls_and_calls_waiting_to_charge() {
        let s = Setup::new();
        let operator = Caller {
            operator: true,
            ..s.me.clone()
        };
        let assign = |agent| {
            s.engine
                .assign_grant(&operator, "root", [agent].into())
                .unwrap()
        };
        let context = s.begin();
        assign(AgentId::new("other").unwrap());
        let refused = s.engine.perform(&context, &s.frame);
        assert_eq!(
            refused.as_ref().unwrap_err().refusal_code,
            RefusalCode::IdentityMismatch
        );
        s.engine.finish(&context, &s.frame, refused).unwrap_err();
        let mut authorize = s.frame.clone();
        authorize.intent_op = IntentOp::Authorize;
        authorize.capability_id = None;
        authorize.payload_bytes = serde_json::to_vec(&json!({
            "tool_scopes":["echo"], "exp_unix":u64::MAX, "reversibility":"reversible",
            "cost_cap_micro_usd":20
        }))
        .unwrap();
        let mut delegate = s.frame.clone();
        delegate.intent_op = IntentOp::Delegate;
        for frame in [&s.frame, &delegate, &authorize] {
            let denial = s.engine.call(&s.me, frame).unwrap_err();
            assert_eq!(denial.refusal_code, RefusalCode::IdentityMismatch);
            assert_eq!(denial.remaining_budget_micro_usd, None);
        }
        assert_eq!(s.calls.load(Ordering::SeqCst), 0);
        assert_eq!(s.ledger.grants().unwrap().len(), 1);
        assert_eq!(s.ledger.status("root").unwrap().spent_micro_usd, 0);
        assign(s.me.agent.clone());
        let outcome = s.engine.call(&s.me, &authorize).unwrap();
        assert!(matches!(outcome, IntentOutcome::Authorized { .. }));
        assert_eq!(s.ledger.status("root").unwrap().reserved_micro_usd, 20);
        assign(AgentId::new("other").unwrap());
        assert_eq!(s.engine.call(&s.me, &authorize).unwrap(), outcome);
        assert_eq!(s.ledger.grants().unwrap().len(), 2);
    }

    #[test]
    fn rollover_fences_late_completion_without_refunding_its_charge() {
        let s = Setup::new();
        let context = s.begin();
        let answer = s.engine.perform(&context, &s.frame).unwrap();
        let paid = s.ledger.status("root").unwrap().spent_micro_usd;
        assert_eq!(paid, 10);
        let checkpoint = s.engine.rollover_epoch().unwrap();
        let err = s.engine.finish(&context, &s.frame, Ok(answer)).unwrap_err();
        assert_eq!(err.refusal_code, RefusalCode::StaleEpoch);
        assert_eq!(s.engine.spine.head(), checkpoint.head);
        let replay = s.engine.call(&s.me, &s.frame).unwrap_err();
        assert_eq!(replay.refusal_code, RefusalCode::StaleEpoch);
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
        assert_eq!(s.ledger.status("root").unwrap().spent_micro_usd, paid);
        assert!(
            s.engine
                .spine
                .list::<Call>(stream::CALL)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn queued_permits_end_with_the_execution_epoch_or_holder() {
        for reason in ["epoch", "discard", "holder", "settled", "current"] {
            let s = Setup::new();
            let context = s.begin();
            let echo = Echo(s.calls.clone());
            let permit = s.engine.charge(&context, &s.frame, &echo.info()).unwrap();
            permit.check().unwrap();
            let queued = permit.clone();
            match reason {
                "epoch" => {
                    s.engine
                        .update_task(&s.me, &context.task.id, Some("new goal".into()), None)
                        .unwrap();
                }
                "discard" => {
                    s.engine
                        .destroy(&s.me, context.execution.identity.branch.vm())
                        .unwrap();
                }
                "settled" => {
                    s.engine.settle(&s.me, "root").unwrap();
                }
                "holder" => {
                    let operator = Caller {
                        operator: true,
                        ..s.me.clone()
                    };
                    s.engine
                        .assign_grant(&operator, "root", Default::default())
                        .unwrap();
                }
                _ => {}
            }
            let call = ExternalCall {
                op_id: &context.op_id,
                payload: b"x",
                callback_token: "",
            };
            let sent = echo.perform_permitted(&call, &queued);
            if reason == "current" {
                assert_eq!(sent.unwrap(), Performed::Output(b"x".to_vec()));
                assert_eq!(s.calls.load(Ordering::SeqCst), 1);
            } else {
                assert!(matches!(sent, Err(PerformError::Refused(_))), "{reason}");
                assert!(permit.admit().is_err());
                assert_eq!(s.calls.load(Ordering::SeqCst), 0);
            }
            assert_eq!(s.ledger.status("root").unwrap().spent_micro_usd, 10);
        }
    }

    #[test]
    fn index_failure_at_each_call_boundary_preserves_one_charge_and_one_send() {
        for writes in 0..=2 {
            let s = Setup::new();
            let repeat = || s.engine.call(&s.me, &s.frame);
            let head = s.engine.spine.head();
            s.engine.spine.fail_index_after(writes);
            let refusal = repeat().unwrap_err();
            assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
            assert!(refusal.failed_invariant.contains("injected index failure"));
            assert_eq!(s.engine.spine.reload().unwrap().seq, head.seq + writes + 1);
            let id = &s.frame.execution_id;
            let cost = || {
                s.engine
                    .change(|c| c.execution(id))
                    .unwrap()
                    .spent_micro_usd
            };
            let spent = || s.ledger.status("root").unwrap().spent_micro_usd;
            assert_eq!(cost(), if writes == 0 { 0 } else { 10 });
            assert_eq!(spent(), cost());
            assert_eq!(
                s.calls.load(Ordering::SeqCst),
                if writes == 2 { 1 } else { 0 }
            );
            if writes == 1 {
                s.engine
                    .retry_completion(&s.me, &s.frame, s.frame.digest().unwrap())
                    .unwrap();
                let marker: Call = s
                    .engine
                    .spine
                    .get(stream::CALL, &call_key(id, 1))
                    .unwrap()
                    .unwrap();
                assert_eq!(marker.paid_micro_usd, 10);
                assert_eq!(cost(), 10);
            }
            for _ in 0..2 {
                assert_eq!(
                    repeat().unwrap(),
                    IntentOutcome::Completed {
                        output: b"x".to_vec()
                    }
                );
                assert_eq!((cost(), spent()), (10, 10));
                assert_eq!(s.calls.load(Ordering::SeqCst), 1);
            }
            assert!(s.engine.completions.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn a_grant_of_a_decision_that_only_the_log_has_is_closed_once_the_index_is_repaired() {
        for route in ["repeat", "tick", "reload"] {
            let s = Setup::new();
            let child = WagGrant {
                jti: "child".into(),
                parent_jti: Some("root".into()),
                tool_scopes: ["echo".to_owned()].into(),
                reversibility: Reversibility::Reversible,
                exp_unix: u64::MAX,
                cost_cap_micro_usd: 40,
            };
            s.ledger.allocate_child(child, now_unix()).unwrap();
            let op = |c: &mut Change<'_, '_>| -> Refusable<()> {
                let id = &s.frame.execution_id;
                let op = Operation {
                    op_id: "op".into(),
                    execution: id.clone(),
                    task: c.execution(id)?.identity.task,
                    epoch: s.frame.epoch_id,
                    capability: CapabilityId::new("echo").unwrap(),
                    origin: Origin::Agent,
                    delegate: false,
                    reversibility: EffectClass::Irreversible,
                    cost_micro_usd: 40,
                    grant_jti: "root".into(),
                    reserved_jti: Some("child".into()),
                    request: Sha256Digest::ZERO,
                    state: OperationState::Staged,
                    external_ref: None,
                    callback_sha256: None,
                    result: None,
                    note: String::new(),
                    attempts: 0,
                    messages: 0,
                    asked: 0,
                    poll_wanted: false,
                    needs_input: false,
                };
                Ok(c.tx.put(stream::OPERATION, "op", &op)?)
            };
            s.engine.change(op).unwrap();
            let frame = IntentFrame {
                capability_id: None,
                intent_op: IntentOp::Cancel,
                payload_bytes: json!({"op_id": "op", "reason": "r"})
                    .to_string()
                    .into_bytes(),
                ..s.frame.clone()
            };
            let cancel = || s.engine.call(&s.me, &frame);
            let is_settled = || s.ledger.status("child").unwrap().settled;

            // The log has the decision, and nothing else can be done for now.
            s.engine.spine.fail_index_after(0);
            for _ in 0..2 {
                assert_eq!(
                    cancel().unwrap_err().refusal_code,
                    RefusalCode::Unmeasurable
                );
                assert!(!is_settled());
                assert_eq!(s.engine.unsettled().len(), 1);
            }
            if route == "reload" {
                s.engine.reload().unwrap();
            } else {
                s.engine.spine.reload().unwrap();
                // Control: that alone does not close it.
                assert!(!is_settled());
                if route == "tick" {
                    s.engine.tick(now_unix()).unwrap();
                }
            }
            if route != "repeat" {
                assert!(is_settled(), "{route}");
            }
            assert_eq!(cancel().unwrap(), IntentOutcome::Canceled);
            assert!(is_settled(), "{route}");
            assert!(s.engine.unsettled().is_empty());
            assert_eq!(s.ledger.status("root").unwrap().reserved_micro_usd, 0);
        }
    }

    #[test]
    fn a_verify_marker_without_a_worker_can_be_resumed_after_reload() {
        let s = Setup::new();
        let mut frame = s.frame.clone();
        frame.intent_op = IntentOp::Submit;
        frame.capability_id = None;
        let IntentOutcome::Submitted { artifact } = s.engine.call(&s.me, &frame).unwrap() else {
            panic!("expected a submission");
        };
        frame.call_seq += 1;
        frame.intent_op = IntentOp::Verify;
        frame.payload_bytes = serde_json::to_vec(&ArtifactPayload {
            artifact,
            execution: frame.execution_id.clone(),
        })
        .unwrap();
        s.engine.spine.fail_index_after(0);
        let verify = || s.engine.call(&s.me, &frame);
        assert_eq!(
            verify().unwrap_err().refusal_code,
            RefusalCode::Unmeasurable
        );
        s.engine.spine.reload().unwrap();
        let result = verify().unwrap();
        assert!(matches!(
            result,
            IntentOutcome::Verified {
                verdict: Verdict::Unmeasurable,
                ..
            }
        ));
        assert_eq!(verify().unwrap(), result);
        assert_eq!(
            s.engine
                .spine
                .list::<ExperienceRow>(stream::EXPERIENCE)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn a_call_is_neither_charged_nor_made_if_its_execution_was_dropped_meanwhile() {
        for is_changed in [true, false] {
            let s = Setup::new();
            let context = s.begin();
            if is_changed {
                let goal = Some("something else".into());
                s.engine
                    .update_task(&s.me, &context.task.id, goal, None)
                    .unwrap();
            }
            let result = s.engine.perform(&context, &s.frame);
            let spent = s.ledger.status("root").unwrap().spent_micro_usd;
            if is_changed {
                assert_eq!(
                    result.as_ref().unwrap_err().refusal_code,
                    RefusalCode::StaleEpoch
                );
                assert_eq!(spent, 0);
                let refusal = s.engine.finish(&context, &s.frame, result).unwrap_err();
                assert_eq!(refusal.refusal_code, RefusalCode::StaleEpoch);
            } else {
                // Control: otherwise it is.
                let outcome = s.engine.finish(&context, &s.frame, result).unwrap();
                assert_eq!(
                    outcome,
                    IntentOutcome::Completed {
                        output: b"x".to_vec()
                    }
                );
                assert_eq!(spent, 10);
            }
        }
    }

    #[test]
    fn a_call_is_neither_charged_nor_made_if_the_deadline_has_passed_meanwhile() {
        // Control: with one that is still to come, it is.
        for (is_over, deadline) in [(true, now_unix() - 1), (false, u64::MAX)] {
            let s = Setup::new();
            let context = s.begin();
            let id = &context.task.id;
            // The clock has not come to the task yet, which stays active.
            s.engine
                .change(|c| {
                    let mut task = c.task(id)?;
                    task.constraints.deadline_unix = Some(deadline);
                    c.put_task(&mut task)
                })
                .unwrap();
            let result = s.engine.perform(&context, &s.frame);
            let spent = s.ledger.status("root").unwrap().spent_micro_usd;
            assert_eq!(spent, if is_over { 0 } else { 10 });
            match result {
                Ok(_) => assert!(!is_over),
                Err(refusal) => {
                    assert!(
                        is_over && refusal.to_string().contains("deadline"),
                        "{refusal}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_call_that_is_too_long_tells_nothing_about_the_execution_of_somebody_else() {
        let s = Setup::new();
        let mut frame = s.frame.clone();
        frame.payload_bytes = vec![b'x'; ivm_proto::intent::MAX_PAYLOAD + 1];
        let told = |caller: &Caller| {
            let refusal = s.engine.call(caller, &frame).unwrap_err();
            assert_eq!(refusal.refusal_code, RefusalCode::InvalidRequest);
            (refusal.current_epoch, refusal.remaining_budget_micro_usd)
        };
        let stranger = Caller {
            agent: AgentId::new("stranger").unwrap(),
            operator: false,
        };
        assert_eq!(told(&stranger), (None, None));
        // Controls: whose execution it is, and the operator.
        let known = (Some(frame.epoch_id), Some(100));
        assert_eq!(told(&s.me), known);
        let operator = Caller {
            operator: true,
            ..stranger
        };
        assert_eq!(told(&operator), known);
    }

    #[test]
    fn only_calls_with_an_outcome_are_forgotten_and_only_the_oldest() {
        let s = Setup::new();
        let id = &s.frame.execution_id;
        let call = |outcome| Call {
            request: Sha256Digest::ZERO,
            run: String::new(),
            outcome,
            output: None,
            refusal: None,
            paid_micro_usd: 10,
        };
        let complete = |c: &mut Change<'_, '_>, seq| {
            c.tx.put(stream::CALL, &call_key(id, seq), &call(Some(json!("done"))))?;
            c.advance(id, seq)
        };
        let kept = |c: &Change<'_, '_>| c.tx.keys(stream::CALL, &format!("{id}/"));
        s.engine
            .change(|c| {
                // Paid for, and still without an outcome.
                c.tx.put(stream::CALL, &call_key(id, 1), &call(None))?;
                for seq in 2..=REMEMBERED_CALLS + 1 {
                    complete(c, seq)?;
                }
                // Control: there is room for all of these.
                assert_eq!(kept(c).len() as u64, 1 + REMEMBERED_CALLS);
                complete(c, REMEMBERED_CALLS + 2)?;
                let keys = kept(c);
                assert_eq!(keys.len() as u64, 1 + REMEMBERED_CALLS);
                assert_eq!(keys[..2], [call_key(id, 1), call_key(id, 3)]);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn a_call_that_finishes_late_does_not_exceed_what_is_remembered() {
        let s = Setup::new();
        let id = &s.frame.execution_id;
        let call = |outcome| Call {
            request: Sha256Digest::ZERO,
            run: String::new(),
            outcome,
            output: None,
            refusal: None,
            paid_micro_usd: 0,
        };
        let complete = |c: &mut Change<'_, '_>, seq| {
            c.tx.put(stream::CALL, &call_key(id, seq), &call(Some(json!("done"))))?;
            c.advance(id, seq)
        };
        let kept = |c: &Change<'_, '_>| c.tx.keys(stream::CALL, &format!("{id}/"));
        let keys = |range: std::ops::RangeInclusive<u64>| -> Vec<String> {
            range.map(|seq| call_key(id, seq)).collect()
        };
        s.engine
            .change(|c| {
                c.tx.put(stream::CALL, &call_key(id, 1), &call(None))?;
                for seq in 2..=REMEMBERED_CALLS + 1 {
                    complete(c, seq)?;
                }
                // Control: until the first one has finished, there is room for all of these.
                assert_eq!(kept(c), keys(1..=REMEMBERED_CALLS + 1));
                complete(c, 1)?;
                // Whoever has made it can still ask for its outcome, so another one goes.
                let mut expected = keys(1..=1);
                expected.extend(keys(3..=REMEMBERED_CALLS + 1));
                assert_eq!(kept(c), expected);
                assert_eq!(expected.len() as u64, REMEMBERED_CALLS);
                assert_eq!(c.execution(id)?.last_seq, REMEMBERED_CALLS + 1);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn a_reservation_whose_call_was_never_recorded_is_given_back() {
        for op in [IntentOp::Invoke, IntentOp::Authorize] {
            for route in ["repeated", "replaced", "ended", "recorded"] {
                let s = Setup::granted(&["echo", "mail"], "irreversible");
                let frame = |n: u64| {
                    let mut frame = s.frame.clone();
                    frame.intent_op = op;
                    if op == IntentOp::Invoke {
                        frame.capability_id = Some(CapabilityId::new("mail").unwrap());
                        frame.reversibility = EffectClass::Irreversible;
                        frame.payload_bytes = n.to_string().into_bytes();
                    } else {
                        let wanted = json!({"tool_scopes": ["echo"], "exp_unix": u64::MAX,
                                            "reversibility": "reversible",
                                            "cost_cap_micro_usd": n});
                        frame.capability_id = None;
                        frame.payload_bytes = wanted.to_string().into_bytes();
                    }
                    frame
                };
                let call = |n| s.engine.call(&s.me, &frame(n));
                let open = || -> Vec<String> {
                    let grants = s.ledger.grants().unwrap().into_iter();
                    let open = grants.filter(|g| !g.settled && g.grant.jti != "root");
                    open.map(|g| g.grant.jti).collect()
                };
                let tick = || s.engine.tick(now_unix()).unwrap();
                let is_pending = || !s.engine.pending_grants().is_empty();

                // The ledger has it, whatever the log has.
                if route == "recorded" {
                    s.engine.spine.fail_index_after(0);
                } else {
                    s.engine.spine.fail_next_write();
                }
                assert_eq!(call(1).unwrap_err().refusal_code, RefusalCode::Unmeasurable);
                let made = open();
                assert_eq!(made.len(), 1, "{op:?} {route}");
                assert_eq!(is_pending(), route != "recorded");
                match route {
                    "repeated" => {
                        // As long as that is possible, it is kept.
                        assert!(tick().is_some());
                        assert_eq!(open(), made);
                        let outcome = call(1).unwrap();
                        assert!(!is_pending());
                        assert_eq!(call(1).unwrap(), outcome);
                    }
                    "recorded" => {
                        s.engine.spine.reload().unwrap();
                        call(1).unwrap();
                    }
                    "replaced" => {
                        // The number is taken by another request, which has its own.
                        call(2).unwrap();
                        assert_eq!(open().len(), 2, "{op:?}");
                    }
                    _ => {
                        // Nobody can make any call of that execution again.
                        let vm = ivm_proto::VmId::new("a").unwrap();
                        s.engine.destroy(&s.me, &vm).unwrap();
                    }
                }
                assert_eq!(tick(), None, "{op:?} {route}");
                assert!(!is_pending());
                let left = open();
                match route {
                    "repeated" | "recorded" => assert_eq!(left, made, "{op:?} {route}"),
                    "replaced" => {
                        assert_eq!(left.len(), 1, "{op:?}");
                        assert_ne!(left, made, "{op:?}");
                    }
                    _ => assert!(left.is_empty(), "{op:?} {left:?}"),
                }
            }
        }
    }

    #[test]
    fn a_busy_log_does_not_extend_the_deadline_of_a_write() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        const SHORT: Duration = Duration::from_secs(1);
        /// How long the log is busy, unless the write is over before that.
        const BUSY: Duration = Duration::from_secs(20);
        let s = Setup::new();
        let spine = &s.engine.spine;
        let permit = s.engine.call_permit(None, |_, _| Ok(()));
        let write = |mut to: UnixStream, bytes: &[u8], limit: Duration| {
            to.set_nonblocking(true).unwrap();
            let start = Instant::now();
            let end = start + limit;
            let sent = crate::adapter::write_until(&mut to, bytes, end, Some(&permit));
            (sent, start.elapsed())
        };

        // Before anything was written, it was certainly not sent.
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let (held, is_held) = mpsc::channel();
        let (release, is_over) = mpsc::channel::<()>();
        let (sent, took) = std::thread::scope(|scope| {
            scope.spawn(move || {
                let hold = spine.frozen(|_, _| {
                    held.send(()).unwrap();
                    let _ = is_over.recv_timeout(BUSY);
                    Ok(())
                });
                hold.unwrap();
            });
            is_held.recv().unwrap();
            let result = write(ours, b"x", SHORT);
            let _ = release.send(());
            result
        });
        assert!(matches!(sent, Err(PerformError::Refused(_))), "{sent:?}");
        assert!(took < BUSY / 2, "{took:?}");
        let mut got = Vec::new();
        theirs.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"");

        // In the middle of it, nobody knows what the other side makes of that.
        let long = vec![b'x'; 16 << 20];
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.set_read_timeout(Some(BUSY)).unwrap();
        let (sent, took) = std::thread::scope(|scope| {
            scope.spawn(move || {
                theirs.read_exact(&mut [0]).unwrap();
                // There is room for more from here on, but no permission.
                let hold = spine.frozen(|_, _| {
                    let _ = theirs.read_to_end(&mut Vec::new());
                    Ok(())
                });
                hold.unwrap();
            });
            write(ours, &long, SHORT)
        });
        assert!(matches!(sent, Err(PerformError::Unknown(_))), "{sent:?}");
        assert!(took < BUSY / 2, "{took:?}");

        // Control: if nobody keeps the log busy, all of it arrives.
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let got = std::thread::scope(|scope| {
            let reader = scope.spawn(move || {
                let mut got = Vec::new();
                theirs.read_to_end(&mut got).unwrap();
                got
            });
            write(ours, &long, BUSY).0.unwrap();
            reader.join().unwrap()
        });
        assert!(got == long, "{} bytes", got.len());
    }

    #[test]
    fn a_payment_after_which_the_ledger_could_not_be_read_is_not_made_again() {
        let s = Setup::new();
        let context = s.begin();
        let path = s.ledger.path();
        let unpaid = std::fs::read(path).unwrap();
        let before = s.ledger.head().unwrap();
        // As `charge` leaves it if it cannot find out where the payment is.
        let class = EffectClass::Idempotent.into();
        s.ledger
            .authorize("root", "echo", class, 10, now_unix())
            .unwrap();
        context.payment_floor.set(Some((before, 0)));
        context.unrecorded_micro_usd.set(10);
        let paid = std::fs::read(path).unwrap();
        let spent = || s.ledger.status("root").unwrap().spent_micro_usd;
        let repeat = || s.engine.call(&s.me, &s.frame);

        // A ledger that does not have it does not pass, however often that is tried.
        std::fs::write(path, &unpaid).unwrap();
        let lost = Err(ActionableRefusal::unmeasurable("the ledger was busy"));
        s.engine.finish(&context, &s.frame, lost).unwrap_err();
        for _ in 0..2 {
            let refusal = repeat().unwrap_err();
            assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
        }
        assert_eq!(s.calls.load(Ordering::SeqCst), 0);
        // Control: one that has it does.
        std::fs::write(path, &paid).unwrap();
        for _ in 0..2 {
            let output = b"x".to_vec();
            assert_eq!(repeat().unwrap(), IntentOutcome::Completed { output });
            assert_eq!(spent(), 10);
        }
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
        let execution = s.engine.change(|c| c.execution(&s.frame.execution_id));
        assert_eq!(execution.unwrap().spent_micro_usd, 10);
    }

    #[test]
    fn a_lost_completion_replays_the_original_output_without_another_invocation() {
        let s = Setup::new();
        let context = s.begin();
        let repeat = || s.engine.call(&s.me, &s.frame);
        assert_eq!(repeat().unwrap_err().refusal_code, RefusalCode::InProgress);
        let answer = s.engine.perform(&context, &s.frame);
        let done = IntentOutcome::Completed {
            output: b"x".to_vec(),
        };
        assert_eq!(answer.as_ref().unwrap().0, done);
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
        s.engine.spine.fail_next_write();
        s.engine.finish(&context, &s.frame, answer).unwrap_err();
        let other = Caller {
            agent: AgentId::new("other").unwrap(),
            operator: false,
        };
        assert_eq!(
            s.engine.call(&other, &s.frame).unwrap_err().refusal_code,
            RefusalCode::IdentityMismatch
        );
        let mut changed = s.frame.clone();
        changed.payload_bytes.push(b'y');
        assert_eq!(
            s.engine.call(&s.me, &changed).unwrap_err().refusal_code,
            RefusalCode::SequenceConflict
        );
        s.engine.spine.fail_next_write();
        assert_eq!(
            repeat().unwrap_err().refusal_code,
            RefusalCode::Unmeasurable
        );
        for _ in 0..2 {
            assert_eq!(repeat().unwrap(), done);
        }
        assert_eq!(s.ledger.status("root").unwrap().spent_micro_usd, 10);
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
        assert!(s.engine.completions.lock().unwrap().is_empty());
    }

    #[test]
    fn compensated_credit_cannot_survive_the_loss_of_its_payment() {
        let s = Setup::new();
        let context = s.begin();
        let path = s.ledger.path();
        let before = std::fs::read(path).unwrap();
        s.engine.spine.fail_next_write();
        let refused = s.engine.perform(&context, &s.frame);
        assert!(refused.is_err());
        s.engine.finish(&context, &s.frame, refused).unwrap_err();
        let paid = std::fs::read(path).unwrap();
        assert_ne!(paid, before);
        assert_eq!(
            s.engine
                .spine
                .get::<ivm_proto::LedgerHead>(stream::CONTROL, LEDGER_ANCHOR)
                .unwrap(),
            Some(s.ledger.head().unwrap())
        );
        std::fs::write(path, &before).unwrap();
        let retry = || s.engine.call(&s.me, &s.frame);
        assert_eq!(retry().unwrap_err().refusal_code, RefusalCode::Unmeasurable);
        assert_eq!(std::fs::read(path).unwrap(), before);
        std::fs::write(path, paid).unwrap();
        assert_eq!(
            retry().unwrap(),
            IntentOutcome::Completed {
                output: b"x".to_vec()
            }
        );
        assert_eq!(s.ledger.status("root").unwrap().spent_micro_usd, 10);
    }

    #[test]
    fn a_payment_that_could_not_be_recorded_at_once_is_not_made_again() {
        for is_paid in [true, false] {
            let s = Setup::new();
            let context = s.begin();
            let Setup {
                ledger,
                engine,
                me,
                frame,
                ..
            } = &s;
            let id = &frame.execution_id;
            // As `charge` leaves it if the ledger has the payment, but the log cannot be
            // written. Control: if it was refused before that, nothing was paid.
            if is_paid {
                let class = EffectClass::Idempotent.into();
                ledger
                    .authorize("root", "echo", class, 10, now_unix())
                    .unwrap();
                context.unrecorded_micro_usd.set(10);
                context.payment_head.set(Some(ledger.head().unwrap()));
            }
            let lost = Err(ActionableRefusal::unmeasurable("the disk is full"));
            engine.finish(&context, frame, lost).unwrap_err();

            for _ in 0..2 {
                let outcome = engine.call(me, frame).unwrap();
                assert_eq!(
                    outcome,
                    IntentOutcome::Completed {
                        output: b"x".to_vec()
                    }
                );
                assert_eq!(
                    ledger.status("root").unwrap().spent_micro_usd,
                    10,
                    "{is_paid}"
                );
            }
            let execution = engine.change(|c| c.execution(id)).unwrap();
            assert_eq!(execution.spent_micro_usd, 10, "{is_paid}");
        }
    }
}
