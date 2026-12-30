// SPDX-License-Identifier: Apache-2.0
//! Effects outside of the host.
//!
//! An irreversible effect is recorded as `Firing` before it is attempted. If its
//! outcome does not become known, it is `Unknown`, and only the service itself
//! or the operator can say what it is. It is never just tried again.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, MutexGuard, PoisonError, Weak};
use std::thread;

use ivm_proto::{
    ActionableRefusal, BackendError, CapabilityId, EffectClass, EffectReport, HeldEffect,
    NextAction, RefusalCode, Reversibility, Sha256Digest, TaskId, random_hex,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::model::*;
use super::{Caller, Change, Engine, Refusable, internal, not_found, require_operator};
use crate::capability::{
    CallPermit, Capability, ExternalCall, Lookup, News, PerformError, Performed,
};
use crate::state::now_unix;

/// Of the names of operations, and of the grants that are reserved for them.
pub(super) const PREFIX: &str = "op-";

/// What the operator has found out about an effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResolveEffect {
    /// It has happened.
    Performed,
    /// It has not happened, and should.
    Retry,
    /// It has not happened, and should not.
    Abandon,
}

use super::intents::Context;

/// How often another agent may report on one operation without ending it. Each time is a
/// record of the log, which is kept forever.
const MAX_MESSAGES: u32 = 100;
/// How much of what it says is kept, in characters.
const MAX_NOTE: usize = 1000;
/// How long the name can be that it gives to the work, in bytes.
const MAX_REF: usize = 512;

const ACCEPTED: &str = "accepted by the other agent";
const OTHER_NAME: &str = "it was accepted under another name than its messages have";

/// What has become of an operation that was being performed.
#[derive(Debug, Clone)]
pub(super) struct Outcome {
    /// Which attempt this is about.
    attempt: u32,
    state: OperationState,
    /// What the other side calls the work, if that is what became known.
    external_ref: Option<String>,
    result: Option<Sha256Digest>,
    note: String,
}

/// As much of a text from outside as is kept.
pub(super) fn note(what: &str) -> String {
    match what.char_indices().nth(MAX_NOTE) {
        Some((end, _)) => format!("{}…", &what[..end]),
        None => what.into(),
    }
}

/// Whether another agent may still say something about it. If not, returns why, except for
/// a result that has arrived already: messages can arrive twice.
fn check_pending(op: &Operation, result: Option<Sha256Digest>) -> Option<Refusable<()>> {
    use OperationState::*;
    if matches!(op.state, Firing | Awaiting | Unknown) {
        return None;
    }
    if result.is_some() && op.result == result {
        return Some(Ok(()));
    }
    let why = format!("operation {} is {:?} already", op.op_id, op.state);
    Some(Err(ActionableRefusal::new(RefusalCode::WrongState, why)))
}

/// Ask another agent about its work `op`, which it calls `external_ref`, and take the answer.
/// If it has said something else meanwhile, it is asked again, as nobody knows which of the two
/// is newer. The number of its messages is limited, and so is this. The engine can stop while
/// the agent takes its time.
fn poll(engine: &Weak<Engine>, capability: &dyn Capability, op: &Operation, external_ref: &str) {
    loop {
        let heard = engine.upgrade().and_then(|engine| {
            let op = engine.spine.get::<Operation>(stream::OPERATION, &op.op_id);
            op.ok().flatten().map(|op| op.messages)
        });
        if heard.is_none() {
            // Its answer could not be recorded either.
            return;
        }
        let answer = catch_unwind(AssertUnwindSafe(|| capability.poll(external_ref)));
        let (Ok(Some(news)), Some(engine)) = (answer, engine.upgrade()) else {
            return;
        };
        // If it is refused, the operation says why.
        let taken = catch_unwind(AssertUnwindSafe(|| {
            engine.receive(op, Some(external_ref), heard, news)
        }));
        if !matches!(taken, Ok(Ok(false))) {
            return;
        }
    }
}

impl Engine {
    /// Keep a call that a guest has made, until its branch is accepted. If this fails, neither
    /// the call nor what it has cost is on record, so whoever has asked has to count that.
    pub(super) fn hold(&self, effect: HeldEffect) -> Refusable<()> {
        let capability = CapabilityId::new(effect.tool.clone())
            .map_err(|e| super::invalid(format!("tool {:?}: {e}", effect.tool)))?;
        let request = self.artifacts.put(&effect.request)?;
        let op_id = format!("{PREFIX}{}", random_hex());
        let mut is_held = false;
        let hold = |c: &mut Change<'_, '_>| -> Refusable<()> {
            let (_, task) = c.check_acting(&effect.execution)?;
            // The device has charged it.
            self.note_ledger(c)?;
            c.add_cost(&effect.execution, effect.cost_micro_usd)?;
            let op = Operation {
                op_id: op_id.clone(),
                execution: effect.execution,
                task: task.id,
                epoch: task.epoch,
                capability,
                origin: Origin::Guest,
                delegate: false,
                reversibility: EffectClass::Irreversible,
                cost_micro_usd: effect.cost_micro_usd,
                grant_jti: effect.grant_jti,
                // The device has charged it.
                reserved_jti: None,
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
            Ok(c.tx.put(stream::OPERATION, &op_id, &op)?)
        };
        match self.change_with_recovery(hold, |()| is_held = true) {
            // The log has the call and its cost, and the index is made anew from that. The name
            // is of this call only, so whoever was told otherwise would have it held twice.
            Err(refusal) if is_held => {
                eprintln!("ivm: operation {op_id} is held, although {refusal}");
                Ok(())
            }
            result => result,
        }
    }

    /// Perform everything that was released for a task, and close the task if
    /// nothing is left open. Can be repeated at any time.
    pub(super) fn perform_accepted(&self, id: &TaskId) -> Refusable<EffectReport> {
        self.record_outcomes();
        let released: Vec<Operation> = self.spine.list(stream::OPERATION)?;
        for op in released {
            if op.task == *id && op.state == OperationState::Released {
                // Whatever the reason, the operation stays open and is reported. An outcome
                // that could not be recorded is kept for `record_outcomes`.
                let _ = self.fire(&op.op_id);
            }
        }
        let report = self.change(|c| {
            let mut task = c.task(id)?;
            let mut report = EffectReport::default();
            for op in c.tx.list::<Operation>(stream::OPERATION)? {
                if op.task != *id || op.reversibility != EffectClass::Irreversible {
                    continue;
                }
                match op.state {
                    OperationState::Performed => report.performed.push(op.op_id),
                    OperationState::Failed => report.failed.push(op.op_id),
                    state if state.is_open() => report.unresolved.push(op.op_id),
                    _ => {}
                }
            }
            if task.accepted.is_none() || task.state.is_final() {
                return Ok(report);
            }
            if report.failed.is_empty() && report.unresolved.is_empty() {
                c.transition(&mut task, TaskState::Done, "a result was accepted")?;
                c.close_grant(&task);
            } else {
                let why = "a result was accepted, but not all of its effects are confirmed";
                c.hold_task(
                    &mut task,
                    why,
                    &[NextAction::Reconcile, NextAction::AskHuman],
                )?;
            }
            Ok(report)
        })?;
        self.anchor_ledger()?;
        Ok(report)
    }

    /// Perform one released operation.
    fn fire(&self, op_id: &str) -> Refusable<()> {
        let op = self.change_with_recovery(
            |c| {
                c.check_running()?;
                let op: Option<Operation> = c.tx.get(stream::OPERATION, op_id)?;
                // Somebody else may have been faster.
                let Some(mut op) = op.filter(|op| op.state == OperationState::Released) else {
                    return Ok(None);
                };
                let task = c.task(&op.task)?;
                super::tasks::check_epoch(&task, op.epoch)?;
                op.state = OperationState::Firing;
                op.attempts = op
                    .attempts
                    .checked_add(1)
                    .ok_or_else(|| internal("attempt limit"))?;
                // Acceptance ends the execution. The released operation itself
                // must still own this attempt when the transport is available.
                let (task_handle, epoch) = (op.task.clone(), op.epoch);
                let (id, attempt) = (op.op_id.clone(), op.attempts);
                let permit = self.call_permit(task.constraints.deadline_unix, move |engine, c| {
                    let task = c.task(&task_handle)?;
                    super::tasks::check_epoch(&task, epoch)?;
                    let current = c.operation(&task, &id)?;
                    if current.state != OperationState::Firing || current.attempts != attempt {
                        return Err(internal("the effect attempt has ended"));
                    }
                    let jti = current.reserved_jti.as_ref().unwrap_or(&current.grant_jti);
                    engine.ledger.status(jti)?.check_usable(now_unix())?;
                    Ok(())
                });
                op.note = "being performed".into();
                c.tx.put(stream::OPERATION, op_id, &op)?;
                Ok(Some((op, permit)))
            },
            |decision| {
                if let Some((op, _)) = decision {
                    self.did_not_start(&op);
                }
            },
        )?;
        let Some((op, permit)) = op else {
            return Ok(());
        };
        let result = permit
            .check()
            .and_then(|()| {
                self.pay(&op)
                    .map_err(|e| PerformError::Refused(e.to_string()))
            })
            .and_then(|()| {
                catch_unwind(AssertUnwindSafe(|| self.attempt(&op, &permit)))
                    .unwrap_or_else(|_| Err(PerformError::Unknown("it panicked".into())))
            });
        let (state, result, note) = match result {
            Ok(output) => match self.artifacts.put(&output) {
                Ok(digest) => (OperationState::Performed, Some(digest), "performed".into()),
                Err(e) => (OperationState::Performed, None, e.to_string()),
            },
            Err(PerformError::Refused(why)) => (OperationState::Failed, None, why),
            Err(PerformError::Unknown(why)) => (OperationState::Unknown, None, why),
        };
        self.conclude(&op, state, result, note)
    }

    /// The marker reached the log, but no request left this host. Record a
    /// definite failure for this attempt through the normal recovery queue.
    fn did_not_start(&self, op: &Operation) {
        let _ = self.conclude(
            op,
            OperationState::Failed,
            None,
            "the index failed before dispatch".into(),
        );
    }

    /// Have the ledger permit an operation right before it is performed, and
    /// charge what was not charged yet.
    ///
    /// It was permitted when it was asked for, and possibly at an earlier attempt,
    /// but the grant can have expired or been settled since. So this asks every
    /// time, if only for a charge of zero.
    fn pay(&self, op: &Operation) -> Refusable<()> {
        let (jti, due) = match &op.reserved_jti {
            // The device has charged it.
            None => (&op.grant_jti, 0),
            Some(jti) => {
                let spent = self.ledger.status(jti)?.spent_micro_usd;
                (jti, op.cost_micro_usd.saturating_sub(spent))
            }
        };
        let tool = op.capability.as_str();
        let class = Reversibility::from(op.reversibility);
        self.ledger.authorize(jti, tool, class, due, now_unix())?;
        // Before the effect: once that is on record, a ledger without the payment must not
        // pass for the current one. If this fails, nothing is performed, and another attempt
        // is not charged again.
        self.anchor_ledger()
    }

    fn attempt(&self, op: &Operation, permit: &CallPermit) -> Result<Vec<u8>, PerformError> {
        let refused = |why: String| PerformError::Refused(why);
        let request = self
            .artifacts
            .get(&op.request)
            .map_err(|e| refused(e.to_string()))?;
        if op.origin == Origin::Guest {
            permit.check()?;
            return self
                .backend
                .perform_held(op.capability.as_str(), &request)
                .map_err(|e| match e {
                    BackendError::InvalidRequest(why) => PerformError::Refused(why),
                    // The tool may have failed after it had its effect.
                    e => PerformError::Unknown(e.to_string()),
                });
        }
        if self.egress.contains(&op.capability) {
            let execution = self
                .spine
                .get::<Execution>(stream::EXECUTION, op.execution.as_str())
                .map_err(|_| refused("unreadable egress execution".into()))?
                .ok_or_else(|| refused("missing egress execution".into()))?;
            return self
                .egress
                .dispatch(&execution.identity, op, &request, &self.ledger, permit);
        }
        let capability = self
            .capabilities
            .get(&op.capability)
            .ok_or_else(|| refused(format!("there is no capability {} any more", op.capability)))?;
        // The host may have been set up differently since.
        if capability.info().delegate {
            return Err(refused(format!("{} is an agent now", op.capability)));
        }
        let call = ExternalCall {
            op_id: &op.op_id,
            payload: &request,
            callback_token: "",
        };
        match capability.perform_permitted(&call, permit)? {
            Performed::Output(output) => Ok(output),
            Performed::Accepted { .. } => Err(PerformError::Unknown(
                "it was accepted, but not confirmed".into(),
            )),
        }
    }

    /// Outcomes that could not be recorded, by operation.
    fn unrecorded(&self) -> MutexGuard<'_, BTreeMap<String, Outcome>> {
        self.unrecorded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Try again to record what could not be recorded when it became known. Returns the
    /// operations for which that was made up for. The others stay as they are.
    fn record_outcomes(&self) -> Vec<String> {
        // Held all the time, so that nobody else records one of them once more, when the
        // operation may be at its next attempt.
        let mut unrecorded = self.unrecorded();
        let mut recorded = Vec::new();
        unrecorded.retain(|op_id, outcome| {
            let is_left = self
                .write_outcome(op_id, OperationState::Firing, outcome)
                .is_err();
            if !is_left {
                recorded.push(op_id.clone());
            }
            is_left
        });
        recorded
    }

    /// Record what has become of an operation, unless it has changed its state since it was
    /// read as `op`, or was begun again. If it was being performed and this fails, nobody else
    /// knows the outcome, so it is kept until it can be recorded. After a restart, it is
    /// unknown.
    fn conclude(
        &self,
        op: &Operation,
        state: OperationState,
        result: Option<Sha256Digest>,
        note: String,
    ) -> Refusable<()> {
        let outcome = Outcome {
            attempt: op.attempts,
            state,
            external_ref: None,
            result,
            note,
        };
        let recorded = self.write_outcome(&op.op_id, op.state, &outcome);
        if recorded.is_err() && op.state == OperationState::Firing {
            self.unrecorded().insert(op.op_id.clone(), outcome);
        }
        recorded
    }

    fn write_outcome(&self, op_id: &str, from: OperationState, outcome: &Outcome) -> Refusable<()> {
        let state = outcome.state;
        self.change(|c| {
            let op: Option<Operation> = c.tx.get(stream::OPERATION, op_id)?;
            let is_it = |op: &Operation| op.state == from && op.attempts == outcome.attempt;
            let Some(mut op) = op.filter(is_it) else {
                return Ok(());
            };
            if let Some(name) = &outcome.external_ref {
                let is_other = op.external_ref.as_ref().is_some_and(|known| known != name);
                if !is_other {
                    op.external_ref = Some(name.clone());
                    op.state = state;
                    // Whoever finds out what has become of it asks anyway.
                    op.poll_wanted = false;
                    if !op.needs_input {
                        op.note = note(&outcome.note);
                    }
                    return Ok(c.tx.put(stream::OPERATION, op_id, &op)?);
                }
                op.state = OperationState::Unknown;
                op.note = OTHER_NAME.into();
                c.tx.put(stream::OPERATION, op_id, &op)?;
                let mut task = c.task(&op.task)?;
                return c.wake(&mut task, op_id, &op.note);
            }
            op.state = state;
            op.result = outcome.result;
            op.note = note(&outcome.note);
            c.tx.put(stream::OPERATION, op_id, &op)?;
            if matches!(state, OperationState::Performed | OperationState::Discarded) {
                c.settle.extend(op.reserved_jti);
            }
            if op.delegate {
                // No message follows that could wake up those that wait for it.
                let mut task = c.task(&op.task)?;
                c.drop_if_refuted(&task, &op.execution, &op.note)?;
                c.wake(&mut task, op_id, &op.note)?;
            }
            Ok(())
        })
    }

    /// Give work to another agent.
    pub(super) fn delegate(
        &self,
        context: &Context,
        frame: &ivm_proto::IntentFrame,
        capability: &dyn Capability,
    ) -> Refusable<()> {
        let info = capability.info();
        let op_id = &context.op_id;
        let request = self.artifacts.put(&frame.payload_bytes)?;
        let token = random_hex();
        self.record_outcomes();
        let begun = self.change_with_recovery(
            |c| {
                let earlier: Option<Operation> = c.tx.get(stream::OPERATION, op_id)?;
                let is_failed = |op: &Operation| op.state == OperationState::Failed;
                if !earlier.as_ref().is_none_or(is_failed) {
                    let why = "the other agent may have been asked already";
                    return Err(ActionableRefusal::new(RefusalCode::OutcomeUnknown, why));
                }
                c.check_acting(&frame.execution_id)?;
                let op = Operation {
                    op_id: op_id.clone(),
                    execution: frame.execution_id.clone(),
                    task: context.task.id.clone(),
                    epoch: context.task.epoch,
                    capability: info.id.clone(),
                    origin: Origin::Agent,
                    delegate: true,
                    reversibility: info.reversibility,
                    cost_micro_usd: info.cost_micro_usd,
                    grant_jti: context.execution.grant_jti.clone(),
                    reserved_jti: None,
                    request,
                    state: OperationState::Firing,
                    external_ref: None,
                    // Known before the other agent can use it.
                    callback_sha256: Some(Sha256Digest::of(token.as_bytes())),
                    result: None,
                    note: "being delegated".into(),
                    attempts: earlier
                        .map_or(0, |op| op.attempts)
                        .checked_add(1)
                        .ok_or_else(|| internal("attempt limit"))?,
                    messages: 0,
                    asked: 0,
                    poll_wanted: false,
                    needs_input: false,
                };
                c.tx.put(stream::OPERATION, op_id, &op)?;
                Ok(op)
            },
            |op| self.did_not_start(&op),
        )?;
        let permit = match self.charge(context, frame, &info) {
            Ok(permit) => permit,
            Err(refusal) => {
                self.conclude(&begun, OperationState::Failed, None, refusal.to_string())?;
                return Err(refusal);
            }
        };
        let call = ExternalCall {
            op_id,
            payload: &frame.payload_bytes,
            callback_token: &token,
        };
        let performed = catch_unwind(AssertUnwindSafe(|| {
            capability.perform_permitted(&call, &permit)
        }))
        .unwrap_or_else(|_| Err(PerformError::Unknown("it panicked".into())));
        let performed = match performed {
            Ok(Performed::Accepted { external_ref, .. }) if external_ref.len() > MAX_REF => {
                let why = "it was accepted under a name that is too long";
                Err(PerformError::Unknown(why.into()))
            }
            performed => performed,
        };
        // What it wants to be asked about, if it has said so before its name was known.
        let mut missed = None;
        // How much it had said by the time of its response.
        let mut heard = None;
        let news = match performed {
            Ok(Performed::Output(output)) => Some(News::Artifact(output)),
            Ok(Performed::Accepted { external_ref, news }) => {
                let accepted = self.change(|c| {
                    let mut op = c.delegation(&begun, None)?;
                    if op
                        .external_ref
                        .as_ref()
                        .is_some_and(|known| *known != external_ref)
                    {
                        // What has arrived already is about other work than this.
                        return Ok(None);
                    }
                    op.external_ref = Some(external_ref.clone());
                    // Its message may have been faster than its response.
                    if op.state == OperationState::Firing {
                        op.state = OperationState::Awaiting;
                        if !op.needs_input {
                            op.note = ACCEPTED.into();
                        }
                    }
                    let is_missed = op.poll_wanted && op.state == OperationState::Awaiting;
                    op.poll_wanted = false;
                    op.asked += u32::from(is_missed);
                    c.tx.put(stream::OPERATION, op_id, &op)?;
                    Ok(Some((
                        is_missed.then(|| external_ref.clone()),
                        op.needs_input,
                        op.messages,
                    )))
                });
                let accepted = match accepted {
                    Ok(accepted) => accepted,
                    Err(refusal) => {
                        // Nobody else knows its name, without which it cannot be asked about.
                        let outcome = Outcome {
                            attempt: begun.attempts,
                            state: OperationState::Awaiting,
                            external_ref: Some(external_ref),
                            result: None,
                            note: ACCEPTED.into(),
                        };
                        self.unrecorded().insert(op_id.clone(), outcome);
                        let why =
                            format!("it was accepted, which could not be recorded: {refusal}");
                        return Err(ActionableRefusal::new(
                            RefusalCode::OutcomeUnknown,
                            note(&why),
                        ));
                    }
                };
                let Some((wanted, needs_input, messages)) = accepted else {
                    // Unless a message has ended it, which stays what it was.
                    self.conclude(&begun, OperationState::Unknown, None, OTHER_NAME.into())?;
                    let op: Option<Operation> = self.spine.get(stream::OPERATION, op_id)?;
                    if op.is_some_and(|op| op.state == OperationState::Unknown) {
                        let code = RefusalCode::OutcomeUnknown;
                        return Err(ActionableRefusal::new(code, OTHER_NAME));
                    }
                    return Ok(());
                };
                missed = wanted;
                heard = Some(messages);
                // For the same reason, that it works does not mean that it still does.
                news.filter(|news| !(needs_input && matches!(news, News::Progress(_))))
            }
            Err(e) => {
                let (state, code) = match &e {
                    PerformError::Refused(_) => {
                        (OperationState::Failed, RefusalCode::ExternalFailure)
                    }
                    PerformError::Unknown(_) => {
                        (OperationState::Unknown, RefusalCode::OutcomeUnknown)
                    }
                };
                self.conclude(&begun, state, None, e.to_string())?;
                return Err(ActionableRefusal::new(code, note(&e.to_string())));
            }
        };
        if let Some(news) = news {
            // If it is refused, the operation says why.
            let received = self.receive(&begun, None, heard, news);
            if let Err(refusal) = received
                && self
                    .change(|c| c.delegation(&begun, None))
                    .map_or(true, |op| op.state == OperationState::Firing)
            {
                // It could not be recorded. The work is done, so only a lookup can help.
                let why = format!("its result was lost: {refusal}");
                self.conclude(&begun, OperationState::Unknown, None, why.clone())?;
                return Err(ActionableRefusal::new(
                    RefusalCode::OutcomeUnknown,
                    note(&why),
                ));
            }
        }
        if let Some(external_ref) = missed {
            // Its response can be older than what it wanted to be asked about.
            poll(&self.this, capability, &begun, &external_ref);
        }
        Ok(())
    }

    /// Take a message from another agent. Only what has the token of an
    /// operation is about that operation. Without `news`, the agent is asked, which nobody
    /// waits for: it may take its time to answer.
    pub fn receive_message(
        self: &Arc<Self>,
        token: &str,
        external_ref: Option<&str>,
        news: Option<News>,
    ) -> Refusable<String> {
        let digest = Sha256Digest::of(token.as_bytes());
        let ops: Vec<Operation> = self.spine.list(stream::OPERATION)?;
        let op = ops
            .into_iter()
            .find(|op| op.callback_sha256 == Some(digest));
        let op = op.ok_or_else(|| {
            let why = "no operation has this token";
            ActionableRefusal::new(RefusalCode::IdentityMismatch, why)
        })?;
        if let (Some(expected), Some(found)) = (&op.external_ref, external_ref)
            && expected != found
        {
            let why = format!("{} is called {expected}, not {found}", op.op_id);
            return Err(ActionableRefusal::new(RefusalCode::IdentityMismatch, why));
        }
        if let Some(news) = news {
            // It did not come through the capability, which knows what to remove.
            let news = match self.capabilities.get(&op.capability) {
                Some(capability) => capability.redact(news),
                None => news,
            };
            self.receive(&op, external_ref, None, news)?;
        } else {
            self.ask(&op, external_ref)?;
        }
        Ok(op.op_id)
    }

    /// Ask another agent about its work, on a thread of its own. There is one at most for
    /// each operation, and it asks no more often than the agent has wanted to be asked.
    fn ask(self: &Arc<Self>, expected: &Operation, named: Option<&str>) -> Refusable<()> {
        let op_id = expected.op_id.as_str();
        let wanted = self.change(|c| {
            let mut op = c.delegation(expected, named)?;
            let epoch = c.task(&op.task)?.epoch;
            if let Some(answer) = check_pending(&op, op.result) {
                return answer.map(|()| None).map_err(|refusal| refusal.at(epoch));
            }
            // It has not even said yet what it calls the work. Its response will tell, and
            // then it is asked.
            let Some(external_ref) = op.external_ref.clone() else {
                if !op.poll_wanted {
                    op.poll_wanted = true;
                    c.tx.put(stream::OPERATION, op_id, &op)?;
                }
                return Ok(None);
            };
            if op.asked >= MAX_MESSAGES {
                let why = format!("it was asked {MAX_MESSAGES} times about {op_id} already");
                let refusal = ActionableRefusal::new(RefusalCode::ResourceLimit, why);
                return Err(refusal.at(epoch));
            }
            op.asked += 1;
            c.tx.put(stream::OPERATION, op_id, &op)?;
            Ok(Some((op.capability, external_ref)))
        })?;
        let Some((capability, external_ref)) = wanted else {
            return Ok(());
        };
        let Some(capability) = self.capabilities.get(&capability).cloned() else {
            return Ok(());
        };
        let key = (expected.op_id.clone(), expected.attempts);
        {
            let mut asking = self.asking.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(again) = asking.get_mut(&key) {
                *again = true;
                return Ok(());
            }
            asking.insert(key.clone(), false);
        }
        // The engine can stop meanwhile. What is open then is still open afterwards.
        let (engine, op) = (Arc::downgrade(self), expected.clone());
        let pending = key.clone();
        let ask = move || {
            loop {
                poll(&engine, &*capability, &op, &external_ref);
                let Some(engine) = engine.upgrade() else {
                    return;
                };
                let mut asking = engine.asking.lock().unwrap_or_else(PoisonError::into_inner);
                match asking.get_mut(&pending) {
                    Some(again) if *again => *again = false,
                    _ => {
                        asking.remove(&pending);
                        return;
                    }
                }
            }
        };
        if let Err(e) = thread::Builder::new().name("ask".into()).spawn(ask) {
            let mut asking = self.asking.lock().unwrap_or_else(PoisonError::into_inner);
            asking.remove(&key);
            return Err(internal(format!("no thread to ask with: {e}")));
        }
        Ok(())
    }

    /// Take what another agent says about its work. If that is a message which has `named` the
    /// work before the agent has accepted it, that is its name from then on.
    ///
    /// An answer can be older than messages that have arrived since the agent was asked, so it
    /// comes with how many there were by then, in `heard`. If there are more, only a result
    /// or a failure still counts, which are final. Returns whether it was taken.
    fn receive(
        &self,
        expected: &Operation,
        named: Option<&str>,
        heard: Option<u32>,
        news: News,
    ) -> Refusable<bool> {
        let op_id = expected.op_id.as_str();
        let artifact = match &news {
            News::Artifact(contents) => Some(Sha256Digest::of(contents)),
            _ => None,
        };
        // What is refused can still be worth recording, so there are two results.
        self.change(|c| {
            let mut op = c.delegation(expected, named)?;
            let mut task = c.task(&op.task)?;
            // Before anything is changed: whether whoever has worked on the task is gone. An
            // agent that has only just claimed it has no VM yet either.
            let is_left = task.executions.is_empty()
                && match task.state {
                    // Only a restart leaves it like that.
                    TaskState::Waiting => true,
                    TaskState::Running => task.unconfirmed,
                    TaskState::Verifying => {
                        let asker = c.execution(&op.execution)?.identity.agent;
                        task.agent.as_ref().is_none_or(|agent| *agent == asker)
                    }
                    _ => false,
                };
            if let Some(answer) = check_pending(&op, artifact) {
                return Ok(answer
                    .map(|()| true)
                    .map_err(|refusal| refusal.at(task.epoch)));
            }
            let is_final = matches!(news, News::Artifact(_) | News::Failed(_));
            if !is_final && heard.is_some_and(|heard| heard != op.messages) {
                return Ok(Ok(false));
            }
            if let Some(named) = named
                && op.external_ref.is_none()
            {
                op.external_ref = Some(named.into());
            }
            if !is_final {
                if op.messages >= MAX_MESSAGES {
                    let why = format!("there were {MAX_MESSAGES} messages about {op_id} already");
                    let refusal = ActionableRefusal::new(RefusalCode::ResourceLimit, why);
                    return Ok(Err(refusal.at(task.epoch)));
                }
                op.messages += 1;
            }
            let mut wake = true;
            match news {
                News::Progress(what) => {
                    op.note = note(&what);
                    op.needs_input = false;
                    wake = false;
                }
                News::NeedsInput(what) => {
                    op.note = format!("it needs input: {}", note(&what));
                    op.needs_input = true;
                }
                News::Failed(why) => {
                    op.state = OperationState::Failed;
                    op.note = note(&why);
                }
                News::Artifact(ref contents) => {
                    op.state = OperationState::ArtifactReceived;
                    op.result = Some(self.artifacts.put(contents)?);
                    op.note = "the other agent says that it is done".into();
                }
            }
            let is_stale = op.epoch != task.epoch || task.accepted.is_some();
            let is_over = task.state.is_final() || task.state == TaskState::Held;
            // Its effects were dropped, so its results must not be accepted without them.
            let is_dropped = c.execution(&op.execution)?.discarded;
            if is_stale || is_over || is_dropped {
                op.note += "; it came too late to be used";
                c.tx.put(stream::OPERATION, op_id, &op)?;
                if wake && !is_stale && !is_over {
                    // Others can wait for it as well, and nothing else is going to come.
                    c.wake(&mut task, op_id, &op.note)?;
                }
                let (code, why) = if is_stale || is_over {
                    let why = format!("operation {op_id} was for epoch {}", op.epoch);
                    (RefusalCode::StaleEpoch, why)
                } else {
                    let why = format!("the execution that has asked for {op_id} was dropped");
                    (RefusalCode::WrongState, why)
                };
                return Ok(Err(ActionableRefusal::new(code, why).at(task.epoch)));
            }
            c.tx.put(stream::OPERATION, op_id, &op)?;
            if op.state == OperationState::Failed {
                // That may have been the last result to hope for.
                c.drop_if_refuted(&task, &op.execution, &op.note)?;
            }
            if wake {
                c.wake(&mut task, op_id, &op.note)?;
            }
            if let Some(artifact) = artifact {
                let source = Source::External {
                    op_id: op_id.into(),
                };
                let reason = "another agent has sent a result";
                self.submission_record(c, &task, &op.execution, artifact)?;
                c.submit(&mut task, &op.execution, artifact, source, reason)?;
            }
            // One that has only existed for its VMs is not for others. It stays what it is as
            // long as it has a result, and has ended otherwise.
            if wake && is_left && task.owns_grant && task.state.is_active() {
                // Whoever was waiting is gone, so somebody else has to go on.
                task.agent = None;
                c.queue_or_hold(&mut task, "a message has arrived")?;
            }
            Ok(Ok(true))
        })?
    }

    /// Find out about whatever is open, and perform what is to be performed.
    pub(super) fn reconcile_task(&self, id: &TaskId) -> Refusable<EffectReport> {
        self.record_outcomes();
        let ops: Vec<Operation> = self.spine.list(stream::OPERATION)?;
        for op in ops.into_iter().filter(|op| op.task == *id) {
            let Some(capability) = self.capabilities.get(&op.capability) else {
                continue;
            };
            if op.origin == Origin::Guest {
                continue;
            }
            match op.state {
                OperationState::Unknown => match capability.lookup(&op.op_id) {
                    Lookup::Unknown => {}
                    Lookup::Performed(output) if op.delegate => {
                        let _ = self.receive(&op, None, None, News::Artifact(output));
                    }
                    Lookup::Performed(output) => {
                        let digest = self.artifacts.put(&output)?;
                        let note = "the service confirms it".into();
                        let to = OperationState::Performed;
                        self.conclude(&op, to, Some(digest), note)?;
                    }
                    Lookup::NotPerformed => {
                        let to = self.change(|c| {
                            let task = c.task(id)?;
                            Ok(match &task.accepted {
                                Some(accepted) if !op.delegate => {
                                    match c.is_part_of(&op, &task, accepted)? {
                                        true => OperationState::Released,
                                        // It was for a result that nobody has accepted.
                                        false => OperationState::Discarded,
                                    }
                                }
                                _ => OperationState::Failed,
                            })
                        })?;
                        let note = "the service does not know it".into();
                        self.conclude(&op, to, None, note)?;
                    }
                },
                OperationState::Awaiting => {
                    if let Some(external_ref) = &op.external_ref {
                        poll(&self.this, &**capability, &op, external_ref);
                    }
                }
                _ => {}
            }
        }
        self.perform_accepted(id)
    }

    /// Decide about an effect that the host cannot find out about itself.
    pub fn resolve_effect(
        &self,
        caller: &Caller,
        op_id: &str,
        decision: ResolveEffect,
        reason: &str,
    ) -> Refusable<EffectReport> {
        require_operator(caller)?;
        if self
            .record_outcomes()
            .iter()
            .any(|recorded| recorded == op_id)
            && let Some(op) = self.spine.get::<Operation>(stream::OPERATION, op_id)?
        {
            // The host does know it by now, which may be all that the task was waiting for.
            self.perform_accepted(&op.task)?;
        }
        let task = self.change(|c| {
            let op: Option<Operation> = c.tx.get(stream::OPERATION, op_id)?;
            let mut op = op.ok_or_else(|| not_found(format!("there is no operation {op_id}")))?;
            let task = c.task(&op.task)?;
            let is_undecided = matches!(op.state, OperationState::Unknown | OperationState::Failed);
            let can_retry = match &task.accepted {
                Some(accepted) => !op.delegate && c.is_part_of(&op, &task, accepted)?,
                None => false,
            };
            if !is_undecided || (decision == ResolveEffect::Retry && !can_retry) {
                let why = match is_undecided {
                    true => format!("operation {op_id} is not part of an accepted result"),
                    false => format!("operation {op_id} is {:?}", op.state),
                };
                return Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch));
            }
            op.state = match decision {
                ResolveEffect::Performed => OperationState::Performed,
                ResolveEffect::Retry => OperationState::Released,
                ResolveEffect::Abandon => OperationState::Discarded,
            };
            op.note = format!("{}: {reason}", caller.agent);
            c.tx.put(stream::OPERATION, op_id, &op)?;
            if decision != ResolveEffect::Retry {
                c.settle.extend(op.reserved_jti);
            }
            if op.delegate {
                c.drop_if_refuted(&task, &op.execution, &op.note)?;
            }
            Ok(op.task)
        })?;
        self.perform_accepted(&task)
    }
}

impl Change<'_, '_> {
    /// Revalidate the authenticated attempt in the transaction applying the
    /// response. A retry keeps the operation ID and replaces its token.
    fn delegation(&self, expected: &Operation, named: Option<&str>) -> Refusable<Operation> {
        let id = &expected.op_id;
        let op = self
            .tx
            .get::<Operation>(stream::OPERATION, id)?
            .ok_or_else(|| not_found(format!("there is no operation {id}")))?;
        if !op.delegate
            || op.attempts != expected.attempts
            || op.callback_sha256 != expected.callback_sha256
            || named
                .zip(op.external_ref.as_deref())
                .is_some_and(|(a, b)| a != b)
        {
            return Err(ActionableRefusal::new(
                RefusalCode::IdentityMismatch,
                "the message does not match the current delegation",
            ));
        }
        if named.is_some_and(|name| name.len() > MAX_REF) {
            return Err(super::invalid(format!(
                "the name that {id} is given is too long"
            )));
        }
        Ok(op)
    }

    /// Let executions go on that wait for `op_id`.
    pub(super) fn wake(&mut self, task: &mut Task, op_id: &str, why: &str) -> Refusable<()> {
        let mut woke = false;
        for id in task.executions.clone() {
            let mut execution = self.execution(&id)?;
            if execution.identity.epoch == task.epoch
                && execution.state == ExecutionState::Suspended
                && execution.wake_on.as_deref() == Some(op_id)
            {
                woke = true;
                execution.state = ExecutionState::Active;
                execution.reason = format!("woken by {op_id}: {why}");
                execution.wake_on = None;
                self.put_execution(&execution)?;
                let vm = execution.identity.branch.vm().clone();
                self.idle.push((vm, false));
            }
        }
        // A recovered task can be waiting with no local execution.
        if woke {
            self.refresh(task, why)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, OnceLock, mpsc};
    use std::time::{Duration, Instant};

    use ivm_proto::intent::CapabilityInfo;
    use ivm_proto::{
        AgentId, Epoch, ExecutionId, IntentFrame, IntentOp, LedgerHead, VmSpec, WagLedger,
    };
    use serde_json::json;

    use super::*;
    use crate::DirBackend;
    use crate::engine::{Config, Layout};

    /// A control plane with the task `t`, and an operation of it that is being performed.
    fn firing() -> (tempfile::TempDir, Arc<Engine>, Operation) {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti": "root", "parent_jti": null, "tool_scopes": ["mail"],
                           "reversibility": "irreversible", "exp_unix": u64::MAX,
                           "cost_cap_micro_usd": 100});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(layout, Arc::new(backend), ledger, Config::default()).unwrap();
        let me = Caller {
            agent: AgentId::new("me").unwrap(),
            operator: false,
        };
        let request = json!({"id": "t", "objective": "o", "grant": {
            "parent_jti": "root", "tool_scopes": ["mail"], "exp_unix": u64::MAX,
            "reversibility": "irreversible", "cost_cap_micro_usd": 50}});
        let task = engine
            .register_task(&me, serde_json::from_value(request).unwrap())
            .unwrap();
        let op = Operation {
            op_id: format!("{PREFIX}x"),
            execution: ExecutionId::new("x").unwrap(),
            task: task.id,
            epoch: Epoch::FIRST,
            capability: CapabilityId::new("mail").unwrap(),
            origin: Origin::Agent,
            delegate: false,
            reversibility: EffectClass::Irreversible,
            cost_micro_usd: 10,
            grant_jti: task.grant_jti.clone(),
            reserved_jti: Some(task.grant_jti),
            request: Sha256Digest::ZERO,
            state: OperationState::Firing,
            external_ref: None,
            callback_sha256: None,
            result: None,
            note: String::new(),
            attempts: 1,
            messages: 0,
            asked: 0,
            poll_wanted: false,
            needs_input: false,
        };
        put(&engine, &op.op_id, &op);
        (dir, engine, op)
    }

    fn put(engine: &Engine, key: &str, body: &impl Serialize) {
        engine
            .change(|c| Ok(c.tx.put(stream::OPERATION, key, body)?))
            .unwrap();
    }

    #[test]
    fn a_call_of_a_guest_is_reported_as_held_exactly_if_the_log_has_it() {
        for is_durable in [true, false] {
            let (_dir, engine, op) = delegated(false);
            let spent = || {
                let execution = engine.change(|c| c.execution(&op.execution)).unwrap();
                execution.spent_micro_usd
            };
            let held = || {
                let mut ops: Vec<Operation> = engine.spine.list(stream::OPERATION).unwrap();
                ops.retain(|op| op.origin == Origin::Guest);
                ops
            };
            let hold = || {
                engine.hold(HeldEffect {
                    vm: ivm_proto::VmId::new("a").unwrap(),
                    execution: op.execution.clone(),
                    tool: "mail".into(),
                    grant_jti: "root".into(),
                    cost_micro_usd: 3,
                    request: b"x".to_vec(),
                })
            };
            let before = spent();
            if is_durable {
                engine.spine.fail_index_after(0);
                hold().unwrap();
                engine.spine.reload().unwrap();
            } else {
                engine.spine.fail_next_write();
                assert_eq!(hold().unwrap_err().refusal_code, RefusalCode::Unmeasurable);
            }
            // Either the engine has both the call and its cost, or whoever has asked is told
            // that it has neither.
            let count = usize::from(is_durable);
            assert_eq!(held().len(), count);
            assert!(held().iter().all(|op| op.state == OperationState::Staged));
            assert_eq!(spent(), before + 3 * count as u64);
            // Control: the next one is held in any case, and is another one.
            hold().unwrap();
            assert_eq!(held().len(), count + 1);
        }
    }

    #[test]
    fn a_durable_firing_marker_without_a_performer_can_be_resolved_after_reload() {
        let (_dir, engine, mut op) = firing();
        op.state = OperationState::Released;
        put(&engine, &op.op_id, &op);
        let spent = || engine.ledger.status(&op.grant_jti).unwrap().spent_micro_usd;
        let read = || {
            engine
                .spine
                .get::<Operation>(stream::OPERATION, &op.op_id)
                .unwrap()
                .unwrap()
        };
        engine.spine.fail_index_after(0);
        let refusal = engine.fire(&op.op_id).unwrap_err();
        assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
        engine.spine.reload().unwrap();
        assert_eq!(read().state, OperationState::Firing);
        for _ in 0..2 {
            let report = engine.reconcile_task(&op.task).unwrap();
            assert_eq!(report.failed, std::slice::from_ref(&op.op_id));
            assert!(report.unresolved.is_empty());
            assert_eq!(read().attempts, op.attempts + 1);
            assert_eq!(spent(), 0);
        }
        let operator = Caller {
            agent: AgentId::new("operator").unwrap(),
            operator: true,
        };
        engine
            .resolve_effect(&operator, &op.op_id, ResolveEffect::Abandon, "reviewed")
            .unwrap();
        assert_eq!(read().state, OperationState::Discarded);
        assert_eq!(spent(), 0);
    }

    #[test]
    fn an_outcome_that_could_not_be_recorded_is_recorded_later() {
        let (_dir, engine, op) = firing();
        let state = |id: &str| {
            let op: Option<Operation> = engine.spine.get(stream::OPERATION, id).unwrap();
            op.unwrap().state
        };
        let mut other = op.clone();
        other.op_id = format!("{PREFIX}y");
        put(&engine, &other.op_id, &other);
        // Nothing can be recorded about it for now.
        put(&engine, &op.op_id, &json!("unreadable"));
        let done = OperationState::Performed;
        engine
            .conclude(&op, done, None, "performed".into())
            .unwrap_err();
        assert!(engine.record_outcomes().is_empty());
        put(&engine, &op.op_id, &op);
        assert_eq!(state(&op.op_id), OperationState::Firing);

        let report = engine.reconcile_task(&op.task).unwrap();
        assert_eq!(report.performed, std::slice::from_ref(&op.op_id));
        assert_eq!(state(&op.op_id), done);
        // Control: about one that is still being performed, nothing is made up.
        assert_eq!(report.unresolved, std::slice::from_ref(&other.op_id));
        assert_eq!(state(&other.op_id), OperationState::Firing);
        // It counts once, and not for a later attempt.
        put(&engine, &op.op_id, &op);
        assert!(engine.record_outcomes().is_empty());
        assert_eq!(state(&op.op_id), OperationState::Firing);
    }

    #[test]
    fn what_was_found_out_about_one_attempt_does_not_repeat_the_next() {
        let (_dir, engine, mut op) = firing();
        // Two have read this, and both were told that it was not performed.
        op.state = OperationState::Unknown;
        let state = || {
            let row: Option<Operation> = engine.spine.get(stream::OPERATION, &op.op_id).unwrap();
            row.unwrap().state
        };
        let release = |seen: &Operation| {
            let note = "the service does not know it".into();
            engine
                .conclude(seen, OperationState::Released, None, note)
                .unwrap();
        };
        // The first one has had it performed since, and that outcome is not known either.
        let mut next = op.clone();
        next.attempts += 1;
        put(&engine, &op.op_id, &next);
        release(&op);
        assert_eq!(state(), OperationState::Unknown);
        // Control: what is known of the attempt itself counts.
        release(&next);
        assert_eq!(state(), OperationState::Released);
        // Performing it is another attempt. Nobody can perform this one, so it fails.
        engine.fire(&op.op_id).unwrap();
        assert_eq!(state(), OperationState::Failed);
        let row: Option<Operation> = engine.spine.get(stream::OPERATION, &op.op_id).unwrap();
        assert_eq!(row.unwrap().attempts, next.attempts + 1);
    }

    /// An agent that accepts all work as `remote`. If `row` is there, the record of the
    /// operation goes there meanwhile, and what is left of it cannot be read.
    struct Remote {
        engine: Arc<OnceLock<Weak<Engine>>>,
        row: Option<Arc<Mutex<Option<Operation>>>>,
    }

    impl Capability for Remote {
        fn info(&self) -> CapabilityInfo {
            CapabilityInfo {
                id: CapabilityId::new("agent").unwrap(),
                description: String::new(),
                reversibility: EffectClass::Idempotent,
                cost_micro_usd: 10,
                delegate: true,
                input_schema: json!({"type": "object"}),
            }
        }

        fn perform(&self, call: &ExternalCall<'_>) -> Result<Performed, PerformError> {
            if let Some(row) = &self.row {
                let engine = self.engine.get().and_then(Weak::upgrade).unwrap();
                *row.lock().unwrap() = engine.spine.get(stream::OPERATION, call.op_id).unwrap();
                put(&engine, call.op_id, &json!("unreadable"));
            }
            Ok(Performed::Accepted {
                external_ref: "remote".into(),
                news: None,
            })
        }
    }

    /// A control plane that has only this agent, and what delegates something to it.
    fn with_agent(
        agent: Arc<dyn Capability>,
    ) -> (tempfile::TempDir, Arc<Engine>, Caller, IntentFrame) {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti": "root", "parent_jti": null, "tool_scopes": ["agent"],
                           "reversibility": "reversible", "exp_unix": u64::MAX,
                           "cost_cap_micro_usd": 100});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let config = Config {
            capabilities: vec![agent],
            ..Config::default()
        };
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(layout, Arc::new(backend), ledger, config).unwrap();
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
            capability_id: Some(CapabilityId::new("agent").unwrap()),
            reversibility: EffectClass::Idempotent,
            intent_op: IntentOp::Delegate,
            payload_bytes: b"x".to_vec(),
        };
        (dir, engine, me, frame)
    }

    /// Delegate something to [`Remote`]. Returns the only operation that there is, by way of
    /// `row` if it is used.
    fn delegated(is_lost: bool) -> (tempfile::TempDir, Arc<Engine>, Operation) {
        let (this, row) = (Arc::new(OnceLock::new()), Arc::new(Mutex::new(None)));
        let remote = Remote {
            engine: Arc::clone(&this),
            row: is_lost.then(|| Arc::clone(&row)),
        };
        let (dir, engine, me, frame) = with_agent(Arc::new(remote));
        this.set(Arc::downgrade(&engine)).unwrap();
        let answer = engine.call(&me, &frame);
        let op = if is_lost {
            assert_eq!(
                answer.unwrap_err().refusal_code,
                RefusalCode::OutcomeUnknown
            );
            row.lock().unwrap().take().unwrap()
        } else {
            answer.unwrap();
            engine.spine.list(stream::OPERATION).unwrap().remove(0)
        };
        (dir, engine, op)
    }

    #[test]
    fn a_delegation_needs_its_holder_and_recovers_a_firing_marker_before_dispatch() {
        let (_dir, engine, old) = delegated(false);
        let caller = Caller {
            agent: AgentId::new("me").unwrap(),
            operator: false,
        };
        let operator = Caller {
            operator: true,
            ..caller.clone()
        };
        let frame = IntentFrame {
            epoch_id: old.epoch,
            execution_id: old.execution,
            call_seq: 2,
            capability_id: Some(old.capability),
            reversibility: EffectClass::Idempotent,
            intent_op: IntentOp::Delegate,
            payload_bytes: b"next".to_vec(),
        };
        let send = || engine.call(&caller, &frame);
        engine
            .assign_grant(&operator, "root", [AgentId::new("other").unwrap()].into())
            .unwrap();
        assert_eq!(
            send().unwrap_err().refusal_code,
            RefusalCode::IdentityMismatch
        );
        assert_eq!(
            engine
                .spine
                .list::<Operation>(stream::OPERATION)
                .unwrap()
                .len(),
            1
        );
        engine
            .assign_grant(&operator, "root", [caller.agent.clone()].into())
            .unwrap();
        engine.spine.fail_index_after(1);
        assert_eq!(send().unwrap_err().refusal_code, RefusalCode::Unmeasurable);
        engine.spine.reload().unwrap();
        assert_eq!(engine.ledger.status("root").unwrap().spent_micro_usd, 10);
        let outcome = send().unwrap();
        assert_eq!(send().unwrap(), outcome);
        let ivm_proto::IntentOutcome::Delegated { op_id } = outcome else {
            panic!("expected a delegation");
        };
        let op: Operation = engine
            .spine
            .get(stream::OPERATION, &op_id)
            .unwrap()
            .unwrap();
        assert_eq!((op.state, op.attempts), (OperationState::Awaiting, 2));
        assert_eq!(engine.ledger.status("root").unwrap().spent_micro_usd, 20);
    }

    #[test]
    fn delayed_news_and_poll_requests_cannot_cross_delegation_attempts() {
        let (_dir, engine, old) = delegated(false);
        let mut current = old.clone();
        current.state = OperationState::Firing;
        current.attempts += 1;
        current.external_ref = None;
        current.callback_sha256 = Some(Sha256Digest::of(b"replacement"));
        put(&engine, &current.op_id, &current);
        let read = || {
            engine
                .spine
                .get::<Operation>(stream::OPERATION, &old.op_id)
                .unwrap()
                .unwrap()
        };
        let artifact = || News::Artifact(b"delayed".to_vec());
        // These are the snapshots held across redaction and asynchronous polling.
        let mut wrong_token = current.clone();
        wrong_token.callback_sha256 = old.callback_sha256;
        let mut wrong_attempt = current.clone();
        wrong_attempt.attempts = old.attempts;
        for stale in [&old, &wrong_token, &wrong_attempt] {
            let refused = engine
                .receive(stale, Some("remote"), None, artifact())
                .unwrap_err();
            assert_eq!(refused.refusal_code, RefusalCode::IdentityMismatch);
            let refused = engine.ask(stale, None).unwrap_err();
            assert_eq!(refused.refusal_code, RefusalCode::IdentityMismatch);
            assert_eq!(read(), current);
        }
        assert!(
            engine
                .spine
                .list::<Submission>(stream::SUBMISSION)
                .unwrap()
                .is_empty()
        );
        assert!(engine.artifacts.get(&Sha256Digest::of(b"delayed")).is_err());
        engine.receive_message("replacement", None, None).unwrap();
        assert!(read().poll_wanted);
        for _ in 0..2 {
            engine
                .receive_message("replacement", Some("new"), Some(artifact()))
                .unwrap();
        }
        assert_eq!(read().state, OperationState::ArtifactReceived);
        assert_eq!(read().external_ref.as_deref(), Some("new"));
        assert_eq!(
            engine
                .spine
                .list::<Submission>(stream::SUBMISSION)
                .unwrap()
                .len(),
            1
        );
    }

    /// An agent that says when it is asked, and answers what the test wants, once it wants that.
    struct Slow {
        asked: mpsc::Sender<()>,
        answers: Mutex<mpsc::Receiver<Option<News>>>,
    }

    impl Capability for Slow {
        fn info(&self) -> CapabilityInfo {
            CapabilityInfo {
                id: CapabilityId::new("agent").unwrap(),
                description: String::new(),
                reversibility: EffectClass::Idempotent,
                cost_micro_usd: 10,
                delegate: true,
                input_schema: json!({"type": "object"}),
            }
        }

        fn perform(&self, _: &ExternalCall<'_>) -> Result<Performed, PerformError> {
            Ok(Performed::Accepted {
                external_ref: "remote".into(),
                news: None,
            })
        }

        fn poll(&self, _: &str) -> Option<News> {
            self.asked.send(()).unwrap();
            self.answers.lock().unwrap().recv().unwrap()
        }
    }

    #[test]
    fn an_answer_does_not_undo_what_has_arrived_since_the_question() {
        // Whether the agent itself has wanted to be asked.
        for is_wanted in [false, true] {
            let (asked, is_asked) = mpsc::channel();
            let (answer, answers) = mpsc::channel();
            let answers = Mutex::new(answers);
            let (_dir, engine, me, frame) = with_agent(Arc::new(Slow { asked, answers }));
            engine.call(&me, &frame).unwrap();
            let read = || {
                let mut ops: Vec<Operation> = engine.spine.list(stream::OPERATION).unwrap();
                ops.remove(0)
            };
            let wait_until_asked = || is_asked.recv_timeout(Duration::from_secs(20)).unwrap();
            let ask = || {
                let (engine, op) = (Arc::clone(&engine), read());
                thread::spawn(move || {
                    if is_wanted {
                        engine.ask(&op, None).unwrap();
                    } else {
                        engine.reconcile_task(&op.task).unwrap();
                    }
                })
            };
            let push = |news| engine.receive(&read(), Some("remote"), None, news).unwrap();
            let working = |what: &str| Some(News::Progress(what.into()));

            let asking = ask();
            wait_until_asked();
            assert!(push(News::NeedsInput("which one?".into())));
            answer.send(working("old")).unwrap();
            // It is asked again, so by now that answer was dealt with.
            wait_until_asked();
            let op = read();
            assert!(
                op.needs_input && op.note.contains("which one?"),
                "{}",
                op.note
            );
            // Control: nothing has arrived since this question, so its answer counts.
            answer.send(working("new")).unwrap();
            asking.join().unwrap();
            let start = Instant::now();
            while read().needs_input {
                assert!(start.elapsed() < Duration::from_secs(20));
                thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(read().note, "new");

            // Control: a result is final, whatever has arrived before it.
            let asking = ask();
            wait_until_asked();
            assert!(push(News::NeedsInput("which one?".into())));
            answer.send(Some(News::Artifact(b"done".to_vec()))).unwrap();
            asking.join().unwrap();
            while read().state != OperationState::ArtifactReceived {
                assert!(start.elapsed() < Duration::from_secs(40));
                thread::sleep(Duration::from_millis(5));
            }
            assert!(is_asked.try_recv().is_err());
        }
    }

    #[test]
    fn work_that_was_accepted_is_not_forgotten_if_that_cannot_be_recorded() {
        // Control: if it can, it is known at once.
        let (_dir, _engine, known) = delegated(false);
        assert_eq!(known.state, OperationState::Awaiting);
        assert_eq!(known.external_ref.as_deref(), Some("remote"));

        for (named, state) in [
            (None, OperationState::Awaiting),
            // A message has given it another name, so it is not known which work it is of.
            (Some("other".to_owned()), OperationState::Unknown),
        ] {
            let (_dir, engine, mut op) = delegated(true);
            assert_eq!(
                (op.state, &op.external_ref),
                (OperationState::Firing, &None)
            );
            op.external_ref = named.clone();
            put(&engine, &op.op_id, &op);
            engine.reconcile_task(&op.task).unwrap();
            let row: Option<Operation> = engine.spine.get(stream::OPERATION, &op.op_id).unwrap();
            let row = row.unwrap();
            assert_eq!(row.state, state);
            let name = named.unwrap_or_else(|| "remote".into());
            assert_eq!(row.external_ref, Some(name));
        }
    }

    #[test]
    fn a_payment_is_anchored_before_its_effect_can_happen() {
        let (_dir, engine, op) = firing();
        let anchor = || -> LedgerHead {
            let anchor = engine.spine.get(stream::CONTROL, LEDGER_ANCHOR).unwrap();
            anchor.unwrap()
        };
        let before = anchor();
        engine.pay(&op).unwrap();
        let status = engine.ledger.status(&op.grant_jti).unwrap();
        assert_eq!(status.spent_micro_usd, 10);
        assert_ne!(anchor(), before);
        assert_eq!(anchor(), engine.ledger.head().unwrap());
        // Control: another attempt is permitted, and not charged again.
        engine.pay(&op).unwrap();
        let status = engine.ledger.status(&op.grant_jti).unwrap();
        assert_eq!(status.spent_micro_usd, 10);
    }
}
