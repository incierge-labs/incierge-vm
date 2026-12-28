// SPDX-License-Identifier: Apache-2.0
//! The 8 devices of governance on the [bus](crate::bus). They let a machine see what it is
//! supposed to do and what it may, and hand in what it has. None of them lets it decide.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ivm_proto::bus::{Device, Finding, Function, MAX_DATA};
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{
    ActionableRefusal, EffectClass, RefusalCode, Reversibility, Sha256Digest, TypedBlobRef,
};

use super::{Candidate, DoneGate, State};
use crate::VirtioWag;
use crate::blobs::Shelf;
use crate::bus::{BusDevice, Context, MAX_GUEST_RESULT, Refusable, invalid, refuse};
use crate::wag::NoResponse;

const MAX_EVIDENCE: usize = 256;
const MAX_NOTE: usize = 1024;

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn no_arguments(body: &[u8]) -> Refusable<()> {
    if !body.is_empty() {
        return invalid("this function takes no arguments");
    }
    Ok(())
}

fn ticket_of(body: &[u8]) -> Refusable<Sha256Digest> {
    let mut from = Reader::new(body);
    let ticket = from.digest()?;
    from.finish()?;
    Ok(ticket)
}

/// Fails unless the machine works for the task that `state` is of. The bus has compared the
/// machine with its own gate, which need not be the one of a device.
fn check_task(state: &State, context: &Context<'_>) -> Refusable<()> {
    if context.identity.task != state.purpose.task {
        let why = "this machine works for another task";
        return refuse(RefusalCode::IdentityMismatch, why);
    }
    Ok(())
}

/// The state of `gate`, if the machine works for the task of that.
fn state_for(gate: &DoneGate, context: &Context<'_>) -> Refusable<State> {
    let state = gate.state();
    check_task(&state, context)?;
    Ok(state)
}

/// [`Device::Purpose`]: what the task is for, as it is now. The machine has to work for the
/// task of the gate.
pub struct PurposeView(pub DoneGate);

impl BusDevice for PurposeView {
    fn device(&self) -> Device {
        Device::Purpose
    }

    fn call(
        &mut self,
        _function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        no_arguments(body)?;
        let state = state_for(&self.0, context)?;
        context.epoch = state.epoch;
        let to = Writer::new()
            .digest(&state.purpose.id())
            .u64(state.purpose_version)
            .u64(state.epoch.0);
        let to = state.purpose.constraints.write(to);
        Ok(state.purpose.objective.write(to).finish())
    }
}

/// [`Device::State`]: how far the task is, by the books of the host. The machine has to work
/// for the task of the gate.
pub struct StateView(pub DoneGate);

impl BusDevice for StateView {
    fn device(&self) -> Device {
        Device::State
    }

    fn call(
        &mut self,
        _function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        no_arguments(body)?;
        let (state, head) = self.0.state_at_head();
        check_task(&state, context)?;
        context.epoch = state.epoch;
        let to = Writer::new()
            .u64(state.epoch.0)
            .u64(head.seq)
            .digest(&head.hash)
            .u8(state.stopped.is_some().into())
            .u8(state.accepted.is_some().into());
        Ok(match state.accepted {
            Some(artifact) => to.digest(&artifact),
            None => to,
        }
        .finish())
    }
}

fn wag_of<'a>(context: &'a mut Context<'_>) -> Refusable<&'a mut VirtioWag> {
    let missing = || ActionableRefusal::new(RefusalCode::NoDevice, "this machine has no grant");
    context.wag.as_deref_mut().ok_or_else(missing)
}

/// [`Device::Budget`]: what is left of the grant of the machine.
#[derive(Default)]
pub struct BudgetView;

impl BusDevice for BudgetView {
    fn device(&self) -> Device {
        Device::Budget
    }

    fn call(
        &mut self,
        _function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        no_arguments(body)?;
        let status = wag_of(context)?.grant();
        let status = status.map_err(|e| ActionableRefusal::from(&e))?;
        Ok(Writer::new()
            .u64(status.grant.cost_cap_micro_usd)
            .u64(status.spent_micro_usd)
            .u64(status.reserved_micro_usd)
            .u64(status.available_micro_usd())
            .u64(status.grant.exp_unix)
            .finish())
    }
}

/// [`Device::Capability`]: the tools of [`VirtioWag`], also for requests that are too
/// long for its port, or not text.
pub struct Capabilities(pub Shelf);

/// Fails if the machine is a branch, `class` cannot be undone, and nobody holds such calls.
fn check_branch(class: Option<EffectClass>, may_act: bool, wag: &VirtioWag) -> Refusable<()> {
    if class == Some(EffectClass::Irreversible) && !may_act && !wag.holds_irreversible() {
        let why = "this machine is a branch, and nobody holds the call for it";
        return refuse(RefusalCode::UncommittedBranch, why);
    }
    Ok(())
}

/// What a call of the tool `name` is, if there is one.
fn class_of_tool(wag: &VirtioWag, name: &str) -> Option<EffectClass> {
    let tool = wag.tools().find(|(n, _)| *n == name);
    tool.map(|(_, policy)| class_of(policy.reversibility))
}

fn class_of(reversibility: Reversibility) -> EffectClass {
    match reversibility {
        Reversibility::Irreversible => EffectClass::Irreversible,
        // The host knows no more than that it can be undone.
        Reversibility::Reversible => EffectClass::Idempotent,
    }
}

impl BusDevice for Capabilities {
    fn device(&self) -> Device {
        Device::Capability
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let mut from = Reader::new(body);
        match function {
            Function::CapabilityList => {
                from.finish()?;
                let wag = wag_of(context)?;
                let too_many = "there are more tools than a reply can list: check them by name";
                let Ok(count) = u16::try_from(wag.tools().count()) else {
                    return refuse(RefusalCode::ResourceLimit, too_many);
                };
                let to = Writer::new().u16(count);
                let list = wag.tools().fold(to, |to, (name, policy)| {
                    let class = class_of(policy.reversibility) as u8;
                    to.text(name).u8(class).u64(policy.cost_micro_usd)
                });
                let list = list.finish();
                // No buffer that a guest can have would do.
                if list.len() > MAX_GUEST_RESULT {
                    return refuse(RefusalCode::ResourceLimit, too_many);
                }
                Ok(list)
            }
            Function::CapabilityCheck => {
                let name = from.text(crate::wag::MAX_TOOL_NAME as usize)?;
                from.finish()?;
                let may_act = context.identity.branch.may_act_irreversibly();
                let wag = wag_of(context)?;
                // The same as for the call itself, and in the same order.
                check_branch(class_of_tool(wag, name), may_act, wag)?;
                match wag.check(name) {
                    None => refuse(RefusalCode::NotFound, "there is no such tool"),
                    Some(Err(e)) => Err(ActionableRefusal::from(&e)),
                    Some(Ok(())) => Ok(Vec::new()),
                }
            }
            Function::CapabilityCall => {
                let (media, contents) = self.0.contents(&mut from)?;
                from.finish()?;
                let declared = context.frame.reversibility;
                let name = context.frame.capability_id.as_ref();
                let name = name.expect("frames that invoke something name it").clone();
                let tap = &mut *context.tap;
                let Some(wag) = context.wag.as_deref_mut() else {
                    return refuse(RefusalCode::NoDevice, "this machine has no tools");
                };
                let class = class_of_tool(wag, name.as_str());
                if class.is_some_and(|class| declared < class) {
                    let why = format!("{name} is {class:?}, and not {declared:?}");
                    return refuse(RefusalCode::EffectUnderstated, why);
                }
                let may_act = context.identity.branch.may_act_irreversibly();
                check_branch(class, may_act, wag)?;
                // What does not fit next to the length is not delivered, nor said to be.
                let Some(space) = context.reply_space.checked_sub(8) else {
                    return refuse(RefusalCode::ResourceLimit, "the reply has no space");
                };
                let space = space.min(MAX_DATA);
                // The bus retains the completed reply for replay if its guest write fails.
                let reply = |len, bytes: &[u8]| Some(Writer::new().u64(len).raw(bytes).finish());
                let response = wag.invoke(tap, name.as_str(), &media, &contents, space, reply);
                response.map_err(|why| {
                    use NoResponse::*;
                    let (code, why) = match why {
                        NotPermitted(error) => return ActionableRefusal::from(&error),
                        UnknownTool => (RefusalCode::NotFound, "there is no such tool".into()),
                        LogFull => (RefusalCode::ResourceLimit, "the log is full".into()),
                        Media(why) => (RefusalCode::MediaDenied, why),
                        Held => (
                            RefusalCode::UncommittedBranch,
                            "it is held until this branch is accepted".into(),
                        ),
                        Failed => (RefusalCode::ExternalFailure, "the call has failed".into()),
                    };
                    ActionableRefusal::new(code, why)
                })
            }
            _ => invalid("this device has no such function"),
        }
    }
}

/// Something that a machine wants to have looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub blob: TypedBlobRef,
    pub note: String,
}

/// [`Device::Evidence`]. Clones are the same log, for the host. It can only grow.
#[derive(Debug, Clone)]
pub struct EvidenceLog {
    shelf: Shelf,
    log: Arc<Mutex<Vec<Evidence>>>,
}

impl EvidenceLog {
    pub fn new(shelf: Shelf) -> Self {
        Self {
            shelf,
            log: Arc::default(),
        }
    }

    pub fn entries(&self) -> Vec<Evidence> {
        lock(&self.log).clone()
    }

    /// Of all entries in their order.
    pub fn digest(&self) -> Sha256Digest {
        let log = lock(&self.log);
        let all = log.iter().fold(Writer::new(), |to, evidence| {
            evidence.blob.write(to).text(&evidence.note)
        });
        Sha256Digest::of(&all.finish())
    }
}

impl BusDevice for EvidenceLog {
    fn device(&self) -> Device {
        Device::Evidence
    }

    fn call(
        &mut self,
        _function: Function,
        body: &[u8],
        _context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let mut from = Reader::new(body);
        let blob = TypedBlobRef::read(&mut from)?;
        let note = from.text(MAX_NOTE)?.to_owned();
        from.finish()?;
        // It has to exist, and be this machine's own.
        self.shelf.get(&blob)?;
        let mut log = lock(&self.log);
        if log.len() >= MAX_EVIDENCE {
            return refuse(RefusalCode::ResourceLimit, "there is too much evidence");
        }
        log.push(Evidence { blob, note });
        Ok(Writer::new().u64(log.len() as u64).finish())
    }
}

/// [`Device::Verification`]: ask for a verdict, and read it. The machine has to work for the
/// task of the gate, and to ask for one, in its current epoch and while it is not stopped.
pub struct VerificationView(pub DoneGate);

impl BusDevice for VerificationView {
    fn device(&self) -> Device {
        Device::Verification
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let state = state_for(&self.0, context)?;
        context.epoch = state.epoch;
        let ticket = ticket_of(body)?;
        match function {
            Function::VerificationRequest => {
                let epochs = (context.identity.epoch, context.frame.epoch_id);
                self.0.request_verdict_from(&ticket, Some(epochs))?;
                Ok(Vec::new())
            }
            _ => {
                let (verdict, reason, epoch) = self.0.verdict_in_epoch(&ticket)?;
                context.epoch = epoch;
                Ok(Writer::new().u8(verdict.code()).text(&reason).finish())
            }
        }
    }
}

/// How often a machine may be saved at its own request. Each time takes up as much of the
/// disk of the host as the machine has RAM.
pub const MAX_CHECKPOINTS: u64 = 8;

/// A machine wants to be saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRequest {
    pub seq: u64,
    pub label: String,
}

#[derive(Default)]
struct Requests {
    count: u64,
    open: Option<CheckpointRequest>,
    pause: Option<Box<dyn Fn() + Send>>,
}

/// [`Device::Checkpoint`]. The machine is saved by whoever runs it, right after the call
/// that asks for it. Clones are the same device, for that one.
#[derive(Clone, Default)]
pub struct Checkpoints(Arc<Mutex<Requests>>);

impl Checkpoints {
    /// `pause` has to make the machine stop before it executes another instruction. The
    /// request is there by then, and `pause` may use the device.
    pub fn pausing(pause: impl Fn() + Send + 'static) -> Self {
        let device = Self::default();
        device.pause_with(pause);
        device
    }

    /// The machine runs on another vCPU now, which `pause` stops.
    pub fn pause_with(&self, pause: impl Fn() + Send + 'static) {
        lock(&self.0).pause = Some(Box::new(pause));
    }

    /// The request that the machine was stopped for, if that is why.
    pub fn take(&self) -> Option<CheckpointRequest> {
        lock(&self.0).open.take()
    }
}

impl BusDevice for Checkpoints {
    fn reset(&mut self) {
        lock(&self.0).open = None;
    }
    fn device(&self) -> Device {
        Device::Checkpoint
    }

    fn call(
        &mut self,
        _function: Function,
        body: &[u8],
        _context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let mut from = Reader::new(body);
        let label = from.text(128)?.to_owned();
        from.finish()?;
        let mut requests = lock(&self.0);
        if requests.pause.is_some() && requests.count >= MAX_CHECKPOINTS {
            return refuse(RefusalCode::ResourceLimit, "there are too many checkpoints");
        }
        // Taken out, as nothing may be locked while it runs.
        let Some(pause) = requests.pause.take() else {
            return refuse(RefusalCode::Disconnected, "nobody is there to do that");
        };
        requests.count += 1;
        let seq = requests.count;
        requests.open = Some(CheckpointRequest { seq, label });
        drop(requests);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&pause));
        let mut requests = lock(&self.0);
        // Unless it was replaced meanwhile.
        if requests.pause.is_none() {
            requests.pause = Some(pause);
        }
        drop(requests);
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
        Ok(Writer::new().u64(seq).finish())
    }
}

/// [`Device::DoneGate`]. The machine has to work for the task of the gate, in the epoch of
/// that, be the execution that a candidate names, and have the contents on its shelf.
pub struct GatePort {
    gate: DoneGate,
    /// `None` for a verifier, which submits nothing.
    shelf: Option<Shelf>,
}

impl GatePort {
    /// For a machine that submits candidates.
    pub fn submitting(gate: DoneGate, shelf: Shelf) -> Self {
        Self {
            gate,
            shelf: Some(shelf),
        }
    }

    /// For one that judges them.
    pub fn judging(gate: DoneGate) -> Self {
        Self { gate, shelf: None }
    }
}

impl BusDevice for GatePort {
    fn device(&self) -> Device {
        Device::DoneGate
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let state = state_for(&self.gate, context)?;
        let assigned = context.identity.epoch;
        let frame = context.frame.epoch_id;
        match function {
            Function::DoneGateVerdict => {
                state.check_epoch(assigned)?;
                state.check_epoch(frame)?;
                self.gate
                    .report_from(Finding::decode(body)?, Some((assigned, frame)))?;
                Ok(Vec::new())
            }
            Function::DoneGateSubmit => {
                let candidate = Candidate::decode(body)?;
                if candidate.attempt != *context.identity.branch.execution()
                    || candidate.epoch != context.frame.epoch_id
                {
                    let why = "this machine is another attempt, or in another epoch";
                    return refuse(RefusalCode::IdentityMismatch, why);
                }
                let Some(shelf) = &self.shelf else {
                    return refuse(RefusalCode::NoDevice, "this machine submits nothing");
                };
                shelf.get(&candidate.artifact)?;
                shelf.get(&candidate.claims)?;
                let (ticket, is_duplicate) = self.gate.submit_from(&candidate, Some(assigned))?;
                let to = Writer::new().digest(&ticket);
                Ok(to.u8(is_duplicate.into()).finish())
            }
            Function::DoneGateCommit => {
                let ticket = ticket_of(body)?;
                state.check_epoch(assigned)?;
                state.check_epoch(frame)?;
                if !context.identity.branch.may_commit() {
                    let why = "this machine is a branch, which cannot commit";
                    return refuse(RefusalCode::UncommittedBranch, why);
                }
                let caller = (context.identity.branch.execution(), assigned, frame);
                let receipt = self.gate.commit_from(&ticket, Some(caller))?;
                Ok(Writer::new().digest(&receipt.value.id()).finish())
            }
            _ => invalid("this device has no such function"),
        }
    }
}
