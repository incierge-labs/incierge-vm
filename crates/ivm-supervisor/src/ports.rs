// SPDX-License-Identifier: Apache-2.0
//! The devices through which machines get to the supervisor. Each of them only asks.

use std::sync::Arc;
use std::time::Instant;

use ivm_devices::bus::{BusDevice, Context, Refusable};
use ivm_devices::gate::{Capabilities, GatePort};
use ivm_devices::{DoneGate, Shelf};
use ivm_proto::bus::{Device, Function};
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{ActionableRefusal, Epoch, RefusalCode, Reversibility, Sha256Digest};

use crate::canon::{Attempt, Outcome};
use crate::supervisor::{Core, Order};
use crate::task::HoldReason;

pub(crate) fn refuse<T>(code: RefusalCode, why: impl Into<String>) -> Refusable<T> {
    Err(ActionableRefusal::new(code, why))
}

/// [`Device::Capability`], for calls that must not happen twice, whichever state of which
/// machine makes them.
///
/// In this order: the grant has to be good, also for a call that costs nothing any more;
/// the epoch and the purpose have to be the current ones while the call is made; a call
/// that was made before is not made again, and one that may have been is not either; and a
/// machine that was put back makes none at all that cannot be undone. Only then is it
/// charged for, noted as about to happen, and made.
pub struct EffectPort {
    pub(crate) core: Arc<Core>,
    pub(crate) task: String,
    /// The purpose that the machine works for, which may be an earlier one.
    pub(crate) purpose_version: u64,
    pub(crate) shelf: Shelf,
    pub(crate) tools: Capabilities,
    /// When the time of the machine is over. No call begins after that.
    pub(crate) end: Instant,
}

impl BusDevice for EffectPort {
    fn device(&self) -> Device {
        Device::Capability
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        if function != Function::CapabilityCall {
            return self.tools.call(function, body, context);
        }
        let mut from = Reader::new(body);
        let (_, payload) = self.shelf.contents(&mut from)?;
        from.finish()?;
        let tool = context.frame.capability_id.clone();
        let tool = tool.expect("frames that invoke something name it");
        let Some(wag) = context.wag.as_deref_mut() else {
            return refuse(RefusalCode::NoDevice, "this machine has no tools");
        };
        let policy = wag.tools().find(|(name, _)| *name == tool.as_str());
        let Some((_, policy)) = policy else {
            return refuse(RefusalCode::NotFound, "there is no such tool");
        };
        let may_use = wag.grant().and_then(|status| {
            status.check_usable(crate::supervisor::now_unix())?;
            let reversibility = policy.reversibility;
            status.grant.check_permits(tool.as_str(), reversibility)
        });
        may_use.map_err(|e| ActionableRefusal::from(&e))?;

        // Nobody changes the epoch while this lasts.
        let turn = self.core.effects_of(&self.task)?;
        let _turn = turn.lock().unwrap_or_else(|e| e.into_inner());
        self.core
            .check_current(&self.task, context.identity.epoch)?;
        if self.core.purpose_version(&self.task)? != self.purpose_version {
            let why = "this machine works for a purpose that was replaced";
            return refuse(RefusalCode::WrongState, why);
        }
        let id = crate::canon::operation_id(&self.task, tool.as_str(), &payload);
        let earlier = self.core.outcome(&id);
        if let Some((len, start)) = earlier.as_ref().and_then(Outcome::output) {
            return Ok(returned(len, start));
        }
        if earlier.is_some_and(|outcome| outcome.is_open()) {
            return unknown();
        }
        if policy.reversibility == Reversibility::Irreversible
            && !context.identity.branch.may_act_irreversibly()
        {
            let why = "this machine is a copy, or was put back";
            return refuse(RefusalCode::UncommittedBranch, why);
        }
        // To wait for the turn may have taken all the time that there was. Nobody is charged
        // for a call that is not made any more.
        check_time(self.end)?;
        let result = self.tools.call(function, body, context);
        // It may have been charged for without having been made.
        self.core.note_ledger()?;
        match self.core.outcome(&id) {
            Some(outcome) if outcome.is_open() => unknown(),
            _ => result,
        }
    }
}

/// Whether there is time left until `end`.
pub(crate) fn check_time(end: Instant) -> Refusable<()> {
    match Instant::now() < end {
        true => Ok(()),
        false => refuse(RefusalCode::InProgress, "there is no time left in this run"),
    }
}

fn unknown<T>() -> Refusable<T> {
    let why = "this may have happened already, and is not done again";
    refuse(RefusalCode::OutcomeUnknown, why)
}

/// An output of `len` bytes, which begins with `start`, as [`Capabilities`] returns it.
fn returned(len: u64, start: &[u8]) -> Vec<u8> {
    let start = &start[..start.len().min(ivm_proto::bus::MAX_DATA)];
    Writer::new().u64(len).raw(start).finish()
}

/// [`Device::DoneGate`] of a worker. What it commits has to meet what the supervisor
/// demands besides, just like a commit that the controller orders. Before anything is handed
/// in, it is noted whose it is, so that what it has cost is known after a restart, too.
pub struct SubmitPort {
    pub(crate) core: Arc<Core>,
    pub(crate) task: String,
    pub(crate) gate: DoneGate,
    pub(crate) port: GatePort,
    pub(crate) grant: String,
    /// When the work on it began.
    pub(crate) started: Instant,
    /// How often the kill switch had been pulled when the work was ordered. Once it is pulled
    /// again, nothing is taken from this machine or committed for it any more, even after a
    /// release.
    pub(crate) kills: u64,
    /// When the time of the machine is over. Nothing is taken or committed after that.
    pub(crate) end: Instant,
}

impl BusDevice for SubmitPort {
    fn device(&self) -> Device {
        Device::DoneGate
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        if function == Function::DoneGateSubmit {
            let (identity, port) = (context.identity, &mut self.port);
            let attempt = Attempt {
                grant: self.grant.clone(),
                duration_us: self.started.elapsed().as_micros() as u64,
            };
            let submit = || port.call(function, body, context);
            let (core, kills, end) = (&self.core, self.kills, self.end);
            return core.submit_from(&self.task, identity, attempt, kills, end, submit);
        }
        if function != Function::DoneGateCommit {
            return self.port.call(function, body, context);
        }
        let mut from = Reader::new(body);
        let ticket = from.digest()?;
        from.finish()?;
        self.gate.state().check_epoch(context.frame.epoch_id)?;
        if !context.identity.branch.may_act_irreversibly() {
            let why = "this machine is a copy, or was put back";
            return refuse(RefusalCode::UncommittedBranch, why);
        }
        // The receipt names the execution that has made the candidate. One that is not of this
        // epoch is refused below.
        let candidates = self.gate.candidates();
        let made = candidates.iter().find(|(t, _, _)| *t == ticket);
        if made.is_some_and(|(_, c, _)| c.attempt != *context.identity.branch.execution()) {
            let why = "the candidate is of another attempt";
            return refuse(RefusalCode::IdentityMismatch, why);
        }
        let (epoch, kills, end) = (context.frame.epoch_id, self.kills, self.end);
        let receipt = self.core.commit(&self.task, epoch, kills, end, &ticket)?;
        Ok(Writer::new().digest(&receipt).finish())
    }
}

/// [`Device::Control`]: how the controller has the supervisor do something.
pub struct ControlPort {
    pub(crate) core: Arc<Core>,
    /// Which management machine this is.
    pub(crate) instance: u64,
    /// How often the kill switch had been pulled when it was started. Once it is pulled again,
    /// nothing that this machine has ordered begins any more, even after a release.
    pub(crate) kills: u64,
}

impl BusDevice for ControlPort {
    fn device(&self) -> Device {
        Device::Control
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        _context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let mut from = Reader::new(body);
        if function == Function::ControlNext {
            let wait_ms = from.u32()?;
            from.finish()?;
            return self.core.next(self.instance, self.kills, wait_ms);
        }
        let (task, epoch) = (from.text(128)?, Epoch(from.u64()?));
        let ticket = |from: &mut Reader<'_>| -> Refusable<Sha256Digest> { Ok(from.digest()?) };
        let order = match function {
            Function::ControlLaunch => Order::Launch {
                strategy: from.u32()?,
                cost_cap: from.u64()?,
            },
            Function::ControlJudge => Order::Judge(ticket(&mut from)?),
            Function::ControlCommit => Order::Commit(ticket(&mut from)?),
            Function::ControlHold => match HoldReason::from_code(from.u8()?) {
                Some(reason) => Order::Hold(reason),
                None => return refuse(RefusalCode::InvalidRequest, "there is no such reason"),
            },
            Function::ControlReconcile => Order::Reconcile,
            _ => return refuse(RefusalCode::InvalidRequest, "there is no such order"),
        };
        from.finish()?;
        self.core
            .obey(self.instance, self.kills, task, epoch, order)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ivm_proto::bus::MAX_DATA;

    #[test]
    fn a_repeated_call_returns_how_long_all_of_the_output_was() {
        // Control: a short one is returned as it is.
        let short = Outcome::performed(b"done".to_vec());
        let (len, start) = short.output().unwrap();
        let expected = Writer::new().u64(4).raw(b"done").finish();
        assert_eq!(returned(len, start), expected);

        let output = vec![7; 1 << 20];
        let long = Outcome::performed(output.clone());
        assert!(matches!(long, Outcome::PerformedLong { .. }));
        let (len, start) = long.output().unwrap();
        let expected = Writer::new().u64(1 << 20).raw(&output[..MAX_DATA]);
        assert_eq!(returned(len, start), expected.finish());
    }
}
