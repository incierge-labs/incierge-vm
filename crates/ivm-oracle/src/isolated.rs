// SPDX-License-Identifier: Apache-2.0
//! The verifier machine: it has no network, no tools, no console and no files, only the log
//! and the Done Gate. The rules and the case are in RAM that it cannot write to.
//!
//! There is one for each case, made from a checkpoint that was taken before it has executed
//! anything, so no case can leave anything behind for the next one.

use std::time::Duration;

use ivm_devices::gate::{self, GatePort};
use ivm_devices::verifier::{self, Observation, Oracle};
use ivm_devices::{Bus, DoneGate, VirtioTap, VmRole, generation};
use ivm_proto::{AgentId, ExecutionIdentity, TapEvent};
use ivm_vmm::{
    ChildVm, Handler, HypervisorBackend, KernelImage, Perms, Reg, Stop, Tapped, Vcpu, Vm,
    VmCheckpoint,
};

/// How many events the log of a verifier has room for. It causes one or two.
const LOG_SIZE: usize = 64;

/// The hardware that machines take turns on.
pub struct Stage<'h, 'vm, B: HypervisorBackend> {
    pub vm: &'vm Vm<B>,
    pub vcpu: &'h mut Vcpu<'vm, B>,
}

/// A verifier that is about to start.
pub struct VerifierVm {
    checkpoint: VmCheckpoint,
    pub(crate) image: ivm_proto::Sha256Digest,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifierError {
    #[error("the observations are too long")]
    TooLong,
    #[error(transparent)]
    Machine(#[from] ivm_vmm::Error),
}

/// How a verifier has ended. What it has found out is at the Done Gate.
#[derive(Debug)]
pub struct Report {
    pub stop: Stop,
    pub events: Vec<TapEvent>,
}

struct Nothing;
impl Handler for Nothing {}

fn load(machine: &mut ChildVm, oracle: &[u8], case: &[u8]) -> ivm_vmm::Result<()> {
    machine.write(verifier::ORACLE, oracle)?;
    machine.write(verifier::CASE, case)
}

impl VerifierVm {
    pub(crate) fn evidence(&self, oracle: &Oracle, trials: &[u8], reason: &str) -> Vec<u8> {
        ivm_proto::wire::Writer::new()
            .raw(b"IVME")
            .u16(2)
            .digest(&self.image)
            .bytes(&oracle.encode())
            .bytes(trials)
            .text(reason)
            .finish()
    }

    /// Load the kernel `image` into a new machine. There must be no other VM in this process
    /// while this runs.
    pub fn prepare<B: HypervisorBackend>(image: &KernelImage) -> ivm_vmm::Result<Self> {
        let mut vm = Vm::<B>::on_backend()?;
        image.load(&mut vm)?;
        vm.map_ram(ivm_devices::bus::REPLY_PAGE, generation::SIZE, Perms::RW)?;
        for (address, size) in [
            (generation::BASE, generation::SIZE),
            (verifier::ORACLE, verifier::ORACLE_SIZE),
            (verifier::CASE, verifier::CASE_SIZE),
        ] {
            vm.map_ram(address, size, Perms::R)?;
        }
        // Without a board, there is no serial port either.
        let mut vcpu = Vcpu::new(&vm, image.entry(), 0)?;
        vcpu.set_reg(Reg::x(3), generation::BASE)?;
        vcpu.set_reg(Reg::x(5), verifier::ORACLE)?;
        vcpu.set_reg(Reg::x(6), verifier::CASE)?;
        let checkpoint = vcpu.checkpoint()?;
        Ok(Self {
            checkpoint,
            image: image.digest(),
        })
    }

    /// Have a machine judge `case` by `oracle`, for at most `timeout`. It can fail in every
    /// way there is, and the Done Gate then has no finding.
    pub fn run<B: HypervisorBackend>(
        &self,
        stage: &mut Stage<'_, '_, B>,
        gate: &DoneGate,
        case: &gate::Case,
        oracle: &Oracle,
        observations: &[Observation],
        timeout: Duration,
    ) -> Result<Report, VerifierError> {
        let mut machine = self.load(case, oracle, observations)?;
        self.launch(stage, gate, case, &mut machine, timeout)
    }

    /// A machine that has everything, and has not started.
    pub fn load(
        &self,
        case: &gate::Case,
        oracle: &Oracle,
        observations: &[Observation],
    ) -> Result<ChildVm, VerifierError> {
        let contents = verifier::Case {
            nonce: case.nonce,
            artifact: case.candidate.artifact.sha256,
            observations: observations.to_vec(),
        };
        let contents = contents.encode().ok_or(VerifierError::TooLong)?;
        let mut machine = self.checkpoint.vm_fork(1)?.remove(0);
        machine.succeed(machine.identity().clone(), case.candidate.epoch)?;
        load(&mut machine, &oracle.encode(), &contents)?;
        Ok(machine)
    }

    /// Like [`Self::load`], for a machine that another process has given an identity, and
    /// whose oracle and [case](verifier::Case) that process has encoded.
    pub fn load_encoded(
        &self,
        identity: ivm_proto::BranchIdentity,
        epoch: ivm_proto::Epoch,
        oracle: &[u8],
        case: &[u8],
    ) -> Result<ChildVm, VerifierError> {
        if oracle.len() > verifier::ORACLE_SIZE || case.len() > verifier::CASE_SIZE {
            return Err(VerifierError::TooLong);
        }
        let mut machine = self.checkpoint.vm_fork(1)?.remove(0);
        machine.succeed(identity, epoch)?;
        load(&mut machine, oracle, case)?;
        Ok(machine)
    }

    /// Run a machine that [`Self::load`] has made.
    pub fn launch<B: HypervisorBackend>(
        &self,
        stage: &mut Stage<'_, '_, B>,
        gate: &DoneGate,
        case: &gate::Case,
        machine: &mut ChildVm,
        timeout: Duration,
    ) -> Result<Report, VerifierError> {
        let identity = ExecutionIdentity {
            agent: AgentId::new("verifier").expect("it is well-formed"),
            task: case.candidate.task.clone(),
            epoch: machine.epoch(),
            branch: machine.identity().clone(),
        };
        let mut bus = Bus::new(VmRole::Verifier, identity, gate.clone());
        bus.insert(GatePort::judging(gate.clone()))
            .expect("verifiers have the Done Gate");
        let mut tap = VirtioTap::new(machine.identity().vm().clone(), LOG_SIZE);
        let mut nothing = Nothing;
        let mut handler = Tapped::new(stage.vm, &mut tap, &mut nothing)
            .with_bus(&mut bus)
            .expect("nothing else is connected");
        let started = std::time::Instant::now();
        let stop = machine.run(stage.vcpu, &mut handler, timeout)?;
        let stop = if started.elapsed() >= timeout {
            Stop::TimedOut
        } else {
            stop
        };
        if stop == Stop::PowerOff {
            let _ = gate.powered_off(case);
        }
        Ok(Report {
            stop,
            events: tap.drain(),
        })
    }
}
