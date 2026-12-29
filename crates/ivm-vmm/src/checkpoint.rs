// SPDX-License-Identifier: Apache-2.0
//! Checkpoints of a whole machine, and branching and rewinding with them.
//!
//! macOS gives a process a single hardware VM. The machines that `vm_fork`
//! creates therefore take turns on it: each has its own RAM and CPU state, and
//! running one exchanges both with what is on the hardware. While a machine is
//! parked, the guest that runs cannot reach its RAM, which is not mapped.
//!
//! Every machine has a [`BranchIdentity`], which is not part of its state: a
//! copy gets one of its own and only the authority of a hypothesis, and a
//! machine that is rewound starts another execution. All of them start a later epoch.
//! The guest learns of that, and gets new randomness and the current time, before it
//! executes anything: see [`ivm_devices::generation`]. A checkpoint has no rights that
//! it could give back.
//!
//! Rewinding a machine to a checkpoint of its own past, or of a branch of that, only
//! touches the pages that were changed on the way.

use std::cell::RefCell;
use std::ops::Range;
use std::time::Duration;

use ivm_proto::{BranchIdentity, Epoch, Sha256Digest};
use serde::{Deserialize, Serialize};

use crate::backend::{HypervisorBackend, VcpuBackend};
use crate::board::Board;
use crate::error::{Error, Result};
use crate::gic;
use crate::history::Moment;
use crate::mach::MemoryEntry;
use crate::machine::{Lineage, Machine, Raised};
use crate::mandate::{MAX_SAVED_EPOCH, check_savable};
use crate::memory::{FrozenPages, HostPages, PAGE_SIZE};
use crate::sys::{Reg, SME_REGS, SysReg};
use crate::usage::{Quota, Usage};
use crate::vcpu::{Handler, Stop, Vcpu};
use crate::vm::{Layout, Ram, RegionDescriptor};

/// Everything a vCPU knows that the guest can observe.
#[derive(Clone)]
struct CpuState {
    features: crate::CpuFeatures,
    regs: [u64; Reg::COUNT],
    /// In the order of [`SysReg::ALL`].
    sys_regs: [u64; SysReg::ALL.len()],
    simd_regs: [u128; 32],
    /// In the order of [`SME_REGS`], and 0 if the host has no SME.
    sme_regs: [u64; SME_REGS.len()],
    /// The virtual counter. It stands still while the machine is not on the
    /// hardware, so that timers neither fire early nor all at once.
    counter: u64,
    vtimer_masked: bool,
}

impl CpuState {
    fn cleared() -> Self {
        Self {
            features: crate::CpuFeatures::default(),
            regs: [0; _],
            sys_regs: [0; _],
            simd_regs: [0; _],
            sme_regs: [0; _],
            counter: 0,
            vtimer_masked: false,
        }
    }

    fn capture<B: HypervisorBackend>(vcpu: &Vcpu<'_, B>) -> Result<Self> {
        if vcpu.backend().has_other_state()? {
            return Err(Error::SmeActive);
        }
        let mut state = Self {
            features: *vcpu.features(),
            sme_regs: vcpu.backend().sme_regs()?,
            counter: vcpu.counter()?,
            vtimer_masked: vcpu.backend().timer_masked()?,
            ..Self::cleared()
        };
        for (reg, value) in Reg::all().zip(&mut state.regs) {
            *value = vcpu.reg(reg)?;
        }
        for (&reg, value) in SysReg::ALL.iter().zip(&mut state.sys_regs) {
            *value = vcpu.sys_reg(reg)?;
        }
        for (n, value) in (0..).zip(&mut state.simd_regs) {
            *value = vcpu.simd_reg(n)?;
        }
        Ok(state)
    }

    /// ID fields have different encodings (including inverted and signed
    /// fields). Require an identical guest ABI instead of comparing integers.
    fn compatible(&self, host: &crate::CpuFeatures) -> Result<()> {
        if self.features != *host {
            return Err(Error::InvalidCheckpoint(
                "incompatible CPU feature baseline".into(),
            ));
        }
        if self.sme_regs != [0; _] && !host.sme_state {
            return Err(Error::InvalidCheckpoint(
                "incompatible CPU: SME register state unavailable".into(),
            ));
        }
        Ok(())
    }

    fn restore<B: HypervisorBackend>(&self, vcpu: &mut Vcpu<'_, B>) -> Result<()> {
        for (reg, &value) in Reg::all().zip(&self.regs) {
            vcpu.set_reg(reg, value)?;
        }
        for (&reg, &value) in SysReg::ALL.iter().zip(&self.sys_regs) {
            vcpu.set_sys_reg(reg, value)?;
        }
        for (n, &value) in (0..).zip(&self.simd_regs) {
            vcpu.set_simd_reg(n, value)?;
        }
        vcpu.backend_mut().set_sme_regs(self.sme_regs)?;
        vcpu.backend_mut().set_timer_masked(self.vtimer_masked)?;
        vcpu.pending_counter = Some(self.counter);
        Ok(())
    }

    fn sys_reg(&self, reg: SysReg) -> u64 {
        let index = SysReg::ALL.iter().position(|&r| r == reg);
        self.sys_regs[index.expect("ALL has every register")]
    }
}

/// All of a [`VmCheckpoint`] but the contents of its RAM, for other processes and
/// later ones.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineDescriptor {
    features: crate::CpuFeatures,
    regs: Vec<u64>,
    /// Each with its `hv_sys_reg_t`. Those of SME come last, if they are not 0.
    sys_regs: Vec<(u16, u64)>,
    /// The low half first.
    simd_regs: Vec<[u64; 2]>,
    counter: u64,
    vtimer_masked: bool,
    regions: Vec<RegionDescriptor>,
    identity: BranchIdentity,
    #[serde(default, skip_serializing_if = "Lineage::is_empty")]
    lineage: Lineage,
    epoch: Epoch,
    may_reuse: bool,
    started: bool,
    raised: Raised,
    /// The devices, if it has any.
    board: Option<Board>,
}

impl MachineDescriptor {
    /// Bytes of RAM in each region.
    pub(crate) fn region_sizes(&self) -> impl Iterator<Item = usize> {
        self.regions.iter().map(|r| r.len as usize)
    }

    /// Names this machine as it is described here, wherever the description has been.
    pub(crate) fn digest(&self) -> Result<Sha256Digest> {
        let text = serde_json::to_vec(self);
        let text = text.map_err(|e| Error::InvalidCheckpoint(e.to_string()))?;
        Ok(Sha256Digest::of(&text))
    }

    /// Check that this can be a machine, before anything is allocated for it.
    pub(crate) fn check(&self) -> Result<()> {
        self.cpu()?;
        self.lineage.check()?;
        if self.epoch > MAX_SAVED_EPOCH {
            return Err(Error::InvalidCheckpoint("its epoch is too late".into()));
        }
        if let Some(board) = &self.board {
            board.check()?;
            // The line is only high while the exits of the timer are masked. Otherwise nobody
            // would look whether it has to be low again.
            if board.gic.line(gic::VTIMER) && !self.vtimer_masked {
                let why = "the interrupt line of the timer is high, and nothing would lower it";
                return Err(Error::InvalidCheckpoint(why.into()));
            }
        }
        for (n, region) in self.regions.iter().enumerate() {
            if !region.is_valid(&self.regions[..n]) {
                let why = format!("RAM cannot be at {:#x}", region.base);
                return Err(Error::InvalidCheckpoint(why));
            }
        }
        Ok(())
    }

    fn cpu(&self) -> Result<CpuState> {
        let known = SysReg::ALL.iter().map(|&reg| reg as u16);
        let end = self.sys_regs.len().min(SysReg::ALL.len());
        let (all, sme) = self.sys_regs.split_at(end);
        let sys_regs: Vec<u64> = all.iter().map(|(_, value)| *value).collect();
        let mut sme_regs = [0; SME_REGS.len()];
        if !sme.is_empty() {
            if !sme.iter().map(|(reg, _)| *reg).eq(SME_REGS) {
                return Err(Error::InvalidCheckpoint("it is of another CPU".into()));
            }
            for (value, (_, saved)) in sme_regs.iter_mut().zip(sme) {
                *value = *saved;
            }
        }
        let simd = |[low, high]: &[u64; 2]| u128::from(*low) | u128::from(*high) << 64;
        let simd_regs: Vec<u128> = self.simd_regs.iter().map(simd).collect();
        let state = (
            self.regs.clone().try_into(),
            sys_regs.try_into(),
            simd_regs.try_into(),
        );
        match state {
            (Ok(regs), Ok(sys_regs), Ok(simd_regs))
                if known.eq(all.iter().map(|(reg, _)| *reg)) =>
            {
                Ok(CpuState {
                    features: self.features,
                    regs,
                    sys_regs,
                    simd_regs,
                    sme_regs,
                    counter: self.counter,
                    vtimer_masked: self.vtimer_masked,
                })
            }
            _ => Err(Error::InvalidCheckpoint("it is of another CPU".into())),
        }
    }
}

/// A paused machine, frozen: all vCPU registers, the virtual timer, and RAM.
///
/// RAM is shared copy-on-write up to the configured chain limit, then copied
/// into independent pages. A checkpoint outlives the [`Vm`](crate::Vm) it came from.
pub struct VmCheckpoint {
    cpu: CpuState,
    ram: Ram,
    /// When the RAM was like this.
    moment: Moment,
    /// Of the machine it was taken of.
    machine: Machine,
}

impl VmCheckpoint {
    /// Create `count` independent machines that all continue from here. Each has
    /// a [`BranchIdentity::fork`] of the identity of the original.
    pub fn vm_fork(&self, count: usize) -> Result<Vec<ChildVm>> {
        (0..count).map(|_| self.child()).collect()
    }

    pub(crate) fn descriptor(&self) -> MachineDescriptor {
        let cpu = &self.cpu;
        let all = SysReg::ALL.iter().map(|&reg| reg as u16).zip(cpu.sys_regs);
        let uses_sme = cpu.sme_regs != [0; _];
        let sme = SME_REGS.into_iter().zip(cpu.sme_regs).filter(|_| uses_sme);
        let simd = |value: &u128| [*value as u64, (*value >> 64) as u64];
        MachineDescriptor {
            features: cpu.features,
            regs: cpu.regs.to_vec(),
            sys_regs: all.chain(sme).collect(),
            simd_regs: cpu.simd_regs.iter().map(simd).collect(),
            counter: cpu.counter,
            vtimer_masked: cpu.vtimer_masked,
            regions: self.ram.describe(),
            identity: self.machine.identity().clone(),
            lineage: self.machine.lineage.clone(),
            epoch: self.machine.epoch(),
            may_reuse: self.machine.may_reuse,
            started: self.machine.started,
            raised: self.machine.raised,
            board: self.machine.board.clone(),
        }
    }

    pub(crate) fn assemble(
        machine: &MachineDescriptor,
        pages: impl Fn(usize, usize) -> Result<HostPages>,
    ) -> Result<Self> {
        machine.check()?;
        let mut frozen = Machine::frozen(&machine.identity, machine.epoch);
        frozen.lineage = machine.lineage.clone();
        frozen.may_reuse = machine.may_reuse;
        frozen.started = machine.started;
        frozen.raised = machine.raised;
        frozen.board = machine.board.clone();
        Ok(Self {
            cpu: machine.cpu()?,
            ram: Ram::assemble(&machine.regions, pages)?,
            moment: Moment::new(),
            machine: frozen,
        })
    }

    pub(crate) fn from_entries(
        machine: &MachineDescriptor,
        entries: &[MemoryEntry],
    ) -> Result<Self> {
        if entries.len() != machine.regions.len() {
            return Err(Error::NotOffered);
        }
        Self::assemble(machine, |n, len| HostPages::from_entry(&entries[n], len))
    }

    pub(crate) fn memory_entries(&self) -> Result<Vec<MemoryEntry>> {
        self.ram.pages().map(HostPages::entry).collect()
    }

    pub(crate) fn pages(&self) -> impl Iterator<Item = FrozenPages<'_>> {
        self.ram.pages().map(FrozenPages::new)
    }

    /// The same once more, sharing RAM up to the chain limit.
    pub(crate) fn duplicate(&self) -> Result<Self> {
        Ok(Self {
            cpu: self.cpu.clone(),
            ram: self.ram.snapshot()?,
            moment: self.moment.clone(),
            machine: self.machine.freeze(),
        })
    }

    /// RAM currently present or paged out, including pages shared with a VM.
    pub fn resident_bytes(&self) -> Result<usize> {
        Ok(self.ram.resident_pages()? * PAGE_SIZE)
    }

    /// Copy all RAM, so that this shares no layers with other generations of the
    /// machine. The contents are the same. This is for checkpoints that are kept for
    /// long: every later generation is another layer to look through for their pages.
    pub fn compact(&mut self) -> Result<()> {
        self.ram = self.ram.flatten()?;
        Ok(())
    }

    /// See [`Vm::chain_depth`](crate::Vm::chain_depth).
    pub fn chain_depth(&self) -> u32 {
        self.ram.depth()
    }

    /// How its RAM is spread over the layers of its history.
    pub fn layout(&self) -> Result<Layout> {
        self.ram.layout()
    }

    /// Turn this into a machine, without a copy. It is the same VM as the original by
    /// name, but another execution in a later epoch, and only a hypothesis: the original
    /// may still exist.
    ///
    /// If it is to take the place of the original, the host has to say so, with
    /// [`ChildVm::assume_identity`], or, with the epoch that its ledger has, with
    /// [`ChildVm::succeed`]. That takes the rights away from the original, should it be in
    /// this process.
    pub fn thaw(self) -> ChildVm {
        ChildVm {
            machine: self.machine.restore(),
            cpu: self.cpu,
            ram: RefCell::new(self.ram),
            terminated: None,
        }
    }

    /// The machine that this was taken of. A checkpoint has no authority.
    pub fn identity(&self) -> &BranchIdentity {
        self.machine.identity()
    }

    /// The epoch that the machine worked under.
    pub fn epoch(&self) -> Epoch {
        self.machine.epoch()
    }

    fn child(&self) -> Result<ChildVm> {
        Ok(ChildVm {
            cpu: self.cpu.clone(),
            ram: RefCell::new(self.ram.snapshot()?),
            machine: self.machine.fork(),
            terminated: None,
        })
    }

    pub fn reg(&self, reg: Reg) -> u64 {
        self.cpu.regs[reg.index()]
    }

    pub fn sys_reg(&self, reg: SysReg) -> u64 {
        self.cpu.sys_reg(reg)
    }

    /// Copy the RAM at guest physical address `ipa` into `buf`.
    pub fn read(&self, ipa: u64, buf: &mut [u8]) -> Result<()> {
        self.ram.read(ipa, buf)
    }
}

/// A machine that is not on the hardware, except during [`Self::run`] and
/// [`Self::enter`].
pub struct ChildVm {
    cpu: CpuState,
    /// Its layers are merged now and then, which changes no contents.
    ram: RefCell<Ram>,
    machine: Machine,
    terminated: Option<Stop>,
}

impl ChildVm {
    /// See [`Vcpu::identity`].
    pub fn identity(&self) -> &BranchIdentity {
        self.machine.identity()
    }

    /// The epoch of the task that the machine works on. That of a copy is later than
    /// that of the original from the start. The host may choose another later one.
    pub fn epoch(&self) -> Epoch {
        self.machine.epoch()
    }

    /// See [`Vcpu::set_epoch`].
    pub fn set_epoch(&mut self, epoch: Epoch) -> Result<()> {
        self.machine.set_epoch(epoch)
    }

    /// Tell the guest whether it may use results of earlier work. It may not, unless
    /// this was called.
    pub fn set_may_reuse(&mut self, may_reuse: bool) {
        self.machine.may_reuse = may_reuse;
        self.machine.announce = true;
    }

    /// See [`Vcpu::set_quota`].
    pub fn set_quota(&mut self, quota: Quota) {
        self.machine.quota = quota;
    }

    /// See [`Vcpu::usage`].
    pub fn usage(&self) -> Result<Usage> {
        let mut usage = self.machine.current_usage()?;
        let now = self.resident_bytes()? as u64;
        usage.peak_ram_bytes = usage.peak_ram_bytes.max(now);
        Ok(usage)
    }

    pub fn board(&self) -> Option<&Board> {
        self.machine.board.as_ref()
    }

    pub fn board_mut(&mut self) -> Option<&mut Board> {
        self.machine.board.as_mut()
    }

    /// End this machine, and only this one, for the reason `cause`. Its RAM is freed.
    /// Its identity and account remain, and it never runs again.
    /// A final measurement error leaves the last known peak and is returned
    /// only after termination.
    pub fn terminate(&mut self, cause: Stop) -> Result<()> {
        self.terminate_with(cause, Ram::resident_pages)
    }

    fn terminate_with(
        &mut self,
        cause: Stop,
        measure: impl FnOnce(&Ram) -> Result<usize>,
    ) -> Result<()> {
        self.terminated.get_or_insert(cause);
        let ram = std::mem::take(self.ram.get_mut());
        self.machine.charge_interrupts();
        let now = (measure(&ram)? * PAGE_SIZE) as u64;
        self.machine.usage.peak_ram_bytes = self.machine.usage.peak_ram_bytes.max(now);
        Ok(())
    }

    /// Why the machine was terminated, if it was.
    pub fn terminated(&self) -> Option<Stop> {
        self.terminated
    }

    // A failed exchange can leave foreign RAM here. Never charge it to
    // this machine or expose it through any of the parked memory views.
    fn retire_without_ram(&mut self, cause: Stop) {
        self.terminated.get_or_insert(cause);
        *self.ram.get_mut() = Ram::default();
    }

    fn check_alive(&self) -> Result<()> {
        self.terminated
            .map_or(Ok(()), |cause| Err(Error::Terminated(cause)))
    }

    /// See [`Vm::chain_depth`](crate::Vm::chain_depth).
    pub fn chain_depth(&self) -> u32 {
        self.ram.borrow().depth()
    }

    /// Replace the identity that the machine got when it was created. This is
    /// for the host, which knows what the machine is for: a fork of a pristine
    /// machine that only serves as a template is not a hypothesis about it.
    ///
    /// If `identity` may commit, no other machine of this process that is the same VM
    /// may do so from now on. Fails if it is the execution that this is a copy of, or if
    /// this was terminated, as nobody could use the rights then.
    pub fn assume_identity(&mut self, identity: BranchIdentity) -> Result<()> {
        self.check_alive()?;
        self.machine.assume(identity)
    }

    /// Have the machine be what the ledger of the host says, `identity` in `epoch`. This is
    /// for one that takes the place of the machine it was made of, after the host has made
    /// sure that this has ended. Only then may both work in the same epoch, and the ledger
    /// tells them apart by their executions.
    ///
    /// Fails if it is the execution that this is a copy of, or an earlier epoch of the same
    /// VM, or if this was terminated. If `identity` may commit, no other machine of this
    /// process that is the same VM may do so from now on, in case the host was wrong.
    pub fn succeed(&mut self, identity: BranchIdentity, epoch: Epoch) -> Result<()> {
        self.check_alive()?;
        self.machine.succeed(identity, epoch)
    }

    /// Continue this machine on `host` until it stops, as [`Vcpu::run`] does.
    /// Restore the host even if the run fails. If restoration is impossible,
    /// retire the child and prevent further execution on the host. The
    /// timeout excludes the time spent exchanging the two machines.
    pub fn run<B: HypervisorBackend>(
        &mut self,
        host: &mut Vcpu<'_, B>,
        handler: &mut impl Handler,
        timeout: Duration,
    ) -> Result<Stop> {
        self.enter(host, |vcpu| vcpu.run(handler, timeout))?
    }

    /// Put this machine on `host` while `f` runs. The machine that `host` had
    /// before is back on it afterwards, unchanged, also if `f` panics. Should that be
    /// impossible then, no guest runs on the VM any more.
    ///
    /// Fails without calling `f` if this machine cannot be put on the hardware, or was
    /// terminated. Active SME on entry leaves the host untouched. Active SME
    /// on return retires the child so the host can be restored. A failed
    /// return is retried once and the original error is still reported.
    pub fn enter<B: HypervisorBackend, R>(
        &mut self,
        host: &mut Vcpu<'_, B>,
        f: impl FnOnce(&mut Vcpu<'_, B>) -> R,
    ) -> Result<R> {
        let (result, left) = self.enter_and_leave(host, f)?;
        if let Err(error) = &left {
            self.bring_back(host, error, None);
        }
        left.map(|()| result)
    }

    /// The same, telling apart why it failed: if this does, nothing was exchanged. If what
    /// it returns next to the result of `f` is an error, the two are still exchanged, and
    /// [`Self::bring_back`] is there for that.
    pub(crate) fn enter_and_leave<B: HypervisorBackend, R>(
        &mut self,
        host: &mut Vcpu<'_, B>,
        f: impl FnOnce(&mut Vcpu<'_, B>) -> R,
    ) -> Result<(R, Result<()>)> {
        // First, as it is why a machine can have lost its RAM.
        host.vm().check_sound()?;
        self.check_alive()?;
        host.exchange(self)?;
        let mut entered = Entered {
            host,
            child: self,
            left: false,
        };
        let result = f(entered.host);
        let left = entered.leave();
        Ok((result, left))
    }

    /// Try once more to put the machine back that `host` had before, after that has failed
    /// with `error`. If it fails again, no guest runs on the VM any more, as whoever uses it
    /// would take this machine for the other one.
    pub(crate) fn bring_back<B: HypervisorBackend>(
        &mut self,
        host: &mut Vcpu<'_, B>,
        error: &Error,
        cause: Option<Stop>,
    ) {
        let discard = matches!(error, Error::SmeActive);
        if (discard && host.backend_mut().clear_other_state().is_err())
            || host.exchange(self).is_err()
        {
            host.vm().condemn();
            // Only a completed exchange swaps the accounts. Return each
            // identity and board to its owner, and discard the parked host
            // registers. Neither set of physical pages can be used again.
            std::mem::swap(&mut host.machine, &mut self.machine);
            self.cpu = CpuState::cleared();
            self.retire_without_ram(cause.unwrap_or(Stop::Canceled));
        } else if discard || cause.is_some() {
            // Report the exchange failure even if final accounting fails.
            // An abnormal stop takes precedence over losing SME state.
            let _ = self.terminate(cause.unwrap_or(Stop::Canceled));
        }
    }

    /// Freeze this machine as it is now, for instance to fork it again. Fails if its epoch is
    /// so late that nobody would accept the checkpoint.
    pub fn checkpoint(&self) -> Result<VmCheckpoint> {
        self.check_alive()?;
        self.machine.check_accounting()?;
        check_savable(self.machine.epoch())?;
        let mut own = self.ram.borrow_mut();
        if own.is_deep() {
            own.merge_layers()?;
        }
        let ram = own.snapshot()?;
        let moment = own.now();
        // It is not mapped now, and only will be without write access.
        own.begin_log(moment.clone());
        own.add_layer();
        Ok(VmCheckpoint {
            cpu: self.cpu.clone(),
            ram,
            moment,
            machine: self.machine.freeze(),
        })
    }

    /// The same, to move this machine and not to copy it: what is made of the checkpoint can
    /// [take the place](Self::succeed) of this one as the same execution in the same epoch,
    /// which no copy can. So it is up to the host that this one does not run any more once
    /// that has happened, and that it happens once.
    pub fn checkpoint_to_move(&self) -> Result<VmCheckpoint> {
        let mut checkpoint = self.checkpoint()?;
        checkpoint.machine = self.machine.depart();
        Ok(checkpoint)
    }

    pub fn reg(&self, reg: Reg) -> u64 {
        self.cpu.regs[reg.index()]
    }

    /// Architectural state in checkpoint order. The free-running host-derived
    /// counter is elapsed time, not a deterministic register.
    pub fn architectural_state(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for reg in self.cpu.regs.iter().chain(&self.cpu.sys_regs) {
            bytes.extend(reg.to_le_bytes());
        }
        for reg in self.cpu.simd_regs {
            bytes.extend(reg.to_le_bytes());
        }
        for reg in self.cpu.sme_regs {
            bytes.extend(reg.to_le_bytes());
        }
        bytes.push(self.cpu.vtimer_masked.into());
        bytes
    }

    pub fn set_reg(&mut self, reg: Reg, value: u64) {
        self.cpu.regs[reg.index()] = value;
    }

    pub fn sys_reg(&self, reg: SysReg) -> u64 {
        self.cpu.sys_reg(reg)
    }

    /// Have the virtual counter of the guest go forward by `ticks`, as if this much time
    /// had passed since it ran last.
    pub fn advance_counter(&mut self, ticks: u64) {
        self.cpu.counter = self.cpu.counter.wrapping_add(ticks);
    }

    /// Copy the RAM at guest physical address `ipa` into `buf`.
    pub fn read(&self, ipa: u64, buf: &mut [u8]) -> Result<()> {
        self.check_alive()?;
        self.ram.borrow().read(ipa, buf)
    }

    /// The guest physical addresses of all RAM, one range for each region.
    pub fn ram_ranges(&self) -> Vec<Range<u64>> {
        self.ram.borrow().ranges()
    }

    /// How much of the RAM this machine shares with no other, nor with a file,
    /// because it was written to since the machine was forked or loaded. In bytes.
    pub fn private_bytes(&self) -> Result<usize> {
        let mut pages = 0;
        for region in self.ram.borrow().pages() {
            pages += region.count_pages()?.private;
        }
        Ok(pages * PAGE_SIZE)
    }

    /// How much of the RAM of the host the RAM of this machine takes up, in bytes,
    /// including what it shares.
    pub fn resident_bytes(&self) -> Result<usize> {
        Ok(self.ram.borrow().resident_pages()? * PAGE_SIZE)
    }

    /// Copy `data`, which may be code, into the RAM at guest physical address
    /// `ipa`.
    pub fn write(&mut self, ipa: u64, data: &[u8]) -> Result<()> {
        self.check_alive()?;
        self.ram.get_mut().write(ipa, data)
    }
}

/// Undoes the exchange of [`ChildVm::enter`].
struct Entered<'a, 'vm, B: HypervisorBackend> {
    host: &'a mut Vcpu<'vm, B>,
    child: &'a mut ChildVm,
    left: bool,
}

impl<B: HypervisorBackend> Entered<'_, '_, B> {
    fn leave(&mut self) -> Result<()> {
        self.left = true;
        self.host.exchange(self.child)
    }
}

impl<B: HypervisorBackend> Drop for Entered<'_, '_, B> {
    fn drop(&mut self) {
        if !self.left {
            // Only while unwinding, when there is nobody to report errors to. Whoever catches
            // the panic must not take one machine for the other.
            if let Err(error) = self.leave() {
                self.child.bring_back(self.host, &error, None);
            }
        }
    }
}

impl<B: HypervisorBackend> Vcpu<'_, B> {
    /// Freeze the machine as it is now. It can continue right away. Fails if its epoch is so
    /// late that nobody would accept the checkpoint.
    pub fn checkpoint(&self) -> Result<VmCheckpoint> {
        if !B::HOST_READS_RAM {
            return Err(Error::PrivateRam(B::NAME));
        }
        self.vm().check_sound()?;
        self.machine.check_accounting()?;
        check_savable(self.machine.epoch())?;
        let cpu = CpuState::capture(self)?;
        let (ram, moment) = self.vm().snapshot_ram()?;
        Ok(VmCheckpoint {
            cpu,
            ram,
            moment,
            machine: self.machine.freeze(),
        })
    }

    /// Split the machine into `count` independent ones that all continue from
    /// where it is now, which it can also do itself.
    pub fn vm_fork(&self, count: usize) -> Result<Vec<ChildVm>> {
        self.checkpoint()?.vm_fork(count)
    }

    /// Discard the machine and continue from `checkpoint`, which remains
    /// usable. It need not have been taken of this vCPU, or of this VM.
    /// If this fails, which it does for one that [uses SME](Error::SmeActive), the machine is
    /// as it was. Otherwise it is still the same
    /// VM, but on another execution, see [`BranchIdentity::rewind`], and in a later epoch.
    /// What it has used and its quota do not go back.
    ///
    /// If the checkpoint is of the past of this machine, or of a branch of it, only the
    /// pages that were changed on the way from one to the other are replaced, however
    /// many that are, and however much RAM there is. That is known from the first
    /// checkpoint of a machine on, or the first time it is rewound. RAM about which
    /// nothing is known is exchanged as a whole.
    pub fn vm_rewind(&mut self, checkpoint: &VmCheckpoint) -> Result<()> {
        self.vm().check_sound()?;
        checkpoint.cpu.compatible(self.features())?;
        let pages = self.vm().estimate_resident()?;
        if let Some(changed) = self.vm().changed_since(&checkpoint.moment) {
            let current = CpuState::capture(self)?;
            let restored = checkpoint.cpu.restore(self);
            let undone = restored.and_then(|()| {
                self.vm()
                    .undo(&checkpoint.ram, &checkpoint.moment, &changed)
            });
            if let Err(error) = undone {
                // These values came from this very vCPU, so it accepts them. If not, it has
                // registers of the one and RAM of the other.
                if current.restore(self).is_err() {
                    self.vm().condemn();
                }
                return Err(error);
            }
        } else {
            if self.backend().has_other_state()? {
                return Err(Error::SmeActive);
            }
            let mut earlier = checkpoint.child()?;
            let ram = earlier.ram.get_mut();
            // Rewind keeps the live machine's policy even when replacing all RAM.
            ram.set_chain_limit(self.vm().chain_limit());
            if ram.is_deep() {
                ram.merge_layers()?;
            }
            ram.begin_log(checkpoint.moment.clone());
            self.exchange(&mut earlier)?;
            // This is still the same machine, and only its state is another.
            std::mem::swap(&mut self.machine, &mut earlier.machine);
        }
        let peak = &mut self.machine.usage.peak_ram_bytes;
        *peak = (*peak).max((pages * PAGE_SIZE) as u64);
        self.machine.rewind(&checkpoint.machine);
        Ok(())
    }

    /// Exchange the machine on the hardware and a parked one, or, on failure,
    /// neither.
    ///
    /// Capturing active SME state fails without touching it.
    ///
    /// Should it be impossible to undo a part of this, no guest runs on the VM any more.
    fn exchange(&mut self, parked: &mut ChildVm) -> Result<()> {
        self.vm().check_sound()?;
        parked.cpu.compatible(self.features())?;
        // Devices may have transferred something without an exit that `run` has served. From
        // here on, it would be the other machine that has to pay for it.
        self.charge_transfers();
        let current = CpuState::capture(self)?;
        let ram = parked.ram.get_mut();
        if ram.is_deep() {
            ram.merge_layers()?;
        }
        let had_ram = !ram.is_empty();
        if let Err(error) = self.vm().swap_ram(parked.ram.get_mut()) {
            // The guest can still have access to that RAM, so it belongs to nobody any more. A
            // machine is nothing without it.
            if had_ram && parked.ram.get_mut().is_empty() {
                parked.retire_without_ram(Stop::Canceled);
            }
            return Err(error);
        }
        if let Err(error) = parked.cpu.restore(self) {
            // These values came from this very vCPU, so it accepts them. The RAM has to go
            // back whether it does or not.
            let registers = current.restore(self);
            let ram = self.vm().swap_ram(parked.ram.get_mut());
            if registers.is_err() || ram.is_err() {
                self.vm().condemn();
            }
            if ram.is_err() {
                // It is left with the RAM of the other one.
                parked.retire_without_ram(Stop::Canceled);
            }
            return Err(error);
        }
        parked.cpu = current;
        std::mem::swap(&mut self.machine, &mut parked.machine);
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use ivm_proto::VmId;

    use super::*;
    use crate::fake::{self, Fake};
    use crate::vm::{Perms, Vm};

    /// A machine that never was on any hardware, with one page of RAM that is not empty.
    pub(crate) fn checkpoint() -> VmCheckpoint {
        checkpoint_at(0x4000_0000, PAGE_SIZE)
    }

    /// The same with `len` bytes of RAM at `base`.
    pub(crate) fn checkpoint_at(base: u64, len: usize) -> VmCheckpoint {
        let machine = MachineDescriptor {
            features: crate::CpuFeatures::default(),
            regs: vec![0; Reg::COUNT],
            sys_regs: SysReg::ALL.iter().map(|&reg| (reg as u16, 0)).collect(),
            simd_regs: vec![[0; 2]; 32],
            counter: 0,
            vtimer_masked: false,
            regions: vec![RegionDescriptor {
                base,
                len: len as u64,
                perms: Perms::RW.0,
                is_image: false,
            }],
            identity: BranchIdentity::root(VmId::mint()),
            lineage: Lineage::default(),
            epoch: Epoch(1),
            may_reuse: false,
            started: false,
            raised: Raised::default(),
            board: None,
        };
        let mut checkpoint =
            VmCheckpoint::assemble(&machine, |_, len| HostPages::new(len)).unwrap();
        checkpoint.ram.write(base, b"kept").unwrap();
        checkpoint
    }

    impl VmCheckpoint {
        pub(crate) fn put_in(&mut self, epoch: Epoch) {
            self.machine = Machine::frozen(self.machine.identity(), epoch);
        }

        pub(crate) fn without_ram(mut self) -> Self {
            self.ram = Ram::default();
            self
        }
    }

    #[test]
    fn repeated_thaw_and_file_load_keep_all_superseded_executions() {
        let original = checkpoint();
        let first = original.identity().clone();
        let middle = original.thaw();
        let second = middle.identity().clone();
        let saved = middle.checkpoint().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        saved.save(&path).unwrap();
        let loaded = crate::CheckpointFile::open(&path).unwrap().load().unwrap();
        for mut child in [saved.thaw(), loaded.thaw()] {
            for id in [&first, &second] {
                assert!(matches!(
                    child.assume_identity(id.clone()),
                    Err(Error::Superseded("execution"))
                ));
                assert!(matches!(
                    child.succeed(id.clone(), middle.epoch()),
                    Err(Error::Superseded("execution"))
                ));
            }
            child.assume_identity(first.resume()).unwrap();
        }
    }

    #[test]
    fn file_restores_bound_lineage_without_reviving_old_executions() {
        let dir = tempfile::tempdir().unwrap();
        let mut saved = checkpoint();
        let mut previous = Vec::new();
        let mut sizes = std::collections::BTreeSet::new();
        for round in 0..64 {
            previous.push(saved.identity().clone());
            let path = dir.path().join(round.to_string());
            saved.save(&path).unwrap();
            let loaded = crate::CheckpointFile::open(&path).unwrap().load().unwrap();
            let mut child = loaded.thaw();
            // Use the same ledger epoch so its decimal width cannot affect the size.
            child
                .succeed(saved.identity().resume(), Epoch::FIRST)
                .unwrap();
            saved = child.checkpoint().unwrap();
            // Once the recent history is full, older IDs share a single cutoff.
            if round >= 32 {
                sizes.insert(serde_json::to_vec(&saved.machine.lineage).unwrap().len());
            }
        }
        assert_eq!(sizes.len(), 1, "{sizes:?}");
        let mut child = saved.thaw();
        for id in previous {
            assert!(matches!(
                child.succeed(id, Epoch::FIRST),
                Err(Error::Superseded("execution"))
            ));
        }
        child
            .succeed(child.identity().resume(), Epoch::FIRST)
            .unwrap();
    }

    #[test]
    fn a_machine_that_was_moved_through_a_file_goes_on_as_the_same_execution() {
        let original = checkpoint();
        let first = original.identity().clone();
        let machine = original.thaw();
        let (now, epoch) = (machine.identity().clone(), machine.epoch());
        let dir = tempfile::tempdir().unwrap();
        let thaw = |name: &str, checkpoint: VmCheckpoint| {
            let path = dir.path().join(name);
            checkpoint.save(&path).unwrap();
            let file = crate::CheckpointFile::open(&path).unwrap();
            file.load().unwrap().thaw()
        };
        let mut moved = thaw("moved", machine.checkpoint_to_move().unwrap());
        let mut copied = thaw("copied", machine.checkpoint().unwrap());
        let refused = |child: &mut ChildVm, id: &BranchIdentity| {
            let result = child.succeed(id.clone(), epoch);
            matches!(result, Err(Error::Superseded("execution")))
        };
        assert!(refused(&mut moved, &first));
        assert!(refused(&mut copied, &first) && refused(&mut copied, &now));
        moved.succeed(now.clone(), epoch).unwrap();
        assert_eq!((moved.identity(), moved.epoch()), (&now, epoch));
        let mut kept = [0; 4];
        moved.read(0x4000_0000, &mut kept).unwrap();
        assert_eq!(&kept, b"kept");
    }

    #[test]
    fn child_run_restores_both_machines_or_stops_execution() {
        const RAM: u64 = 0x4000_0000;
        const NAME: Reg = Reg::x(19);
        struct Idle;
        impl Handler for Idle {}
        for failures in [0, 1, 2] {
            let mut vm = Vm::<Fake>::on_backend().unwrap();
            vm.map_ram(RAM, PAGE_SIZE, Perms::RW).unwrap();
            vm.write(RAM, b"host").unwrap();
            let mut host = Vcpu::new(&vm, 0, 0).unwrap();
            host.set_reg(NAME, 77).unwrap();
            let mut child = checkpoint().thaw();
            child.set_reg(NAME, 11);
            child.set_reg(Reg::x(0), crate::psci::SYSTEM_OFF);
            let original = host.identity().clone();
            let branch = child.identity().clone();
            fake::exits([crate::Exit::Hvc { imm: 0 }]);
            fake::fail("unmap", 1, failures);
            let result = child.run(&mut host, &mut Idle, Duration::from_secs(10));
            fake::repair();
            if failures == 0 {
                assert_eq!(result.unwrap(), Stop::PowerOff);
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Hypervisor { call: "unmap", .. })
                ));
            }
            assert_eq!(host.identity(), &original);
            assert_eq!(child.identity(), &branch);
            assert_eq!(child.usage().unwrap().hypercalls, 1);
            if failures == 2 {
                assert!(matches!(host.run_once(), Err(Error::Condemned)));
                assert!(matches!(host.reg(NAME), Err(Error::Condemned)));
                assert_eq!(child.reg(NAME), 0);
                assert!(matches!(vm.read(RAM, &mut [0; 4]), Err(Error::Condemned)));
                assert!(matches!(vm.write(RAM, b"oops"), Err(Error::Condemned)));
                assert!(vm.ram_ranges().is_empty());
                assert!(child.ram_ranges().is_empty());
                assert!(matches!(child.checkpoint(), Err(Error::Terminated(_))));
                continue;
            }
            vm.check_sound().unwrap();
            assert_eq!(host.reg(NAME).unwrap(), 77);
            assert_eq!(child.reg(NAME), 11);
            let mut buf = [0; 4];
            vm.read(RAM, &mut buf).unwrap();
            assert_eq!(buf, *b"host");
            child.read(RAM, &mut buf).unwrap();
            assert_eq!(buf, *b"kept");
        }
    }

    #[test]
    fn failed_register_restore_cannot_publish_foreign_ram() {
        const RAM: u64 = 0x4000_0000;
        for rollback_fails in [false, true] {
            let mut vm = Vm::<Fake>::on_backend().unwrap();
            vm.map_ram(RAM, PAGE_SIZE, Perms::RW).unwrap();
            vm.write(RAM, b"host").unwrap();
            let mut host = Vcpu::new(&vm, 0, 0).unwrap();
            let mut child = checkpoint().thaw();
            fake::fail("set_reg", 0, 1);
            if rollback_fails {
                fake::fail("unmap", 1, 1);
            }
            let failed = child.enter(&mut host, |_| panic!("entry must fail"));
            fake::repair();
            assert!(matches!(
                failed,
                Err(Error::Hypervisor {
                    call: "set_reg",
                    ..
                })
            ));
            let mut buf = [0; 4];
            if rollback_fails {
                assert!(matches!(host.run_once(), Err(Error::Condemned)));
                assert!(matches!(vm.read(RAM, &mut buf), Err(Error::Condemned)));
                assert!(!vm.is_ram(RAM));
                assert!(!vm.is_guest_writable(RAM, 4));
                assert_eq!(child.terminated(), Some(Stop::Canceled));
                assert!(child.ram_ranges().is_empty());
                assert_eq!(child.resident_bytes().unwrap(), 0);
                assert!(matches!(
                    child.read(RAM, &mut buf),
                    Err(Error::Terminated(_))
                ));
                assert_eq!(buf, [0; 4]);
                assert!(matches!(
                    child.write(RAM, b"oops"),
                    Err(Error::Terminated(_))
                ));
            } else {
                child.read(RAM, &mut buf).unwrap();
                assert_eq!(buf, *b"kept");
                child.write(RAM, b"copy").unwrap();
                child.enter(&mut host, |_| ()).unwrap();
                vm.read(RAM, &mut buf).unwrap();
                assert_eq!(buf, *b"host");
            }
        }
    }

    #[test]
    fn initial_exchange_preserves_live_sme() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut host = Vcpu::new(&vm, 0, 0).unwrap();
        let mut child = checkpoint().thaw();
        fake::use_sme();
        let result = child.enter(&mut host, |_| panic!("unexpected entry"));
        assert!(matches!(result, Err(Error::SmeActive)));
        assert!(host.backend().has_other_state().unwrap());
        host.backend_mut().clear_other_state().unwrap();
        child.enter(&mut host, |_| ()).unwrap();
    }

    #[test]
    fn final_measurement_failure_cannot_revive_a_child() {
        let mut child = checkpoint().thaw();
        child.machine.usage.peak_ram_bytes = 123;
        let result = child.terminate_with(Stop::Reset, |ram| {
            assert!(!ram.is_empty());
            Err(Error::Snapshot(1))
        });
        assert!(matches!(result, Err(Error::Snapshot(1))));
        assert_eq!(child.terminated(), Some(Stop::Reset));
        assert!(child.ram_ranges().is_empty());
        assert!(matches!(
            child.checkpoint(),
            Err(Error::Terminated(Stop::Reset))
        ));
        assert_eq!(child.usage().unwrap().peak_ram_bytes, 123);
        child.terminate(Stop::Canceled).unwrap();
        assert_eq!(child.terminated(), Some(Stop::Reset));
    }

    #[test]
    fn parked_copies_respect_the_chain_limit_before_entry() {
        for (limit, depth) in [(Some(1), 0), (Some(2), 2), (None, 2)] {
            let mut source = checkpoint().thaw();
            source.ram.get_mut().set_chain_limit(limit);
            let frozen = source.checkpoint().unwrap();
            let mut child = frozen.vm_fork(1).unwrap().remove(0);
            assert_eq!(child.chain_depth(), depth);
            assert_eq!(frozen.duplicate().unwrap().chain_depth(), depth);
            child.write(0x4000_0000, b"copy").unwrap();
            let mut data = [0; 4];
            frozen.read(0x4000_0000, &mut data).unwrap();
            assert_eq!(data, *b"kept");
            let next = child.checkpoint().unwrap();
            next.read(0x4000_0000, &mut data).unwrap();
            assert_eq!(data, *b"copy");
            assert_eq!(next.chain_depth(), if limit.is_some() { 1 } else { 3 });
        }
    }

    #[test]
    fn parked_usage_includes_each_acknowledgement_once() {
        let mut child = checkpoint().thaw();
        child.machine.board = Some(Board::default());
        assert_eq!(child.usage().unwrap().interrupts, 0);
        let board = child.board_mut().unwrap();
        for (addr, value) in [
            (gic::DISTRIBUTOR, 1),
            (gic::CPU_INTERFACE, 1),
            (gic::CPU_INTERFACE + 4, 255),
        ] {
            board.mmio_write(addr, 4, value, |_| ()).unwrap();
        }
        board.gic.pulse(5);
        assert_eq!(board.mmio_read(gic::CPU_INTERFACE + 12, 4), Some(5));
        assert_eq!(child.usage().unwrap().interrupts, 1);
        assert_eq!(child.usage().unwrap().interrupts, 1);
        assert_eq!(
            child
                .checkpoint()
                .unwrap()
                .thaw()
                .usage()
                .unwrap()
                .interrupts,
            0
        );
        child.terminate(Stop::Canceled).unwrap();
        assert_eq!(child.usage().unwrap().interrupts, 1);
    }

    #[test]
    fn a_checkpoint_keeps_the_active_interrupt_but_no_charge_for_it() {
        let mut parent = checkpoint().thaw();
        let board = parent.machine.board.insert(Board::default());
        for (addr, value) in [
            (gic::DISTRIBUTOR, 1),
            (gic::CPU_INTERFACE, 1),
            (gic::CPU_INTERFACE + 4, 255),
        ] {
            board.mmio_write(addr, 4, value, |_| ()).unwrap();
        }
        board.gic.pulse(5);
        assert_eq!(board.mmio_read(gic::CPU_INTERFACE + 12, 4), Some(5));
        let frozen = parent.checkpoint().unwrap();
        let mut child = frozen.vm_fork(1).unwrap().remove(0);
        let board = child.board_mut().unwrap();
        assert_eq!(board.mmio_read(gic::DISTRIBUTOR + 0x300, 4), Some(1 << 5));
        assert_eq!(board.gic.count_taken(), 0);
        assert_eq!(frozen.thaw().board_mut().unwrap().gic.count_taken(), 0);
        assert_eq!(parent.board_mut().unwrap().gic.count_taken(), 1);
    }

    #[test]
    fn registers_of_sme_are_part_of_the_state() {
        let state = |sme| {
            let mut checkpoint = checkpoint();
            checkpoint.cpu.sme_regs[SME_REGS.len() - 1] = sme;
            let machine = checkpoint.vm_fork(1).unwrap().remove(0);
            machine.architectural_state()
        };
        assert_eq!(state(7), state(7));
        assert_ne!(state(7), state(8));
    }

    #[test]
    fn saved_sme_values_require_hardware_state_support() {
        let mut cpu = CpuState::cleared();
        cpu.compatible(&cpu.features).unwrap();
        cpu.sme_regs[0] = 1;
        assert!(
            matches!(cpu.compatible(&cpu.features), Err(Error::InvalidCheckpoint(reason)) if reason.contains("SME"))
        );
        cpu.features.sme_state = true;
        cpu.compatible(&cpu.features).unwrap();
    }

    #[test]
    fn a_saved_timer_line_that_nothing_would_lower_is_refused() {
        let check = |is_high, vtimer_masked| {
            let mut board = Board::default();
            board.gic.set_line(gic::VTIMER, is_high);
            let machine = MachineDescriptor {
                vtimer_masked,
                board: Some(board),
                ..checkpoint().descriptor()
            };
            machine.check()
        };
        let refused = check(true, false);
        assert!(matches!(refused, Err(Error::InvalidCheckpoint(_))));
        // Control: all others can be. If it is masked, the host looks before each entry.
        check(true, true).unwrap();
        check(false, true).unwrap();
        check(false, false).unwrap();
    }

    #[test]
    fn a_panic_leaves_no_machine_in_the_place_of_another() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        const NAME: Reg = Reg::x(19);
        const HOST: u64 = 77;
        // How often the machines cannot be exchanged again, and whether that is due to SME.
        for (failures, uses_sme) in [(0, false), (1, false), (0, true), (usize::MAX, false)] {
            let mut vm = Vm::<Fake>::on_backend().unwrap();
            vm.map_ram(0x4000_0000, PAGE_SIZE, Perms::RW).unwrap();
            let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
            vcpu.set_reg(NAME, HOST).unwrap();
            let mut child = vcpu.vm_fork(1).unwrap().remove(0);
            child.set_reg(NAME, 1);
            fake::fail("unmap", 1, failures);
            let caught = catch_unwind(AssertUnwindSafe(|| {
                child.enter(&mut vcpu, |vcpu| {
                    assert_eq!(vcpu.reg(NAME).unwrap(), 1);
                    if uses_sme {
                        fake::use_sme();
                    }
                    panic!("on purpose");
                })
            }));
            fake::repair();
            assert!(caught.is_err());
            if failures == usize::MAX {
                assert!(matches!(vcpu.run_once(), Err(Error::Condemned)));
                continue;
            }
            assert_eq!(vcpu.reg(NAME).unwrap(), HOST);
            assert_eq!(child.reg(NAME), 1);
            vm.check_sound().unwrap();
            // Only the one that has lost some of its state cannot go on.
            assert_eq!(child.terminated().is_some(), uses_sme);
        }
    }

    #[test]
    fn a_machine_that_was_terminated_takes_no_rights_from_others() {
        let root = BranchIdentity::root(VmId::mint());
        let origin = checkpoint();
        let mut machines = origin.vm_fork(3).unwrap();
        let [live, dead, next] = &mut machines[..] else {
            panic!("three machines");
        };
        live.assume_identity(root.resume()).unwrap();
        dead.terminate(Stop::Reset).unwrap();
        let before = dead.identity().clone();
        let refused = [
            dead.assume_identity(root.resume()),
            dead.succeed(root.resume(), Epoch(1000)),
        ];
        for refused in refused {
            assert!(matches!(refused, Err(Error::Terminated(Stop::Reset))));
        }
        assert_eq!(dead.identity(), &before);
        assert!(live.identity().may_commit());
        // Control: one that can use them gets them.
        next.assume_identity(root.resume()).unwrap();
        assert!(next.identity().may_commit() && !live.identity().may_commit());
    }

    #[test]
    fn a_parked_machine_that_saves_itself_again_and_again_merges_its_layers() {
        const LIMIT: u32 = 3;
        const AT: u64 = 0x4000_0000;
        let deepest = |limit| {
            let mut machine = checkpoint().vm_fork(1).unwrap().remove(0);
            machine.ram.get_mut().set_chain_limit(limit);
            let mut saved = Vec::new();
            for n in 0..10 {
                machine.write(AT + 4, &[n]).unwrap();
                saved.push(machine.checkpoint().unwrap());
            }
            let mut contents = [0; 5];
            for (n, checkpoint) in (0..).zip(&saved) {
                checkpoint.read(AT, &mut contents).unwrap();
                assert_eq!(contents, [b'k', b'e', b'p', b't', n]);
            }
            machine.read(AT, &mut contents).unwrap();
            assert_eq!(contents, *b"kept\x09");
            let depths = saved.iter().map(VmCheckpoint::chain_depth);
            depths.chain([machine.chain_depth()]).max().unwrap()
        };
        assert_eq!(deepest(Some(LIMIT)), LIMIT);
        // Control: without a limit, there are ever more.
        assert!(deepest(None) > 2 * LIMIT);
    }

    #[test]
    fn there_is_no_checkpoint_that_nobody_accepts() {
        let taken = |epoch| {
            let mut loaded = checkpoint();
            loaded.put_in(epoch);
            loaded.descriptor().check().unwrap();
            let machine = loaded.thaw();
            assert!(epoch < machine.epoch());
            machine.checkpoint()
        };
        let refused = taken(MAX_SAVED_EPOCH).map(drop);
        assert!(matches!(refused, Err(Error::EpochTooLate(e)) if e > MAX_SAVED_EPOCH));
        // The same for one that is on the hardware.
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
        let mut last = checkpoint();
        last.put_in(MAX_SAVED_EPOCH);
        let refused = last
            .thaw()
            .enter(&mut vcpu, |vcpu| vcpu.checkpoint().map(drop));
        assert!(matches!(refused.unwrap(), Err(Error::EpochTooLate(_))));
        // Control: of others there are, and they are accepted.
        let next = taken(Epoch(5)).unwrap();
        next.descriptor().check().unwrap();
    }

    #[test]
    fn a_rewind_that_fails_leaves_the_state_of_sme_alone() {
        const RAM: u64 = 0x4000_0000;
        let mut vm = Vm::<Fake>::on_backend().unwrap();
        vm.map_ram(RAM, PAGE_SIZE, Perms::RW).unwrap();
        let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
        let own = vcpu.checkpoint().unwrap();
        let contents = || {
            let mut contents = [0; 4];
            vm.read(RAM, &mut contents).unwrap();
            contents
        };
        // Of the second one, nothing is known about how to get there.
        for (checkpoint, then) in [(&own, [0; 4]), (&checkpoint(), *b"kept")] {
            vm.write(RAM, b"live").unwrap();
            fake::use_sme();
            let refused = vcpu.vm_rewind(checkpoint);
            assert!(matches!(refused, Err(Error::SmeActive)));
            assert!(vcpu.backend().has_other_state().unwrap());
            assert_eq!(contents(), *b"live");
            // Control: without that state, the same works.
            vcpu.backend_mut().clear_other_state().unwrap();
            vcpu.vm_rewind(checkpoint).unwrap();
            assert_eq!(contents(), then);
        }
    }

    #[test]
    fn a_machine_that_is_rewound_has_the_layers_of_the_checkpoint() {
        const RAM: u64 = 0x4000_0000;
        const LIMIT: u32 = 4;
        // One block, all of which is replaced at once.
        const PAGES: usize = crate::history::BLOCK;
        let mut vm = Vm::<Fake>::on_backend().unwrap();
        vm.map_ram(RAM, PAGES * PAGE_SIZE, Perms::RW).unwrap();
        vm.set_chain_limit(Some(LIMIT));
        let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
        let fill = |pages: usize, value: u8| {
            for page in 0..pages {
                let at = RAM + (page * PAGE_SIZE) as u64;
                vm.write(at, &[value]).unwrap();
            }
        };
        let is_full_of = |value: u8| {
            (0..PAGES).all(|page| {
                let mut byte = [0];
                let at = RAM + (page * PAGE_SIZE) as u64;
                vm.read(at, &mut byte).unwrap();
                byte == [value]
            })
        };
        let mut saved = Vec::new();
        for value in 1..=5 {
            fill(PAGES, value);
            saved.push(vcpu.checkpoint().unwrap());
        }
        let depths: Vec<_> = saved.iter().map(VmCheckpoint::chain_depth).collect();
        // All RAM was copied before the last one was taken.
        assert_eq!(depths, [1, 2, 3, LIMIT, 1]);
        assert_eq!(vm.chain_depth(), 1);

        fill(PAGES, 9);
        vcpu.vm_rewind(&saved[2]).unwrap();
        assert!(is_full_of(3));
        assert_eq!(vm.chain_depth(), 4);
        // So the next checkpoint copies all of it again.
        let shallow = vcpu.checkpoint().unwrap();
        assert_eq!((shallow.chain_depth(), vm.chain_depth()), (1, 1));

        // One more layer than the deepest one has would be too many.
        vcpu.vm_rewind(&saved[3]).unwrap();
        assert!(is_full_of(4));
        assert_eq!(vm.chain_depth(), 1);

        // Control: pages that are copied one by one bring no layers with them.
        vcpu.vm_rewind(&saved[1]).unwrap();
        assert!(is_full_of(2));
        assert_eq!(vm.chain_depth(), 3);
        let near = vcpu.checkpoint().unwrap();
        fill(3, 9);
        let before = vm.chain_depth();
        vcpu.vm_rewind(&near).unwrap();
        assert!(is_full_of(2));
        assert_eq!(vm.chain_depth(), before);
    }

    #[test]
    fn a_machine_that_has_lost_its_ram_is_over() {
        const RAM: u64 = 0x4000_0000;
        for unmaps_that_fail in [2, 1] {
            let mut vm = Vm::<Fake>::on_backend().unwrap();
            for n in 0..2 {
                let base = RAM + n * PAGE_SIZE as u64;
                vm.map_ram(base, PAGE_SIZE, Perms::RW).unwrap();
            }
            let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
            let mut child = vcpu.vm_fork(1).unwrap().remove(0);
            // The second region of the child cannot be mapped, nor the first one unmapped
            // after both of the other machine were.
            fake::fail("map", 1, 1);
            fake::fail("unmap", 2, unmaps_that_fail);
            let failed = child.enter(&mut vcpu, |_| ());
            fake::repair();
            assert!(matches!(failed, Err(Error::Hypervisor { .. })));
            if unmaps_that_fail == 2 {
                assert_eq!(child.terminated(), Some(Stop::Canceled));
                let refused = child.checkpoint().map(drop);
                assert!(matches!(refused, Err(Error::Terminated(_))));
                let refused = child.enter(&mut vcpu, |_| ());
                assert!(matches!(refused, Err(Error::Condemned)));
            } else {
                // Control: the second attempt succeeds, so it still has all of it.
                assert_eq!(child.terminated(), None);
                assert_eq!(child.ram_ranges().len(), 2);
                child.checkpoint().unwrap();
                child.enter(&mut vcpu, |_| ()).unwrap();
            }
        }
    }
}
