// SPDX-License-Identifier: Apache-2.0
//! A backend for tests of what the VMM does around a guest, above all when the hypervisor
//! fails. There is no guest: the exits are those that a test has listed. Whatever depends on
//! what the hardware does is tested with [`Hvf`](crate::Hvf), in `tests`.
//!
//! All that a test sets here is for its own thread.
#![allow(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;

use crate::backend::{HypervisorBackend, Kicker, VcpuBackend};
use crate::error::{Error, HvStatus, Result};
use crate::exit::Exit;
use crate::hvf::HvfVcpu;
use crate::sys::{Reg, SME_REGS, SysReg};
use crate::vcpu::Interrupt;
use crate::vm::Perms;

/// Calls of one name that are to fail.
struct Fault {
    call: &'static str,
    /// So many succeed before that.
    skip: usize,
    times: usize,
}

thread_local! {
    static EXITS: RefCell<VecDeque<Exit>> = const { RefCell::new(VecDeque::new()) };
    static FAULTS: RefCell<Vec<Fault>> = const { RefCell::new(Vec::new()) };
    static CALLS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    static SME: Cell<bool> = const { Cell::new(false) };
    static ENTRY_TICKS: Cell<u64> = const { Cell::new(0) };
}

/// Why the guest is going to exit, one after the other.
pub fn exits(exits: impl IntoIterator<Item = Exit>) {
    EXITS.set(exits.into_iter().collect());
}

/// Let `skip` calls of this name succeed from now on, and then `times` fail, without any
/// effect.
pub fn fail(call: &'static str, skip: usize, times: usize) {
    FAULTS.with_borrow_mut(|faults| faults.push(Fault { call, skip, times }));
}

/// Nothing fails any more.
pub fn repair() {
    FAULTS.take();
}

/// How many calls of this name there were.
pub fn calls(name: &str) -> usize {
    CALLS.with_borrow(|calls| calls.iter().filter(|&&call| call == name).count())
}

/// The guest uses SME from now on.
pub fn use_sme() {
    SME.set(true);
}

/// Each entry into the guest takes so many ticks of the CPU from now on.
pub fn take_time(ticks: u64) {
    ENTRY_TICKS.set(ticks);
}

/// Whether this call has to fail.
fn is_faulty(name: &'static str) -> bool {
    FAULTS.with_borrow_mut(|faults| {
        let mut faults = faults.iter_mut();
        let Some(fault) = faults.find(|fault| fault.call == name && fault.times > 0) else {
            return false;
        };
        if fault.skip > 0 {
            fault.skip -= 1;
            return false;
        }
        fault.times -= 1;
        true
    })
}

fn call(name: &'static str) -> Result<()> {
    CALLS.with_borrow_mut(|calls| calls.push(name));
    if is_faulty(name) {
        return Err(Error::Hypervisor {
            call: name,
            status: HvStatus::NO_RESOURCES,
        });
    }
    Ok(())
}

/// A VM without hardware.
pub struct Fake;

impl HypervisorBackend for Fake {
    const NAME: &'static str = "fake";
    type Vcpu = FakeVcpu;

    fn create_vm() -> Result<Self> {
        Ok(Self)
    }

    fn destroy(&mut self) -> Result<()> {
        Ok(())
    }

    unsafe fn map(&self, _host: *mut c_void, _ipa: u64, _len: usize, _perms: Perms) -> Result<()> {
        call("map")
    }

    fn unmap(&self, _ipa: u64, _len: usize) -> Result<()> {
        call("unmap")
    }

    fn protect(&self, _ipa: u64, _len: usize, _perms: Perms) -> Result<()> {
        call("protect")
    }

    fn create_vcpu(&self) -> Result<FakeVcpu> {
        Ok(FakeVcpu {
            regs: [0; _],
            sys_regs: HashMap::new(),
            simd_regs: [0; _],
            sme_regs: [0; _],
            counter_offset: 0,
            timer_masked: false,
            ran: 0,
        })
    }
}

/// Registers that only the host changes.
pub struct FakeVcpu {
    regs: [u64; Reg::COUNT],
    /// By number. All others are 0.
    sys_regs: HashMap<u16, u64>,
    simd_regs: [u128; 32],
    sme_regs: [u64; SME_REGS.len()],
    counter_offset: u64,
    timer_masked: bool,
    /// For how many ticks the guest has run.
    ran: u64,
}

impl VcpuBackend for FakeVcpu {
    fn configure_features(&mut self) -> Result<crate::CpuFeatures> {
        Ok(crate::CpuFeatures::default())
    }

    fn kicker(&self) -> Kicker {
        Box::new(|| Ok(()))
    }

    fn reg(&self, reg: Reg) -> Result<u64> {
        Ok(self.regs[reg.index()])
    }

    fn set_reg(&mut self, reg: Reg, value: u64) -> Result<()> {
        call("set_reg")?;
        self.regs[reg.index()] = value;
        Ok(())
    }

    fn sys_reg(&self, reg: SysReg) -> Result<u64> {
        Ok(self.sys_regs.get(&(reg as u16)).copied().unwrap_or(0))
    }

    fn set_sys_reg(&mut self, reg: SysReg, value: u64) -> Result<()> {
        self.sys_regs.insert(reg as u16, value);
        Ok(())
    }

    fn simd_reg(&self, n: u8) -> Result<u128> {
        Ok(self.simd_regs[usize::from(n)])
    }

    fn set_simd_reg(&mut self, n: u8, value: u128) -> Result<()> {
        self.simd_regs[usize::from(n)] = value;
        Ok(())
    }

    fn sme_regs(&self) -> Result<[u64; SME_REGS.len()]> {
        Ok(self.sme_regs)
    }

    fn set_sme_regs(&mut self, values: [u64; SME_REGS.len()]) -> Result<()> {
        self.sme_regs = values;
        Ok(())
    }

    fn has_other_state(&self) -> Result<bool> {
        Ok(SME.get())
    }

    fn clear_other_state(&mut self) -> Result<()> {
        SME.set(false);
        Ok(())
    }

    fn counter_offset(&self) -> Result<u64> {
        Ok(self.counter_offset)
    }

    fn set_counter_offset(&mut self, offset: u64) -> Result<()> {
        self.counter_offset = offset;
        Ok(())
    }

    fn timer_masked(&self) -> Result<bool> {
        Ok(self.timer_masked)
    }

    fn set_timer_masked(&mut self, masked: bool) -> Result<()> {
        self.timer_masked = masked;
        Ok(())
    }

    fn set_pending(&mut self, _interrupt: Interrupt, _pending: bool) -> Result<()> {
        Ok(())
    }

    fn enter(&mut self) -> Result<Exit> {
        self.ran += ENTRY_TICKS.get();
        // Without another one, whatever runs the guest has to stop.
        let next = EXITS.with_borrow_mut(VecDeque::pop_front);
        Ok(next.unwrap_or(Exit::Unknown { reason: u32::MAX }))
    }

    fn run_ticks(&self) -> Result<u64> {
        call("run_ticks")?;
        Ok(self.ran)
    }

    fn host_ticks() -> u64 {
        HvfVcpu::host_ticks()
    }

    fn ticks_to_ns(ticks: u64) -> u64 {
        HvfVcpu::ticks_to_ns(ticks)
    }

    fn ns_to_ticks(ns: u64) -> u64 {
        HvfVcpu::ns_to_ticks(ns)
    }
}
