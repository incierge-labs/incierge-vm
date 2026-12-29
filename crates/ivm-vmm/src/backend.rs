// SPDX-License-Identifier: Apache-2.0
//! What the VMM needs from the hypervisor of the host.
//!
//! Everything above this, which is guest RAM, checkpoints, the run loop, interrupts,
//! devices and accounting, is written against [`HypervisorBackend`] and
//! [`VcpuBackend`]. [`Hvf`](crate::Hvf) implements them with `Hypervisor.framework`.
//! Another host needs an implementation of these two traits:
//!
//! | | macOS | Linux, Android with pKVM |
//! | :--- | :--- | :--- |
//! | [`create_vm`](HypervisorBackend::create_vm) | `hv_vm_create` | `KVM_CREATE_VM`, for pKVM of the protected type |
//! | [`map`](HypervisorBackend::map), [`unmap`](HypervisorBackend::unmap) | `hv_vm_map`, `hv_vm_unmap` | `KVM_SET_USER_MEMORY_REGION` |
//! | [`protect`](HypervisorBackend::protect) | `hv_vm_protect` | `KVM_MEM_READONLY`, or the dirty log |
//! | [`create_vcpu`](HypervisorBackend::create_vcpu) | `hv_vcpu_create` | `KVM_CREATE_VCPU`, `KVM_ARM_VCPU_INIT` |
//! | registers | `hv_vcpu_get_reg` and so on | `KVM_GET_ONE_REG`, `KVM_SET_ONE_REG` |
//! | [`enter`](VcpuBackend::enter) | `hv_vcpu_run` | `KVM_RUN` |
//! | [`kicker`](VcpuBackend::kicker) | `hv_vcpus_exit` | `immediate_exit` and a signal |
//! | [`set_pending`](VcpuBackend::set_pending) | `hv_vcpu_set_pending_interrupt` | `KVM_IRQ_LINE` |
//!
//! [`SysReg`] numbers a register by its encoding in the instruction set, which is
//! what both hypervisors do.
//!
//! pKVM does not let the host read the RAM of a protected guest. A backend for it
//! says so with [`HOST_READS_RAM`](HypervisorBackend::HOST_READS_RAM), and checkpoints
//! are refused.
#![allow(unsafe_code)]

use std::ffi::c_void;

use crate::error::Result;
use crate::exit::Exit;
use crate::sys::{Reg, SME_REGS, SysReg};
use crate::vcpu::Interrupt;
use crate::vm::Perms;

/// Forces a vCPU out of the guest. If it is not running, its next run returns at once.
/// Fails, or does nothing, if the vCPU is gone.
pub type Kicker = Box<dyn Fn() -> Result<()> + Send>;

/// A VM: a guest physical address space.
pub trait HypervisorBackend: Sized + 'static {
    /// For messages and records.
    const NAME: &'static str;
    /// Whether the host can access the RAM of a guest.
    const HOST_READS_RAM: bool = true;

    type Vcpu: VcpuBackend;

    /// Fails with [`HvStatus::BUSY`](crate::HvStatus::BUSY) if there can be no more.
    fn create_vm() -> Result<Self>;

    /// Destroy the VM. If this fails, the guest may still have access to its RAM.
    fn destroy(&mut self) -> Result<()>;

    /// Give the guest access to host memory. All numbers are multiples of
    /// [`PAGE_SIZE`](crate::PAGE_SIZE), here and below.
    ///
    /// # Safety
    /// The memory must stay mapped until it was unmapped from the guest, or the VM is
    /// destroyed, and there must be no references into it.
    unsafe fn map(&self, host: *mut c_void, ipa: u64, len: usize, perms: Perms) -> Result<()>;

    /// Take access away from the guest, and make the hardware forget translations of
    /// addresses that go there, including the guest's own.
    fn unmap(&self, ipa: u64, len: usize) -> Result<()>;

    /// Change what the guest may do with memory that is mapped. This also has the
    /// hardware forget what `unmap` does.
    fn protect(&self, ipa: u64, len: usize, perms: Perms) -> Result<()>;

    fn create_vcpu(&self) -> Result<Self::Vcpu>;
}

/// A vCPU, which belongs to the thread that has created it. It is destroyed when this
/// is dropped.
pub trait VcpuBackend {
    /// Configure the guest feature set once before first entry and read it back.
    fn configure_features(&mut self) -> Result<crate::CpuFeatures>;
    fn kicker(&self) -> Kicker;

    fn reg(&self, reg: Reg) -> Result<u64>;
    fn set_reg(&mut self, reg: Reg, value: u64) -> Result<()>;
    fn sys_reg(&self, reg: SysReg) -> Result<u64>;
    fn set_sys_reg(&mut self, reg: SysReg, value: u64) -> Result<()>;
    /// `n` is at most 31, here and below.
    fn simd_reg(&self, n: u8) -> Result<u128>;
    fn set_simd_reg(&mut self, n: u8, value: u128) -> Result<()>;

    /// The registers [`SME_REGS`], or 0 if the host has no SME.
    fn sme_regs(&self) -> Result<[u64; SME_REGS.len()]>;
    /// Fails if any of them is not 0 and the host has no SME.
    fn set_sme_regs(&mut self, values: [u64; SME_REGS.len()]) -> Result<()>;

    /// Whether there is state that the methods above do not cover.
    fn has_other_state(&self) -> Result<bool>;
    /// Erase that state, so that another machine can use the vCPU.
    fn clear_other_state(&mut self) -> Result<()>;

    /// How far the guest's virtual counter is behind [`Self::host_ticks`].
    fn counter_offset(&self) -> Result<u64>;
    fn set_counter_offset(&mut self, offset: u64) -> Result<()>;
    /// Whether the virtual timer is kept from causing exits. It is after each one.
    fn timer_masked(&self) -> Result<bool>;
    fn set_timer_masked(&mut self, masked: bool) -> Result<()>;

    /// Set whether an interrupt line is raised until the next exit.
    fn set_pending(&mut self, interrupt: Interrupt, pending: bool) -> Result<()>;

    /// Run the guest until it exits.
    fn enter(&mut self) -> Result<Exit>;

    /// For how long the vCPU has executed the guest since it was created, in ticks.
    fn run_ticks(&self) -> Result<u64>;

    /// The clock of the host that the guest's counter is relative to.
    fn host_ticks() -> u64;
    /// The length of a number of ticks.
    fn ticks_to_ns(ticks: u64) -> u64;
    fn ns_to_ticks(ns: u64) -> u64;
}
