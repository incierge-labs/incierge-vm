// SPDX-License-Identifier: Apache-2.0
//! The backend for macOS: `Hypervisor.framework`. All calls into it are here.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::sync::{Arc, Mutex, PoisonError};

use crate::backend::{HypervisorBackend, Kicker, VcpuBackend};
use crate::error::{Error, HvStatus, Result};
use crate::exit::Exit;
use crate::sys::{self, Reg, SME_REGS, SmeState, SysReg, VcpuExit, check};
use crate::vcpu::Interrupt;
use crate::vm::Perms;

/// The hardware VM of this process, of which there can be one.
///
/// The framework does not say which one a call is about, so this is only good for the one that
/// it was created with: once that is destroyed, all calls fail and do nothing.
#[derive(Debug)]
pub struct Hvf {
    is_live: bool,
}

impl Hvf {
    /// Fails if the VM was destroyed. There may be another one since.
    fn check_live(&self, call: &'static str) -> Result<()> {
        if self.is_live {
            return Ok(());
        }
        Err(Error::Hypervisor {
            call,
            status: HvStatus::NO_DEVICE,
        })
    }
}

impl HypervisorBackend for Hvf {
    const NAME: &'static str = "Hypervisor.framework";
    type Vcpu = HvfVcpu;

    fn create_vm() -> Result<Self> {
        // SAFETY: a null configuration selects the defaults.
        check("hv_vm_create", unsafe {
            sys::hv_vm_create(ptr::null_mut())
        })?;
        Ok(Self { is_live: true })
    }

    fn destroy(&mut self) -> Result<()> {
        self.check_live("hv_vm_destroy")?;
        // SAFETY: if there still is a vCPU, the call fails and changes nothing.
        check("hv_vm_destroy", unsafe { sys::hv_vm_destroy() })?;
        self.is_live = false;
        Ok(())
    }

    unsafe fn map(&self, host: *mut c_void, ipa: u64, len: usize, perms: Perms) -> Result<()> {
        self.check_live("hv_vm_map")?;
        // SAFETY: up to the caller.
        check("hv_vm_map", unsafe {
            sys::hv_vm_map(host, ipa, len, perms.bits())
        })
    }

    fn unmap(&self, ipa: u64, len: usize) -> Result<()> {
        self.check_live("hv_vm_unmap")?;
        // SAFETY: this only takes access away from the guest.
        check("hv_vm_unmap", unsafe { sys::hv_vm_unmap(ipa, len) })
    }

    fn protect(&self, ipa: u64, len: usize, perms: Perms) -> Result<()> {
        self.check_live("hv_vm_protect")?;
        // SAFETY: this changes nothing but what the guest may do with memory that the
        // caller of `map` has given to it.
        check("hv_vm_protect", unsafe {
            sys::hv_vm_protect(ipa, len, perms.bits())
        })
    }

    fn create_vcpu(&self) -> Result<HvfVcpu> {
        self.check_live("hv_vcpu_create")?;
        let mut id = 0;
        let mut exit = ptr::null_mut();
        // SAFETY: both out-pointers are valid, and a null configuration selects
        // the defaults. The VM exists.
        check("hv_vcpu_create", unsafe {
            sys::hv_vcpu_create(&mut id, &mut exit, ptr::null_mut())
        })?;
        Ok(HvfVcpu {
            id,
            exit: NonNull::new(exit).expect("hv_vcpu_create sets the exit pointer"),
            kickable: Arc::new(Mutex::new(Some(id))),
        })
    }
}

/// A vCPU of [`Hvf`].
#[derive(Debug)]
pub struct HvfVcpu {
    id: u64,
    /// Written by the framework during `hv_vcpu_run`. The raw pointer also
    /// makes this type `!Send`, which the framework requires.
    exit: NonNull<VcpuExit>,
    /// The ID for kickers, or `None` once the vCPU is destroyed: the framework may then give
    /// the same one to another.
    kickable: Arc<Mutex<Option<u64>>>,
}

impl HvfVcpu {
    /// `None` if the host has no SME.
    fn sme_state(&self) -> Result<Option<SmeState>> {
        let mut state = SmeState::default();
        // SAFETY: the vCPU exists, and belongs to this thread.
        let status = unsafe { sys::hv_vcpu_get_sme_state(self.id, &mut state) };
        match check("hv_vcpu_get_sme_state", status) {
            Ok(()) => Ok(Some(state)),
            Err(Error::Hypervisor {
                status: HvStatus::UNSUPPORTED,
                ..
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl VcpuBackend for HvfVcpu {
    fn configure_features(&mut self) -> Result<crate::CpuFeatures> {
        use sys::{ID_AA64PFR1_EL1, PFR1_SME};
        let read = |reg| {
            let mut value = 0;
            // SAFETY: the live vCPU belongs to this thread and value is writable.
            check("hv_vcpu_get_sys_reg", unsafe {
                sys::hv_vcpu_get_sys_reg(self.id, reg, &mut value)
            })?;
            Ok(value)
        };
        let optional = |reg| match read(reg) {
            Ok(value) => Ok(Some(value)),
            Err(Error::Hypervisor {
                status: HvStatus::UNSUPPORTED | HvStatus::BAD_ARGUMENT,
                ..
            }) => Ok(None),
            Err(e) => Err(e),
        };
        let pfr1 = read(ID_AA64PFR1_EL1)?;
        if pfr1 & PFR1_SME != 0 {
            // SAFETY: the vCPU is live and has never run. Some HVF releases
            // expose the register read-only. Always record actual readback.
            let status =
                unsafe { sys::hv_vcpu_set_sys_reg(self.id, ID_AA64PFR1_EL1, pfr1 & !PFR1_SME) };
            match check("hv_vcpu_set_sys_reg", status) {
                Ok(())
                | Err(Error::Hypervisor {
                    status: HvStatus::UNSUPPORTED | HvStatus::BAD_ARGUMENT | HvStatus::DENIED,
                    ..
                }) => {}
                Err(e) => return Err(e),
            }
        }
        // Encodings from hv_vcpu_types.h. Some of these are SDK 27 additions.
        Ok(crate::CpuFeatures {
            id_aa64pfr0_el1: read(0xc020)?,
            id_aa64pfr1_el1: read(ID_AA64PFR1_EL1)?,
            id_aa64pfr2_el1: optional(0xc022)?,
            id_aa64isar: [Some(read(0xc030)?), Some(read(0xc031)?), optional(0xc032)?],
            id_aa64mmfr: [
                Some(read(0xc038)?),
                Some(read(0xc039)?),
                Some(read(0xc03a)?),
                optional(0xc03b)?,
                optional(0xc03c)?,
            ],
            id_aa64dfr: [Some(read(0xc028)?), Some(read(0xc029)?)],
            id_aa64smfr0_el1: optional(0xc025)?,
            id_aa64zfr0_el1: optional(0xc024)?,
            sme_state: self.sme_state()?.is_some(),
        })
    }

    fn kicker(&self) -> Kicker {
        let kickable = Arc::clone(&self.kickable);
        Box::new(move || {
            // The vCPU cannot be destroyed while this is locked.
            let id = kickable.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(mut id) = *id else {
                return Ok(());
            };
            // SAFETY: `id` is one element, and names a vCPU that exists.
            check("hv_vcpus_exit", unsafe { sys::hv_vcpus_exit(&mut id, 1) })
        })
    }

    fn reg(&self, reg: Reg) -> Result<u64> {
        let mut value = 0;
        // SAFETY: the vCPU is live and owned by this thread.
        check("hv_vcpu_get_reg", unsafe {
            sys::hv_vcpu_get_reg(self.id, reg, &mut value)
        })?;
        Ok(value)
    }

    fn set_reg(&mut self, reg: Reg, value: u64) -> Result<()> {
        // SAFETY: as in `reg`.
        check("hv_vcpu_set_reg", unsafe {
            sys::hv_vcpu_set_reg(self.id, reg, value)
        })
    }

    fn sys_reg(&self, reg: SysReg) -> Result<u64> {
        let mut value = 0;
        // SAFETY: as in `reg`.
        check("hv_vcpu_get_sys_reg", unsafe {
            sys::hv_vcpu_get_sys_reg(self.id, reg as u16, &mut value)
        })?;
        Ok(value)
    }

    fn set_sys_reg(&mut self, reg: SysReg, value: u64) -> Result<()> {
        // SAFETY: as in `reg`.
        check("hv_vcpu_set_sys_reg", unsafe {
            sys::hv_vcpu_set_sys_reg(self.id, reg as u16, value)
        })
    }

    fn simd_reg(&self, n: u8) -> Result<u128> {
        let mut value = 0;
        // SAFETY: as in `reg`.
        check("hv_vcpu_get_simd_fp_reg", unsafe {
            sys::hv_vcpu_get_simd_fp_reg(self.id, n.into(), &mut value)
        })?;
        Ok(value)
    }

    fn set_simd_reg(&mut self, n: u8, value: u128) -> Result<()> {
        // SAFETY: as in `reg`.
        check("hv_vcpu_set_simd_fp_reg", unsafe {
            sys::set_simd_fp_reg(self.id, n.into(), value)
        })
    }

    fn sme_regs(&self) -> Result<[u64; SME_REGS.len()]> {
        let mut values = [0; SME_REGS.len()];
        if self.sme_state()?.is_some() {
            for (reg, value) in SME_REGS.into_iter().zip(&mut values) {
                // SAFETY: as in `reg`.
                check("hv_vcpu_get_sys_reg", unsafe {
                    sys::hv_vcpu_get_sys_reg(self.id, reg, value)
                })?;
            }
        }
        Ok(values)
    }

    fn set_sme_regs(&mut self, values: [u64; SME_REGS.len()]) -> Result<()> {
        if self.sme_state()?.is_none() && values == [0; _] {
            return Ok(());
        }
        for (reg, value) in SME_REGS.into_iter().zip(values) {
            // SAFETY: as in `reg`.
            check("hv_vcpu_set_sys_reg", unsafe {
                sys::hv_vcpu_set_sys_reg(self.id, reg, value)
            })?;
        }
        Ok(())
    }

    /// Whether the guest uses SME: it is in streaming mode or has `ZA` enabled.
    fn has_other_state(&self) -> Result<bool> {
        let state = self.sme_state()?;
        Ok(state.is_some_and(|state| state.streaming || state.za_enabled))
    }

    fn clear_other_state(&mut self) -> Result<()> {
        // SAFETY: as in `reg`.
        check("hv_vcpu_set_sme_state", unsafe {
            sys::hv_vcpu_set_sme_state(self.id, &SmeState::default())
        })
    }

    fn counter_offset(&self) -> Result<u64> {
        let mut offset = 0;
        // SAFETY: as in `reg`.
        check("hv_vcpu_get_vtimer_offset", unsafe {
            sys::hv_vcpu_get_vtimer_offset(self.id, &mut offset)
        })?;
        Ok(offset)
    }

    fn set_counter_offset(&mut self, offset: u64) -> Result<()> {
        // SAFETY: as in `reg`.
        check("hv_vcpu_set_vtimer_offset", unsafe {
            sys::hv_vcpu_set_vtimer_offset(self.id, offset)
        })
    }

    fn timer_masked(&self) -> Result<bool> {
        let mut masked = false;
        // SAFETY: as in `reg`.
        check("hv_vcpu_get_vtimer_mask", unsafe {
            sys::hv_vcpu_get_vtimer_mask(self.id, &mut masked)
        })?;
        Ok(masked)
    }

    fn set_timer_masked(&mut self, masked: bool) -> Result<()> {
        // SAFETY: as in `reg`.
        check("hv_vcpu_set_vtimer_mask", unsafe {
            sys::hv_vcpu_set_vtimer_mask(self.id, masked)
        })
    }

    fn set_pending(&mut self, interrupt: Interrupt, pending: bool) -> Result<()> {
        let kind = match interrupt {
            Interrupt::Irq => sys::HV_INTERRUPT_TYPE_IRQ,
            Interrupt::Fiq => sys::HV_INTERRUPT_TYPE_FIQ,
        };
        // SAFETY: as in `reg`.
        check("hv_vcpu_set_pending_interrupt", unsafe {
            sys::hv_vcpu_set_pending_interrupt(self.id, kind, pending)
        })
    }

    fn enter(&mut self) -> Result<Exit> {
        // SAFETY: the vCPU is live and owned by this thread. What the guest
        // can write to is mapped RAM, to which no references exist.
        check("hv_vcpu_run", unsafe { sys::hv_vcpu_run(self.id) })?;
        // SAFETY: the framework keeps the exit information valid until the
        // vCPU is destroyed and only writes to it in `hv_vcpu_run`.
        Ok(Exit::decode(&unsafe { self.exit.read() }))
    }

    fn run_ticks(&self) -> Result<u64> {
        let mut ticks = 0;
        // SAFETY: as in `reg`.
        check("hv_vcpu_get_exec_time", unsafe {
            sys::hv_vcpu_get_exec_time(self.id, &mut ticks)
        })?;
        Ok(ticks)
    }

    fn host_ticks() -> u64 {
        sys::host_time()
    }

    fn ticks_to_ns(ticks: u64) -> u64 {
        let (numerator, denominator) = sys::timebase();
        scale(ticks, numerator, denominator)
    }

    fn ns_to_ticks(ns: u64) -> u64 {
        let (numerator, denominator) = sys::timebase();
        scale(ns, denominator, numerator)
    }
}

fn scale(value: u64, by: u32, of: u32) -> u64 {
    let scaled = u128::from(value) * u128::from(by) / u128::from(of);
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

impl Drop for HvfVcpu {
    fn drop(&mut self) {
        // A kick that has begun is over before the ID is free, and none begins later.
        let mut kickable = self.kickable.lock().unwrap_or_else(PoisonError::into_inner);
        *kickable = None;
        // SAFETY: the vCPU is live, owned by this thread and not used again.
        let destroyed = check("hv_vcpu_destroy", unsafe { sys::hv_vcpu_destroy(self.id) });
        debug_assert!(destroyed.is_ok(), "{destroyed:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticks_convert_without_overflow() {
        assert_eq!(HvfVcpu::ticks_to_ns(0), 0);
        assert_eq!(HvfVcpu::ns_to_ticks(0), 0);
        let second = HvfVcpu::ns_to_ticks(1_000_000_000);
        assert!(HvfVcpu::ticks_to_ns(second).abs_diff(1_000_000_000) < 100);
        assert_eq!(scale(u64::MAX, 125, 3), u64::MAX);
        assert_eq!(scale(24, 125, 3), 1000);
    }
}
