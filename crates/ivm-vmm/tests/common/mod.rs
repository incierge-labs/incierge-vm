// SPDX-License-Identifier: Apache-2.0
//! What the tests that run guests share. Not all of them use all of it.
#![allow(dead_code)]

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ivm_vmm::{Handler, PAGE_SIZE, Perms, Vcpu, Vm};

pub const RAM: u64 = 0x4000_0000;
pub const RAM_SIZE: usize = 4 * PAGE_SIZE;
pub const STACK_TOP: u64 = RAM + RAM_SIZE as u64;
/// RAM away from code and stack.
pub const DATA: u64 = RAM + PAGE_SIZE as u64;

/// Far more than any guest here needs, unless it hangs.
pub const PLENTY: Duration = Duration::from_secs(10);

/// Assemble ARM64 instructions and return their machine code. The host only
/// jumps over them. Numeric labels 800 and 900 are taken.
macro_rules! guest {
    ($($line:literal),+ $(,)?) => {{
        let (start, end): (*const u8, *const u8);
        // SAFETY: this computes two addresses and changes nothing else. The
        // bytes between them are part of the immutable text section.
        unsafe {
            std::arch::asm!(
                "adr {start}, 800f",
                "adr {end}, 900f",
                "b 900f",
                "800:",
                $($line,)+
                "900:",
                start = out(reg) start,
                end = out(reg) end,
                options(nomem, nostack, preserves_flags),
            );
            let code: &'static [u8] =
                std::slice::from_raw_parts(start, end.offset_from_unsigned(start));
            code
        }
    }};
}

/// A process can only have one VM, so tests that have one take turns.
pub fn exclusive() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn vm_with(code: &[u8]) -> Vm {
    let mut vm = Vm::new().unwrap();
    vm.map_ram(RAM, RAM_SIZE, Perms::RWX).unwrap();
    vm.write(RAM, code).unwrap();
    vm
}

pub fn boot(vm: &Vm) -> Vcpu<'_> {
    Vcpu::new(vm, RAM, STACK_TOP).unwrap()
}

pub fn read_u64(vm: &Vm, ipa: u64) -> u64 {
    let mut bytes = [0; 8];
    vm.read(ipa, &mut bytes).unwrap();
    u64::from_le_bytes(bytes)
}

/// A handler with no devices and no hypercalls.
pub struct Nothing;
impl Handler for Nothing {}

/// Power off through PSCI.
pub fn power_off() -> &'static [u8] {
    guest!("movz x0, #0x8400, lsl #16", "movk x0, #8", "hvc #0")
}
