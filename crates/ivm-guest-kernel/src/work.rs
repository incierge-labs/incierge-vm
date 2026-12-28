// SPDX-License-Identifier: Apache-2.0
//! Runs the [agent](ivm_guest_core::agent) in the monitor: over the bus of the host, whose
//! calls are hypercalls, or over the serial port, like a guest that knows nothing of it.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt;

use ivm_guest_core::agent::{NO_FRAME, NO_REPLY, Port, Request};
use ivm_guest_core::line::{Line, Wire};

use crate::generation::Page;
use crate::{bus, println};

struct Bus(Page);

impl Port for Bus {
    fn call(&mut self, request: &Request<'_>, _: &[u8], buffer: &mut [u8]) -> Result<usize, i64> {
        bus::call(self.0, request, buffer).map(<[u8]>::len)
    }

    fn address(&self, shared: &[u8]) -> u64 {
        crate::physical(shared.as_ptr().addr())
    }

    fn identity(&self, name: &mut [u8; 128]) -> Option<(u64, usize)> {
        let now = self.0.read()?;
        let execution = now.execution();
        let execution = execution.as_str().as_bytes();
        name.get_mut(..execution.len())?.copy_from_slice(execution);
        Some((now.epoch(), execution.len()))
    }

    fn print(&mut self, line: fmt::Arguments<'_>) {
        println!("{line}");
    }
}

/// The 16550A of the board, without interrupts.
struct Serial;

const SERIAL: usize = 0x0901_0000;
const RECEIVED: u8 = 1;
/// How long to wait for each byte while this machine runs.
const PATIENCE_SECONDS: u64 = 30;
/// The most that counts between two looks at the device, as a part of a second. When more has
/// passed, the machine was not running: it may have been saved, and have gone on much later.
const LONGEST_LOOK: u64 = 1000;

/// The counter of the CPU, and how much that is in a second.
fn counter() -> (u64, u64) {
    let (counter, frequency): (u64, u64);
    // SAFETY: reading these registers has no side effects.
    unsafe {
        asm!(
            "isb",
            "mrs {}, cntvct_el0",
            "mrs {}, cntfrq_el0",
            out(reg) counter,
            out(reg) frequency,
            options(nomem, nostack),
        );
    }
    (counter, frequency)
}

/// Wait until the device has something. Returns whether it has.
fn has_received() -> bool {
    let (mut last, frequency) = counter();
    let longest = (frequency / LONGEST_LOOK).max(1);
    let mut left = frequency.saturating_mul(PATIENCE_SECONDS);
    loop {
        // SAFETY: the status register of the device.
        let status =
            unsafe { core::ptr::with_exposed_provenance::<u8>(SERIAL + 5).read_volatile() };
        if status & RECEIVED != 0 {
            return true;
        }
        if left == 0 {
            return false;
        }
        let (now, _) = counter();
        // Every look counts, so this ends whatever the counter does.
        left = left.saturating_sub(now.wrapping_sub(last).clamp(1, longest));
        last = now;
    }
}

impl Wire for Serial {
    fn send(&mut self, bytes: &[u8]) -> Result<(), i64> {
        for &byte in bytes {
            // SAFETY: the transmit register of the device, which is always ready.
            unsafe { core::ptr::with_exposed_provenance_mut::<u8>(SERIAL).write_volatile(byte) };
        }
        Ok(())
    }

    fn receive(&mut self, into: &mut [u8]) -> Result<usize, i64> {
        let first = into.first_mut().ok_or(NO_FRAME)?;
        if !has_received() {
            return Err(NO_REPLY);
        }
        // SAFETY: the receive register of the device, which has something.
        *first = unsafe { core::ptr::with_exposed_provenance::<u8>(SERIAL).read_volatile() };
        Ok(1)
    }
}

/// Work on the task `name` until there is something to submit.
// Neither this nor the next one may put what it needs into the stack frame of the other.
#[inline(never)]
pub fn run(page: Page, name: &[u8], strategy: u32) -> bool {
    ivm_guest_core::agent::run(&mut Bus(page), name, strategy)
}

/// The same, but with everything that the host is asked going through the serial port.
#[inline(never)]
pub fn run_serial(name: &[u8], strategy: u32) -> bool {
    // SAFETY: see `Sync`. Only this function uses it, which does not call itself, and the
    // borrow ends with it.
    let line = unsafe { &mut *LINE.0.get() };
    line.open().is_ok() && ivm_guest_core::agent::run(line, name, strategy)
}

/// Too large for the stack.
struct OnlyLine(UnsafeCell<Line<Serial>>);

// SAFETY: there is one CPU, and exception handlers do not use this.
unsafe impl Sync for OnlyLine {}

static LINE: OnlyLine = OnlyLine(UnsafeCell::new(Line::new(Serial)));
