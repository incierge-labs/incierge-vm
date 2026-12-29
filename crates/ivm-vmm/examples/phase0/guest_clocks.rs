// SPDX-License-Identifier: Apache-2.0
//! A read-only Linux command for ivm-linux-init's exec builtin. Link with
//! its ARM64 syscall wrappers so the regular init image stays unchanged.
#![no_std]
#![no_main]

#[allow(dead_code)]
#[path = "../../../ivm-linux-init/src/linux.rs"]
mod linux;
#[allow(dead_code)]
#[path = "../../../ivm-linux-init/src/text.rs"]
mod text;

use core::fmt::Write;

fn clock_ms(id: usize) -> u64 {
    let mut time = [0u64; 2];
    // SAFETY: ARM64 Linux clock_gettime writes two 64-bit timespec fields.
    let result = unsafe { linux::raw(113, [id, time.as_mut_ptr() as usize, 0, 0, 0, 0]) };
    if result != 0 || time[1] >= 1_000_000_000 {
        linux::exit(1);
    }
    time[0] * 1000 + time[1] / 1_000_000
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    let realtime = clock_ms(0);
    let monotonic = clock_ms(1);
    let result = writeln!(linux::Console, "clocks {realtime} {monotonic}");
    linux::exit(i32::from(result.is_err()))
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    linux::exit(2)
}
