// SPDX-License-Identifier: Apache-2.0
//! System calls of ARM64 Linux.

use core::arch::asm;
use core::ffi::CStr;
use core::fmt;

use crate::text::{fill, terminated};

/// An `errno`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Error(u16);

impl Error {
    pub const IO: Self = Self(5);
    pub const INVALID: Self = Self(22);
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error {}", self.0)
    }
}

const IOCTL: usize = 29;
const MOUNT: usize = 40;
const OPENAT: usize = 56;
const CLOSE: usize = 57;
const READ: usize = 63;
const WRITE: usize = 64;
const EXIT: usize = 93;
const NANOSLEEP: usize = 101;
const CLOCK_SETTIME: usize = 112;
const CLOCK_GETTIME: usize = 113;
const REBOOT: usize = 142;
const GETPID: usize = 172;
const CLONE: usize = 220;
const EXECVE: usize = 221;
const WAIT4: usize = 260;
const GETRANDOM: usize = 278;

/// # Safety
/// The arguments must be valid for the call. In particular, pointers must be to memory
/// that the kernel may use as the call does.
unsafe fn call(number: usize, args: [usize; 5]) -> Result<usize, Error> {
    let result: isize;
    // SAFETY: the kernel preserves all registers but `X0`. The rest is up to the
    // caller.
    unsafe {
        asm!(
            "svc #0",
            in("x8") number,
            inlateout("x0") args[0] as isize => result,
            in("x1") args[1],
            in("x2") args[2],
            in("x3") args[3],
            in("x4") args[4],
            options(nostack),
        );
    }
    match result {
        -4095..0 => Err(Error(-result as u16)),
        _ => Ok(result as usize),
    }
}

/// Any call with six arguments, to see what it does. The result is as the kernel returns it.
///
/// # Safety
/// As for [`call`].
pub unsafe fn raw(number: usize, args: [usize; 6]) -> isize {
    let result;
    // SAFETY: the kernel preserves all registers but `X0`. The rest is up to the caller.
    unsafe {
        asm!(
            "svc #0",
            in("x8") number,
            inlateout("x0") args[0] => result,
            in("x1") args[1],
            in("x2") args[2],
            in("x3") args[3],
            in("x4") args[4],
            in("x5") args[5],
            options(nostack),
        );
    }
    result
}

/// Become the program at `path`, with one more argument. Only returns if that fails.
pub fn execute(path: &[u8]) -> Result<(), Error> {
    let buffer = terminated(path).ok_or(Error::INVALID)?;
    let path = buffer.as_ptr() as usize;
    let args = [path, c"started".as_ptr() as usize, 0];
    let none = [0_usize];
    let pointers = [path, args.as_ptr() as usize, none.as_ptr() as usize, 0, 0];
    // SAFETY: the kernel only reads these strings, which end with a zero, and lists, which
    // end with a null pointer.
    unsafe { call(EXECVE, pointers) }.map(drop)
}

/// The standard output.
pub struct Console;

impl fmt::Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        write(1, text.as_bytes()).map_err(|_| fmt::Error)
    }
}

pub fn read(file: usize, buffer: &mut [u8]) -> Result<usize, Error> {
    let address = buffer.as_mut_ptr() as usize;
    // SAFETY: the buffer is borrowed mutably and has this length.
    unsafe { call(READ, [file, address, buffer.len(), 0, 0]) }
}

/// Write all of `bytes`.
pub fn write(file: usize, mut bytes: &[u8]) -> Result<(), Error> {
    while !bytes.is_empty() {
        // SAFETY: the kernel only reads the bytes.
        let written = unsafe { call(WRITE, [file, bytes.as_ptr() as usize, bytes.len(), 0, 0]) }?;
        if written == 0 {
            // It would be the same the next time, for ever.
            return Err(Error::IO);
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

fn open_with(path: &[u8], flags: usize) -> Result<usize, Error> {
    const AT_FDCWD: isize = -100;
    let buffer = terminated(path).ok_or(Error::INVALID)?;
    let args = [AT_FDCWD as usize, buffer.as_ptr() as usize, flags, 0o644, 0];
    // SAFETY: the path ends with a zero, and the kernel only reads it.
    unsafe { call(OPENAT, args) }
}

pub fn open(path: &[u8]) -> Result<usize, Error> {
    open_with(path, 0)
}

pub fn create(path: &[u8]) -> Result<usize, Error> {
    const O_WRONLY: usize = 1;
    const O_CREAT: usize = 0o100;
    const O_TRUNC: usize = 0o1000;
    open_with(path, O_WRONLY | O_CREAT | O_TRUNC)
}

pub fn close(file: usize) {
    // SAFETY: there are no pointers. An error does not matter: the file is closed.
    let _ = unsafe { call(CLOSE, [file, 0, 0, 0, 0]) };
}

pub fn mount(kind: &CStr, path: &CStr) -> Result<(), Error> {
    let kind = kind.as_ptr() as usize;
    // SAFETY: the kernel only reads the strings.
    unsafe { call(MOUNT, [kind, path.as_ptr() as usize, kind, 0, 0]) }.map(drop)
}

/// Have the terminal not repeat its input.
pub fn disable_echo() -> Result<(), Error> {
    const TCGETS: usize = 0x5401;
    const TCSETS: usize = 0x5402;
    const ECHO: u32 = 0o10;
    // `struct termios`: four words of flags, the third of which are the local ones,
    // and 20 bytes. This has room to spare.
    let mut settings = [0_u32; 16];
    // SAFETY: `settings` is large enough for what the kernel writes.
    unsafe { call(IOCTL, [0, TCGETS, settings.as_mut_ptr() as usize, 0, 0]) }?;
    settings[3] &= !ECHO;
    // SAFETY: the kernel only reads it.
    unsafe { call(IOCTL, [0, TCSETS, settings.as_ptr() as usize, 0, 0]) }.map(drop)
}

pub fn process_id() -> usize {
    // SAFETY: there are no arguments.
    unsafe { call(GETPID, [0; 5]) }.unwrap_or(0)
}

/// Fill all of `buffer`. The kernel can return less than that at a time.
pub fn random(buffer: &mut [u8]) -> Result<(), Error> {
    fill(buffer, Error::IO, |rest| {
        let address = rest.as_mut_ptr() as usize;
        // SAFETY: as in `read`.
        unsafe { call(GETRANDOM, [address, rest.len(), 0, 0, 0]) }
    })
}

const CLOCK_REALTIME: usize = 0;
const CLOCK_MONOTONIC: usize = 1;

fn clock_ms(clock: usize) -> Result<u64, Error> {
    let mut time = [0_u64; 2];
    // SAFETY: time is a writable ARM64 timespec for the duration of the call.
    unsafe { call(CLOCK_GETTIME, [clock, time.as_mut_ptr() as usize, 0, 0, 0]) }?;
    Ok(time[0] * 1000 + time[1] / 1_000_000)
}

pub fn monotonic_ms() -> Result<u64, Error> {
    clock_ms(CLOCK_MONOTONIC)
}

/// Reconcile wall time alone. Virtual counter time belongs to the VMM.
pub fn sync_clock(host_ms: u64) -> Result<(u64, u64), Error> {
    let time = [host_ms / 1000, host_ms % 1000 * 1_000_000];
    // SAFETY: the kernel reads one ARM64 timespec.
    unsafe {
        call(
            CLOCK_SETTIME,
            [CLOCK_REALTIME, time.as_ptr() as usize, 0, 0, 0],
        )
    }?;
    Ok((clock_ms(CLOCK_REALTIME)?, monotonic_ms()?))
}

pub fn sleep_ms(ms: u64) -> Result<(), Error> {
    let time = [ms / 1000, ms % 1000 * 1_000_000];
    // SAFETY: as in `monotonic_ms`. The kernel only reads it.
    unsafe { call(NANOSLEEP, [time.as_ptr() as usize, 0, 0, 0, 0]) }.map(drop)
}

pub fn exit(code: i32) -> ! {
    loop {
        // SAFETY: there are no pointers.
        let _ = unsafe { call(EXIT, [code as usize, 0, 0, 0, 0]) };
    }
}

/// Wait for any child to end, and return which one, or 0 if none has and `options` say not to
/// wait. Fails if there is none.
fn wait_any(status: &mut i32, options: usize) -> Result<usize, Error> {
    const ANY: isize = -1;
    let status = core::ptr::from_mut(status) as usize;
    // SAFETY: `status` is borrowed mutably, and is what the kernel writes to.
    unsafe { call(WAIT4, [ANY as usize, status, options, 0, 0]) }
}

/// Reap all children that have ended. As the first process, this one also gets those whose
/// parents have ended before them. Nobody else can, and they would take up room for ever.
pub fn reap_ended() {
    const WNOHANG: usize = 1;
    while matches!(wait_any(&mut 0, WNOHANG), Ok(1..)) {}
}

/// Run `child` in a copy of this process, and wait for that to end. Returns its status
/// as `wait4` does. Others that end meanwhile are reaped, too.
pub fn in_child(child: impl FnOnce()) -> Result<i32, Error> {
    const SIGCHLD: usize = 17;
    // SAFETY: as no memory is shared, this is a `fork`.
    let process = unsafe { call(CLONE, [SIGCHLD, 0, 0, 0, 0]) }?;
    if process == 0 {
        child();
        exit(0);
    }
    let mut status = 0;
    while wait_any(&mut status, 0)? != process {}
    Ok(status)
}

/// Try to change memory that belongs to the kernel.
pub fn store_to_kernel() {
    // SAFETY: nothing of this process is there, and the kernel is to prevent it.
    unsafe { asm!("str xzr, [{}]", in(reg) 0xffff_8000_0800_0000_u64, options(nostack)) };
}

pub fn power_off() -> ! {
    const MAGIC: [usize; 2] = [0xfee1_dead, 0x2812_1969];
    const POWER_OFF: usize = 0x4321_fedc;
    // SAFETY: there are no pointers.
    let _ = unsafe { call(REBOOT, [MAGIC[0], MAGIC[1], POWER_OFF, 0, 0]) };
    exit(1)
}
