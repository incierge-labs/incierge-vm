// SPDX-License-Identifier: Apache-2.0
//! What the kernel needs from the machine that it runs on.
//!
//! Everything in [`crate::kernel`] is written against [`PlatformHal`]. For another
//! architecture or another board, this is what has to be implemented: address spaces,
//! the registers of a process, a timer, the interrupt controller, a console and the ports
//! to the host. Physical addresses are plain numbers here, and only ever those of frames
//! that [`crate::frames`] has handed out, or that the implementation has returned.

use crate::abi::MAX_IDENTITY;
use crate::elf::{Executable, NotExecutable};
use crate::fs::BlockDevice;

/// What a page can be used for. That it can be read goes without saying. Nothing can be
/// both written to and executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    Read,
    Write,
    Execute,
}

/// Why a process does not run any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trap {
    /// It has made a system call.
    Call,
    /// It wants to wait for something, without saying for what.
    Yield,
    Interrupt,
    /// It has done something that the CPU refuses.
    Fault {
        class: u64,
        address: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interrupt {
    Timer,
    Other(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpaceError {
    /// The allocator has refused.
    NoMemory,
    /// Something is there already.
    Taken,
}

/// The registers of a process.
pub trait Context: Copy {
    const EMPTY: Self;
    /// Of a process that is about to start at `entry`.
    fn new(entry: u64, stack: u64, args: [u64; 2]) -> Self;
    /// The number of the system call, and its arguments.
    fn call(&self) -> (u64, [u64; 6]);
    fn set_result(&mut self, result: [u64; 2]);
    /// Have the process make the call again that it has just made.
    fn repeat_call(&mut self);
    fn pc(&self) -> u64;
}

/// What a device of the host has said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It has done so. This is the length of the answer, even if there was no room for all
    /// of it.
    Done(usize),
    /// It has refused, with this code. This is the length of the reason.
    Refused(u8, usize),
    /// There is nobody.
    Nobody,
}

/// A call of a device, see `ivm_proto::bus`.
pub struct Request<'a> {
    pub device: u8,
    pub function: u8,
    pub operation: u8,
    pub class: u8,
    /// Empty if the operation names none.
    pub capability: &'a [u8],
    pub body: &'a [u8],
}

pub trait PlatformHal {
    type Context: Context;
    /// The page tables of a process.
    type Space: Copy;
    type Disk: BlockDevice;

    /// Check the executable format and machine type supported by this CPU.
    fn executable(head: &[u8], len: u64) -> Result<Executable, NotExecutable>;
    /// Decode the architecture-specific exception class for the console.
    fn fault_description(class: u64) -> &'static str;

    // Memory.

    /// Includes executable frames sealed read-only in the kernel mapping.
    fn frame(&self, frame: u64) -> &[u8; 4096];
    /// Only for unsealed frames.
    fn frame_mut(&mut self, frame: u64) -> &mut [u8; 4096];
    /// Tables for process `slot`, with nothing in them. `allocate` returns frames.
    fn create_space(
        &mut self,
        slot: u8,
        allocate: &mut dyn FnMut() -> Option<u64>,
    ) -> Option<Self::Space>;
    /// Let the process use `frame` at `address`. Once it can be executed, not even the
    /// kernel can write to it.
    fn map(
        &mut self,
        space: Self::Space,
        address: u64,
        frame: u64,
        protection: Protection,
        allocate: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<(), SpaceError>;
    /// Take a page away. Returns its frame.
    fn unmap(&mut self, space: Self::Space, address: u64) -> Option<u64>;
    /// Take away the page tables that only `len` bytes at `address` have needed, if nothing is
    /// there any more, and pass each of their frames to `release` once the CPU does not use it.
    /// A machine without tables of its own has none.
    fn release_tables(
        &mut self,
        _space: Self::Space,
        _address: u64,
        _len: u64,
        _release: &mut dyn FnMut(u64),
    ) {
    }
    /// Change what the process can do with a page that is there.
    fn protect(&mut self, space: Self::Space, address: u64, protection: Protection) -> bool;
    /// The frame at the page of `address`, and what the process can do with it.
    fn translate(&mut self, space: Self::Space, address: u64) -> Option<(u64, Protection)>;
    /// Have the CPU use these tables, or none.
    fn activate(&mut self, space: Option<Self::Space>);
    /// The process has ended. Its tables are not used any more.
    fn retire(&mut self, space: Self::Space);
    /// The frame is about to be free. The kernel has to be able to write to it again.
    fn reclaim(&mut self, frame: u64);

    // Time and interrupts.

    /// Nanoseconds since some time in the past, without the time that this machine was only a
    /// copy that did not run.
    fn now(&mut self) -> u64;
    /// Since 1970, if the host has said so.
    fn unix_time(&mut self) -> Option<u64>;
    /// How much time calls of the host have taken since the last call of this. That is not
    /// the time of whoever has caused them. Nothing else counts, also if this machine was
    /// copied or put back since, or a process would get for free what it has used.
    fn waited(&mut self) -> u64;
    /// Interrupt after so many nanoseconds. This replaces the last one.
    fn set_timer(&mut self, ns: u64);
    /// The interrupt that the CPU has to serve now. After this, it is served.
    fn take_interrupt(&mut self) -> Option<Interrupt>;
    /// Wait for an interrupt.
    fn idle(&mut self);

    // The host.

    fn print(&mut self, bytes: &[u8]);
    /// Write an event into the log of the host. Returns whether it is there.
    fn log(&mut self, event: &[u8]) -> bool;
    /// How many events can be logged before the host has to take some out.
    fn log_room(&mut self) -> u64;
    fn ask(&mut self, request: &Request<'_>, answer: &mut [u8]) -> Answer;
    /// Random bytes that no copy of this machine gets, too. `None` if the host has given
    /// no seed.
    fn random(&mut self) -> Option<[u8; 32]>;
    /// Changes whenever this machine was copied or put back. Always the same for machines
    /// to which that cannot happen.
    fn generation(&mut self) -> [u64; 2] {
        [0; 2]
    }
    /// The name that the host knows this machine by now, with its length, and the epoch.
    fn identity(&mut self) -> Option<([u8; MAX_IDENTITY], usize, u64)>;
    fn power_off(&mut self) -> !;
    /// The kernel cannot go on.
    fn reset(&mut self) -> !;
}
