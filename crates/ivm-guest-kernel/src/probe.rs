// SPDX-License-Identifier: Apache-2.0
//! Loads and stores that test what the host does about them.
//!
//! The host names a [`Target`] and never gives an address. There are only the
//! targets below, and with each of them a store is harmless to this kernel even
//! if nothing stops it: no Rust reference and no code that runs depends on what
//! is there. In particular, the stack and the kernel's statics are out of reach.
//! Guests that store anywhere at all are in the tests of `ivm-vmm`, where they
//! are written in assembly and have nothing to lose.

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::marker::PhantomData;

use crate::hvc::tap;

/// Outside of RAM and all devices.
const UNMAPPED: usize = 0x5000_0000;

// A word on the pages of the code that is no code itself.
global_asm!(
    ".pushsection .text.probe, \"ax\"",
    ".balign 8",
    ".global probe_code_word",
    "probe_code_word: .quad 0",
    ".popsection",
);

unsafe extern "C" {
    static probe_code_word: UnsafeCell<u64>;
}

/// RAM that is there to be overwritten, and is accessed in no other way. There
/// are two words, so that a misaligned one fits in.
struct Scratch(UnsafeCell<[u64; 2]>);

// SAFETY: there is one CPU, and nothing ever borrows the contents.
unsafe impl Sync for Scratch {}

static SCRATCH: Scratch = Scratch(UnsafeCell::new([0; 2]));

/// All of the mailbox: the command that the host has put there, and the RAM behind it, which
/// may be overwritten for as long as `'a`.
#[derive(Clone, Copy)]
pub struct Mailbox<'a> {
    address: usize,
    size: usize,
    command: &'a [u8],
}

impl<'a> Mailbox<'a> {
    /// The mailbox at `address`, which has `size` bytes and begins with a command of
    /// `command_len` bytes.
    ///
    /// # Safety
    /// `address` must be that of `size` bytes of RAM, and a multiple of 8. `command_len` must
    /// not be more than `size`. For as long as `'a`, nobody may write to the command, and
    /// nobody may borrow what is behind it, or depend on its contents.
    pub unsafe fn at(address: usize, size: usize, command_len: usize) -> Self {
        let start = core::ptr::with_exposed_provenance(address);
        Self {
            address,
            size,
            // SAFETY: the caller promises that these bytes are there and do not change.
            command: unsafe { core::slice::from_raw_parts(start, command_len) },
        }
    }

    pub fn command(self) -> &'a [u8] {
        self.command
    }

    /// The address of the first 8 bytes behind the command that a single instruction can
    /// store to, if there is room for them.
    fn behind_command(self) -> Option<usize> {
        let offset = self.command.len().checked_next_multiple_of(8)?;
        let end = offset.checked_add(8)?;
        (end <= self.size).then_some(self.address + offset)
    }
}

/// The address of 8 bytes that may be overwritten for as long as `'a`. Only
/// [`Target::named`] makes these.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    address: usize,
    /// It may be in there.
    mailbox: PhantomData<Mailbox<'a>>,
}

impl<'a> Target<'a> {
    pub fn named(name: &[u8], mailbox: Mailbox<'a>) -> Option<Self> {
        let scratch = SCRATCH.0.get().expose_provenance();
        let address = match name {
            b"scratch" => scratch,
            // The CPU refuses this, as the MMU is off.
            b"misaligned" => scratch + 1,
            b"code" => (&raw const probe_code_word).expose_provenance(),
            // Behind the command, which is borrowed.
            b"mailbox" => mailbox.behind_command()?,
            b"unmapped" => UNMAPPED,
            b"tap.magic" => tap::BASE + tap::MAGIC,
            b"tap.count" => tap::BASE + tap::COUNT,
            b"tap.head" => tap::BASE + tap::HEAD,
            _ => return None,
        };
        Some(Self {
            address,
            mailbox: PhantomData,
        })
    }

    /// With a single instruction, which the VMM can decode.
    pub fn load(self) -> u64 {
        let value;
        // SAFETY: nothing borrows a target mutably, and no register of the tap
        // has side effects when read. What cannot be read stops the machine.
        unsafe {
            asm!("ldr {}, [{}]", out(reg) value, in(reg) self.address, options(nostack, readonly));
        }
        value
    }

    /// Like [`Self::load`].
    pub fn store(self, value: u64) {
        // SAFETY: nothing borrows a target or relies on its contents, which whoever
        // has made the mailbox has promised for what is behind the command. The
        // registers of the tap are read-only, so the host only logs the attempt.
        unsafe { asm!("str {}, [{}]", in(reg) value, in(reg) self.address, options(nostack)) };
    }
}
