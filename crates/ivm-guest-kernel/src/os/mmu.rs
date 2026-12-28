// SPDX-License-Identifier: Apache-2.0
//! The MMU: the tables of the kernel and of processes, in memory and in the CPU.
//!
//! The kernel has all of RAM that it uses at a constant distance from its physical address.
//! Everything there can be written to or executed, but never both. That is also true for
//! memory that a process executes: as long as it can, the kernel has it read-only.

use core::arch::asm;
use core::ops::Range;
use core::ptr::with_exposed_provenance;

use ivm_guest_core::archive;
use ivm_guest_core::arm64::paging::{self, Space, Tables};
use ivm_guest_core::frames::{FRAME, Frames, KERNEL};
use ivm_guest_core::hal::Protection;

use crate::{LINEAR_OFFSET, board, linear, physical};

unsafe extern "C" {
    static boot_high_0: u8;
    static no_process: u8;
}

/// Tables, which are in the image of the kernel, or in frames at `offset` from their
/// physical addresses.
pub struct Memory<'a> {
    offset: usize,
    /// Where new tables come from, if there can be any.
    allocate: Option<&'a mut dyn FnMut() -> Option<u64>>,
}

impl<'a> Memory<'a> {
    /// Where they are once [`complete`] has returned.
    fn new(allocate: Option<&'a mut dyn FnMut() -> Option<u64>>) -> Self {
        Self {
            offset: LINEAR_OFFSET,
            allocate,
        }
    }

    fn table(&self, table: u64) -> *mut u64 {
        core::ptr::with_exposed_provenance_mut(table as usize + self.offset)
    }
}

impl Tables for Memory<'_> {
    fn entry(&self, table: u64, index: usize) -> u64 {
        assert!(index < 512);
        // SAFETY: only frames from the allocator become tables, and those from `boot.s`.
        // All of them are mapped. The CPU may read them at any time, but nobody else writes.
        unsafe { self.table(table).add(index).read_volatile() }
    }

    fn set_entry(&mut self, table: u64, index: usize, entry: u64) {
        assert!(index < 512);
        // SAFETY: as above.
        unsafe { self.table(table).add(index).write_volatile(entry) }
    }

    fn new_table(&mut self) -> Option<u64> {
        let table = self.allocate.as_mut()?()?;
        for index in 0..512 {
            self.set_entry(table, index, 0);
        }
        // The CPU must not see a table before its zeros.
        barrier();
        Some(table)
    }
}

/// Everything before this is visible to the CPU when it looks at tables.
fn barrier() {
    // SAFETY: barriers only slow things down.
    unsafe { asm!("dsb ishst", "isb", options(nostack, preserves_flags)) };
}

/// Forget what the CPU knows about a page of a process.
fn forget_page(id: u8, address: u64) {
    let page = u64::from(id) << 48 | (address >> 12 & 0xfff_ffff_ffff);
    // SAFETY: the CPU reads the tables again, which are right.
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vae1is, {}",
            "dsb ish",
            "isb",
            in(reg) page,
            options(nostack, preserves_flags)
        );
    }
}

/// The first table of the kernel.
fn kernel_root() -> u64 {
    physical((&raw const boot_high_0).addr())
}

/// What the VMM has passed.
pub struct Given {
    pub pool: Range<u64>,
    pub generation: u64,
    /// Of unknown length.
    pub archive: u64,
}

/// Map a page for the kernel.
fn map_kernel(memory: &mut Memory<'_>, address: u64, entry: u64) -> Result<(), &'static str> {
    let mapped = paging::map(memory, kernel_root(), linear(address) as u64, entry);
    mapped.map_err(|error| match error {
        paging::MapError::NoMemory => "there is not enough memory",
        _ => "the memory overlaps",
    })
}

/// Map the registers of all devices. Nobody may use any of them, which includes the console,
/// unless this has succeeded.
///
/// # Safety
/// Only while the boot tables are in use, and before [`complete`].
pub unsafe fn map_devices(frames: &mut Frames) -> Result<(), &'static str> {
    let mut allocate = || frames.allocate(KERNEL);
    let mut memory = Memory {
        // The boot tables have RAM where it is.
        offset: 0,
        allocate: Some(&mut allocate),
    };
    for device in board::DEVICES {
        map_kernel(&mut memory, device, paging::device(device))?;
    }
    barrier();
    Ok(())
}

/// Complete the tables of the kernel, and take away those that `boot.s` has made for the
/// time until then. Returns the length of the archive.
///
/// # Safety
/// Only while the boot tables are in use. The addresses must be right.
pub unsafe fn complete(frames: &mut Frames, given: &Given) -> Result<usize, &'static str> {
    let mut allocate = || frames.allocate(KERNEL);
    let mut memory = Memory {
        // The boot tables have RAM where it is.
        offset: 0,
        allocate: Some(&mut allocate),
    };

    let header = with_exposed_provenance::<[u8; 16]>(given.archive as usize);
    // SAFETY: the VMM has put an archive there, which is longer, and the boot tables have
    // it at its physical address.
    let archive_len = archive::len_of(&unsafe { header.read() });
    let archive_len = archive_len.ok_or("there is no archive")?;
    let archive_end = given.archive.saturating_add(archive_len as u64);
    let reply = crate::bus::REPLY_PAGE as u64;
    let ranges = [
        (reply..reply + 0x4000, Protection::Read),
        (given.pool.clone(), Protection::Write),
        (
            given.generation..given.generation + 0x4000,
            Protection::Read,
        ),
        (given.archive..archive_end, Protection::Read),
    ];
    for (range, protection) in ranges {
        if range.start == 0 {
            continue;
        }
        for frame in range.step_by(FRAME as usize) {
            let entry = paging::page(frame, Space::Kernel, protection);
            map_kernel(&mut memory, frame, entry)?;
        }
    }
    barrier();
    activate(None);
    // SAFETY: the kernel does not use anything any more that was only in the boot tables.
    unsafe {
        asm!(
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            options(nostack, preserves_flags)
        )
    };
    Ok(archive_len)
}

/// The tables of a process, and the number that the CPU tells its addresses apart by.
#[derive(Clone, Copy)]
pub struct AddressSpace {
    pub root: u64,
    pub id: u8,
}

/// Have the CPU use the tables of a process, or none.
pub fn activate(space: Option<AddressSpace>) {
    let value = match space {
        Some(space) => u64::from(space.id) << 48 | space.root,
        None => physical((&raw const no_process).addr()),
    };
    // SAFETY: the kernel itself uses nothing in this half.
    unsafe {
        asm!("msr ttbr0_el1, {}", "isb", in(reg) value, options(nostack, preserves_flags));
    }
}

/// Forget everything that the CPU knows about a process.
pub fn forget(space: AddressSpace) {
    // SAFETY: the CPU reads the tables again, if they are still used.
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi aside1is, {}",
            "dsb ish",
            "isb",
            in(reg) u64::from(space.id) << 48,
            options(nostack, preserves_flags)
        );
    }
}

/// What the kernel can do with a frame from now on.
fn set_kernel_page(frame: u64, protection: Protection) {
    let entry = paging::page(frame, Space::Kernel, protection);
    let address = linear(frame) as u64;
    let mut memory = Memory::new(None);
    let before = paging::replace(&mut memory, kernel_root(), address, entry);
    assert!(before.is_some(), "all frames are mapped");
    if before != Some(entry) {
        forget_page(0, address);
    }
}

/// Let a process use a frame.
pub fn map(
    space: AddressSpace,
    address: u64,
    frame: u64,
    protection: Protection,
    allocate: &mut dyn FnMut() -> Option<u64>,
) -> Result<(), paging::MapError> {
    let entry = paging::page(frame, Space::Process, protection);
    paging::map(&mut Memory::new(Some(allocate)), space.root, address, entry)?;
    if protection == Protection::Execute {
        seal(frame);
    }
    barrier();
    Ok(())
}

/// The frame has code. Nobody can write to it any more, and the CPU must not execute what was
/// there before.
fn seal(frame: u64) {
    let start = linear(frame);
    for line in (start..start + FRAME as usize).step_by(16) {
        // SAFETY: this writes what is in the cache to memory.
        unsafe { asm!("dc cvau, {}", in(reg) line, options(nostack, preserves_flags)) };
    }
    // SAFETY: this makes the CPU read instructions again.
    unsafe {
        asm!(
            "dsb ish",
            "ic ialluis",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        );
    }
    set_kernel_page(frame, Protection::Read);
}

/// The kernel can write to it again. No process has it any more.
pub fn unseal(frame: u64) {
    let memory = Memory::new(None);
    let writable = paging::page(frame, Space::Kernel, Protection::Write);
    if paging::lookup(&memory, kernel_root(), linear(frame) as u64) != Some(writable) {
        set_kernel_page(frame, Protection::Write);
    }
}

/// Take a page away from a process, or change what it can do with it. Returns the frame.
pub fn change(space: AddressSpace, address: u64, protection: Option<Protection>) -> Option<u64> {
    let mut memory = Memory::new(None);
    let page = address & !(FRAME - 1);
    let entry = paging::lookup(&memory, space.root, page)?;
    let frame = paging::frame_of(entry);
    let new = protection.map_or(0, |p| paging::page(frame, Space::Process, p));
    paging::replace(&mut memory, space.root, page, new)?;
    forget_page(space.id, page);
    Some(frame)
}

/// Take away the tables that only these pages have needed, and pass them to `release`.
pub fn release_tables(space: AddressSpace, address: u64, len: u64, release: &mut dyn FnMut(u64)) {
    /// What one table of the last level has entries for.
    const REACH: u64 = 512 * FRAME;
    let mut memory = Memory::new(None);
    let mut at = address;
    while at < address + len {
        let unlinked = paging::unlink_empty(&mut memory, space.root, at);
        if unlinked[0].is_some() {
            // That includes the entries of all levels that lead to this page, so the CPU has
            // forgotten the tables before anybody else gets their frames.
            forget_page(space.id, at);
        }
        unlinked.into_iter().flatten().for_each(&mut *release);
        at = (at / REACH + 1) * REACH;
    }
}

pub fn translate(space: AddressSpace, address: u64) -> Option<(u64, Protection)> {
    let entry = paging::lookup(&Memory::new(None), space.root, address)?;
    Some((paging::frame_of(entry), paging::user_protection(entry)?))
}

/// The first table of a process, with nothing in it.
pub fn new_root(allocate: &mut dyn FnMut() -> Option<u64>) -> Option<u64> {
    Memory::new(Some(allocate)).new_table()
}
