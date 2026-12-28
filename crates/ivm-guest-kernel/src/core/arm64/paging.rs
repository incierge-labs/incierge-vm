// SPDX-License-Identifier: Apache-2.0
//! Page tables with four levels, for pages of 4 KiB and 48-bit addresses.
//!
//! `TTBR0_EL1` has the tables of the process that runs, and `TTBR1_EL1` those of the kernel.
//! What a page can be used for is a [`Protection`], of which there is none that permits
//! both writing and executing. For pages of processes, the kernel can never execute them;
//! for pages of the kernel, processes can never access them at all.

use crate::frames::FRAME;
use crate::hal::Protection;

/// `MAIR_EL1`: attribute 0 is memory, written back; attribute 1 is devices (nGnRnE).
pub const MAIR: u64 = 0xff;
const NORMAL: u64 = 0;
const DEVICE: u64 = 1 << 2;

/// `TCR_EL1` without the size of physical addresses: 48 bits and 4 KiB pages for both
/// halves, tables in memory that is written back and inner shareable, 16-bit ASIDs.
pub const TCR: u64 = {
    let size = 64 - 48;
    let cacheable = 1 << 8 | 1 << 10 | 0b11 << 12;
    let low = size | cacheable;
    let high = size << 16 | cacheable << 16 | 0b10 << 30;
    let long_asid = 1 << 36;
    low | high | long_asid
};

/// `SCTLR_EL1`: MMU and caches are on. Stack pointers are aligned. Whatever can be written
/// to cannot be executed, even if a table says so (`WXN`). Exceptions set `PAN`, so that the
/// kernel cannot access pages of processes by accident (`SPAN` is zero).
pub const SCTLR: u64 = {
    let reserved = 1 << 11 | 1 << 20 | 1 << 22 | 1 << 28 | 1 << 29;
    let (mmu, data_cache, instruction_cache) = (1, 1 << 2, 1 << 12);
    let (stack_alignment, stack_alignment_el0) = (1 << 3, 1 << 4);
    let wxn = 1 << 19;
    reserved | mmu | data_cache | instruction_cache | stack_alignment | stack_alignment_el0 | wxn
};

const VALID: u64 = 1;
/// A table, or a page at the last level.
const TABLE: u64 = 1 << 1;
const USER: u64 = 1 << 6;
const READ_ONLY: u64 = 1 << 7;
const INNER_SHAREABLE: u64 = 0b11 << 8;
const ACCESSED: u64 = 1 << 10;
const NOT_GLOBAL: u64 = 1 << 11;
/// The kernel cannot execute it.
const PXN: u64 = 1 << 53;
/// Processes cannot execute it.
const UXN: u64 = 1 << 54;
const ADDRESS: u64 = 0x0000_ffff_ffff_f000;

/// Whom a page is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    Kernel,
    Process,
}

/// The entry for a page of RAM.
pub fn page(frame: u64, space: Space, protection: Protection) -> u64 {
    let common = frame & ADDRESS | VALID | TABLE | ACCESSED | INNER_SHAREABLE | NORMAL;
    let execute = match (space, protection) {
        (Space::Kernel, Protection::Execute) => UXN,
        (Space::Process, Protection::Execute) => PXN,
        _ => PXN | UXN,
    };
    let write = match protection {
        Protection::Write => 0,
        Protection::Read | Protection::Execute => READ_ONLY,
    };
    let owner = match space {
        Space::Kernel => 0,
        Space::Process => USER | NOT_GLOBAL,
    };
    common | execute | write | owner
}

/// The entry for a page of device registers, which only the kernel can use.
pub fn device(address: u64) -> u64 {
    address & ADDRESS | VALID | TABLE | ACCESSED | DEVICE | PXN | UXN
}

/// What processes can do with a page, by its entry. `None` if nothing, which is also what
/// an entry of the last level is good for that is valid but does not stand for a page.
pub fn user_protection(entry: u64) -> Option<Protection> {
    const PAGE: u64 = VALID | TABLE | USER;
    if entry & PAGE != PAGE {
        return None;
    }
    Some(if entry & READ_ONLY == 0 {
        Protection::Write
    } else if entry & UXN == 0 {
        Protection::Execute
    } else {
        Protection::Read
    })
}

/// Whether an entry of the last level stands for a page, of whomever. The CPU takes one that is
/// only valid for a fault.
fn is_page(entry: u64) -> bool {
    entry & (VALID | TABLE) == VALID | TABLE
}

/// Access to the memory that tables are in.
pub trait Tables {
    /// Entry `index` of the table at the physical address `table`.
    fn entry(&self, table: u64, index: usize) -> u64;
    fn set_entry(&mut self, table: u64, index: usize, entry: u64);
    /// A frame for a new table, with zeros in it.
    fn new_table(&mut self) -> Option<u64>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// There is no memory for another table.
    NoMemory,
    /// Something else is there.
    Taken,
    /// The address is not that of a page.
    Misaligned,
}

/// The part of an address that selects an entry at `level`, 0 to 3.
fn index(address: u64, level: u32) -> usize {
    (address >> (39 - 9 * level)) as usize & 0x1ff
}

/// The last table for `address`, if there is one.
fn last_table(tables: &impl Tables, root: u64, address: u64) -> Option<u64> {
    (0..3).try_fold(root, |table, level| {
        let entry = tables.entry(table, index(address, level));
        (entry & (VALID | TABLE) == VALID | TABLE).then_some(entry & ADDRESS)
    })
}

/// Put `entry` in the place for `address`, where nothing must be. Tables that this makes
/// remain if it fails.
pub fn map(tables: &mut impl Tables, root: u64, address: u64, entry: u64) -> Result<(), MapError> {
    if !address.is_multiple_of(FRAME) {
        return Err(MapError::Misaligned);
    }
    let mut table = root;
    for level in 0..3 {
        let at = index(address, level);
        let found = tables.entry(table, at);
        table = if found & (VALID | TABLE) == VALID | TABLE {
            found & ADDRESS
        } else if found & VALID != 0 {
            // A block, which is memory and has no entries.
            return Err(MapError::Taken);
        } else {
            let new = tables.new_table().ok_or(MapError::NoMemory)?;
            tables.set_entry(table, at, new | VALID | TABLE);
            new
        };
    }
    let at = index(address, 3);
    if tables.entry(table, at) & VALID != 0 {
        return Err(MapError::Taken);
    }
    tables.set_entry(table, at, entry);
    Ok(())
}

/// The entry for the page that `address` is on, if there is one.
pub fn lookup(tables: &impl Tables, root: u64, address: u64) -> Option<u64> {
    let table = last_table(tables, root, address)?;
    let entry = tables.entry(table, index(address, 3));
    is_page(entry).then_some(entry)
}

/// The physical address of the page in an entry.
pub fn frame_of(entry: u64) -> u64 {
    entry & ADDRESS
}

/// Replace the entry for a page that is there. The caller has to tell the CPU. Returns the
/// one before.
pub fn replace(tables: &mut impl Tables, root: u64, address: u64, entry: u64) -> Option<u64> {
    let table = last_table(tables, root, address)?;
    let at = index(address, 3);
    let before = tables.entry(table, at);
    if !is_page(before) {
        return None;
    }
    tables.set_entry(table, at, entry);
    Some(before)
}

/// Take the tables for `address` away that have nothing in them any more, but never the first
/// one. Returns them, for the caller to tell the CPU first, and to free them after that.
pub fn unlink_empty(tables: &mut impl Tables, root: u64, address: u64) -> [Option<u64>; 3] {
    let mut unlinked = [None; 3];
    // The one above each table, and that table.
    let mut path = [None; 3];
    let mut table = root;
    for (level, place) in (0..).zip(&mut path) {
        let entry = tables.entry(table, index(address, level));
        if entry & (VALID | TABLE) != VALID | TABLE {
            break;
        }
        *place = Some((table, index(address, level), entry & ADDRESS));
        table = entry & ADDRESS;
    }
    for (place, unlinked) in path.into_iter().flatten().rev().zip(&mut unlinked) {
        let (above, at, table) = place;
        // Whatever is not zero counts, also if nobody knows what it is.
        if (0..512).any(|index| tables.entry(table, index) != 0) {
            break;
        }
        tables.set_entry(above, at, 0);
        *unlinked = Some(table);
    }
    unlinked
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// Tables that are one after the other. The first one is at the address of one frame.
    struct Memory(Vec<[u64; 512]>);

    impl Memory {
        fn at(table: u64) -> usize {
            (table / FRAME) as usize - 1
        }
    }

    impl Tables for Memory {
        fn entry(&self, table: u64, index: usize) -> u64 {
            self.0[Self::at(table)][index]
        }
        fn set_entry(&mut self, table: u64, index: usize, entry: u64) {
            self.0[Self::at(table)][index] = entry;
        }
        fn new_table(&mut self) -> Option<u64> {
            self.0.push([0; 512]);
            Some(self.0.len() as u64 * FRAME)
        }
    }

    #[test]
    fn an_entry_that_stands_for_no_page_is_neither_found_nor_replaced() {
        const ROOT: u64 = FRAME;
        let at = 0x1234_5000;
        let good = page(0x6000_0000, Space::Process, Protection::Write);
        let new = page(0x7000_0000, Space::Process, Protection::Read);
        let mapped = |entry| {
            let mut memory = Memory(vec![[0; 512]]);
            assert_eq!(map(&mut memory, ROOT, at, entry), Ok(()));
            memory
        };
        for bad in [0x441, good & !TABLE, device(0x0900_0000) & !TABLE] {
            let mut memory = mapped(bad);
            assert_eq!(lookup(&memory, ROOT, at), None, "{bad:#x}");
            assert_eq!(replace(&mut memory, ROOT, at, new), None, "{bad:#x}");
            // Nobody knows what it is, so it stays, and nothing else gets its place.
            let taken = map(&mut memory, ROOT, at, new);
            assert_eq!(taken, Err(MapError::Taken), "{bad:#x}");
            let last = last_table(&memory, ROOT, at).unwrap();
            assert_eq!(memory.entry(last, index(at, 3)), bad);
        }
        // Control: pages are found, also those that no process can use.
        for good in [good, device(0x0900_0000)] {
            let mut memory = mapped(good);
            assert_eq!(lookup(&memory, ROOT, at), Some(good));
            assert_eq!(replace(&mut memory, ROOT, at, new), Some(good));
            assert_eq!(lookup(&memory, ROOT, at), Some(new));
        }
    }

    #[test]
    fn tables_are_taken_away_once_there_is_nothing_in_them() {
        const ROOT: u64 = FRAME;
        let at = 0x1000_0000_0000;
        // In the same last table, in another one, and in two and three other ones.
        let beside = [FRAME, 1 << 21, 1 << 30, 1 << 39].map(|distance| at + distance);
        let entry = page(0x6000_0000, Space::Process, Protection::Write);
        for (shared, other) in (1..).zip(beside) {
            let mut memory = Memory(vec![[0; 512]]);
            assert_eq!(map(&mut memory, ROOT, at, entry), Ok(()));
            // Control: as long as there is a page, nothing happens.
            assert_eq!(unlink_empty(&mut memory, ROOT, at), [None; 3]);
            assert_eq!(map(&mut memory, ROOT, other, entry), Ok(()));
            assert_eq!(replace(&mut memory, ROOT, at, 0), Some(entry));
            // From the last one up, and only those that the other page does not need.
            let all = [4, 3, 2].map(|table| Some(table * FRAME));
            let mut expected = [None; 3];
            expected[..shared - 1].copy_from_slice(&all[..shared - 1]);
            assert_eq!(unlink_empty(&mut memory, ROOT, at), expected, "{other:#x}");
            assert_eq!(unlink_empty(&mut memory, ROOT, at), [None; 3]);
            assert_eq!(lookup(&memory, ROOT, at), None);
            assert_eq!(lookup(&memory, ROOT, other), Some(entry));
            // The place can be used again.
            assert_eq!(map(&mut memory, ROOT, at, entry), Ok(()));
            assert_eq!(lookup(&memory, ROOT, at), Some(entry));
        }
        // The first one stays, and tables that never got a page go, too.
        let mut memory = Memory(vec![[0; 512]; 2]);
        memory.set_entry(ROOT, index(at, 0), (2 * FRAME) | VALID | TABLE);
        let unlinked = unlink_empty(&mut memory, ROOT, at);
        assert_eq!(unlinked, [Some(2 * FRAME), None, None]);
        assert_eq!(memory.0[0], [0; 512]);
    }

    #[test]
    fn an_entry_that_stands_for_no_page_permits_nothing() {
        let entry = VALID | USER | ACCESSED;
        assert_eq!(entry, 0x441);
        assert_eq!(user_protection(entry), None);
        // Control.
        assert_eq!(user_protection(entry | TABLE), Some(Protection::Write));
        for protection in [Protection::Read, Protection::Write, Protection::Execute] {
            let entry = page(0x6000_0000, Space::Process, protection);
            assert_eq!(user_protection(entry), Some(protection));
            assert_eq!(user_protection(entry & !TABLE), None);
        }
    }
}
