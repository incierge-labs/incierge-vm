// SPDX-License-Identifier: Apache-2.0
//! Physical memory and page tables, next to maps that do the same.

use std::collections::{BTreeMap, BTreeSet};

use ivm_guest_core::arm64::paging::{self, MapError, Space, Tables};
use ivm_guest_core::frames::{FRAME, FrameError, Frames, MAX_FRAMES};
use ivm_guest_core::hal::Protection;

use crate::Input;

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    match input.u8() & 1 {
        0 => frames(&mut input),
        _ => tables(&mut input),
    }
}

/// How many frames next to each other nobody has, at most, if there are `count` from `first` on.
fn longest_free(first: u64, count: u64, owners: &BTreeMap<u64, u8>) -> u64 {
    let (mut from, mut longest) = (0, 0);
    for frame in owners.keys() {
        let index = (frame - first) / FRAME;
        longest = longest.max(index - from);
        from = index + 1;
    }
    longest.max(count - from)
}

fn frames(input: &mut Input) {
    let mut frames = Box::new(Frames::new());
    let base = match input.u8() % 4 {
        0 => u64::MAX - u64::from(input.u8()) * 512,
        1 => input.u64(),
        _ => 0x6000_0000 + u64::from(input.u8()),
    };
    let len = match input.u8() % 4 {
        0 => input.u64(),
        _ => FRAME * (input.below(24) as u64) + u64::from(input.u8()),
    };
    frames.manage(base, len);
    // Counted without any arithmetic that could overflow.
    let said = u128::from(base) + u128::from(len);
    // Memory may end with the last address. If it is said to go on, that one is not used.
    let end = if said > 1 << 64 { (1 << 64) - 1 } else { said };
    let start = u128::from(base).next_multiple_of(FRAME.into());
    let expected = end.saturating_sub(start) / u128::from(FRAME);
    let count = expected.min(MAX_FRAMES as u128) as usize;
    assert_eq!((frames.count(), frames.free()), (count, count));

    let mut owners: BTreeMap<u64, u8> = BTreeMap::new();
    let first = start as u64;
    while !input.is_empty() {
        let owner = input.u8() % 5;
        match input.u8() % 4 {
            0 | 1 => {
                let run = usize::from(input.u8() % 6);
                match frames.allocate_run(owner, run) {
                    Some(at) => {
                        assert!(owner != 0 && run > 0);
                        for n in 0..run as u64 {
                            let frame = at + n * FRAME;
                            assert!(frame >= first && (frame - first) / FRAME < count as u64);
                            assert!((frame - first).is_multiple_of(FRAME));
                            assert_eq!(owners.insert(frame, owner), None, "it was somebody's");
                        }
                    }
                    None if owner != 0 && run > 0 => {
                        let longest = longest_free(first, count as u64, &owners);
                        assert!(longest < run as u64, "there are {longest} for {run}");
                    }
                    None => {}
                }
            }
            2 => {
                let frame = first.wrapping_add(input.below(30) as u64 * FRAME / 2);
                let result = frames.release(owner, frame);
                match owners.get(&frame) {
                    Some(&o) if o == owner => {
                        assert_eq!(result, Ok(()));
                        owners.remove(&frame);
                    }
                    Some(_) => assert_eq!(result, Err(FrameError::NotOwner)),
                    None => assert!(result.is_err()),
                }
            }
            _ => {
                let mine = owners.values().filter(|&&o| o == owner).count();
                let released = frames.release_all(owner, |frame| {
                    assert_eq!(owners.remove(&frame), Some(owner));
                });
                assert_eq!(released, mine);
                assert!(!owners.values().any(|&o| o == owner));
            }
        }
        assert_eq!(frames.free(), count - owners.len());
    }
}

struct Memory {
    tables: BTreeMap<u64, Vec<u64>>,
    left: usize,
}

impl Tables for Memory {
    fn entry(&self, table: u64, index: usize) -> u64 {
        // Fails if anything but a table is taken for one.
        self.tables[&table][index]
    }

    fn set_entry(&mut self, table: u64, index: usize, entry: u64) {
        self.tables.get_mut(&table).expect("it is a table")[index] = entry;
    }

    fn new_table(&mut self) -> Option<u64> {
        self.left = self.left.checked_sub(1)?;
        let at = 0x4000_0000 + FRAME * self.tables.len() as u64;
        self.tables.insert(at, vec![0; 512]);
        Some(at)
    }
}

// Table prefixes survive failed allocations and removal of the last page.
fn allocate_path(paths: &mut BTreeSet<(u32, u64)>, address: u64) -> Result<(), MapError> {
    for shift in [39, 30, 21] {
        let prefix = (shift, address >> shift);
        if !paths.contains(&prefix) {
            if paths.len() == TABLES - 1 {
                return Err(MapError::NoMemory);
            }
            paths.insert(prefix);
        }
    }
    Ok(())
}

const TABLES: usize = 16;

fn tables(input: &mut Input) {
    let mut paths = BTreeSet::new();
    let mut memory = Memory {
        tables: BTreeMap::new(),
        left: TABLES,
    };
    let root = memory.new_table().unwrap();
    // A block of 512 GiB, as a boot loader could have left it.
    let block = input.u8() & 1 == 1;
    if block {
        memory.set_entry(root, 1, 0x80_0000_0000 | 1);
    }
    let mut pages: BTreeMap<u64, u64> = BTreeMap::new();
    while !input.is_empty() {
        let step = input.u8();
        // A few addresses that differ at each of the levels.
        let which = input.u8();
        let address = u64::from(which & 3) << 12
            | u64::from(which >> 2 & 3) << 21
            | u64::from(which >> 4 & 3) << 30
            | u64::from(which >> 6) << 39;
        let is_block = block && which >> 6 == 1;
        let kinds = [Protection::Read, Protection::Write, Protection::Execute];
        let protection = kinds[usize::from(step >> 4) % 3];
        let space = if step & 0x80 == 0 { Space::Process } else { Space::Kernel };
        let frame = input.u64() & 0xffff_ffff_f000;
        let entry = paging::page(frame, space, protection);
        assert_eq!(paging::frame_of(entry), frame);
        let expected = (space == Space::Process).then_some(protection);
        assert_eq!(paging::user_protection(entry), expected);
        match step % 4 {
            0 | 1 => {
                let expected = if is_block || pages.contains_key(&address) {
                    Err(MapError::Taken)
                } else {
                    allocate_path(&mut paths, address)
                };
                assert_eq!(paging::map(&mut memory, root, address, entry), expected);
                assert_eq!(memory.left, TABLES - 1 - paths.len());
                if expected.is_ok() {
                    assert!(!is_block);
                    assert_eq!(pages.insert(address, entry), None);
                }
            }
            2 => {
                let before = paging::replace(&mut memory, root, address, entry);
                assert_eq!(before, pages.get(&address).copied());
                if before.is_some() {
                    pages.insert(address, entry);
                }
            }
            _ => {
                let before = paging::replace(&mut memory, root, address, 0);
                assert_eq!(before, pages.remove(&address));
            }
        }
        let inside = address + u64::from(step);
        assert_eq!(paging::lookup(&memory, root, inside), pages.get(&address).copied());
        let odd = paging::map(&mut memory, root, address + 1, entry);
        assert_eq!(odd, Err(MapError::Misaligned));
    }
    for (address, entry) in pages {
        assert_eq!(paging::lookup(&memory, root, address), Some(entry));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_existing_leaf_needs_no_free_tables() {
        let mut paths = BTreeSet::new();
        let mut data = vec![1, 0];
        // Four separate root entries consume twelve children. Two more levels
        // and one extra leaf exhaust the remaining three tables.
        for which in [0_u8, 64, 128, 192, 16, 4] {
            let address = u64::from(which >> 6) << 39
                | u64::from(which >> 4 & 3) << 30
                | u64::from(which >> 2 & 3) << 21;
            allocate_path(&mut paths, address).unwrap();
            data.extend([0, which]);
            data.extend([0; 8]);
        }
        assert_eq!(paths.len(), TABLES - 1);
        assert_eq!(allocate_path(&mut paths, 2 << 21), Err(MapError::NoMemory));
        assert_eq!(allocate_path(&mut paths, FRAME), Ok(()));
        for (step, which) in [(0, 8), (0, 1), (0, 1), (3, 1), (0, 1)] {
            data.extend([step, which]);
            data.extend([0; 8]);
        }
        check(&data);
    }

    #[test]
    fn release_reports_both_frames_and_leaves_other_owners_alone() {
        check(&[0, 2, 0, 1, 4, 0, 0, 1, 0, 2, 2, 0, 1, 1, 3, 1, 3, 2, 3]);
    }

    #[test]
    fn the_longest_run_that_is_free_is_known() {
        let longest = |count, taken: &[u64]| {
            let first = 0x6000_0000;
            let owners = taken.iter().map(|n| (first + n * FRAME, 1)).collect();
            longest_free(first, count, &owners)
        };
        assert_eq!(longest(0, &[]), 0);
        assert_eq!(longest(5, &[]), 5);
        assert_eq!(longest(5, &[2]), 2);
        assert_eq!(longest(5, &[0, 1]), 3);
        assert_eq!(longest(5, &[3, 4]), 3);
        // Three are free, but no two of them are next to each other.
        assert_eq!(longest(5, &[1, 3]), 1);
        assert_eq!(longest(2, &[0, 1]), 0);
    }
}
