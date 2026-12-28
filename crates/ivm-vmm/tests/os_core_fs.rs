// SPDX-License-Identifier: Apache-2.0
//! The file system of the guest OS against disks that somebody has prepared, and the checks of
//! its executables and of the numbers of its errors.

use std::cell::RefCell;
use std::rc::Rc;

use ivm_guest_core::abi::Error;
use ivm_guest_core::elf::{Executable, HEAD};
use ivm_guest_core::fs::{
    BLOCK, Block, BlockDevice, COMMIT, DiskError, Fs, Kind, LIST, MIN_BLOCKS, MIN_SLOTS,
    MountError, Slot,
};
use ivm_guest_core::sha256;
use ivm_guest_user::cc;

const BITMAP: usize = 67;
const NODES: usize = 68;
const NODE: usize = 128;
const ENTRY: usize = 64;

#[derive(Default)]
struct Platter {
    blocks: Vec<Block>,
    writes: usize,
    /// Cannot be read.
    broken: Option<u32>,
}

#[derive(Clone)]
struct Disk(Rc<RefCell<Platter>>);

impl Disk {
    fn with(blocks: Vec<Block>) -> Self {
        Self(Rc::new(RefCell::new(Platter {
            blocks,
            ..Platter::default()
        })))
    }

    fn blocks(&self) -> Vec<Block> {
        self.0.borrow().blocks.clone()
    }
}

impl BlockDevice for Disk {
    fn blocks(&self) -> u32 {
        self.0.borrow().blocks.len() as u32
    }

    fn read(&mut self, block: u32, into: &mut Block) -> Result<(), DiskError> {
        let platter = self.0.borrow();
        if platter.broken == Some(block) {
            return Err(DiskError);
        }
        *into = platter.blocks[block as usize];
        Ok(())
    }

    fn write(&mut self, block: u32, from: &Block) -> Result<(), DiskError> {
        let mut platter = self.0.borrow_mut();
        platter.writes += 1;
        platter.blocks[block as usize] = *from;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DiskError> {
        Ok(())
    }
}

fn slots() -> Vec<Slot> {
    vec![Slot::EMPTY; MIN_SLOTS]
}

fn mount(disk: &Disk) -> Option<MountError> {
    Fs::mount(disk.clone(), &mut slots()).err()
}

/// A finished disk after `work`, with nothing in its journal that would be done again.
fn disk(work: impl FnOnce(&mut Fs<'_, Disk>)) -> Vec<Block> {
    let disk = Disk::with(vec![[0; BLOCK]; MIN_BLOCKS as usize]);
    let mut slots = slots();
    let mut fs = Fs::format(disk.clone(), &mut slots).unwrap();
    work(&mut fs);
    fs.finish().unwrap();
    let mut blocks = disk.blocks();
    // The commit record says that the last sync was completed, so its list is not needed.
    blocks[LIST as usize].fill(0);
    blocks
}

fn node(blocks: &mut [Block], number: usize) -> &mut [u8] {
    &mut blocks[NODES + number / (BLOCK / NODE)][number % (BLOCK / NODE) * NODE..][..NODE]
}

/// Entry `n` of a directory.
fn entry(blocks: &mut [Block], directory: usize, n: usize) -> &mut [u8] {
    let first = node(blocks, directory)[16..].first_chunk().copied();
    let block = u32::from_le_bytes(first.unwrap()) as usize;
    assert_ne!(block, 0);
    &mut blocks[block][n * ENTRY..][..ENTRY]
}

#[test]
fn a_disk_needs_a_root_from_which_everything_can_be_found() {
    let good = disk(|fs| {
        fs.create(b"/a", Kind::Directory, 99).unwrap();
        fs.create(b"/b", Kind::Directory, 99).unwrap();
        fs.create(b"/a/x", Kind::Directory, 99).unwrap();
        fs.create(b"/b/y", Kind::Directory, 99).unwrap();
    });
    let check = |change: &dyn Fn(&mut [Block])| {
        let mut blocks = good.clone();
        change(&mut blocks);
        mount(&Disk::with(blocks))
    };
    assert_eq!(check(&|_| {}), None);

    // Nothing at all, with only the blocks in use that always are.
    let nothing = |blocks: &mut [Block]| {
        blocks[NODES..NODES + 32].fill([0; BLOCK]);
        blocks[BITMAP].fill(0);
        (0..100).for_each(|n| blocks[BITMAP][n / 8] |= 1 << (n % 8));
    };
    assert_eq!(check(&nothing), Some(MountError::Corrupt));

    // `a` (2) and `b` (3) are in each other, and `x` and `y` in the root instead. Each still
    // has exactly one entry.
    let circle = |blocks: &mut [Block]| {
        entry(blocks, 1, 0)[..4].copy_from_slice(&4_u32.to_le_bytes());
        entry(blocks, 1, 1)[..4].copy_from_slice(&5_u32.to_le_bytes());
        entry(blocks, 2, 0)[..4].copy_from_slice(&3_u32.to_le_bytes());
        entry(blocks, 3, 0)[..4].copy_from_slice(&2_u32.to_le_bytes());
    };
    assert_eq!(check(&circle), Some(MountError::Corrupt));
    // Control: the same number of changes, without a circle.
    let swapped = |blocks: &mut [Block]| {
        entry(blocks, 2, 0)[..4].copy_from_slice(&5_u32.to_le_bytes());
        entry(blocks, 3, 0)[..4].copy_from_slice(&4_u32.to_le_bytes());
    };
    assert_eq!(check(&swapped), None);

    for (name, expected) in [
        (&b"c"[..], None),
        (b"a", Some(MountError::Corrupt)),
        (b"", Some(MountError::Corrupt)),
        (b".", Some(MountError::Corrupt)),
        (b"..", Some(MountError::Corrupt)),
        (b"c/d", Some(MountError::Corrupt)),
        (b"c\0", Some(MountError::Corrupt)),
    ] {
        let rename = |blocks: &mut [Block]| {
            let entry = entry(blocks, 1, 1);
            entry[4] = name.len() as u8;
            entry[5..5 + name.len()].copy_from_slice(name);
        };
        assert_eq!(check(&rename), expected, "{name:?}");
    }
}

#[test]
fn the_same_name_is_found_in_another_block_of_a_directory() {
    let good = disk(|fs| {
        for n in 0..70 {
            fs.create(format!("/{n}").as_bytes(), Kind::File, 99)
                .unwrap();
        }
    });
    assert_eq!(mount(&Disk::with(good.clone())), None);
    let mut bad = good;
    let place = node(&mut bad, 1)[20..].first_chunk().copied();
    let second = u32::from_le_bytes(place.unwrap()) as usize;
    let at = 3 * ENTRY;
    assert_eq!(&bad[second][at + 4..at + 7], b"\x0267");
    bad[second][at + 5..at + 7].copy_from_slice(b"12");
    assert_eq!(mount(&Disk::with(bad)), Some(MountError::Corrupt));
}

#[test]
fn a_format_that_is_not_finished_leaves_no_file_system() {
    let old = disk(|fs| _ = fs.create(b"/old", Kind::File, 99).unwrap());
    let disk = Disk::with(old);
    assert_eq!(mount(&disk), None);
    let mut slots = slots();
    let mut fs = Fs::format(disk.clone(), &mut slots).unwrap();
    fs.create(b"/half", Kind::File, 99).unwrap();
    fs.sync().unwrap();
    assert_eq!(mount(&disk), Some(MountError::Blank));
    fs.finish().unwrap();
    assert_eq!(mount(&disk), None);
}

#[test]
fn a_journal_is_checked_as_a_whole_before_anything_is_replaced() {
    let good = disk(|_| {});
    let journal = |second: u32| {
        let mut blocks = good.clone();
        let (list, images) = (LIST as usize, LIST as usize + 1);
        let mut content = [0; BLOCK];
        content[..8].copy_from_slice(b"IVMLIST\x01");
        content[8..16].copy_from_slice(&9_u64.to_le_bytes());
        content[16..24].copy_from_slice(&2_u64.to_le_bytes());
        content[24..28].copy_from_slice(&(BITMAP as u32).to_le_bytes());
        content[28..32].copy_from_slice(&second.to_le_bytes());
        blocks[list] = content;
        blocks[images] = blocks[BITMAP];
        // The block is free, so its contents matter to nobody.
        blocks[images + 1] = [7; BLOCK];
        let digest = sha256::digest(blocks[list..images + 2].as_flattened());
        let commit = &mut blocks[COMMIT as usize];
        // Nor does it say that this sync was completed.
        commit.fill(0);
        commit[..8].copy_from_slice(b"IVMDONE\x01");
        commit[8..16].copy_from_slice(&9_u64.to_le_bytes());
        commit[16..48].copy_from_slice(&digest);
        Disk::with(blocks)
    };
    let disk = journal(MIN_BLOCKS - 1);
    assert_eq!(mount(&disk), None);
    assert_eq!(disk.blocks()[MIN_BLOCKS as usize - 1], [7; BLOCK]);
    for target in [0, COMMIT, MIN_BLOCKS, u32::MAX] {
        let disk = journal(target);
        assert_eq!(mount(&disk), Some(MountError::Corrupt), "{target}");
        assert_eq!(disk.0.borrow().writes, 0, "{target}");
    }
}

#[test]
fn a_disk_that_fails_is_not_one_that_contradicts_itself() {
    let blocks = disk(|fs| _ = fs.create(b"/a", Kind::File, 99).unwrap());
    for block in [0, LIST, COMMIT, BITMAP as u32, NODES as u32] {
        let disk = Disk::with(blocks.clone());
        disk.0.borrow_mut().broken = Some(block);
        assert_eq!(mount(&disk), Some(MountError::Io), "block {block}");
    }
    let mut blocks = blocks;
    blocks[BITMAP][20] ^= 1;
    assert_eq!(mount(&Disk::with(blocks)), Some(MountError::Corrupt));
}

/// The machine finds out from the record of the last sync whether a disk is still its own.
#[test]
fn copies_of_a_disk_that_have_changed_never_have_the_same_record_again() {
    let start = disk(|fs| {
        fs.create(b"/a", Kind::File, 99).unwrap();
        fs.create(b"/b", Kind::File, 99).unwrap();
    });
    let branch = |first: &[u8]| {
        let disk = Disk::with(start.clone());
        for (path, contents) in [(&b"/a"[..], first), (b"/b", b"same")] {
            // Also across a mount.
            let mut slots = slots();
            let mut fs = Fs::mount(disk.clone(), &mut slots).unwrap();
            let node = fs.lookup(path).unwrap();
            fs.write(node, 0, contents, 99).unwrap();
            fs.sync().unwrap();
        }
        disk.blocks()
    };
    let (one, same, other) = (branch(b"one"), branch(b"one"), branch(b"two"));
    let commit = COMMIT as usize;
    assert_eq!(one[commit], same[commit]);
    assert_ne!(one[commit], other[commit]);
    // The last sync has made the same changes in both.
    let images = LIST as usize + 1..LIST as usize + 4;
    assert_eq!(one[images.clone()], other[images]);
}

#[test]
fn a_directory_can_be_listed_from_any_position() {
    let disk = Disk::with(disk(|fs| _ = fs.create(b"/a", Kind::File, 99).unwrap()));
    let mut slots = slots();
    let mut fs = Fs::mount(disk, &mut slots).unwrap();
    let root = fs.lookup(b"/").unwrap();
    assert!(fs.list(root, 0).unwrap().is_some());
    for from in [1, 64, u64::MAX - 63, u64::MAX] {
        assert_eq!(fs.list(root, from), Ok(None), "{from}");
    }
}

#[test]
fn every_note_about_the_abi_counts() {
    let program = cc::compile(&[b"void start(char *a, long n) { syscall(1, 0); }"]).unwrap();
    let parse = |bytes: &[u8]| {
        Executable::parse(&bytes[..bytes.len().min(HEAD)], bytes.len() as u64).is_ok()
    };
    assert!(parse(&program));
    let u64_at = |at: usize| u64::from_le_bytes(*program[at..].first_chunk().unwrap()) as usize;
    let headers = u64_at(32);
    let is_note = |at: &usize| program[*at..].starts_with(&4_u32.to_le_bytes());
    let header = (headers..).step_by(56).find(is_note).unwrap();
    let (at, len) = (u64_at(header + 8), u64_at(header + 32));
    // The same note twice, at the end of the file.
    let mut twice = program.clone();
    twice.resize(twice.len().next_multiple_of(8), 0);
    let end = twice.len();
    twice.extend_from_within(at..at + len);
    twice.extend_from_within(at..at + len);
    assert!(twice.len() <= HEAD);
    twice[header + 8..header + 16].copy_from_slice(&(end as u64).to_le_bytes());
    twice[header + 32..header + 40].copy_from_slice(&(2 * len as u64).to_le_bytes());
    assert!(parse(&twice));
    // The version comes last.
    *twice.last_chunk_mut().unwrap() = 99_u32.to_le_bytes();
    assert!(!parse(&twice));
}

#[test]
fn any_number_can_be_the_result_of_a_call() {
    for number in [i64::MIN, i64::MIN + 1, i64::MAX, 0, 16, -9999] {
        assert_eq!(Error::from_result(number), None, "{number}");
    }
    assert_eq!(Error::from_result(-16), Some(Error::Io));
}
