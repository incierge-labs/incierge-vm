// SPDX-License-Identifier: Apache-2.0
//! The guest OS without its hardware: the same code as in the kernel, against disks that
//! fail in every way that a disk can, and against input that nobody has checked.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use ivm_guest_core::abi::{self, Ended, Error};
use ivm_guest_core::agent;
use ivm_guest_core::arm64::paging::{self, MapError, Tables};
use ivm_guest_core::arm64::syndrome;
use ivm_guest_core::elf::{Executable, HEAD};
use ivm_guest_core::frames::{FRAME, FrameError, Frames, KERNEL, NOBODY};
use ivm_guest_core::fs::{
    BLOCK, Block, BlockDevice, COMMIT, DiskError, Fs, Kind, LIST, MAX_FILE, MIN_BLOCKS, MIN_SLOTS,
    MountError, Slot,
};
use ivm_guest_core::hal::{Protection, Trap};
use ivm_guest_core::kernel::record::{Event, Record};
use ivm_guest_user::cc;

/// Always the same numbers for the same seed (SplitMix64).
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    fn below(&mut self, end: u64) -> u64 {
        self.next() % end
    }
}

/// What is on a disk, and what is still on its way there.
#[derive(Clone)]
struct Platter {
    blocks: Vec<Block>,
    /// Since the last flush. The disk may keep any of them, in any order, or half of one.
    pending: Vec<(usize, Block)>,
    /// How many writes there are until the power fails.
    left: usize,
    writes: usize,
    /// It says that everything is permanent when it is not.
    lies: bool,
}

#[derive(Clone)]
struct Disk(Rc<RefCell<Platter>>);

impl Disk {
    fn new(blocks: u32) -> Self {
        Self(Rc::new(RefCell::new(Platter {
            blocks: vec![[0; BLOCK]; blocks as usize],
            pending: Vec::new(),
            left: usize::MAX,
            writes: 0,
            lies: false,
        })))
    }

    fn with(blocks: Vec<Block>) -> Self {
        let disk = Self::new(0);
        disk.0.borrow_mut().blocks = blocks;
        disk
    }

    /// What is there once the power is back.
    fn after_power_failure(&self, random: &mut Random) -> Vec<Block> {
        let platter = self.0.borrow();
        let mut blocks = platter.blocks.clone();
        let mut pending = platter.pending.clone();
        while !pending.is_empty() {
            let (at, block) = pending.swap_remove(random.below(pending.len() as u64) as usize);
            match random.below(4) {
                0 => {}
                // Only some of its sectors.
                1 => {
                    for sector in 0..BLOCK / 512 {
                        if random.below(2) == 0 {
                            let range = sector * 512..(sector + 1) * 512;
                            blocks[at][range.clone()].copy_from_slice(&block[range]);
                        }
                    }
                }
                _ => blocks[at] = block,
            }
        }
        blocks
    }
}

impl BlockDevice for Disk {
    fn blocks(&self) -> u32 {
        self.0.borrow().blocks.len() as u32
    }

    fn read(&mut self, block: u32, into: &mut Block) -> Result<(), DiskError> {
        let platter = self.0.borrow();
        let block = block as usize;
        let pending = platter.pending.iter().rfind(|(at, _)| *at == block);
        let found = pending.map(|(_, contents)| contents);
        *into = *found.or(platter.blocks.get(block)).ok_or(DiskError)?;
        Ok(())
    }

    fn write(&mut self, block: u32, from: &Block) -> Result<(), DiskError> {
        let mut platter = self.0.borrow_mut();
        platter.left = platter.left.checked_sub(1).ok_or(DiskError)?;
        platter.writes += 1;
        assert!((block as usize) < platter.blocks.len());
        platter.pending.push((block as usize, *from));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DiskError> {
        let mut platter = self.0.borrow_mut();
        if platter.left == 0 {
            return Err(DiskError);
        }
        if !platter.lies {
            for (at, block) in std::mem::take(&mut platter.pending) {
                platter.blocks[at] = block;
            }
        }
        Ok(())
    }
}

fn slots() -> Vec<Slot> {
    vec![Slot::EMPTY; MIN_SLOTS]
}

fn formatted(blocks: u32) -> Vec<Block> {
    let disk = Disk::new(blocks);
    let mut slots = slots();
    Fs::format(disk.clone(), &mut slots)
        .unwrap()
        .finish()
        .unwrap();
    let platter = disk.0.borrow();
    assert!(platter.pending.is_empty());
    platter.blocks.clone()
}

/// All files with their contents, and directories.
type Files = BTreeMap<String, Option<Vec<u8>>>;

fn files(fs: &mut Fs<'_, Disk>) -> Files {
    fn visit(fs: &mut Fs<'_, Disk>, path: &str, all: &mut Files) {
        let name = if path.is_empty() { "/" } else { path };
        let node = fs.lookup(name.as_bytes()).unwrap();
        let (kind, size) = fs.stat(node).unwrap();
        if kind == Kind::File {
            let mut contents = vec![0; size as usize];
            assert_eq!(fs.read(node, 0, &mut contents), Ok(contents.len()));
            all.insert(path.into(), Some(contents));
            return;
        }
        all.insert(path.into(), None);
        let mut from = 0;
        while let Some(found) = fs.list(node, from).unwrap() {
            let name = str::from_utf8(&found.name[..found.len]).unwrap();
            visit(fs, &format!("{path}/{name}"), all);
            from = found.next;
        }
    }
    let mut all = Files::new();
    visit(fs, "", &mut all);
    all
}

/// Do something, with the file system and with a simple model of it. They have to agree.
fn step(fs: &mut Fs<'_, Disk>, model: &mut Files, random: &mut Random) -> Result<(), Error> {
    const NAMES: [&str; 7] = [
        "/a",
        "/b",
        "/dir",
        "/dir/a",
        "/dir/b",
        "/dir/sub",
        "/dir/sub/a",
    ];
    let path = NAMES[random.below(NAMES.len() as u64) as usize];
    let parent = &path[..path.rfind('/').unwrap()];
    let here = model.get(path).cloned();
    let has_parent = model.get(parent) == Some(&None);
    let is_empty = |model: &Files, path: &str| {
        let inside = format!("{path}/");
        !model.keys().any(|k| k.starts_with(&inside))
    };
    let result = match random.below(8) {
        0 | 1 => {
            let is_directory = random.below(3) == 0;
            let kind = if is_directory {
                Kind::Directory
            } else {
                Kind::File
            };
            let created = fs.create(path.as_bytes(), kind, u64::MAX).map(drop);
            if created != Err(Error::Io) {
                assert_eq!(
                    created.is_ok(),
                    has_parent && here.is_none(),
                    "create {path}"
                );
            }
            created.inspect(|()| {
                let contents = (!is_directory).then(Vec::new);
                model.insert(path.into(), contents);
            })
        }
        2 => {
            let removed = fs.unlink(path.as_bytes()).map(drop);
            if removed != Err(Error::Io) {
                let is_possible = here.is_some() && is_empty(model, path);
                assert_eq!(removed.is_ok(), is_possible, "unlink {path}");
            }
            removed.inspect(|()| drop(model.remove(path)))
        }
        3 => {
            let new = NAMES[random.below(NAMES.len() as u64) as usize];
            let renamed = fs
                .rename(path.as_bytes(), new.as_bytes(), u64::MAX)
                .map(drop);
            renamed.inspect(|()| {
                let contents = model.remove(path).unwrap();
                assert!(contents.is_some());
                model.insert(new.into(), contents);
            })
        }
        what => {
            let Some(Some(mut contents)) = here else {
                return Ok(());
            };
            let node = fs.lookup(path.as_bytes())?;
            let end = [100, 9000, 70_000][random.below(3) as usize];
            let offset = random.below(end) as usize;
            let done = if what == 4 {
                contents.resize(offset, 0);
                fs.truncate(node, offset as u64)
            } else {
                let len = 1 + random.below(BLOCK as u64) as usize;
                let data: Vec<u8> = (0..len).map(|_| random.next() as u8).collect();
                contents.resize(contents.len().max(offset + len), 0);
                contents[offset..offset + len].copy_from_slice(&data);
                fs.write(node, offset as u64, &data, u64::MAX)
            };
            done.map(|_| drop(model.insert(path.into(), Some(contents))))
        }
    };
    match result {
        Err(Error::Io) => Err(Error::Io),
        // Everything else is refused, and has changed nothing.
        _ => Ok(()),
    }
}

/// What has happened until the power has failed.
struct Trace {
    disk: Disk,
    /// After each operation, from the last sync that has returned on. One of these has to be
    /// there afterwards.
    possible: Vec<Files>,
    is_done: bool,
}

fn trace(start: &[Block], seed: u64, writes: usize, lies: bool) -> Trace {
    let disk = Disk::with(start.to_vec());
    disk.0.borrow_mut().lies = lies;
    let mut slots = slots();
    let mut fs = Fs::mount(disk.clone(), &mut slots).unwrap();
    // The mount has done the last sync of the disk again, which does not count here.
    disk.0.borrow_mut().writes = 0;
    disk.0.borrow_mut().left = writes;
    let mut random = Random(seed);
    let mut model = files(&mut fs);
    let mut possible = vec![model.clone()];
    let mut run = || {
        for n in 0..160 {
            step(&mut fs, &mut model, &mut random)?;
            possible.push(model.clone());
            if n % 7 == 6 {
                fs.sync()?;
                possible = vec![model.clone()];
            }
        }
        Ok::<_, Error>(())
    };
    let is_done = run().is_ok();
    Trace {
        disk,
        possible,
        is_done,
    }
}

/// Whether a disk has one of the states that are possible, and can be used.
fn is_intact(blocks: Vec<Block>, possible: &[Files]) -> Result<(), String> {
    let mut slots = slots();
    let mut fs = Fs::mount(Disk::with(blocks), &mut slots).map_err(|e| format!("{e:?}"))?;
    if !possible.contains(&files(&mut fs)) {
        return Err("the files are in no state that they have ever had".into());
    }
    let made = fs.create(b"/afterwards", Kind::File, u64::MAX);
    made.and_then(|_| fs.sync()).map_err(|e| format!("{e:?}"))
}

#[test]
fn files_are_intact_after_a_power_failure_at_any_write() {
    let start = formatted(MIN_BLOCKS + 100);
    let mut random = Random(1);
    let mut all = 0;
    for seed in 0..3 {
        let whole = trace(&start, seed, usize::MAX, false);
        assert!(whole.is_done);
        let writes = whole.disk.0.borrow().writes;
        for at in 0..writes {
            let trace = trace(&start, seed, at, false);
            assert!(!trace.is_done, "seed {seed}, write {at}");
            let blocks = trace.disk.after_power_failure(&mut random);
            if let Err(why) = is_intact(blocks, &trace.possible) {
                panic!("seed {seed}, write {at}: {why}");
            }
        }
        all += writes;
    }
    assert!(all > 300, "{all}");
}

#[test]
fn the_same_check_finds_out_if_a_disk_does_not_flush() {
    // Control for the test above. The journal depends on the flushes, so without them,
    // something must be lost, and be found to be.
    let start = formatted(MIN_BLOCKS + 100);
    let mut random = Random(2);
    let writes = trace(&start, 0, usize::MAX, true).disk.0.borrow().writes;
    let broken = (0..writes).filter(|&at| {
        let trace = trace(&start, 0, at, true);
        is_intact(trace.disk.after_power_failure(&mut random), &trace.possible).is_err()
    });
    assert!(broken.count() > 10);
}

#[test]
fn a_power_failure_while_the_journal_is_replayed_changes_nothing() {
    let start = formatted(MIN_BLOCKS + 100);
    let mut random = Random(3);
    let writes = trace(&start, 5, usize::MAX, false).disk.0.borrow().writes;
    let mut replays = 0;
    for at in (0..writes).step_by(3) {
        let first = trace(&start, 5, at, false);
        let blocks = first.disk.after_power_failure(&mut random);
        // The mount is interrupted, too, again and again at a later write.
        for left in 0..80 {
            let disk = Disk::with(blocks.clone());
            disk.0.borrow_mut().left = left;
            let mut slots = slots();
            if Fs::mount(disk.clone(), &mut slots).is_ok() {
                break;
            }
            replays += 1;
            let again = disk.after_power_failure(&mut random);
            assert_eq!(
                is_intact(again, &first.possible),
                Ok(()),
                "write {at}, then {left}"
            );
        }
    }
    assert!(replays > 20, "{replays}");
}

#[test]
fn files_do_what_a_simple_model_does() {
    let start = formatted(MIN_BLOCKS + 300);
    for seed in 100..140 {
        let disk = Disk::with(start.clone());
        let mut slots = slots();
        let mut fs = Fs::mount(disk.clone(), &mut slots).unwrap();
        let mut random = Random(seed);
        let mut model = files(&mut fs);
        let empty = fs.free();
        for _ in 0..150 {
            step(&mut fs, &mut model, &mut random).unwrap();
        }
        assert!(files(&mut fs) == model, "seed {seed}");
        assert_eq!(fs.check(), Ok(()));
        // Without a sync, it is all gone, and with one, it is not.
        fs.sync().unwrap();
        let mut others = self::slots();
        let mut again = Fs::mount(disk, &mut others).unwrap();
        assert!(files(&mut again) == model, "seed {seed}");
        // Once all is removed, nothing is in use, but for what the root has grown to.
        let paths: Vec<_> = model
            .keys()
            .rev()
            .filter(|p| !p.is_empty())
            .cloned()
            .collect();
        for path in paths {
            again.unlink(path.as_bytes()).unwrap();
        }
        assert!(empty - again.free() <= BLOCK as u64);
    }
}

#[test]
fn what_an_operation_uses_is_what_it_says_and_never_more_than_permitted() {
    let mut slots = slots();
    let disk = Disk::with(formatted(MIN_BLOCKS + 100));
    let mut fs = Fs::mount(disk, &mut slots).unwrap();
    // One for the entry in the root, and one for the node.
    assert_eq!(fs.create(b"/a", Kind::File, 1).unwrap_err(), Error::Quota);
    let (node, space) = fs.create(b"/a", Kind::File, 2).unwrap();
    assert_eq!(space.allocated, 2);
    let far = 20 * BLOCK as u64;
    let before = fs.free();
    // The contents, and the block with the numbers.
    assert_eq!(fs.write(node, far, b"x", 1).unwrap_err(), Error::Quota);
    assert_eq!((fs.free(), fs.stat(node)), (before, Ok((Kind::File, 0))));
    assert_eq!(fs.write(node, far, b"x", 2).unwrap().allocated, 2);
    assert_eq!(fs.free(), before - 2 * BLOCK as u64);
    assert_eq!(fs.truncate(node, 0).unwrap().released, 2);
    assert_eq!(fs.unlink(b"/a").unwrap().released, 1);

    assert_eq!(
        fs.create(b"/dir/a", Kind::File, 9).unwrap_err(),
        Error::NotFound
    );
    let (node, _) = fs.create(b"/b", Kind::File, 9).unwrap();
    assert_eq!(
        fs.write(node, MAX_FILE, b"x", 9).unwrap_err(),
        Error::TooLong
    );
    assert_eq!(
        fs.write(node, u64::MAX, b"x", 9).unwrap_err(),
        Error::TooLong
    );
    // Until the disk is full, which is an error, and not the end.
    let full = loop {
        let end = fs.stat(node).unwrap().1;
        if let Err(error) = fs.write(node, end, &[1; BLOCK], u64::MAX) {
            break error;
        }
    };
    assert_eq!((full, fs.free()), (Error::NoSpace, 0));
    fs.unlink(b"/b").unwrap();
    fs.sync().unwrap();
    assert_eq!(fs.check(), Ok(()));
}

#[test]
fn a_disk_that_is_not_one_of_ours_is_not_used() {
    let mount = |blocks: Vec<Block>| {
        let mut slots = slots();
        Fs::mount(Disk::with(blocks), &mut slots).err()
    };
    let good = formatted(MIN_BLOCKS + 8);
    assert_eq!(mount(good.clone()), None);
    assert_eq!(
        mount(vec![[0; BLOCK]; MIN_BLOCKS as usize]),
        Some(MountError::Blank)
    );
    assert_eq!(
        mount(good[..MIN_BLOCKS as usize - 1].to_vec()),
        Some(MountError::Size)
    );
    // It was made for another size.
    assert_eq!(
        mount(good[..MIN_BLOCKS as usize].to_vec()),
        Some(MountError::Corrupt)
    );
    // Without the record of the last sync, nobody knows whether it was completed.
    let mut unrecorded = good.clone();
    unrecorded[COMMIT as usize] = [0; BLOCK];
    assert_eq!(mount(unrecorded), Some(MountError::Corrupt));
    // Control: it says that it was, so its list is not needed.
    let mut unlisted = good.clone();
    unlisted[LIST as usize] = [0; BLOCK];
    assert_eq!(mount(unlisted.clone()), None);
    // But then every bit in the tables counts: the bits of blocks in use, and the first bytes
    // of the root.
    for (block, byte) in [
        (0, 0),
        (0, 13),
        (0, 40),
        (67, 3),
        (67, 15),
        (68, 128),
        (68, 129),
        (68, 144),
    ] {
        let mut bad = unlisted.clone();
        bad[block][byte] ^= 0x10;
        assert_eq!(
            mount(bad),
            Some(MountError::Corrupt),
            "block {block}, byte {byte}"
        );
    }
    // Whatever is there, it ends, and with an answer.
    let mut random = Random(4);
    for _ in 0..300 {
        let mut bad = good.clone();
        for _ in 0..1 + random.below(8) {
            let block = random.below(MIN_BLOCKS.into()) as usize;
            bad[block][random.below(BLOCK as u64) as usize] = random.next() as u8;
        }
        mount(bad);
    }
}

// Memory.

#[test]
fn frames_have_one_owner_at_a_time() {
    let mut frames = Box::new(Frames::new());
    assert_eq!(frames.allocate(1), None);
    let base = 0x6000_0000;
    // The part before the first whole frame, and after the last one, is not used.
    frames.manage(base + 1, 101 * FRAME);
    assert_eq!((frames.count(), frames.free()), (100, 100));
    let mut owners: BTreeMap<u64, u8> = BTreeMap::new();
    let mut random = Random(5);
    for _ in 0..5000 {
        let owner = 1 + random.below(4) as u8;
        match random.below(10) {
            0..5 => {
                if let Some(frame) = frames.allocate(owner) {
                    assert!(frame.is_multiple_of(FRAME) && frame > base);
                    assert_eq!(owners.insert(frame, owner), None, "it was somebody's");
                } else {
                    assert_eq!(owners.len(), 100);
                }
            }
            5..9 => {
                let frame = base + FRAME * random.below(103);
                let expected = match owners.get(&frame) {
                    Some(&other) if other == owner => Ok(()),
                    _ if (base + FRAME..=base + 100 * FRAME).contains(&frame) => {
                        Err(FrameError::NotOwner)
                    }
                    _ => Err(FrameError::Outside),
                };
                assert_eq!(frames.release(owner, frame), expected);
                if expected.is_ok() {
                    owners.remove(&frame);
                }
            }
            _ => {
                let mut returned = Vec::new();
                frames.release_all(owner, |frame| returned.push(frame));
                let expected = owners.iter().filter(|(_, o)| **o == owner).map(|(f, _)| *f);
                assert_eq!(returned, expected.collect::<Vec<_>>());
                owners.retain(|_, o| *o != owner);
            }
        }
        assert_eq!(frames.free(), 100 - owners.len());
    }
    // Nobody is not somebody.
    assert_eq!(frames.allocate(NOBODY), None);
    assert_eq!(frames.release_all(NOBODY, |_| panic!()), 0);
    for owner in 1..5 {
        frames.release_all(owner, |_| {});
    }
    let run = frames.allocate_run(KERNEL, 60).unwrap();
    assert_eq!(frames.allocate_run(KERNEL, 41), None);
    assert_eq!(frames.release(1, run), Err(FrameError::NotOwner));
    assert_eq!(frames.release(KERNEL, run + 1), Err(FrameError::Outside));
}

/// Tables in a map, of which there can be only so many.
struct Memory {
    tables: BTreeMap<u64, [u64; 512]>,
    left: usize,
}

impl Tables for Memory {
    fn entry(&self, table: u64, index: usize) -> u64 {
        self.tables[&table][index]
    }

    fn set_entry(&mut self, table: u64, index: usize, entry: u64) {
        self.tables.get_mut(&table).unwrap()[index] = entry;
    }

    fn new_table(&mut self) -> Option<u64> {
        self.left = self.left.checked_sub(1)?;
        let at = 0x4000_0000 + FRAME * self.tables.len() as u64;
        self.tables.insert(at, [0; 512]);
        Some(at)
    }
}

/// What the architecture says about an entry at the last level, written down once more
/// without looking at how it was made: whether EL1 and EL0 can read, write and execute.
fn permissions(entry: u64) -> [[bool; 3]; 2] {
    let bit = |n: u32| entry >> n & 1 == 1;
    let (valid, user, read_only, pxn, uxn) = (
        bit(0) && bit(1) && bit(10),
        bit(6),
        bit(7),
        bit(53),
        bit(54),
    );
    // Whatever EL0 can write to, EL1 can never execute.
    let kernel = [
        valid,
        valid && !read_only,
        valid && !pxn && !(user && !read_only),
    ];
    [
        kernel,
        [valid && user, valid && user && !read_only, valid && !uxn],
    ]
}

#[test]
fn no_entry_permits_writing_and_executing_or_lets_processes_into_the_kernel() {
    use paging::Space;
    let frame = 0x6123_4000;
    let mut seen = Vec::new();
    for space in [Space::Kernel, Space::Process] {
        for protection in [Protection::Read, Protection::Write, Protection::Execute] {
            let entry = paging::page(frame, space, protection);
            assert_eq!(paging::frame_of(entry), frame);
            let [kernel, user] = permissions(entry);
            assert!(
                !((kernel[1] || user[1]) && (kernel[2] || user[2])),
                "{space:?} {protection:?}"
            );
            let can = [
                true,
                protection == Protection::Write,
                protection == Protection::Execute,
            ];
            match space {
                Space::Kernel => {
                    assert_eq!((kernel, user), (can, [false; 3]));
                    assert_eq!(paging::user_protection(entry), None);
                }
                Space::Process => {
                    // The kernel never executes what belongs to a process.
                    assert_eq!((user, kernel[2]), (can, false));
                    assert_eq!(paging::user_protection(entry), Some(protection));
                }
            }
            // Those of processes belong to one address space only.
            assert_eq!(entry >> 11 & 1 == 1, space == Space::Process);
            seen.push(entry);
        }
    }
    let device = paging::device(0x0900_0000);
    assert_eq!(permissions(device), [[true, true, false], [false; 3]]);
    assert_eq!(device >> 2 & 7, 1, "it is no ordinary memory");
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 6);
    assert_eq!(paging::user_protection(0), None);
}

#[test]
fn tables_have_four_levels_and_nothing_is_mapped_twice() {
    let mut memory = Memory {
        tables: BTreeMap::new(),
        left: 1 + 3,
    };
    let root = memory.new_table().unwrap();
    let entry = |n: u64| {
        paging::page(
            0x6000_0000 + n * FRAME,
            paging::Space::Process,
            Protection::Read,
        )
    };
    let at = 0x0000_1234_5678_9000;
    assert_eq!(paging::map(&mut memory, root, at, entry(1)), Ok(()));
    assert_eq!(memory.tables.len(), 4);
    assert_eq!(paging::lookup(&memory, root, at + 0xfff), Some(entry(1)));
    assert_eq!(paging::lookup(&memory, root, at + FRAME), None);
    // Each of these bits selects something, and the others are not looked at.
    for bit in 12..48 {
        assert_eq!(
            paging::lookup(&memory, root, at ^ 1 << bit),
            None,
            "bit {bit}"
        );
    }
    assert_eq!(
        paging::map(&mut memory, root, at, entry(2)),
        Err(MapError::Taken)
    );
    assert_eq!(
        paging::map(&mut memory, root, at + 8, entry(2)),
        Err(MapError::Misaligned)
    );
    // The next page has its table already, one far away does not, and there is no memory.
    assert_eq!(paging::map(&mut memory, root, at ^ FRAME, entry(2)), Ok(()));
    let far = at ^ 1 << 45;
    assert_eq!(
        paging::map(&mut memory, root, far, entry(3)),
        Err(MapError::NoMemory)
    );
    assert_eq!(paging::lookup(&memory, root, far), None);
    assert_eq!(paging::replace(&mut memory, root, at, 0), Some(entry(1)));
    assert_eq!(paging::replace(&mut memory, root, at, entry(4)), None);
    assert_eq!(paging::lookup(&memory, root, at ^ FRAME), Some(entry(2)));
}

/// Found by the fuzz target `fs_mount`: both worked, and the disk was no longer sound.
#[test]
fn only_files_can_be_written_to_or_truncated() {
    let mut slots = slots();
    let mut fs = Fs::format(Disk::new(MIN_BLOCKS), &mut slots).unwrap();
    let (directory, _) = fs.create(b"/dir", Kind::Directory, 9).unwrap();
    let (file, _) = fs.create(b"/dir/file", Kind::File, 9).unwrap();
    let (gone, _) = fs.create(b"/gone", Kind::File, 9).unwrap();
    fs.unlink(b"/gone").unwrap();
    let root = fs.lookup(b"/").unwrap();
    for (node, error) in [
        (root, Error::IsDirectory),
        (directory, Error::IsDirectory),
        (gone, Error::NotFound),
    ] {
        assert_eq!(fs.write(node, 0, b"x", 9).unwrap_err(), error);
        assert_eq!(fs.truncate(node, 0).unwrap_err(), error);
        assert_eq!(fs.truncate(node, 5000).unwrap_err(), error);
    }
    // Control: a file can be, and everything still fits together.
    fs.write(file, 0, b"x", 9).unwrap();
    fs.truncate(file, 0).unwrap();
    assert_eq!(fs.lookup(b"/dir/file"), Ok(file));
    fs.check().unwrap();
}

/// Found by the second audit for docs/M18_CVP.md: such a disk was mounted, and the next file
/// in that directory had its name behind the end of a block, which stopped the kernel.
#[test]
fn directories_end_with_a_whole_entry() {
    const PER_BLOCK: u64 = BLOCK as u64 / 64;
    let disk = Disk::new(MIN_BLOCKS);
    let mut slots = slots();
    let mut fs = Fs::format(disk.clone(), &mut slots).unwrap();
    fs.create(b"/dir", Kind::Directory, 99).unwrap();
    for n in 0..PER_BLOCK {
        let path = format!("/dir/{n}");
        fs.create(path.as_bytes(), Kind::File, 99).unwrap();
        fs.sync().unwrap();
    }
    fs.finish().unwrap();
    let blocks = disk.0.borrow().blocks.clone();
    // The first block describes the disk, and has such a number, too.
    let full = (BLOCK as u64).to_le_bytes();
    let place = |b: &Block| b.chunks(8).position(|w| w == full);
    let found: Vec<_> = (0..)
        .zip(&blocks)
        .skip(1)
        .filter_map(|(n, b)| Some((n, place(b)?)))
        .collect();
    let mut mounted = 0;
    for size in [4096_u64, 4095, 4064, 4033] {
        let mut blocks = blocks.clone();
        for &(block, word) in &found {
            let nodes: &mut Block = &mut blocks[block as usize];
            nodes[word * 8..][..8].copy_from_slice(&size.to_le_bytes());
        }
        let mut slots = self::slots();
        match Fs::mount(Disk::with(blocks), &mut slots) {
            Ok(mut fs) => {
                mounted += 1;
                assert_eq!(size, 4096);
                fs.create(b"/dir/more", Kind::File, 99).unwrap();
            }
            Err(error) => assert_eq!((error, size != 4096), (MountError::Corrupt, true)),
        }
    }
    assert_eq!(mounted, 1);
}

/// Found by the ninth audit for docs/M18_CVP.md: the number of the last sync is from the disk,
/// and counting on from there overflowed. Such a disk was refused afterwards.
#[test]
fn a_disk_without_another_number_for_a_sync_keeps_what_it_has() {
    let disk = Disk::new(MIN_BLOCKS);
    let mut slots = slots();
    let mut fs = Fs::format(disk.clone(), &mut slots).unwrap();
    fs.create(b"/old", Kind::File, 99).unwrap();
    fs.finish().unwrap();
    let mut blocks = disk.0.borrow().blocks.clone();
    let is_journal = |b: &&mut Block| b.starts_with(b"IVMLIST") || b.starts_with(b"IVMDONE");
    // The last number but two: there can be one more sync.
    let mut found = 0;
    for block in blocks.iter_mut().filter(is_journal) {
        block[8..16].copy_from_slice(&(u64::MAX - 2).to_le_bytes());
        found += 1;
    }
    assert_eq!(found, 2);
    let disk = Disk::with(blocks);

    let mut slots = self::slots();
    let mut fs = Fs::mount(disk.clone(), &mut slots).unwrap();
    fs.create(b"/new", Kind::File, 99).unwrap();
    fs.sync().unwrap();
    fs.create(b"/newer", Kind::File, 99).unwrap();
    let before = disk.0.borrow().writes;
    assert_eq!(fs.sync(), Err(Error::Io));
    assert_eq!(disk.0.borrow().writes, before);
    drop(fs);

    for _ in 0..2 {
        let mut slots = self::slots();
        let mut fs = Fs::mount(disk.clone(), &mut slots).unwrap();
        for (path, is_there) in [("/old", true), ("/new", true), ("/newer", false)] {
            assert_eq!(fs.lookup(path.as_bytes()).is_ok(), is_there, "{path}");
        }
        fs.create(b"/newer", Kind::File, 99).unwrap();
        assert_eq!(fs.sync(), Err(Error::Io));
    }
}

/// Found by the audit for docs/M18_CVP.md: a block was taken for a table, so that memory was
/// read and written as if it were entries.
#[test]
fn a_block_is_not_followed_as_if_it_were_a_table() {
    const VALID: u64 = 1;
    let entry = paging::page(0x6000_0000, paging::Space::Process, Protection::Read);
    for level in 0..3 {
        let mut memory = Memory {
            tables: BTreeMap::new(),
            left: 8,
        };
        let root = memory.new_table().unwrap();
        // One page, for the tables above the block, and then the block in place of the rest.
        assert_eq!(paging::map(&mut memory, root, 0, entry), Ok(()));
        let table = root + FRAME * level;
        // It points to a table, so following it would find one.
        let block = memory.entry(table, 0) & !0b10;
        assert_eq!(block & VALID, VALID);
        memory.set_entry(table, 0, block);
        let before = memory.tables.clone();
        for page in [0, FRAME, 5 * FRAME] {
            let result = paging::map(&mut memory, root, page, entry);
            assert_eq!(result, Err(MapError::Taken), "level {level}");
            assert_eq!(paging::lookup(&memory, root, page), None);
        }
        assert_eq!(memory.tables, before);
        // Control: next to the block there is room.
        let beside = 1 << (39 - 9 * level);
        assert_eq!(paging::map(&mut memory, root, beside, entry), Ok(()));
    }
}

/// Found by the audit for docs/M18_CVP.md: this overflowed.
#[test]
fn frames_may_be_at_the_end_of_the_address_space() {
    let mut frames = Box::new(Frames::new());
    let last = u64::MAX - (FRAME - 1);
    for (base, len, count) in [
        (last - FRAME, 2 * FRAME - 1, 1),
        (last - 2 * FRAME, u64::MAX, 2),
        (last, u64::MAX, 0),
        (last + 1, u64::MAX, 0),
        (u64::MAX, u64::MAX, 0),
        (0x6000_0000, 2 * FRAME, 2),
    ] {
        frames.manage(base, len);
        assert_eq!((frames.count(), frames.free()), (count, count), "{base:#x}");
        let got: Vec<_> = std::iter::from_fn(|| frames.allocate(1)).collect();
        let expected: Vec<_> = (0..count as u64).map(|n| base + n * FRAME).collect();
        assert_eq!(got, expected);
    }
}

#[test]
fn only_an_svc_with_number_zero_is_a_call() {
    let syndrome = |class: u64, rest: u64| class << 26 | 1 << 25 | rest;
    assert_eq!(syndrome::decode(syndrome(0x15, 0), 7), Trap::Call);
    assert_eq!(syndrome::decode(syndrome(0x01, 0), 7), Trap::Yield);
    for class in 0..64 {
        for rest in [0, 1, 0xffff] {
            let is_call = (class, rest) == (0x15, 0) || class == 1;
            let trap = syndrome::decode(syndrome(class, rest), 7);
            let address = if matches!(class, 0x20 | 0x24) { 7 } else { 0 };
            // Whatever is not known ends the process, and nothing else.
            assert_eq!(
                trap == Trap::Fault { class, address },
                !is_call,
                "{class:#x}"
            );
        }
    }
}

// What comes from outside.

#[test]
fn executables_are_checked_before_anything_of_them_is_used() {
    let source: &[u8] = b"long data = 7; void start(char *a, long n) { syscall(1, data); }";
    let good = cc::compile(&[source]).unwrap();
    let parse =
        |bytes: &[u8], len: usize| Executable::parse(&bytes[..bytes.len().min(HEAD)], len as u64);
    let program = parse(&good, good.len()).unwrap();
    let mut kinds: Vec<_> = program.segments().map(|s| s.protection).collect();
    kinds.dedup();
    assert!(kinds.contains(&Protection::Execute) && kinds.contains(&Protection::Write));

    // The file is shorter than it says.
    for len in 0..good.len() {
        assert!(parse(&good[..len], len).is_err(), "{len} bytes");
    }
    // One bit of the headers is another. Either that is noticed, or what comes out is still
    // something that a process may have.
    let mut refused = 0;
    for bit in 0..8 * 512.min(good.len()) {
        let mut bad = good.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        let Ok(program) = parse(&bad, bad.len()) else {
            refused += 1;
            continue;
        };
        for segment in program.segments() {
            assert!(segment.address >= abi::USER_START);
            assert!(segment.address + segment.len <= abi::MAP_START);
            assert!(segment.offset + segment.file_len <= bad.len() as u64);
            assert!(segment.file_len <= segment.len);
        }
        let mut code = program
            .segments()
            .filter(|s| s.protection == Protection::Execute);
        assert!(code.any(|s| (s.address..s.address + s.len).contains(&program.entry)));
    }
    assert!(refused > 200, "{refused}");
}

#[test]
fn a_record_is_read_as_it_was_written_or_not_at_all() {
    let ended = Ended {
        reason: 1,
        code: 0x24,
        address: u64::MAX,
        pc: 4,
        cpu_ns: 5,
        peak_memory_bytes: 6,
    };
    for event in [Event::Started, Event::Ended(ended)] {
        let record = Record {
            process: 7,
            parent: 3,
            program: [1; 32],
            args: [2; 32],
            event,
        };
        let bytes = record.encode().to_vec();
        assert_eq!(Record::decode(&bytes), Some(record));
        for len in 0..bytes.len() {
            // The start of an end is no start: the kind is another one.
            assert_eq!(Record::decode(&bytes[..len]), None);
        }
        assert_eq!(Record::decode(&[&bytes[..], &[0]].concat()), None);
        for at in 0..8 {
            let mut bad = bytes.clone();
            bad[at] ^= 0x40;
            assert_eq!(Record::decode(&bad), None, "byte {at}");
        }
    }
}

#[test]
fn errors_have_numbers_of_their_own() {
    let mut numbers: Vec<_> = Error::ALL.iter().map(|&e| e as i64).collect();
    for &error in Error::ALL {
        assert_eq!(Error::from_result(-(error as i64)), Some(error));
    }
    numbers.sort_unstable();
    numbers.dedup();
    assert_eq!(numbers.len(), Error::ALL.len());
    // Results are no errors.
    for result in [0, 1, 4096, i64::MAX, -1000, i64::MIN + 1] {
        assert_eq!(Error::from_result(result), None);
    }
}

/// A host whose blob store is unplugged, and that answers everything else with nothing.
struct Unplugged {
    calls: usize,
    said: String,
}

impl agent::Port for Unplugged {
    fn call(
        &mut self,
        request: &agent::Request<'_>,
        _shared: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize, i64> {
        self.calls += 1;
        assert!(self.calls < 1000, "it never gives up");
        const BLOB: u8 = 7;
        let is_blob = request.payload[0][0] == BLOB;
        let body = if is_blob { 0 } else { 160 };
        buffer[..32 + body].fill(0);
        // 27 is what the bus says of a device that is disconnected.
        buffer[5] = if is_blob { 27 } else { 0 };
        buffer[8] = 1;
        Ok(32 + body)
    }

    fn address(&self, _shared: &[u8]) -> u64 {
        0
    }

    fn identity(&self, _name: &mut [u8; 128]) -> Option<(u64, usize)> {
        Some((1, 1))
    }

    fn print(&mut self, line: std::fmt::Arguments<'_>) {
        self.said += &format!("{line}\n");
    }
}

#[test]
fn an_agent_whose_store_is_unplugged_gives_up() {
    let mut host = Unplugged {
        calls: 0,
        said: String::new(),
    };
    assert!(!agent::run(&mut host, b"task", 1));
    // Control: it has tried to attach, and that was refused.
    assert!(
        host.said.contains("attach at 1: refused 27"),
        "{}",
        host.said
    );
    assert!(host.said.contains("failed: 27"), "{}", host.said);
}
