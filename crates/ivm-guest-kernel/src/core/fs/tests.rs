// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::cell::RefCell;
use std::format;
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

#[derive(Default)]
struct Platter {
    blocks: Vec<Block>,
    /// Cannot be read.
    broken: Option<u32>,
    /// There is another disk in its place.
    is_replaced: bool,
    /// The host does nothing for this machine any more.
    is_fenced: bool,
}

#[derive(Clone)]
struct Disk(Rc<RefCell<Platter>>);

impl Disk {
    fn new(blocks: u32) -> Self {
        Self(Rc::new(RefCell::new(Platter {
            blocks: vec![[0; BLOCK]; blocks as usize],
            ..Platter::default()
        })))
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
        self.0.borrow_mut().blocks[block as usize] = *from;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DiskError> {
        let platter = self.0.borrow();
        match platter.is_replaced || platter.is_fenced {
            true => Err(DiskError),
            false => Ok(()),
        }
    }

    fn is_fenced(&self) -> bool {
        self.0.borrow().is_fenced
    }
}

fn slots() -> Vec<Slot> {
    vec![Slot::EMPTY; MIN_SLOTS]
}

#[test]
fn nothing_is_read_from_memory_after_an_operation_has_failed_halfway() {
    for is_broken in [false, true] {
        let disk = Disk::new(MIN_BLOCKS + 100);
        let mut slots = slots();
        let mut fs = Fs::format(disk.clone(), &mut slots).unwrap();
        let (source, _) = fs.create(b"/a", Kind::File, u64::MAX).unwrap();
        let (replaced, _) = fs.create(b"/b", Kind::File, u64::MAX).unwrap();
        // So far into the file that it needs the block of numbers.
        let far = 20 * BLOCK as u64;
        fs.write(replaced, far, b"x", u64::MAX).unwrap();
        // More than there is memory for, so that the block of numbers is not there any more.
        let (other, _) = fs.create(b"/c", Kind::File, u64::MAX).unwrap();
        for n in 0..MIN_SLOTS as u64 + 10 {
            fs.write(other, n * BLOCK as u64, &[1; BLOCK], u64::MAX)
                .unwrap();
        }
        fs.sync().unwrap();
        if is_broken {
            let mut platter = disk.0.borrow_mut();
            let at = replaced as usize * 128 + 64;
            let numbers = platter.blocks[NODES as usize][at..].first_chunk();
            let numbers = u32::from_le_bytes(*numbers.unwrap());
            assert!((DATA..MIN_BLOCKS + 100).contains(&numbers));
            platter.broken = Some(numbers);
        }

        let renamed = fs.rename(b"/a", b"/b", u64::MAX).map(drop);
        if is_broken {
            assert_eq!(renamed, Err(Error::Io));
            assert_eq!(fs.lookup(b"/a"), Err(Error::Io));
            assert_eq!(fs.lookup(b"/b"), Err(Error::Io));
            assert_eq!(fs.stat(source), Err(Error::Io));
            assert_eq!(fs.read(other, 0, &mut [0; 8]), Err(Error::Io));
            assert_eq!(fs.list(1, 0), Err(Error::Io));
        } else {
            assert_eq!(renamed, Ok(()));
            assert_eq!(fs.lookup(b"/a"), Err(Error::NotFound));
            assert_eq!(fs.lookup(b"/b"), Ok(source));
            assert_eq!(fs.check(), Ok(()));
        }
    }
}

#[test]
fn a_file_in_a_full_directory_can_get_another_name() {
    let mut slots = slots();
    let mut fs = Fs::format(Disk::new(MIN_BLOCKS), &mut slots).unwrap();
    fs.create(b"/dir", Kind::Directory, u64::MAX).unwrap();
    fs.create(b"/outside", Kind::File, u64::MAX).unwrap();
    // 12 blocks with 64 entries each.
    for n in 0..768 {
        fs.create(format!("/dir/{n}").as_bytes(), Kind::File, u64::MAX)
            .unwrap();
    }
    // It is full for whatever is new there.
    let created = fs.create(b"/dir/new", Kind::File, u64::MAX);
    assert_eq!(created, Err(Error::NoSpace));
    let moved = fs.rename(b"/outside", b"/dir/new", u64::MAX);
    assert_eq!(moved, Err(Error::NoSpace));

    let node = fs.lookup(b"/dir/300").unwrap();
    let renamed = fs.rename(b"/dir/300", b"/dir/new", 0);
    assert_eq!(renamed, Ok(Space::default()));
    assert_eq!(fs.lookup(b"/dir/new"), Ok(node));
    assert_eq!(fs.lookup(b"/dir/300"), Err(Error::NotFound));
    assert_eq!(fs.check(), Ok(()));
}

#[test]
fn a_file_that_is_gone_cannot_be_read() {
    let mut slots = slots();
    let mut fs = Fs::format(Disk::new(MIN_BLOCKS), &mut slots).unwrap();
    let (node, _) = fs.create(b"/a", Kind::File, u64::MAX).unwrap();
    fs.write(node, 0, b"x", u64::MAX).unwrap();
    assert_eq!(fs.read(node, 0, &mut [0; 8]), Ok(1));
    fs.unlink(b"/a").unwrap();
    assert_eq!(fs.read(node, 0, &mut [0; 8]), Err(Error::NotFound));
    assert_eq!(fs.stat(node), Err(Error::NotFound));
    // Control: an empty file is there.
    let (node, _) = fs.create(b"/b", Kind::File, u64::MAX).unwrap();
    assert_eq!(fs.read(node, 0, &mut [0; 8]), Ok(0));
}

#[test]
fn a_directory_that_is_gone_cannot_be_listed_and_harms_nobody() {
    let mut slots = slots();
    let mut fs = Fs::format(Disk::new(MIN_BLOCKS), &mut slots).unwrap();
    let (file, _) = fs.create(b"/a", Kind::File, u64::MAX).unwrap();
    let (directory, _) = fs.create(b"/dir", Kind::Directory, u64::MAX).unwrap();
    // Control: an empty one is there.
    assert_eq!(fs.list(directory, 0), Ok(None));
    fs.unlink(b"/dir").unwrap();
    assert_eq!(fs.list(directory, 0), Err(Error::NotFound));
    assert_eq!(fs.list(file, 0), Err(Error::NotDirectory));
    assert_eq!(fs.lookup(b"/a"), Ok(file));
    fs.write(file, 0, b"x", u64::MAX).unwrap();
    assert_eq!((fs.sync(), fs.check()), (Ok(()), Ok(())));
}

#[test]
fn a_sync_without_changes_still_asks_the_disk() {
    let disk = Disk::new(MIN_BLOCKS);
    let mut slots = slots();
    let mut fs = Fs::format(disk.clone(), &mut slots).unwrap();
    fs.create(b"/a", Kind::File, u64::MAX).unwrap();
    fs.finish().unwrap();
    // Control: it is the same disk.
    let before = fs.committed();
    assert_eq!((fs.sync(), fs.committed()), (Ok(()), before));
    disk.0.borrow_mut().is_replaced = true;
    assert_eq!(fs.sync(), Err(Error::Io));
    // Nothing is taken from memory after that, either.
    assert_eq!(fs.lookup(b"/a"), Err(Error::Io));
}

#[test]
fn a_fenced_machine_settles_only_if_nothing_would_be_lost() {
    for (is_fenced, is_changed, expected) in [
        // Nothing is missing, and the host refuses whatever comes next.
        (true, false, Ok(())),
        // This would be lost.
        (true, true, Err(Error::Io)),
        // It is another disk, which is no matter of the host.
        (false, false, Err(Error::Io)),
    ] {
        let disk = Disk::new(MIN_BLOCKS);
        let mut slots = slots();
        let mut fs = Fs::format(disk.clone(), &mut slots).unwrap();
        fs.create(b"/a", Kind::File, u64::MAX).unwrap();
        // Control: as long as the disk answers, everything is made permanent.
        let before = fs.committed();
        assert_eq!((fs.settle(), fs.committed()), (Ok(()), before + 1));
        if is_changed {
            fs.create(b"/b", Kind::File, u64::MAX).unwrap();
        }
        disk.0.borrow_mut().is_fenced = is_fenced;
        disk.0.borrow_mut().is_replaced = !is_fenced;
        assert_eq!(fs.settle(), expected);
        assert_eq!(fs.lookup(b"/a").map(drop), expected);
        if expected.is_ok() {
            // The host does something for it again, but with another disk: that still shows.
            let state = |is_fenced, is_replaced| {
                let mut platter = disk.0.borrow_mut();
                (platter.is_fenced, platter.is_replaced) = (is_fenced, is_replaced);
            };
            state(false, false);
            assert_eq!(fs.settle(), Ok(()));
            state(false, true);
            assert_eq!(fs.settle(), Err(Error::Io));
            state(true, false);
        }
        // Whoever asks for a sync is never told that there was one.
        assert_eq!(fs.sync(), Err(Error::Io));
    }
}

/// A disk whose last sync has been committed, but has not got to two blocks of `/a`.
fn half_done() -> Disk {
    let disk = Disk::new(MIN_BLOCKS);
    let mut slots = slots();
    let mut fs = Fs::format(disk.clone(), &mut slots).unwrap();
    let (node, _) = fs.create(b"/a", Kind::File, u64::MAX).unwrap();
    for n in 0..2 {
        fs.write(node, n * BLOCK as u64, &[1; BLOCK], u64::MAX)
            .unwrap();
    }
    fs.finish().unwrap();
    for n in 0..2 {
        fs.write(node, n * BLOCK as u64, &[2; BLOCK], u64::MAX)
            .unwrap();
    }
    fs.sync().unwrap();
    let mut old = 0;
    for block in &mut disk.0.borrow_mut().blocks[DATA as usize..] {
        if *block == [2; BLOCK] {
            *block = [1; BLOCK];
            old += 1;
        }
    }
    assert_eq!(old, 2);
    disk
}

fn contents_of_a<D: BlockDevice>(fs: &mut Fs<'_, D>) -> Vec<u8> {
    let node = fs.lookup(b"/a").unwrap();
    let mut contents = vec![0; 2 * BLOCK];
    assert_eq!(fs.read(node, 0, &mut contents), Ok(2 * BLOCK));
    contents
}

#[test]
fn a_committed_journal_of_an_impossible_length_is_not_skipped() {
    let disk = half_done();
    let list = LIST as usize;
    let count = disk.0.borrow().blocks[list][16];
    disk.0.borrow_mut().blocks[list][16] = MAX_CHANGES as u8 + 1;
    let before = disk.0.borrow().blocks.clone();
    let mounted = Fs::mount(disk.clone(), &mut slots()).err();
    assert_eq!(mounted, Some(MountError::Corrupt));
    assert!(disk.0.borrow().blocks == before);
    // Control: with the length that it had, the sync is completed.
    disk.0.borrow_mut().blocks[list][16] = count;
    let mut slots = slots();
    let mut fs = Fs::mount(disk, &mut slots).unwrap();
    assert_eq!(contents_of_a(&mut fs), [2; 2 * BLOCK]);
}

/// Have the commit record say that the journal is as it is now.
fn seal(blocks: &mut [Block], is_completed: bool) {
    let (list, commit) = (LIST as usize, COMMIT as usize);
    let count = blocks[list][16] as usize;
    let digest = sha256::digest(blocks[list..=list + count].as_flattened());
    blocks[commit][16..48].copy_from_slice(&digest);
    blocks[commit][journal::COMPLETED] = u8::from(is_completed);
}

/// Mount a disk whose last sync was interrupted, after `change` was made to its journal and
/// the commit record was made to match. Nothing may be written if it is refused.
fn mount_sealed(change: impl Fn(&mut [Block]), is_completed: bool) -> Result<Vec<u8>, MountError> {
    let disk = interrupted();
    let mut platter = disk.0.borrow_mut();
    change(&mut platter.blocks);
    seal(&mut platter.blocks, is_completed);
    let before = platter.blocks.clone();
    drop(platter);
    let mut slots = slots();
    let mounted = Fs::mount(disk.clone(), &mut slots).map(|mut fs| contents_of_a(&mut fs));
    if mounted.is_err() {
        assert!(disk.0.borrow().blocks == before);
    }
    mounted
}

#[test]
fn a_committed_journal_without_changes_is_not_completed() {
    let list = LIST as usize;
    for is_completed in [false, true] {
        let empty = mount_sealed(|blocks| blocks[list][16..24].fill(0), is_completed);
        assert_eq!(empty, Err(MountError::Corrupt), "{is_completed}");
        // Control: with its changes, it is replayed.
        let whole = mount_sealed(|_| {}, is_completed);
        assert_eq!(whole, Ok(vec![2; 2 * BLOCK]), "{is_completed}");
    }
}

#[test]
fn a_committed_journal_with_two_images_of_one_block_is_not_replayed() {
    let list = LIST as usize;
    // Which images are those of the two blocks of the file. The tables stay as they are, so
    // nothing else contradicts itself.
    let images = |blocks: &[Block]| {
        let count = blocks[list][16] as usize;
        let found = (0..count).filter(|n| blocks[list + 1 + n] == [2; BLOCK]);
        let found: Vec<_> = found.collect();
        <[usize; 2]>::try_from(found).unwrap()
    };
    for is_completed in [false, true] {
        // Whether they contradict each other or not, no sync has written this.
        for second in [3, 2] {
            let twice = |blocks: &mut [Block]| {
                let [one, other] = images(blocks);
                let target = 24 + 4 * one;
                blocks[list].copy_within(target..target + 4, 24 + 4 * other);
                blocks[list + 1 + other].fill(second);
            };
            let mounted = mount_sealed(twice, is_completed);
            assert_eq!(mounted, Err(MountError::Corrupt), "{second} {is_completed}");
        }
        // Control: the same images are replayed if each has a block of its own.
        let apart = |blocks: &mut [Block]| {
            let [_, other] = images(blocks);
            blocks[list + 1 + other].fill(3);
        };
        let mut contents = mount_sealed(apart, is_completed).unwrap();
        contents.sort_unstable();
        assert!(contents == [[2_u8; BLOCK], [3; BLOCK]].concat());
    }
}

/// Each block of its journal can be read once, and is another one after that.
struct Replaced {
    disk: Disk,
    seen: Vec<u32>,
}

impl BlockDevice for Replaced {
    fn blocks(&self) -> u32 {
        self.disk.blocks()
    }

    fn read(&mut self, block: u32, into: &mut Block) -> Result<(), DiskError> {
        self.disk.read(block, into)?;
        if self.seen.contains(&block) {
            into.fill(9);
        } else if (LIST..=COMMIT).contains(&block) {
            self.seen.push(block);
        }
        Ok(())
    }

    fn write(&mut self, block: u32, from: &Block) -> Result<(), DiskError> {
        self.disk.write(block, from)
    }

    fn flush(&mut self) -> Result<(), DiskError> {
        self.disk.flush()
    }
}

#[test]
fn what_is_replayed_is_what_was_checked() {
    let disk = Replaced {
        disk: half_done(),
        seen: Vec::new(),
    };
    let mut slots = slots();
    let mut fs = Fs::mount(disk, &mut slots).unwrap();
    assert!(fs.disk().seen.len() > 3);
    assert_eq!(contents_of_a(&mut fs), [2; 2 * BLOCK]);
    assert_eq!(fs.check(), Ok(()));
}

/// The power has failed after only one of the two blocks was replaced.
fn interrupted() -> Disk {
    let disk = half_done();
    let mut platter = disk.0.borrow_mut();
    platter.blocks[COMMIT as usize][journal::COMPLETED] = 0;
    let data = &mut platter.blocks[DATA as usize..];
    let first = data.iter_mut().find(|b| **b == [1; BLOCK]);
    *first.unwrap() = [2; BLOCK];
    drop(platter);
    disk
}

#[test]
fn a_commit_record_that_no_sync_leaves_is_not_trusted() {
    let (image, commit) = (LIST as usize + 1, COMMIT as usize);
    let lost = |blocks: &mut [Block]| blocks[commit].fill(0);
    let marked = |blocks: &mut [Block]| blocks[commit][journal::COMPLETED] = 2;
    // The first sync has the number one.
    let numbered = |blocks: &mut [Block]| blocks[commit][8..16].fill(0);
    let marked_and_damaged = |blocks: &mut [Block]| {
        blocks[commit][journal::COMPLETED] = 2;
        blocks[image][9] ^= 0x40;
    };
    type Change<'a> = &'a dyn Fn(&mut [Block]);
    let changes: [Change<'_>; 4] = [&lost, &marked, &marked_and_damaged, &numbered];
    for (n, change) in changes.into_iter().enumerate() {
        let disk = interrupted();
        change(&mut disk.0.borrow_mut().blocks);
        let before = disk.0.borrow().blocks.clone();
        let mounted = Fs::mount(disk.clone(), &mut slots()).err();
        assert_eq!(mounted, Some(MountError::Corrupt), "{n}");
        assert!(disk.0.borrow().blocks == before);
    }
    // Control: with the record as it was, the sync is completed.
    let mut slots = slots();
    let mut fs = Fs::mount(interrupted(), &mut slots).unwrap();
    assert_eq!(contents_of_a(&mut fs), [2; 2 * BLOCK]);
}

#[test]
fn a_damaged_journal_of_a_sync_that_is_not_completed_is_not_skipped() {
    let (list, image, commit) = (LIST as usize, LIST as usize + 1, COMMIT as usize);
    // One byte of an image, the number in the list, and what the list and the commit record
    // are recognized by.
    for (block, at) in [(image, 9), (list, 8), (list, 0), (commit, 0), (commit, 7)] {
        let disk = interrupted();
        disk.0.borrow_mut().blocks[block][at] ^= 0x40;
        let before = disk.0.borrow().blocks.clone();
        let mounted = Fs::mount(disk.clone(), &mut slots()).err();
        assert_eq!(mounted, Some(MountError::Corrupt), "{block}");
        assert!(disk.0.borrow().blocks == before);
    }

    // Control: an intact journal completes the sync, and is not needed after that.
    let disk = interrupted();
    for is_damaged in [false, true] {
        if is_damaged {
            assert_eq!(disk.0.borrow().blocks[commit][journal::COMPLETED], 1);
            disk.0.borrow_mut().blocks[image][9] ^= 0x40;
        }
        let mut slots = slots();
        let mut fs = Fs::mount(disk.clone(), &mut slots).unwrap();
        assert_eq!(contents_of_a(&mut fs), [2; 2 * BLOCK]);
    }
}

#[test]
fn a_completed_record_without_a_number_is_not_one_of_an_earlier_sync() {
    let with_number = |number: Option<u64>, is_listed: bool| {
        let disk = half_done();
        let mut platter = disk.0.borrow_mut();
        // Control: it is completed, and all blocks are where they belong.
        assert_eq!(platter.blocks[COMMIT as usize][journal::COMPLETED], 1);
        for block in &mut platter.blocks[DATA as usize..] {
            if *block == [1; BLOCK] {
                *block = [2; BLOCK];
            }
        }
        if let Some(number) = number {
            platter.blocks[COMMIT as usize][8..16].copy_from_slice(&number.to_le_bytes());
            if is_listed {
                platter.blocks[LIST as usize][8..16].copy_from_slice(&number.to_le_bytes());
            }
        }
        let before = platter.blocks.clone();
        drop(platter);
        let mut slots = slots();
        let mounted = Fs::mount(disk.clone(), &mut slots).map(|fs| fs.committed());
        (mounted, disk.0.borrow().blocks == before)
    };
    for is_listed in [false, true] {
        let zero = with_number(Some(0), is_listed);
        assert_eq!(zero, (Err(MountError::Corrupt), true), "{is_listed}");
        // Control: the record of any other sync that was completed is enough.
        assert_eq!(with_number(Some(1), is_listed), (Ok(1), true));
    }
    assert!(with_number(None, false).0.unwrap() > 1);
}

/// The first block of the file `node`.
fn first_block(platter: &Platter, node: u32) -> usize {
    let at = node as usize * 128 + 16;
    let number = platter.blocks[NODES as usize][at..].first_chunk();
    u32::from_le_bytes(*number.unwrap()) as usize
}

#[test]
fn what_is_behind_the_end_of_a_file_never_becomes_part_of_it() {
    const SIZE: usize = 2 * BLOCK;
    // How the file with the one byte gets longer, and what it has then.
    type Extend = fn(&mut Fs<'_, Disk>, u32);
    // Where there is something else than zeros, and what.
    type Written = &'static [(usize, u8)];
    let ways: [(Extend, usize, Written); 5] = [
        (
            |fs, node| {
                fs.truncate(node, 2).unwrap();
            },
            2,
            &[],
        ),
        (
            |fs, node| {
                fs.truncate(node, SIZE as u64).unwrap();
            },
            SIZE,
            &[],
        ),
        (
            |fs, node| {
                fs.write(node, 9, b"x", u64::MAX).unwrap();
            },
            10,
            &[(9, b'x')],
        ),
        (
            |fs, node| {
                fs.write(node, SIZE as u64 - 1, b"x", u64::MAX).unwrap();
            },
            SIZE,
            &[(SIZE - 1, b'x')],
        ),
        // Shorter first, and then as long as what was there.
        (
            |fs, node| {
                fs.truncate(node, 0).unwrap();
                fs.write(node, 0, b"a", u64::MAX).unwrap();
                fs.truncate(node, SIZE as u64).unwrap();
            },
            SIZE,
            &[],
        ),
    ];
    for (n, (extend, size, written)) in ways.into_iter().enumerate() {
        for is_dirty in [false, true] {
            let disk = Disk::new(MIN_BLOCKS);
            let mut memory = slots();
            let mut fs = Fs::format(disk.clone(), &mut memory).unwrap();
            let (node, _) = fs.create(b"/a", Kind::File, u64::MAX).unwrap();
            fs.write(node, 0, b"a", u64::MAX).unwrap();
            fs.finish().unwrap();
            // Another sync, so that the journal does not have the block of the file any more.
            fs.create(b"/b", Kind::File, u64::MAX).unwrap();
            fs.sync().unwrap();
            if is_dirty {
                let mut platter = disk.0.borrow_mut();
                let block = first_block(&platter, node);
                assert_eq!(platter.blocks[block][..2], *b"a\0");
                platter.blocks[block][1..].fill(7);
            }
            let mut memory = slots();
            let mut fs = Fs::mount(disk, &mut memory).unwrap();
            let mut contents = vec![9; SIZE];
            assert_eq!(fs.read(node, 0, &mut contents), Ok(1));
            assert_eq!(contents[..2], [b'a', 9]);

            extend(&mut fs, node);
            assert_eq!(fs.read(node, 0, &mut contents), Ok(size));
            let mut expected = vec![0; size];
            expected[0] = b'a';
            for &(at, byte) in written {
                expected[at] = byte;
            }
            assert!(contents[..size] == expected, "{n} {is_dirty}");
            assert_eq!((fs.sync(), fs.check()), (Ok(()), Ok(())));
        }
    }
}

#[test]
fn a_file_that_gets_longer_only_changes_blocks_that_have_to() {
    let mut slots = slots();
    let mut fs = Fs::format(Disk::new(MIN_BLOCKS), &mut slots).unwrap();
    let (node, _) = fs.create(b"/a", Kind::File, u64::MAX).unwrap();
    fs.write(node, 0, b"a", u64::MAX).unwrap();
    fs.sync().unwrap();
    assert_eq!(fs.changed, 0);
    // There are only zeros behind its end, so this is only the block with its size.
    fs.truncate(node, 2).unwrap();
    assert_eq!(fs.changed, 1);
}

#[test]
fn everything_on_a_disk_has_a_path_that_can_be_used() {
    // Four directories and a file, each in the one before it.
    let disk = Disk::new(MIN_BLOCKS);
    let mut memory = slots();
    let mut fs = Fs::format(disk.clone(), &mut memory).unwrap();
    let mut path = Vec::new();
    let mut nodes = vec![1];
    for name in ["a", "b", "c", "d", "e"] {
        path.extend(format!("/{name}").bytes());
        let kind = if name == "e" {
            Kind::File
        } else {
            Kind::Directory
        };
        nodes.push(fs.create(&path, kind, u64::MAX).unwrap().0);
    }
    fs.finish().unwrap();
    // Another sync, so that the journal does not have the directories any more.
    let (other, _) = fs.create(b"/other", Kind::File, u64::MAX).unwrap();
    fs.write(other, 0, b"x", u64::MAX).unwrap();
    fs.sync().unwrap();
    fs.write(other, 0, b"y", u64::MAX).unwrap();
    fs.sync().unwrap();

    let mount_with = |lens: [usize; 5]| {
        let copy = Disk::new(MIN_BLOCKS);
        copy.0.borrow_mut().blocks = disk.0.borrow().blocks.clone();
        let mut path = Vec::new();
        for (n, len) in lens.into_iter().enumerate() {
            let mut platter = copy.0.borrow_mut();
            let block = first_block(&platter, nodes[n]);
            let entry = &mut platter.blocks[block][..64];
            assert_eq!(entry[..4], nodes[n + 1].to_le_bytes());
            assert_eq!(entry[4], 1);
            entry[4] = len as u8;
            entry[5..5 + len].fill(b'x');
            path.push(b'/');
            path.extend(vec![b'x'; len]);
        }
        let mut memory = slots();
        let found = Fs::mount(copy, &mut memory).map(|mut fs| fs.lookup(&path));
        (path.len(), found)
    };
    let file = nodes[5];
    // Control: one that is as long as a path can be.
    let longest = [59, 59, 59, 59, 15];
    assert_eq!(mount_with(longest), (crate::abi::MAX_PATH, Ok(Ok(file))));
    for lens in [[59, 59, 59, 59, 16], [59; 5]] {
        let (len, mounted) = mount_with(lens);
        assert!(len > crate::abi::MAX_PATH);
        assert_eq!(mounted, Err(MountError::Corrupt), "{len}");
    }
}
