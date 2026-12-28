// SPDX-License-Identifier: Apache-2.0
//! A disk that somebody else has written to.

use std::sync::OnceLock;

use ivm_guest_core::fs::{BLOCK, Block, BlockDevice, DiskError, Fs, Kind, MIN_BLOCKS, MIN_SLOTS, Slot};

use crate::Input;

struct Disk<'a>(&'a mut Vec<Block>);

impl BlockDevice for Disk<'_> {
    fn blocks(&self) -> u32 {
        self.0.len() as u32
    }

    fn read(&mut self, block: u32, into: &mut Block) -> Result<(), DiskError> {
        *into = *self.0.get(block as usize).expect("the file system stays on its disk");
        Ok(())
    }

    fn write(&mut self, block: u32, from: &Block) -> Result<(), DiskError> {
        *self.0.get_mut(block as usize).expect("the file system stays on its disk") = *from;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DiskError> {
        Ok(())
    }
}

fn template() -> &'static Vec<Block> {
    static DISK: OnceLock<Vec<Block>> = OnceLock::new();
    DISK.get_or_init(|| {
        let mut blocks = vec![[0; BLOCK]; MIN_BLOCKS as usize];
        let mut slots = vec![Slot::EMPTY; MIN_SLOTS];
        let mut fs = Fs::format(Disk(&mut blocks), &mut slots).unwrap();
        fs.create(b"/dir", Kind::Directory, u64::MAX).unwrap();
        for path in [&b"/a"[..], b"/dir/b"] {
            let (node, _) = fs.create(path, Kind::File, u64::MAX).unwrap();
            // More than one block, and no call may write more than that.
            fs.write(node, 0, &[7; BLOCK], u64::MAX).unwrap();
            fs.write(node, BLOCK as u64, &[7; 900], u64::MAX).unwrap();
        }
        fs.finish().unwrap();
        blocks
    })
}

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let mut blocks = template().clone();
    let used: Vec<usize> = (0..blocks.len()).filter(|&n| blocks[n].iter().any(|&b| b != 0)).collect();
    for _ in 0..input.u8() % 8 {
        let which = input.u8();
        // Mostly in blocks that mean something, and at the start of a record.
        let block = if which & 1 == 0 { used[usize::from(which >> 1) % used.len()] } else { usize::from(which >> 1) % blocks.len() };
        let at = input.below(BLOCK);
        let value = input.u8();
        blocks[block][if value & 1 == 0 { at & !7 } else { at }] = input.u8();
    }
    let mut slots = vec![Slot::EMPTY; MIN_SLOTS];
    let Ok(mut fs) = Fs::mount(Disk(&mut blocks), &mut slots) else {
        return;
    };
    // Whatever was mounted is sound, and stays so.
    while !input.is_empty() {
        let names = [&b"/a"[..], b"/dir", b"/dir/b", b"/c", b"/dir/d", b"/", b"/dir/", b"x"];
        let step = input.u8();
        let path = names[usize::from(step >> 3 & 7)];
        let mut buffer = [0; 600];
        match step & 7 {
            0 => drop(fs.create(path, Kind::File, u64::MAX)),
            1 => drop(fs.create(path, Kind::Directory, u64::MAX)),
            2 => drop(fs.unlink(path)),
            3 => drop(fs.rename(path, names[usize::from(input.u8() & 7)], u64::MAX)),
            4 => drop(fs.lookup(path).and_then(|n| fs.list(n, input.u8().into()))),
            5 => drop(fs.lookup(path).and_then(|n| fs.read(n, input.u64(), &mut buffer))),
            6 => drop(fs.lookup(path).and_then(|n| {
                let offset = if step >> 6 == 0 { input.u64() } else { input.below(20_000) as u64 };
                fs.write(n, offset, &buffer, u64::MAX)
            })),
            _ => drop(fs.lookup(path).and_then(|n| fs.truncate(n, input.below(20_000) as u64))),
        }
        if step & 0xc0 == 0xc0 {
            fs.sync().unwrap();
        }
    }
    fs.check().unwrap();
    fs.sync().unwrap();
    let free = fs.free();
    let mut slots = vec![Slot::EMPTY; MIN_SLOTS];
    let again = Fs::mount(Disk(&mut blocks), &mut slots);
    assert_eq!(again.map(|fs| fs.free()).ok(), Some(free));
}
