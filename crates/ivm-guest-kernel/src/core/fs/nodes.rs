// SPDX-License-Identifier: Apache-2.0
//! Files and directories.
//!
//! A node is 128 bytes: kind, zero, size, 12 blocks and one block with the numbers of 1024
//! more. A block that is zero is a hole, which reads as zeros. A directory is a file of
//! entries with 64 bytes each: the node, or zero, the length of the name, and the name.

use super::{BLOCK, BlockDevice, DATA, Fs, NODE_BLOCKS, NODES, State};
use crate::abi::{Error, MAX_NAME, MAX_PATH};

const NODE_LEN: usize = 128;
const PER_BLOCK: usize = BLOCK / NODE_LEN;
const COUNT: u32 = NODE_BLOCKS * PER_BLOCK as u32;
const DIRECT: usize = 12;
const INDIRECT: usize = BLOCK / 4;
/// The longest file.
pub const MAX_FILE: u64 = ((DIRECT + INDIRECT) * BLOCK) as u64;
const ENTRY: usize = 64;
/// Directories do without the block of numbers.
const MAX_DIRECTORY: u64 = (DIRECT * BLOCK) as u64;
pub(super) const ROOT: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File = 1,
    Directory = 2,
}

#[derive(Clone, Copy)]
struct Node {
    kind: Option<Kind>,
    size: u64,
    direct: [u32; DIRECT],
    indirect: u32,
}

/// What an operation has done to the space that is used, in blocks. A file or directory
/// counts as [`Fs::node_cost`] besides its contents, so that whoever may only use so many
/// blocks cannot use up all nodes, either.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Space {
    pub allocated: u64,
    pub released: u64,
}

/// One entry of a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listing {
    pub name: [u8; MAX_NAME],
    pub len: usize,
    /// Where to look for the next one.
    pub next: u64,
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(*bytes[at..].first_chunk().expect("inside of the block"))
}

fn blocks_of(size: u64) -> usize {
    size.div_ceil(BLOCK as u64) as usize
}

/// Whether something in a directory can be called that.
fn is_name(part: &[u8]) -> bool {
    !part.is_empty() && part != b"." && part != b".." && !part.iter().any(|b| b"\0/".contains(b))
}

/// The parts of an absolute path. There is no way to name a parent.
pub fn parts(path: &[u8]) -> Result<impl Iterator<Item = &[u8]>, Error> {
    if path.len() > MAX_PATH {
        return Err(Error::TooLong);
    }
    let rest = path.strip_prefix(b"/").ok_or(Error::Invalid)?;
    let mut parts = rest.split(|&b| b == b'/');
    if !rest.is_empty() {
        if parts.clone().any(|part| part.len() > MAX_NAME) {
            return Err(Error::TooLong);
        }
        if !parts.clone().all(is_name) {
            return Err(Error::Invalid);
        }
    } else {
        parts.next();
    }
    Ok(parts)
}

fn split(path: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let _ = parts(path)?;
    let at = path
        .iter()
        .rposition(|&b| b == b'/')
        .ok_or(Error::Invalid)?;
    let name = &path[at + 1..];
    if name.is_empty() {
        return Err(Error::Invalid);
    }
    Ok((&path[..at.max(1)], name))
}

impl<D: BlockDevice> Fs<'_, D> {
    // Nodes.

    fn node(&mut self, number: u32) -> Result<Node, Error> {
        if number == 0 || number >= COUNT {
            return Err(self.fail());
        }
        let slot = self.load(NODES + number / PER_BLOCK as u32)?;
        let at = number as usize % PER_BLOCK * NODE_LEN;
        let bytes = &self.slots[slot].data[at..at + NODE_LEN];
        let kind = match u32_at(bytes, 0) {
            0 => None,
            1 => Some(Kind::File),
            2 => Some(Kind::Directory),
            _ => return Err(self.fail()),
        };
        let node = Node {
            kind,
            size: u64::from(u32_at(bytes, 8)) | u64::from(u32_at(bytes, 12)) << 32,
            direct: core::array::from_fn(|n| u32_at(bytes, 16 + 4 * n)),
            indirect: u32_at(bytes, 64),
        };
        let mut blocks = node.direct.iter().chain([&node.indirect]);
        let is_sound = blocks.all(|&b| b == 0 || self.is_data(b)) && node.size <= MAX_FILE;
        if !is_sound {
            return Err(self.fail());
        }
        Ok(node)
    }

    fn set_node(&mut self, number: u32, node: &Node) -> Result<(), Error> {
        let block = self.change(NODES + number / PER_BLOCK as u32)?;
        let at = number as usize % PER_BLOCK * NODE_LEN;
        let bytes = &mut block[at..at + NODE_LEN];
        bytes.fill(0);
        bytes[..4].copy_from_slice(&node.kind.map_or(0, |k| k as u32).to_le_bytes());
        bytes[8..16].copy_from_slice(&node.size.to_le_bytes());
        for (bytes, block) in bytes[16..64].as_chunks_mut().0.iter_mut().zip(node.direct) {
            *bytes = block.to_le_bytes();
        }
        bytes[64..68].copy_from_slice(&node.indirect.to_le_bytes());
        Ok(())
    }

    pub(super) fn make_root(&mut self) -> Result<(), Error> {
        let root = Node {
            kind: Some(Kind::Directory),
            size: 0,
            direct: [0; DIRECT],
            indirect: 0,
        };
        self.set_node(ROOT, &root)
    }

    /// So many that all blocks are used up before all nodes are.
    fn node_cost(&self) -> u64 {
        self.blocks.div_ceil(COUNT).into()
    }

    /// How many bytes can be used in total, whether for contents or for nodes.
    pub fn available(&mut self) -> Result<u64, Error> {
        let mut nodes = 0;
        for number in ROOT + 1..COUNT {
            nodes += u64::from(self.node(number)?.kind.is_none());
        }
        Ok((nodes * self.node_cost()).min(self.free.into()) * BLOCK as u64)
    }

    fn free_node(&mut self) -> Result<u32, Error> {
        for number in ROOT + 1..COUNT {
            if self.node(number)?.kind.is_none() {
                return Ok(number);
            }
        }
        Err(Error::NoSpace)
    }

    /// One whose contents are the caller's to change. Those of directories are not, or files
    /// would lose their names, and what is in no directory would lose its blocks.
    fn file(&mut self, number: u32) -> Result<Node, Error> {
        let node = self.node(number)?;
        match node.kind {
            Some(Kind::File) => Ok(node),
            Some(Kind::Directory) => Err(Error::IsDirectory),
            None => Err(Error::NotFound),
        }
    }

    /// Block `n` of a file, or `None` for a hole.
    fn block_of(&mut self, node: &Node, n: usize) -> Result<Option<u32>, Error> {
        let block = if let Some(&block) = node.direct.get(n) {
            block
        } else if node.indirect == 0 || n - DIRECT >= INDIRECT {
            0
        } else {
            let slot = self.load(node.indirect)?;
            u32_at(&self.slots[slot].data, 4 * (n - DIRECT))
        };
        if block != 0 && !self.is_data(block) {
            return Err(self.fail());
        }
        Ok((block != 0).then_some(block))
    }

    /// The same, and fill the hole.
    fn block_for(&mut self, node: &mut Node, n: usize) -> Result<u32, Error> {
        if let Some(block) = self.block_of(node, n)? {
            return Ok(block);
        }
        if n >= DIRECT && node.indirect == 0 {
            node.indirect = self.allocate()?;
        }
        let block = self.allocate()?;
        match node.direct.get_mut(n) {
            Some(place) => *place = block,
            None => {
                let at = 4 * (n - DIRECT);
                let numbers = self.change(node.indirect)?;
                numbers[at..at + 4].copy_from_slice(&block.to_le_bytes());
            }
        }
        Ok(block)
    }

    /// How many blocks have to be allocated to write from `offset` to `end`.
    fn missing(&mut self, node: &Node, offset: u64, end: u64) -> Result<u64, Error> {
        let mut missing = 0;
        let range = offset as usize / BLOCK..blocks_of(end);
        if range.end > DIRECT && node.indirect == 0 {
            missing += 1;
        }
        for n in range {
            missing += u64::from(self.block_of(node, n)?.is_none());
        }
        Ok(missing)
    }

    /// Fails unless there is room for `blocks` more, and they are permitted.
    fn check_room(&self, blocks: u64, limit: u64) -> Result<(), Error> {
        if blocks > limit {
            Err(Error::Quota)
        } else if blocks > self.free.into() {
            Err(Error::NoSpace)
        } else {
            Ok(())
        }
    }

    // Contents.

    /// Returns the kind of a node, and its size.
    pub fn stat(&mut self, number: u32) -> Result<(Kind, u64), Error> {
        let node = self.node(number)?;
        let kind = node.kind.ok_or(Error::NotFound)?;
        Ok((kind, node.size))
    }

    /// Returns how much there was.
    pub fn read(&mut self, number: u32, offset: u64, into: &mut [u8]) -> Result<usize, Error> {
        let node = self.node(number)?;
        if node.kind.is_none() {
            return Err(Error::NotFound);
        }
        let left = node.size.saturating_sub(offset);
        let len = usize::try_from(left).map_or(into.len(), |left| left.min(into.len()));
        let mut done = 0;
        while done < len {
            let at = offset as usize + done;
            let start = at % BLOCK;
            let part = &mut into[done..len.min(done + BLOCK - start)];
            match self.block_of(&node, at / BLOCK)? {
                Some(block) => {
                    let slot = self.load(block)?;
                    part.copy_from_slice(&self.slots[slot].data[start..start + part.len()]);
                }
                None => part.fill(0),
            }
            done += part.len();
        }
        Ok(len)
    }

    /// Write at most [`BLOCK`] bytes, all or none. `limit` is how many blocks this may add.
    pub fn write(
        &mut self,
        number: u32,
        offset: u64,
        data: &[u8],
        limit: u64,
    ) -> Result<Space, Error> {
        if data.len() > BLOCK {
            return Err(Error::TooLong);
        }
        self.begin()?;
        let mut node = self.file(number)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(Error::TooLong)?;
        if end > MAX_FILE {
            return Err(Error::TooLong);
        }
        if data.is_empty() {
            return Ok(Space::default());
        }
        let missing = self.missing(&node, offset, end)?;
        self.check_room(missing, limit)?;
        if end > node.size {
            self.clear_after(&node, node.size)?;
        }
        let mut done = 0;
        while done < data.len() {
            let at = offset as usize + done;
            let start = at % BLOCK;
            let part = &data[done..data.len().min(done + BLOCK - start)];
            let block = self.block_for(&mut node, at / BLOCK)?;
            self.change(block)?[start..start + part.len()].copy_from_slice(part);
            done += part.len();
        }
        node.size = node.size.max(end);
        self.set_node(number, &node)?;
        Ok(Space {
            allocated: missing,
            released: 0,
        })
    }

    /// Make a file shorter, or longer with zeros.
    pub fn truncate(&mut self, number: u32, size: u64) -> Result<Space, Error> {
        if size > MAX_FILE {
            return Err(Error::TooLong);
        }
        self.begin()?;
        let mut node = self.file(number)?;
        let released = self.shrink(&mut node, size)?;
        if size > node.size {
            self.clear_after(&node, node.size)?;
        }
        node.size = size;
        self.set_node(number, &node)?;
        Ok(Space {
            allocated: 0,
            released,
        })
    }

    /// Release all blocks after `size`. Returns how many.
    fn shrink(&mut self, node: &mut Node, size: u64) -> Result<u64, Error> {
        let mut released = 0;
        for n in blocks_of(size)..blocks_of(node.size) {
            if let Some(block) = self.block_of(node, n)? {
                self.release(block)?;
                released += 1;
                match node.direct.get_mut(n) {
                    Some(place) => *place = 0,
                    None => {
                        let at = 4 * (n - DIRECT);
                        self.change(node.indirect)?[at..at + 4].fill(0);
                    }
                }
            }
        }
        if blocks_of(size) <= DIRECT && node.indirect != 0 {
            self.release(node.indirect)?;
            node.indirect = 0;
            released += 1;
        }
        // What is cut off must not come back if the file gets longer again.
        if size < node.size {
            self.clear_after(node, size)?;
        }
        Ok(released)
    }

    /// Have only zeros after `end` in the block that it is in, so that nothing else becomes
    /// part of the file when it gets longer. Files that were made here have nothing there, but
    /// a disk can be from somewhere else, and what is there says nothing about whether it is
    /// intact. If there are only zeros, nothing changes.
    fn clear_after(&mut self, node: &Node, end: u64) -> Result<(), Error> {
        let kept = end as usize % BLOCK;
        if kept == 0 {
            return Ok(());
        }
        let Some(block) = self.block_of(node, end as usize / BLOCK)? else {
            return Ok(());
        };
        let slot = self.load(block)?;
        if self.slots[slot].data[kept..].iter().any(|&b| b != 0) {
            self.change(block)?[kept..].fill(0);
        }
        Ok(())
    }

    // Directories.

    fn directory(&mut self, number: u32) -> Result<Node, Error> {
        let node = self.node(number)?;
        match node.kind {
            // Entries are whole, or the next one would not fit into its block.
            Some(Kind::Directory)
                if node.size <= MAX_DIRECTORY && node.size.is_multiple_of(ENTRY as u64) =>
            {
                Ok(node)
            }
            Some(Kind::File) => Err(Error::NotDirectory),
            _ => Err(self.fail()),
        }
    }

    fn entry(&mut self, node: &Node, at: u64) -> Result<(u32, usize, [u8; MAX_NAME]), Error> {
        let Some(block) = self.block_of(node, at as usize / BLOCK)? else {
            return Err(self.fail());
        };
        let slot = self.load(block)?;
        let bytes = &self.slots[slot].data[at as usize % BLOCK..][..ENTRY];
        let (number, len) = (u32_at(bytes, 0), usize::from(bytes[4]));
        let name = *bytes[5..].first_chunk().expect("inside of the entry");
        if number >= COUNT || len > MAX_NAME {
            return Err(self.fail());
        }
        Ok((number, len, name))
    }

    /// Where the entry is that `is_it` is true for, and its node.
    fn search(
        &mut self,
        node: &Node,
        mut is_it: impl FnMut(u32, &[u8]) -> bool,
    ) -> Result<Option<(u64, u32)>, Error> {
        for at in (0..node.size).step_by(ENTRY) {
            let (number, len, name) = self.entry(node, at)?;
            if is_it(number, &name[..len]) {
                return Ok(Some((at, number)));
            }
        }
        Ok(None)
    }

    fn child(&mut self, directory: u32, name: &[u8]) -> Result<Option<(u64, u32)>, Error> {
        let node = self.directory(directory)?;
        self.search(&node, |number, other| number != 0 && other == name)
    }

    /// The node at `path`.
    pub fn lookup(&mut self, path: &[u8]) -> Result<u32, Error> {
        let mut number = ROOT;
        for part in parts(path)? {
            let found = self.child(number, part)?;
            number = found.ok_or(Error::NotFound)?.1;
        }
        Ok(number)
    }

    fn set_entry(
        &mut self,
        directory: u32,
        at: u64,
        number: u32,
        name: &[u8],
    ) -> Result<(), Error> {
        let mut node = self.directory(directory)?;
        let block = self.block_for(&mut node, at as usize / BLOCK)?;
        let entry = &mut self.change(block)?[at as usize % BLOCK..][..ENTRY];
        entry.fill(0);
        if number != 0 {
            entry[..4].copy_from_slice(&number.to_le_bytes());
            entry[4] = name.len() as u8;
            entry[5..5 + name.len()].copy_from_slice(name);
        }
        node.size = node.size.max(at + ENTRY as u64);
        self.set_node(directory, &node)
    }

    /// Where a new entry can go, and how many blocks that takes.
    fn vacancy(&mut self, directory: u32) -> Result<(u64, u64), Error> {
        let node = self.directory(directory)?;
        if let Some((at, _)) = self.search(&node, |number, _| number == 0)? {
            return Ok((at, 0));
        }
        if node.size >= MAX_DIRECTORY {
            return Err(Error::NoSpace);
        }
        Ok((node.size, u64::from(node.size.is_multiple_of(BLOCK as u64))))
    }

    /// Make an empty file or directory. Returns its node.
    pub fn create(&mut self, path: &[u8], kind: Kind, limit: u64) -> Result<(u32, Space), Error> {
        self.begin()?;
        let (parent, name) = split(path)?;
        let parent = self.lookup(parent)?;
        if self.child(parent, name)?.is_some() {
            return Err(Error::Exists);
        }
        let number = self.free_node()?;
        let (at, blocks) = self.vacancy(parent)?;
        let cost = self.node_cost();
        self.check_room(blocks, limit.saturating_sub(cost))?;
        if limit < cost {
            return Err(Error::Quota);
        }
        let node = Node {
            kind: Some(kind),
            size: 0,
            direct: [0; DIRECT],
            indirect: 0,
        };
        self.set_node(number, &node)?;
        self.set_entry(parent, at, number, name)?;
        let space = Space {
            allocated: blocks + cost,
            released: 0,
        };
        Ok((number, space))
    }

    /// Remove a file or an empty directory.
    pub fn unlink(&mut self, path: &[u8]) -> Result<Space, Error> {
        self.begin()?;
        let (parent, name) = split(path)?;
        let parent = self.lookup(parent)?;
        let (at, number) = self.child(parent, name)?.ok_or(Error::NotFound)?;
        let node = self.node(number)?;
        if node.kind == Some(Kind::Directory)
            && self.search(&node, |number, _| number != 0)?.is_some()
        {
            return Err(Error::NotEmpty);
        }
        self.set_entry(parent, at, 0, b"")?;
        self.remove_node(number)
    }

    fn remove_node(&mut self, number: u32) -> Result<Space, Error> {
        let mut node = self.node(number)?;
        let released = self.shrink(&mut node, 0)?;
        let nothing = Node {
            kind: None,
            size: 0,
            direct: [0; DIRECT],
            indirect: 0,
        };
        self.set_node(number, &nothing)?;
        Ok(Space {
            allocated: 0,
            released: released + self.node_cost(),
        })
    }

    /// Give a file another path. If there is a file already, this one takes its place, and
    /// at no time is there none.
    pub fn rename(&mut self, old: &[u8], new: &[u8], limit: u64) -> Result<Space, Error> {
        self.begin()?;
        let (old_parent, old_name) = split(old)?;
        let (new_parent, new_name) = split(new)?;
        let old_parent = self.lookup(old_parent)?;
        let new_parent = self.lookup(new_parent)?;
        let (old_at, number) = self.child(old_parent, old_name)?.ok_or(Error::NotFound)?;
        if self.node(number)?.kind != Some(Kind::File) {
            return Err(Error::IsDirectory);
        }
        let space = match self.child(new_parent, new_name)? {
            Some((_, other)) if other == number => return Ok(Space::default()),
            Some((at, other)) => {
                if self.node(other)?.kind != Some(Kind::File) {
                    return Err(Error::IsDirectory);
                }
                self.set_entry(new_parent, at, number, new_name)?;
                self.remove_node(other)?
            }
            // The same entry gets another name, so that there is room even if the directory
            // is full.
            None if new_parent == old_parent => {
                self.set_entry(old_parent, old_at, number, new_name)?;
                return Ok(Space::default());
            }
            None => {
                let (at, blocks) = self.vacancy(new_parent)?;
                self.check_room(blocks, limit)?;
                self.set_entry(new_parent, at, number, new_name)?;
                Space {
                    allocated: blocks,
                    released: 0,
                }
            }
        };
        self.set_entry(old_parent, old_at, 0, b"")?;
        Ok(space)
    }

    /// The next entry of a directory, from the position `from` on.
    pub fn list(&mut self, directory: u32, from: u64) -> Result<Option<Listing>, Error> {
        // Whoever still has the number of one that was removed has done nothing wrong.
        if self.node(directory)?.kind.is_none() {
            return Err(Error::NotFound);
        }
        let node = self.directory(directory)?;
        let Some(from) = from.checked_next_multiple_of(ENTRY as u64) else {
            return Ok(None);
        };
        for at in (from..node.size).step_by(ENTRY) {
            let (number, len, name) = self.entry(&node, at)?;
            if number != 0 {
                let next = at + ENTRY as u64;
                return Ok(Some(Listing { name, len, next }));
            }
        }
        Ok(None)
    }

    /// Whether the entry at `at` has a name that a path can have, and none before it has the
    /// same, so that a lookup finds this one.
    fn can_find(&mut self, node: &Node, at: u64, name: &[u8]) -> Result<bool, Error> {
        if !is_name(name) {
            return Ok(false);
        }
        // Block by block, as finding a block takes longer than looking through it.
        for start in (0..at).step_by(BLOCK) {
            let Some(block) = self.block_of(node, start as usize / BLOCK)? else {
                return Ok(false);
            };
            let slot = self.load(block)?;
            let len = BLOCK.min((at - start) as usize);
            let is_same = |e: &[u8; ENTRY]| {
                u32_at(e, 0) != 0 && e[4] as usize == name.len() && e[5..].starts_with(name)
            };
            let (entries, _) = self.slots[slot].data[..len].as_chunks::<ENTRY>();
            if entries.iter().any(is_same) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether everything fits together: each block that is in use belongs to exactly one
    /// file, and each file to exactly one directory, where a path from the root leads to it
    /// that is short enough to be used. Nothing is trusted before that.
    pub fn check(&mut self) -> Result<(), Error> {
        let mut used = [0_u8; BLOCK];
        for block in 0..DATA as usize {
            used[block / 8] |= 1 << (block % 8);
        }
        if self.node(ROOT)?.kind != Some(Kind::Directory) {
            return Err(self.fail());
        }
        // The directory of each node, and the length of its name there.
        let mut parents = [0_u16; COUNT as usize];
        let mut name_lens = [0_u8; COUNT as usize];
        for number in ROOT..COUNT {
            let node = self.node(number)?;
            let Some(kind) = node.kind else { continue };
            let mut is_sound = true;
            // Returns whether nobody else has it.
            let mut take = |block: u32| {
                let (byte, bit) = (block as usize / 8, 1 << (block % 8));
                let is_new = used[byte] & bit == 0;
                used[byte] |= bit;
                is_new
            };
            if node.indirect != 0 {
                is_sound &= take(node.indirect);
            }
            // Blocks after the end would be lost.
            for n in 0..DIRECT + INDIRECT {
                if n >= DIRECT && node.indirect == 0 {
                    break;
                }
                if let Some(block) = self.block_of(&node, n)? {
                    is_sound &= take(block) && n < blocks_of(node.size);
                }
            }
            if !is_sound {
                return Err(self.fail());
            }
            if kind == Kind::Directory {
                let node = self.directory(number)?;
                for at in (0..node.size).step_by(ENTRY) {
                    let (child, len, name) = self.entry(&node, at)?;
                    if child == 0 {
                        continue;
                    }
                    let parent = &mut parents[child as usize];
                    let is_only_one = *parent == 0;
                    *parent = number as u16;
                    name_lens[child as usize] = len as u8;
                    if !is_only_one || !self.can_find(&node, at, &name[..len])? {
                        return Err(self.fail());
                    }
                }
            }
        }
        for number in ROOT..COUNT {
            let is_there = number != ROOT && self.node(number)?.kind.is_some();
            // Without a path, there is a circle, which has no end.
            let mut at = number;
            let mut steps = 0;
            // Each name has a slash before it.
            let mut path_len = 0;
            while at != ROOT && at != 0 && steps < COUNT {
                path_len += 1 + usize::from(name_lens[at as usize]);
                at = parents[at as usize].into();
                steps += 1;
            }
            let has_parent = parents[number as usize] != 0;
            let can_be_named = at == ROOT && path_len <= MAX_PATH;
            if has_parent != is_there || is_there && !can_be_named {
                return Err(self.fail());
            }
        }
        let slot = self.load(super::BITMAP)?;
        if self.slots[slot].data != used {
            return Err(self.fail());
        }
        debug_assert!(self.slots[slot].state != State::Empty);
        Ok(())
    }
}
