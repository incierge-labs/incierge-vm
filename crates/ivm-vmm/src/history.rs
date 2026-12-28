// SPDX-License-Identifier: Apache-2.0
//! Which pages of RAM differ between two moments in the life of a machine.
//!
//! The guest cannot write to any page of RAM after a checkpoint. When it tries to, the
//! access traps, and the page is noted in the [`DirtyLog`] and made writable. So only
//! the first store to each page costs an exit, and nothing here has a size that depends
//! on how much RAM there is.
//!
//! When the next checkpoint is taken, what was noted becomes the step between the two
//! [`Moment`]s. The moments of a machine and of its branches form a tree, and the pages
//! that can differ between any two of them are those of the steps on the way.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::sync::Arc;

/// So many pages, of which it is noted together what is known.
pub(crate) const BLOCK: usize = u64::BITS as usize;

/// The number of a region, and that of a block in it.
pub(crate) type Block = (usize, usize);

/// Pages, given by a bit for each in its block, in order.
pub(crate) type Pages = BTreeMap<Block, u64>;

/// How long the way back can get, in moments and in changed blocks. After that a new tree
/// begins, so that a machine that saves itself forever does not use up the host.
const MAX_STEPS: usize = 1024;
const MAX_CHANGES: usize = 1 << 16;

/// Names the contents of RAM at some moment, within this process.
#[derive(Clone)]
pub(crate) struct Moment(Arc<Node>);

struct Node {
    /// The moment before, and the pages that were changed since.
    before: Option<(Moment, Vec<(Block, u64)>)>,
    /// From here to the root.
    steps: usize,
    changes: usize,
}

impl Moment {
    /// One of which nothing is known.
    pub fn new() -> Self {
        Self(Arc::new(Node {
            before: None,
            steps: 0,
            changes: 0,
        }))
    }

    fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// When `changed` have changed since this.
    fn then(&self, changed: Vec<(Block, u64)>) -> Self {
        let steps = self.0.steps + 1;
        let changes = self.0.changes + changed.len();
        if steps > MAX_STEPS || changes > MAX_CHANGES {
            return Self::new();
        }
        Self(Arc::new(Node {
            before: Some((self.clone(), changed)),
            steps,
            changes,
        }))
    }

    /// Add all pages that can differ between the two to `pages`. Returns `false` if that
    /// is not known.
    fn difference(&self, other: &Self, pages: &mut Pages) -> bool {
        let (mut a, mut b) = (self, other);
        while !a.is(b) {
            // Where the ways meet is as far from the root on both.
            if a.0.steps < b.0.steps {
                (a, b) = (b, a);
            }
            let Some((before, changed)) = &a.0.before else {
                return false;
            };
            add(pages, changed.iter().copied());
            a = before;
        }
        true
    }
}

fn add(pages: &mut Pages, more: impl Iterator<Item = (Block, u64)>) {
    for (block, bits) in more {
        *pages.entry(block).or_default() |= bits;
    }
}

/// What is known about the pages of a block, with a bit for each.
#[derive(Clone, Copy, Default)]
struct State {
    /// It was changed since the moment.
    dirty: u64,
    /// The guest can write to it without the host noticing. It is also dirty.
    open: u64,
}

/// Which pages were changed since a moment.
pub(crate) struct DirtyLog {
    since: Moment,
    /// Of all blocks with a dirty page.
    blocks: HashMap<Block, State>,
}

impl DirtyLog {
    pub fn new(since: Moment) -> Self {
        Self {
            since,
            blocks: HashMap::new(),
        }
    }

    fn state(&mut self, region: usize, page: usize) -> (&mut State, u64) {
        let state = self.blocks.entry((region, page / BLOCK)).or_default();
        (state, 1 << (page % BLOCK))
    }

    /// The host changes the page.
    pub fn mark(&mut self, region: usize, page: usize) {
        let (state, bit) = self.state(region, page);
        state.dirty |= bit;
    }

    /// The guest can write to the page from now on.
    pub fn open(&mut self, region: usize, page: usize) {
        let (state, bit) = self.state(region, page);
        state.dirty |= bit;
        state.open |= bit;
    }

    pub fn is_open(&self, region: usize, page: usize) -> bool {
        let state = self.blocks.get(&(region, page / BLOCK));
        state.is_some_and(|s| s.open & 1 << (page % BLOCK) != 0)
    }

    /// The guest traps again on its next store to any page of the first `count` regions.
    pub fn close_regions(&mut self, count: usize) {
        for ((region, _), state) in &mut self.blocks {
            if *region < count {
                state.open = 0;
            }
        }
    }

    /// The same for all blocks in `pages` of a region, which are whole ones.
    pub fn close_blocks(&mut self, region: usize, pages: &Range<usize>) {
        for block in pages.start / BLOCK..pages.end.div_ceil(BLOCK) {
            if let Some(state) = self.blocks.get_mut(&(region, block)) {
                state.open = 0;
            }
        }
    }

    /// Have `close` take the right to write to all open pages away, given a region, the
    /// first page and how many. If it fails, those that it was not called for stay open.
    pub fn close<E>(
        &mut self,
        mut close: impl FnMut(usize, usize, usize) -> Result<(), E>,
    ) -> Result<(), E> {
        let is_open = |(_, state): &(&Block, &State)| state.open != 0;
        let open = self.blocks.iter().filter(is_open);
        let mut blocks: Vec<Block> = open.map(|(&block, _)| block).collect();
        blocks.sort_unstable();
        let mut at = 0;
        while at < blocks.len() {
            let (region, first) = blocks[at];
            let open = self.blocks[&blocks[at]].open;
            // Most often whole blocks one after the other.
            let is_full = |(n, block): &(usize, &Block)| {
                **block == (region, first + n) && self.blocks[block].open == u64::MAX
            };
            let full = blocks[at..].iter().enumerate().take_while(is_full).count();
            if full > 0 {
                close(region, first * BLOCK, full * BLOCK)?;
                for block in &blocks[at..at + full] {
                    self.blocks.entry(*block).or_default().open = 0;
                }
                at += full;
                continue;
            }
            let start = open.trailing_zeros();
            let count = (open >> start).trailing_ones();
            close(region, first * BLOCK + start as usize, count as usize)?;
            // It is not all of them.
            let closed = ((1 << count) - 1) << start;
            let left = self.blocks.entry(blocks[at]).or_default();
            left.open &= !closed;
            if left.open == 0 {
                at += 1;
            }
        }
        Ok(())
    }

    fn dirty(&self) -> impl Iterator<Item = (Block, u64)> {
        self.blocks
            .iter()
            .map(|(&block, state)| (block, state.dirty))
    }

    /// How many pages are dirty.
    pub fn len(&self) -> usize {
        self.dirty()
            .map(|(_, bits)| bits.count_ones() as usize)
            .sum()
    }

    /// This moment, as one that comes after the last.
    pub fn now(&self) -> Moment {
        self.since.then(self.dirty().collect())
    }

    /// The pages that can differ from those at `moment`, if that is known.
    pub fn difference(&self, moment: &Moment) -> Option<Pages> {
        let mut pages = Pages::new();
        if !self.since.difference(moment, &mut pages) {
            return None;
        }
        add(&mut pages, self.dirty());
        Some(pages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(from: &Moment, pages: &[usize]) -> Moment {
        let mut log = DirtyLog::new(from.clone());
        pages.iter().for_each(|&page| log.mark(0, page));
        assert_eq!(log.len(), pages.len());
        log.now()
    }

    fn between(a: &Moment, b: &Moment) -> Option<Vec<usize>> {
        let pages = DirtyLog::new(a.clone()).difference(b)?;
        let of_block = |(&(_, block), &bits): (&Block, &u64)| {
            let set = (0..BLOCK).filter(move |n| bits & 1 << n != 0);
            set.map(move |n| block * BLOCK + n)
        };
        Some(pages.iter().flat_map(of_block).collect())
    }

    #[test]
    fn the_difference_is_what_changed_on_the_way() {
        let root = Moment::new();
        let a = step(&root, &[1, 200]);
        let b = step(&a, &[200, 201]);
        let c = step(&a, &[4]);
        let d = step(&c, &[63, 64]);
        for (x, y, pages) in [
            (&a, &a, vec![]),
            (&root, &b, vec![1, 200, 201]),
            (&b, &a, vec![200, 201]),
            (&b, &d, vec![4, 63, 64, 200, 201]),
        ] {
            assert_eq!(between(x, y), Some(pages.clone()));
            assert_eq!(between(y, x), Some(pages));
        }
        // Control: of others nothing is known.
        assert_eq!(between(&b, &Moment::new()), None);
        assert_eq!(between(&Moment::new(), &root), None);
    }

    #[test]
    fn histories_do_not_grow_forever() {
        let first = Moment::new();
        let mut last = first.clone();
        for n in 0..3 * MAX_STEPS {
            last = step(&last, &[n]);
            assert!(last.0.steps <= MAX_STEPS);
        }
        assert_eq!(between(&first, &last), None);
        let many: Vec<_> = (0..=MAX_CHANGES / 2).map(|n| n * BLOCK).collect();
        let once = step(&first, &many);
        assert_eq!(between(&once, &first), Some(many.clone()));
        assert_eq!(between(&step(&once, &many), &once), None);
    }

    #[test]
    fn each_open_page_is_closed_once_and_only_if_that_works() {
        let mut log = DirtyLog::new(Moment::new());
        let open = [0, 1, 5, 63, 64, 130]
            .into_iter()
            .chain(192..320)
            .chain([320, 400]);
        let open: Vec<usize> = open.collect();
        open.iter().for_each(|&page| log.open(0, page));
        log.open(1, 3);
        log.mark(0, 2);
        let all = open.len() + 2;
        let mut closed = Vec::new();
        let mut calls = 0;
        // Every other call fails.
        while log
            .close(|region, first, count| {
                calls += 1;
                if calls % 2 == 0 {
                    return Err(());
                }
                closed.extend((first..first + count).map(|page| (region, page)));
                Ok(())
            })
            .is_err()
        {
            for &page in &open {
                assert_eq!(log.is_open(0, page), !closed.contains(&(0, page)));
            }
        }
        let mut expected: Vec<_> = open.iter().map(|&page| (0, page)).collect();
        expected.push((1, 3));
        assert_eq!(closed, expected);
        assert_eq!(log.len(), all, "they stay dirty");
    }
}
