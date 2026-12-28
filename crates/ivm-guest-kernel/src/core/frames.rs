// SPDX-License-Identifier: Apache-2.0
//! Physical memory, in frames of 4 KiB.
//!
//! Each frame has one owner at a time: nobody, the kernel, or a process. All frames of a
//! process are returned at once when it ends, by their owner and not by what the process
//! has mapped, so none can be lost or freed twice.

pub const FRAME: u64 = 4096;
/// The most that can be managed: 128 MiB.
pub const MAX_FRAMES: usize = 32768;

/// Who has a frame. Processes start at 1.
pub type Owner = u8;
pub const NOBODY: Owner = 0;
pub const KERNEL: Owner = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// This is not the address of a frame.
    Outside,
    /// It belongs to somebody else, or to nobody.
    NotOwner,
}

pub struct Frames {
    base: u64,
    count: usize,
    free: usize,
    /// Where to look for the next free one.
    next: usize,
    owners: [Owner; MAX_FRAMES],
}

impl Default for Frames {
    fn default() -> Self {
        Self::new()
    }
}

impl Frames {
    /// Without any memory.
    pub const fn new() -> Self {
        Self {
            base: 0,
            count: 0,
            free: 0,
            next: 0,
            owners: [NOBODY; MAX_FRAMES],
        }
    }

    /// Manage the `len` bytes at `base`. What does not fit into [`MAX_FRAMES`] is not used.
    /// Everybody loses what they have had before.
    ///
    /// The memory may end with the last address that there is. If it is said to go on after
    /// that, the length is wrong, and the frame with the last address is not used.
    pub fn manage(&mut self, base: u64, len: u64) {
        const ALL: u128 = 1 << u64::BITS;
        // The end of the last frame is no address any more.
        let end = match u128::from(base) + u128::from(len) {
            end @ ..=ALL => end,
            _ => ALL - 1,
        };
        let start = u128::from(base).next_multiple_of(FRAME.into());
        let count = end.saturating_sub(start) / u128::from(FRAME);
        // If no frame starts at `base` or after it, there are none, wherever they would be.
        self.base = u64::try_from(start).unwrap_or(0);
        self.count = usize::try_from(count).map_or(MAX_FRAMES, |n| n.min(MAX_FRAMES));
        self.free = self.count;
        self.next = 0;
        self.owners.fill(NOBODY);
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn free(&self) -> usize {
        self.free
    }

    fn address(&self, index: usize) -> u64 {
        self.base + index as u64 * FRAME
    }

    fn index(&self, frame: u64) -> Result<usize, FrameError> {
        let offset = frame.checked_sub(self.base).ok_or(FrameError::Outside)?;
        let index = usize::try_from(offset / FRAME).map_err(|_| FrameError::Outside)?;
        if !offset.is_multiple_of(FRAME) || index >= self.count {
            return Err(FrameError::Outside);
        }
        Ok(index)
    }

    /// A frame that was free. Its contents are whatever they were.
    pub fn allocate(&mut self, owner: Owner) -> Option<u64> {
        self.allocate_run(owner, 1)
    }

    /// `count` frames next to each other.
    pub fn allocate_run(&mut self, owner: Owner, count: usize) -> Option<u64> {
        if owner == NOBODY || count == 0 || count > self.free {
            return None;
        }
        let start = self
            .find(self.next, count)
            .or_else(|| self.find(0, count))?;
        self.owners[start..start + count].fill(owner);
        self.free -= count;
        self.next = start + count;
        Some(self.address(start))
    }

    fn find(&self, from: usize, count: usize) -> Option<usize> {
        let mut run = 0;
        let owners = self.owners[..self.count].iter().enumerate();
        for (index, &owner) in owners.skip(from) {
            run = if owner == NOBODY { run + 1 } else { 0 };
            if run == count {
                return Some(index + 1 - count);
            }
        }
        None
    }

    pub fn owner(&self, frame: u64) -> Result<Owner, FrameError> {
        self.index(frame).map(|index| self.owners[index])
    }

    /// Return a frame that `owner` has.
    pub fn release(&mut self, owner: Owner, frame: u64) -> Result<(), FrameError> {
        let index = self.index(frame)?;
        if owner == NOBODY || self.owners[index] != owner {
            return Err(FrameError::NotOwner);
        }
        self.owners[index] = NOBODY;
        self.free += 1;
        self.next = self.next.min(index);
        Ok(())
    }

    /// Return everything that `owner` has. Calls `each` with every frame before. Returns how
    /// many there were.
    pub fn release_all(&mut self, owner: Owner, mut each: impl FnMut(u64)) -> usize {
        if owner == NOBODY {
            return 0;
        }
        let mut released = 0;
        for index in 0..self.count {
            if self.owners[index] == owner {
                each(self.address(index));
                self.owners[index] = NOBODY;
                self.next = self.next.min(index);
                released += 1;
            }
        }
        self.free += released;
        released
    }

    pub fn owned_by(&self, owner: Owner) -> usize {
        let all = &self.owners[..self.count];
        all.iter().filter(|&&o| o == owner).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    #[test]
    fn the_last_frame_of_the_address_space_can_be_used() {
        let last = u64::MAX - (FRAME - 1);
        let mut frames = Box::new(Frames::new());
        frames.manage(last, FRAME);
        assert_eq!((frames.count(), frames.free()), (1, 1));
        assert_eq!(frames.allocate(1), Some(last));
        assert_eq!(frames.allocate(1), None);
        assert_eq!(frames.owner(last), Ok(1));
        assert_eq!(frames.release(1, last), Ok(()));

        frames.manage(last - FRAME, 2 * FRAME);
        assert_eq!(frames.allocate_run(1, 2), Some(last - FRAME));
        // One byte less, and it is not there as a whole. One more, and the length is wrong.
        for len in [FRAME - 1, FRAME + 1] {
            frames.manage(last, len);
            assert_eq!(frames.count(), 0, "{len}");
        }
        frames.manage(last + 1, FRAME - 1);
        assert_eq!((frames.count(), frames.allocate(1)), (0, None));
        assert_eq!(frames.owner(0), Err(FrameError::Outside));
    }
}
