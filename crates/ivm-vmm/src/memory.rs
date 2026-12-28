// SPDX-License-Identifier: Apache-2.0
//! Host memory that backs guest RAM.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::ops::Range;
use std::ptr::{self, NonNull};

use rustix::mm::{MapFlags, ProtFlags, mmap_anonymous, munmap};

use crate::error::{Error, Result};
use crate::mach::{self, MemoryEntry};
use crate::sys;

/// Granule of guest memory mappings: the page size of Apple silicon.
pub const PAGE_SIZE: usize = 16 << 10;

/// Page-aligned memory of its own: anonymous and zeroed, a copy of other memory,
/// or of a file.
///
/// Its contents are only ever copied in and out, never borrowed, because the
/// guest changes them behind the compiler's back.
pub struct HostPages {
    ptr: NonNull<u8>,
    len: usize,
    /// Pages that do not exist yet are zero, rather than in a file or unknown.
    zero_fill: bool,
}

impl HostPages {
    /// `len` must be a nonzero multiple of [`PAGE_SIZE`].
    pub fn new(len: usize) -> Result<Self> {
        // SAFETY: a new anonymous mapping at an address the kernel picks
        // cannot affect existing memory.
        let ptr = unsafe {
            mmap_anonymous(
                ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        }
        .map_err(|errno| Error::Allocation(errno.into()))?;
        let ptr = NonNull::new(ptr.cast()).expect("mmap does not return null");
        Ok(Self {
            ptr,
            len,
            zero_fill: true,
        })
    }

    /// A copy of the current contents. The kernel shares the pages and copies
    /// one only when either side, be it host or guest, writes to it.
    pub fn snapshot(&self) -> Result<Self> {
        // SAFETY: this is the page-aligned mapping made by `new` or `snapshot`.
        let ptr = unsafe { sys::clone_pages(self.as_ptr(), self.len) }.map_err(Error::Snapshot)?;
        let ptr = NonNull::new(ptr).expect("the zero page is never mapped");
        Ok(Self {
            ptr,
            len: self.len,
            zero_fill: self.zero_fill,
        })
    }

    /// The memory of a part, which consists of whole pages, itself. It keeps that memory if
    /// the part is [replaced](Self::replace), which is the only thing that may happen to
    /// this as long as the result exists. That takes much less time than a copy, for which
    /// the kernel has to write-protect every page.
    ///
    /// # Safety
    /// The alias must remain local to the rollback operation. The caller must
    /// exclude concurrent access through either mapping until it is dropped.
    pub unsafe fn keep(&mut self, part: Range<usize>) -> Result<Self> {
        // SAFETY: this is a page-aligned part of the mapping.
        let ptr = unsafe { sys::alias_pages(self.at(part.start), self.checked_len(&part)) };
        let ptr = NonNull::new(ptr.map_err(Error::Snapshot)?);
        Ok(Self {
            ptr: ptr.expect("the zero page is never mapped"),
            len: part.len(),
            zero_fill: self.zero_fill,
        })
    }

    /// Replace a part, which consists of whole pages, by a copy-on-write copy of what is
    /// at `offset` in `source`. The guest must have no access to it. If this fails,
    /// nothing has changed.
    pub fn replace(&mut self, part: Range<usize>, source: &Self, offset: usize) -> Result<()> {
        let len = self.checked_len(&part);
        source.check(offset, len);
        // SAFETY: both ranges were just checked, consist of whole pages, and are of
        // different mappings. There are no references into either.
        unsafe { sys::replace_pages(self.at(part.start), source.at(offset), len) }
            .map_err(Error::Snapshot)?;
        self.zero_fill &= source.zero_fill;
        Ok(())
    }

    fn checked_len(&self, part: &Range<usize>) -> usize {
        self.check(part.start, part.len());
        assert!(part.start.is_multiple_of(PAGE_SIZE) && part.len().is_multiple_of(PAGE_SIZE));
        part.len()
    }

    /// The address of what is at `offset`.
    pub fn at(&self, offset: usize) -> *mut c_void {
        self.check(offset, 0);
        self.ptr.as_ptr().wrapping_add(offset).cast()
    }

    /// Memory with the contents of a file at `offset`, which are read when they are
    /// accessed. See [`mach::map_file`] for what must not happen to the file.
    pub fn map_file(file: &File, offset: u64, len: usize) -> Result<Self> {
        let ptr = mach::map_file(file, offset, len)?;
        let ptr = NonNull::new(ptr).expect("mmap does not return null");
        Ok(Self {
            ptr,
            len,
            zero_fill: false,
        })
    }

    /// A copy of the memory that another process, or this one, has made `entry` of.
    /// Like with [`Self::snapshot`], no page is copied before it is written to.
    pub fn from_entry(entry: &MemoryEntry, len: usize) -> Result<Self> {
        let ptr = NonNull::new(entry.map_copy(len)?).expect("the zero page is never mapped");
        Ok(Self {
            ptr,
            len,
            zero_fill: false,
        })
    }

    /// A copy that shares nothing. Pages that are zero take up nothing in it.
    ///
    /// Every [`snapshot`](Self::snapshot) that is written to adds a layer that the
    /// kernel has to look through for the pages below, for as long as the snapshot
    /// exists. This has none.
    pub fn flatten(&self) -> Result<Self> {
        let mut flat = Self::new(self.len)?;
        let exists = if self.zero_fill {
            // SAFETY: this is a page-aligned mapping of this size.
            unsafe { mach::resident_pages(self.as_ptr(), self.len) }?
        } else {
            vec![true; self.len / PAGE_SIZE]
        };
        let mut page = vec![0; PAGE_SIZE];
        for (n, _) in exists.iter().enumerate().filter(|(_, exists)| **exists) {
            self.read(n * PAGE_SIZE, &mut page);
            if page.iter().any(|&b| b != 0) {
                flat.write(n * PAGE_SIZE, &page);
            }
        }
        Ok(flat)
    }

    /// Copy one page, given by its offset, from `other`, which has the same size.
    pub fn copy_page(&mut self, other: &Self, offset: usize) {
        self.check(offset, PAGE_SIZE);
        other.check(offset, PAGE_SIZE);
        // SAFETY: both ranges were just checked, and are of different mappings. The
        // rest is as in `write`.
        unsafe {
            let dst = self.ptr.as_ptr().add(offset);
            ptr::copy_nonoverlapping(other.ptr.as_ptr().add(offset), dst, PAGE_SIZE);
            sys::sys_icache_invalidate(dst.cast(), PAGE_SIZE);
        }
    }

    /// See [`mach::estimate_resident`].
    pub fn estimate_resident(&self) -> Result<usize> {
        mach::estimate_resident(self.as_ptr(), self.len)
    }

    /// See [`mach::origins`].
    pub fn origins(&self) -> Result<Vec<(u64, u32)>> {
        mach::origins(self.as_ptr(), self.len)
    }

    /// Let others map this. It must not be written to any more.
    pub fn entry(&self) -> Result<MemoryEntry> {
        // SAFETY: this is a page-aligned mapping of this size.
        if let Some(entry) = unsafe { MemoryEntry::new(self.as_ptr(), self.len) }? {
            return Ok(entry);
        }
        // Parts were replaced, so it consists of several objects.
        let whole = self.flatten()?;
        // SAFETY: as above. The entry keeps the memory.
        unsafe { MemoryEntry::new(whole.as_ptr(), whole.len) }?.ok_or(Error::Mach {
            call: "mach_make_memory_entry_64",
            code: 1,
        })
    }

    /// How many pages are not shared with anything, because this, or the guest, has
    /// written to them, and how many are in RAM.
    pub fn count_pages(&self) -> Result<mach::PageCounts> {
        // SAFETY: as in `entry`.
        unsafe { mach::count_pages(self.as_ptr(), self.len) }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.ptr.as_ptr().cast()
    }

    pub fn read(&self, offset: usize, buf: &mut [u8]) {
        self.check(offset, buf.len());
        // SAFETY: the source range was just checked and cannot overlap `buf`,
        // as no reference into the mapping is ever created. Nothing writes to
        // it concurrently: the vCPU would run on this very thread.
        unsafe {
            ptr::copy_nonoverlapping(self.ptr.as_ptr().add(offset), buf.as_mut_ptr(), buf.len());
        }
    }

    pub fn write(&mut self, offset: usize, data: &[u8]) {
        self.check(offset, data.len());
        // SAFETY: as in `read`. The cache maintenance covers the same range; it
        // makes the guest fetch new code instead of stale cached instructions.
        unsafe {
            let dst = self.ptr.as_ptr().add(offset);
            ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
            sys::sys_icache_invalidate(dst.cast(), data.len());
        }
    }

    fn check(&self, offset: usize, len: usize) {
        assert!(
            offset.checked_add(len).is_some_and(|end| end <= self.len),
            "access beyond guest RAM"
        );
    }
}

// SAFETY: a mapping does not belong to a thread. It is not `Sync`: `read` and
// `write` on two threads would race.
unsafe impl Send for HostPages {}

/// Pages that nobody writes to as long as this exists, such as those of a
/// checkpoint, which has no way to change them.
pub struct FrozenPages<'a>(&'a HostPages);

// SAFETY: writing, copying into or replacing these pages requires an exclusive
// borrow. Temporary aliases require the same exclusion under the contract of
// keep(). Only checkpoint pages outside the running guest are shared here.
unsafe impl Sync for FrozenPages<'_> {}

impl<'a> FrozenPages<'a> {
    pub fn new(pages: &'a HostPages) -> Self {
        Self(pages)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn read(&self, offset: usize, buf: &mut [u8]) {
        self.0.read(offset, buf);
    }
}

impl Drop for HostPages {
    fn drop(&mut self) {
        // SAFETY: this is exactly the mapping made when this was. `Vm` drops it
        // only once the guest can no longer reach it.
        let result = unsafe { munmap(self.as_ptr(), self.len) };
        debug_assert!(result.is_ok(), "munmap: {result:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_readers_see_the_checkpoint_while_the_copy_changes() {
        // The signatures enforce exclusive writer access at compile time.
        let write: fn(&mut HostPages, usize, &[u8]) = HostPages::write;
        let copy_page: fn(&mut HostPages, &HostPages, usize) = HostPages::copy_page;
        let mut pages = HostPages::new(PAGE_SIZE).unwrap();
        write(&mut pages, 0, b"base");
        let mut copy = pages.snapshot().unwrap();
        let frozen = FrozenPages::new(&pages);
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut buf = [0; 4];
                frozen.read(0, &mut buf);
                buf
            });
            copy.write(0, b"copy");
            assert_eq!(reader.join().unwrap(), *b"base");
        });
        let mut buf = [0; 4];
        copy.read(0, &mut buf);
        assert_eq!(buf, *b"copy");
        frozen.read(0, &mut buf);
        assert_eq!(buf, *b"base");
        copy_page(&mut pages, &copy, 0);
        pages.read(0, &mut buf);
        assert_eq!(buf, *b"copy");
    }
}
