// SPDX-License-Identifier: Apache-2.0
//! Host memory that backs guest RAM.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::ops::Range;
use std::ptr::{self, NonNull};
use std::sync::Arc;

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
    /// Pages that may have file data even when absent from RAM and swap.
    /// Anonymous mappings need no bitmap. Snapshots share it until a remap.
    file_data: FileData,
}

/// Dense regions and regions containing only holes need no allocation.
#[derive(Clone)]
enum FileData {
    Uniform(bool),
    Mixed(Arc<[bool]>),
}

impl FileData {
    fn from_pages(pages: &[bool]) -> Self {
        if let Some(&first) = pages.first()
            && pages.contains(&!first)
        {
            Self::Mixed(pages.into())
        } else {
            Self::Uniform(pages.first().copied().unwrap_or(false))
        }
    }

    fn part(&self, pages: Range<usize>) -> Self {
        match self {
            Self::Uniform(value) => Self::Uniform(*value),
            Self::Mixed(data) => Self::from_pages(&data[pages]),
        }
    }

    fn replace(&mut self, pages: Range<usize>, total: usize, from: &Self, first: usize) {
        if let Self::Uniform(value) = self {
            if matches!(from, Self::Uniform(other) if other == value) {
                return;
            }
            *self = Self::Mixed(vec![*value; total].into());
        }
        if let Self::Mixed(data) = self {
            let updated = &mut Arc::make_mut(data)[pages];
            match from {
                Self::Uniform(value) => updated.fill(*value),
                Self::Mixed(source) => {
                    updated.copy_from_slice(&source[first..first + updated.len()])
                }
            }
        }
    }
}

/// The unlinked verified clone has no other users of its seek position.
/// A partial page of data counts as a whole page. If the filesystem cannot
/// establish the extent map, preserve all bytes.
fn file_pages(file: &File, offset: u64, len: usize) -> Vec<bool> {
    use rustix::fs::{SeekFrom, seek};
    let mut pages = vec![false; len / PAGE_SIZE];
    let end = offset + len as u64;
    let mut at = offset;
    while at < end {
        let data = match seek(file, SeekFrom::Data(at)) {
            Ok(start) if start >= end => break,
            Ok(start) if start >= at => start,
            Err(rustix::io::Errno::NXIO) => break,
            _ => {
                pages.fill(true);
                break;
            }
        };
        let hole = match seek(file, SeekFrom::Hole(data)) {
            Ok(hole) if hole > data => hole.min(end),
            _ => {
                pages.fill(true);
                break;
            }
        };
        let first = (data - offset) as usize / PAGE_SIZE;
        let last = ((hole - offset) as usize).div_ceil(PAGE_SIZE);
        pages[first..last].fill(true);
        at = hole;
    }
    pages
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
            file_data: FileData::Uniform(false),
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
            file_data: self.file_data.clone(),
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
            file_data: self
                .file_data
                .part(part.start / PAGE_SIZE..part.end / PAGE_SIZE),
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
        self.file_data.replace(
            part.start / PAGE_SIZE..part.end / PAGE_SIZE,
            self.len / PAGE_SIZE,
            &source.file_data,
            offset / PAGE_SIZE,
        );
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
            file_data: FileData::from_pages(&file_pages(file, offset, len)),
        })
    }

    /// A copy of the memory that another process, or this one, has made `entry` of.
    /// Like with [`Self::snapshot`], no page is copied before it is written to.
    pub fn from_entry(entry: &MemoryEntry, len: usize) -> Result<Self> {
        let ptr = NonNull::new(entry.map_copy(len)?).expect("the zero page is never mapped");
        Ok(Self {
            ptr,
            len,
            // entry() exports only zero-fill backing.
            file_data: FileData::Uniform(false),
        })
    }

    fn pages_to_read(&self) -> Result<Vec<bool>> {
        // SAFETY: this is a page-aligned mapping of this size.
        let mut exists = unsafe { mach::resident_pages(self.as_ptr(), self.len) }?;
        match &self.file_data {
            FileData::Uniform(false) => {}
            FileData::Uniform(true) => exists.fill(true),
            FileData::Mixed(data) => {
                for (page, &backed) in exists.iter_mut().zip(data.iter()) {
                    *page |= backed;
                }
            }
        }
        Ok(exists)
    }

    /// A copy that shares nothing. Pages that are zero take up nothing in it.
    ///
    /// Every [`snapshot`](Self::snapshot) that is written to adds a layer that the
    /// kernel has to look through for the pages below, for as long as the snapshot
    /// exists. This has none.
    pub fn flatten(&self) -> Result<Self> {
        let mut flat = Self::new(self.len)?;
        let exists = self.pages_to_read()?;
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
        if matches!(self.file_data, FileData::Uniform(false))
            && let Some(entry) = unsafe { MemoryEntry::new(self.as_ptr(), self.len) }?
        {
            return Ok(entry);
        }
        // A single entry cannot carry several objects, or describe which
        // nonresident pages have file data when the receiver has no file.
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

    pub fn pages_to_read(&self) -> Result<Vec<bool>> {
        self.0.pages_to_read()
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
    fn file_data_survives_sparse_compaction_and_private_writes() {
        use rustix::fs::{CWD, CloneFlags, fclonefileat};
        use std::os::unix::fs::FileExt;
        let dir = tempfile::tempdir().unwrap();
        let file = File::create_new(dir.path().join("source")).unwrap();
        // APFS may allocate smaller gaps densely. Confirm the real hole.
        let len = 32 << 20;
        let last = len / PAGE_SIZE - 1;
        file.set_len(len as u64).unwrap();
        file.write_all_at(b"tail", (len - 4) as u64).unwrap();
        file.sync_all().unwrap();
        // A fresh APFS clone has the bytes on disk without the source's
        // cached pages. Do not touch those bytes through either mapping yet.
        let path = dir.path().join("cold");
        fclonefileat(&file, CWD, &path, CloneFlags::empty()).unwrap();
        let cold = File::open(path).unwrap();
        let original = HostPages::map_file(&cold, 0, len).unwrap();
        assert_eq!(original.count_pages().unwrap().resident, 0);
        // Check the cold mapping before the first write can trigger file
        // readahead. Only the last page contains any data.
        let mapped = original.pages_to_read().unwrap();
        assert!(mapped[last]);
        assert!(!mapped[..last].contains(&true));
        let mut private = original.snapshot().unwrap();
        private.write(PAGE_SIZE, b"data");
        assert!(private.pages_to_read().unwrap()[1]);
        let flat = private.flatten().unwrap();
        let mut bytes = vec![0; PAGE_SIZE];
        for n in 0..=last {
            flat.read(n * PAGE_SIZE, &mut bytes);
            if n == 1 {
                assert_eq!(&bytes[..4], b"data");
                bytes[..4].fill(0);
            } else if n == last {
                assert_eq!(&bytes[PAGE_SIZE - 4..], b"tail");
                bytes[PAGE_SIZE - 4..].fill(0);
            }
            assert!(bytes.iter().all(|&b| b == 0));
        }
        let mut untouched = [1; 4];
        original.read(PAGE_SIZE, &mut untouched);
        assert_eq!(untouched, [0; 4]);

        // Remapping the tail transfers its file extent with it. Replacing it
        // with anonymous memory must in turn remove that extent.
        let mut remapped = HostPages::new(len).unwrap();
        remapped
            .replace(0..PAGE_SIZE, &original, len - PAGE_SIZE)
            .unwrap();
        assert!(remapped.pages_to_read().unwrap()[0]);
        let empty = HostPages::new(PAGE_SIZE).unwrap();
        remapped.replace(0..PAGE_SIZE, &empty, 0).unwrap();
        assert!(!remapped.pages_to_read().unwrap()[0]);
    }

    #[test]
    fn unavailable_extents_do_not_imply_holes() {
        use std::os::fd::OwnedFd;
        let (reader, _writer) = std::io::pipe().unwrap();
        let file = File::from(OwnedFd::from(reader));
        assert_eq!(file_pages(&file, 0, 2 * PAGE_SIZE), [true, true]);
    }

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
