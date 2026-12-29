// SPDX-License-Identifier: Apache-2.0
//! What this process holds, by the books of the kernel.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::{CStr, c_void};
use std::io;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock, PoisonError};

use serde::{Deserialize, Serialize};

/// Everything in here is counted, one by one or to the byte, and nothing is estimated. What is
/// kept by an allocator after it was freed is only in `anonymous` and `footprint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub descriptors: u64,
    /// Names of Mach ports: vCPUs, memory objects and threads have some.
    pub ports: u64,
    /// Regions of the address space that the allocator does not have.
    pub regions: u64,
    /// Pages in those that were written to, in bytes, whoever has accessed them. This is where
    /// a leak of guest RAM shows.
    pub mapped: u64,
    /// What the code of this repository has allocated and not freed, by [`Counted`].
    pub own_blocks: u64,
    pub own_bytes: u64,
    /// The same for the whole process, with all libraries and frameworks: the allocators are
    /// asked for each block that is in use. Their own statistics cannot be used for that, since
    /// they include thousands of blocks that were freed and are kept for the next one who asks.
    pub heap_blocks: u64,
    pub heap_bytes: u64,
    /// What the process has written to and not given back, also if it was compressed since.
    /// The allocator keeps pages in which everything was freed for as long as it likes.
    pub anonymous: u64,
    /// Page tables that the kernel has for this process and for its machines, in bytes.
    pub page_tables: u64,
    /// All memory that is accounted to this process, with the two above.
    pub footprint: u64,
    /// System-wide compressor occupancy. This includes other processes and is telemetry only.
    pub system_compressor_bytes: u64,
    /// System-wide vm.compressor_mode at the time of sampling, also telemetry only.
    pub vm_compressor_mode: u32,
}

impl Held {
    /// The least of both, one by one.
    #[must_use]
    pub fn min(&self, other: &Self) -> Self {
        Self {
            descriptors: self.descriptors.min(other.descriptors),
            ports: self.ports.min(other.ports),
            regions: self.regions.min(other.regions),
            mapped: self.mapped.min(other.mapped),
            own_blocks: self.own_blocks.min(other.own_blocks),
            own_bytes: self.own_bytes.min(other.own_bytes),
            heap_blocks: self.heap_blocks.min(other.heap_blocks),
            heap_bytes: self.heap_bytes.min(other.heap_bytes),
            anonymous: self.anonymous.min(other.anonymous),
            page_tables: self.page_tables.min(other.page_tables),
            footprint: self.footprint.min(other.footprint),
            system_compressor_bytes: self
                .system_compressor_bytes
                .min(other.system_compressor_bytes),
            vm_compressor_mode: self.vm_compressor_mode.min(other.vm_compressor_mode),
        }
    }

    /// What nobody may hold more of afterwards, whatever a process does in between, with names.
    pub fn exact(&self) -> [(&'static str, u64); 8] {
        [
            ("descriptors", self.descriptors),
            ("ports", self.ports),
            ("regions", self.regions),
            ("mapped", self.mapped),
            ("own blocks", self.own_blocks),
            ("own bytes", self.own_bytes),
            ("heap blocks", self.heap_blocks),
            ("heap bytes", self.heap_bytes),
        ]
    }
}

/// The allocator of the system, with a count of what was taken from it and not given back. It
/// only counts in programs that have it as their `#[global_allocator]`.
pub struct Counted;

static BLOCKS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

fn count(address: *mut u8, layout: Layout) -> *mut u8 {
    if !address.is_null() {
        BLOCKS.fetch_add(1, Relaxed);
        BYTES.fetch_add(layout.size() as u64, Relaxed);
    }
    address
}

// SAFETY: all of it is done by `System`, with the same arguments.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller has promised.
        count(unsafe { System.alloc(layout) }, layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller has promised.
        count(unsafe { System.alloc_zeroed(layout) }, layout)
    }

    unsafe fn dealloc(&self, address: *mut u8, layout: Layout) {
        BLOCKS.fetch_sub(1, Relaxed);
        BYTES.fetch_sub(layout.size() as u64, Relaxed);
        // SAFETY: as the caller has promised.
        unsafe { System.dealloc(address, layout) }
    }

    unsafe fn realloc(&self, address: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: as the caller has promised.
        let new = unsafe { System.realloc(address, layout, size) };
        if !new.is_null() {
            BYTES.fetch_add(size as u64, Relaxed);
            BYTES.fetch_sub(layout.size() as u64, Relaxed);
        }
        new
    }
}

/// `memory_reader_t`.
type Reader = unsafe extern "C" fn(u32, usize, usize, *mut *mut c_void) -> i32;
/// `vm_range_recorder_t`.
type Recorder = unsafe extern "C" fn(u32, *mut c_void, u32, *const Range, u32);
/// The first function of `malloc_introspection_t`.
type Enumerator = unsafe extern "C" fn(u32, *mut c_void, u32, usize, Reader, Recorder) -> i32;

/// `vm_range_t`.
#[repr(C)]
struct Range {
    address: usize,
    size: usize,
}

unsafe extern "C" {
    static mach_task_self_: u32;
    fn mach_host_self() -> u32;
    fn mach_port_deallocate(task: u32, port: u32) -> i32;
    fn mach_port_names(
        task: u32,
        names: *mut *mut u32,
        name_count: *mut u32,
        types: *mut *mut u32,
        type_count: *mut u32,
    ) -> i32;
    fn malloc_get_all_zones(
        task: u32,
        reader: Option<Reader>,
        zones: *mut *mut usize,
        count: *mut u32,
    ) -> i32;
    fn ledger(command: i32, a: *mut c_void, b: *mut c_void, c: *mut c_void) -> i32;
    fn _malloc_fork_prepare();
    fn _malloc_fork_parent();
    fn mach_vm_deallocate(task: u32, address: u64, size: u64) -> i32;
    fn mach_vm_region(
        task: u32,
        address: *mut u64,
        size: *mut u64,
        flavor: i32,
        info: *mut i32,
        count: *mut u32,
        object: *mut u32,
    ) -> i32;
}

const VM_REGION_EXTENDED_INFO: i32 = 13;
const KERN_INVALID_ADDRESS: i32 = 1;
const KERN_FAILURE: i32 = 5;
const KERN_NOT_SUPPORTED: i32 = 46;

impl Held {
    /// What others in this process allocate or free meanwhile may be counted or not. The zone
    /// registry stays locked while the allocators are asked.
    pub fn now() -> io::Result<Self> {
        // Before anything is allocated in here.
        let own = [&BLOCKS, &BYTES].map(|n| n.load(Relaxed));
        let heap = heap()?;
        let regions = regions()?;
        let [footprint, page_tables, internal, compressed] = balances()?;
        Ok(Self {
            descriptors: descriptors()?,
            ports: ports()?,
            regions: regions.count,
            mapped: regions.written,
            own_blocks: own[0],
            own_bytes: own[1],
            heap_blocks: heap[0],
            heap_bytes: heap[1],
            anonymous: internal + compressed,
            page_tables,
            footprint,
            system_compressor_bytes: system_compressor_bytes()?,
            vm_compressor_mode: compressor_mode()?,
        })
    }
}

/// A call that has failed, and its `kern_return_t`. Unlike an error, it takes no allocation.
type Failed = (&'static str, i32);

fn kern(call: &'static str, code: i32) -> Result<(), Failed> {
    if code == 0 { Ok(()) } else { Err((call, code)) }
}

/// How many blocks are in use, and how large they are together.
fn heap() -> io::Result<[u64; 2]> {
    // Constructing an io::Error can allocate. Do it only after releasing the locks.
    blocks().map_err(|(call, code)| io::Error::other(format!("{call}: kern_return_t {code}")))
}

/// Darwin libmalloc's fork hooks lock the registry and force-lock registered zones,
/// then release them in the parent. No allocation or logging between the two.
fn blocks() -> Result<[u64; 2], Failed> {
    struct Locked;
    impl Drop for Locked {
        fn drop(&mut self) {
            // SAFETY: paired on this thread with the prepare below, including early returns.
            unsafe { _malloc_fork_parent() };
        }
    }

    unsafe extern "C" fn read(_: u32, at: usize, _: usize, to: *mut *mut c_void) -> i32 {
        // SAFETY: the allocator has given a place for the result. What it asks for is in this
        // process, so it can be read where it is.
        unsafe { *to = at as *mut c_void };
        0
    }
    unsafe extern "C" fn record(_: u32, found: *mut c_void, _: u32, blocks: *const Range, n: u32) {
        if n == 0 {
            // There may be no address then, either.
            return;
        }
        // SAFETY: `found` is what was given to the enumerator below, and there are `n` blocks.
        let (found, blocks) = unsafe {
            let blocks = std::slice::from_raw_parts(blocks, n as usize);
            (&mut *found.cast::<[u64; 2]>(), blocks)
        };
        // It must not panic in here.
        found[0] = found[0].wrapping_add(blocks.len() as u64);
        for block in blocks {
            found[1] = found[1].wrapping_add(block.size as u64);
        }
    }
    /// `MALLOC_PTR_IN_USE_RANGE_TYPE`.
    const IN_USE: u32 = 1;
    /// Where `malloc_zone_t` has its `introspect`, in words.
    const INTROSPECT: usize = 12;
    let mut found = [0u64; 2];
    let (mut zones, mut count) = (null_mut(), 0);
    // SAFETY: called outside allocator callbacks. The allocator's own locks cover
    // changes from threads created even after the list has been borrowed.
    unsafe { _malloc_fork_prepare() };
    let _locked = Locked;
    // SAFETY: zones cannot unregister until the guard drops. Their layout comes
    // from <malloc/malloc.h>. The callbacks and enumerators work without allocation.
    unsafe {
        let task = mach_task_self_;
        let code = malloc_get_all_zones(task, None, &mut zones, &mut count);
        kern("malloc_get_all_zones", code)?;
        if count == 0 || zones.is_null() {
            return Err(("missing malloc zones", KERN_FAILURE));
        }
        for n in 0..count as usize {
            let zone = *zones.add(n);
            if zone == 0 {
                return Err(("missing malloc zone", KERN_FAILURE));
            }
            let introspect = *(zone as *const *const Option<Enumerator>).add(INTROSPECT);
            // A block that is not counted would be a leak that is not noticed.
            let enumerate = introspect.as_ref().copied().flatten();
            let enumerate = enumerate.ok_or(("a zone hides its blocks", KERN_NOT_SUPPORTED))?;
            let to = (&raw mut found).cast();
            kern(
                "enumerator",
                enumerate(task, to, IN_USE, zone, read, record),
            )?;
        }
    }
    Ok(found)
}

/// What the kernel has in its books about this process: `phys_footprint`, of which the others
/// are parts, `page_table`, `internal` and `internal_compressed`.
fn balances() -> io::Result<[u64; 4]> {
    const NAMES: [&[u8]; 4] = [
        b"phys_footprint",
        b"page_table",
        b"internal",
        b"internal_compressed",
    ];
    // <sys/ledger.h>.
    const ENTRY_INFO: i32 = 1;
    const TEMPLATE_INFO: i32 = 2;
    /// Far more than there are.
    const ROOM: usize = 256;
    /// `struct ledger_template_info` has three names of this length.
    type Template = [[u8; 32]; 3];
    /// `struct ledger_entry_info`, of which the first is the balance.
    type Entry = [i64; 6];
    fn failed<T>() -> io::Result<T> {
        Err(io::Error::last_os_error())
    }
    static PLACES: OnceLock<[usize; 4]> = OnceLock::new();
    let places = match PLACES.get() {
        Some(places) => places,
        None => {
            let mut templates: [Template; ROOM] = [[[0; 32]; 3]; ROOM];
            let mut count = ROOM as i64;
            let to = (&raw mut templates).cast();
            // SAFETY: there is room for `count` templates, and the kernel says how many it has
            // written.
            if unsafe { ledger(TEMPLATE_INFO, to, (&raw mut count).cast(), null_mut()) } != 0 {
                return failed();
            }
            let mut places = [0; 4];
            for (place, name) in places.iter_mut().zip(NAMES) {
                let is = |t: &Template| t[0].split(|&b| b == 0).next() == Some(name);
                let found = templates[..count as usize].iter().position(is);
                *place = found.ok_or_else(|| io::Error::other("the kernel has other books"))?;
            }
            PLACES.get_or_init(|| places)
        }
    };
    let mut entries: [Entry; ROOM] = [[0; 6]; ROOM];
    let mut count = ROOM as i64;
    let pid = std::process::id() as usize as *mut c_void;
    let to = (&raw mut entries).cast();
    // SAFETY: the same, for entries.
    if unsafe { ledger(ENTRY_INFO, pid, to, (&raw mut count).cast()) } != 0 {
        return failed();
    }
    Ok(places.map(|n| entries[n][0].max(0) as u64))
}

fn descriptors() -> io::Result<u64> {
    // One of them is for reading the list itself, each time.
    count_all(std::fs::read_dir("/dev/fd")?)
}

/// How many there are, if all of them could be read.
fn count_all<T>(entries: impl IntoIterator<Item = io::Result<T>>) -> io::Result<u64> {
    entries
        .into_iter()
        .try_fold(0, |n, entry| entry.map(|_| n + 1))
}

fn mach(call: &str, code: i32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        _ => Err(io::Error::other(format!("{call}: kern_return_t {code}"))),
    }
}

/// Have `free` give back each of the arrays of so many words, also if it fails for another one.
/// Returns the first error.
fn give_back(arrays: [(u64, u32); 2], mut free: impl FnMut(u64, u64) -> i32) -> io::Result<()> {
    // All of them are done before any result is looked at.
    let results = arrays.map(|(array, count)| match count {
        0 => Ok(()),
        _ => {
            let size = u64::from(count) * size_of::<u32>() as u64;
            mach("mach_vm_deallocate", free(array, size))
        }
    });
    results.into_iter().collect()
}

fn ports() -> io::Result<u64> {
    let (mut names, mut types) = (null_mut(), null_mut());
    let (mut name_count, mut type_count) = (0, 0);
    // SAFETY: the kernel allocates both arrays in this task and reports their lengths. They
    // are given back right away, and not read.
    unsafe {
        let task = mach_task_self_;
        let code = mach_port_names(
            task,
            &mut names,
            &mut name_count,
            &mut types,
            &mut type_count,
        );
        mach("mach_port_names", code)?;
        let arrays = [(names as u64, name_count), (types as u64, type_count)];
        give_back(arrays, |array, size| mach_vm_deallocate(task, array, size))?;
    }
    Ok(name_count.into())
}

fn page_size() -> u64 {
    // SAFETY: this has no preconditions.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 }
}

fn sysctl_u32(name: &CStr) -> io::Result<u32> {
    let mut value = 0u32;
    let mut len = size_of::<u32>();
    // SAFETY: name is terminated, the output buffer has len bytes and there is no input buffer.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &mut len,
            null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != size_of::<u32>() {
        return Err(io::Error::other("unexpected sysctl integer size"));
    }
    Ok(value)
}

fn compressor_mode() -> io::Result<u32> {
    match sysctl_u32(c"vm.compressor_mode") {
        // Darwin 27 exposes the setting under the compressor subtree.
        Err(error) if error.kind() == io::ErrorKind::NotFound => sysctl_u32(c"vm.compressor.mode"),
        result => result,
    }
}

fn system_compressor_bytes() -> io::Result<u64> {
    let mut words = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: HOST_VM_INFO64_COUNT is the size of vm_statistics64 in integer_t words.
    // Return the send right on both the success and error paths, before measuring again.
    unsafe {
        let mut stats: libc::vm_statistics64 = std::mem::zeroed();
        let host = mach_host_self();
        let code = libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            (&raw mut stats).cast(),
            &mut words,
        );
        mach(
            "mach_port_deallocate",
            mach_port_deallocate(mach_task_self_, host),
        )?;
        mach("host_statistics64", code)?;
        compressor_bytes(words, stats.compressor_page_count)
    }
}

fn compressor_bytes(words: u32, pages: u32) -> io::Result<u64> {
    if words != libc::HOST_VM_INFO64_COUNT {
        return Err(io::Error::other("incomplete HOST_VM_INFO64"));
    }
    u64::from(pages)
        .checked_mul(page_size())
        .ok_or_else(|| io::Error::other("invalid compressor byte count"))
}

/// Without those of the allocator, which splits and joins its own as it likes.
struct Regions {
    count: u64,
    /// Bytes that were written to, also if compressed since.
    written: u64,
}

fn regions() -> io::Result<Regions> {
    // `VM_MEMORY_MALLOC` to `VM_MEMORY_MALLOC_PROB_GUARD`, of <mach/vm_statistics.h>.
    const MALLOC: std::ops::RangeInclusive<i32> = 1..=13;
    // `vm_region_extended_info_data_t` has 9 words, of which these are `user_tag`,
    // `pages_swapped_out` and `pages_dirtied`.
    const TAG: usize = 1;
    const SWAPPED: usize = 4;
    const DIRTIED: usize = 5;
    let page = page_size();
    let (mut address, mut size) = (0u64, 0u64);
    let mut found = Regions {
        count: 0,
        written: 0,
    };
    loop {
        // There is room for more than there is.
        let mut info = [0i32; 16];
        let mut words = 9;
        let mut object = 0;
        // SAFETY: all pointers are to locals, and `info` has room for `words` words.
        let code = unsafe {
            mach_vm_region(
                mach_task_self_,
                &mut address,
                &mut size,
                VM_REGION_EXTENDED_INFO,
                info.as_mut_ptr(),
                &mut words,
                &mut object,
            )
        };
        if code == KERN_INVALID_ADDRESS {
            return Ok(found);
        }
        mach("mach_vm_region", code)?;
        if !MALLOC.contains(&info[TAG]) {
            found.count += 1;
            let pages = info[SWAPPED] as u32 as u64 + info[DIRTIED] as u32 as u64;
            found.written += pages * page;
        }
        address += size;
    }
}

/// Kill a process, without the time that it takes to start another one for that. Returns
/// whether there was one.
pub fn kill(pid: u32) -> bool {
    let pid = libc::pid_t::try_from(pid).unwrap_or(0);
    // Zero and negative numbers would be groups of processes.
    // SAFETY: this only sends a signal.
    pid > 1 && unsafe { libc::kill(pid, libc::SIGKILL) } == 0
}

/// All limits that there are now. The process has only one, so they have to know of each other.
static LIMITS: Mutex<Limits> = Mutex::new(Limits {
    original: None,
    active: Vec::new(),
    next_id: 0,
});

struct Limits {
    /// What the process had before the first one of `active`.
    original: Option<libc::rlimit>,
    /// Which there are, and how many files each permits.
    active: Vec<(u64, libc::rlim_t)>,
    next_id: u64,
}

impl Limits {
    /// Add one that permits `files`, while the process has the limit `now`. Returns which it is.
    fn add(&mut self, files: libc::rlim_t, now: libc::rlimit) -> u64 {
        if self.active.is_empty() {
            self.original = Some(now);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.active.push((id, files));
        id
    }

    fn remove(&mut self, id: u64) {
        self.active.retain(|(other, _)| *other != id);
        if self.active.is_empty() {
            // Nothing stays allocated, which would look like a leak.
            self.active = Vec::new();
        }
    }

    /// What the process is to have now: the strictest of all, or else what it had before.
    fn current(&self) -> Option<libc::rlimit> {
        let original = self.original?;
        let strictest = self.active.iter().map(|(_, files)| *files).min();
        Some(libc::rlimit {
            rlim_cur: strictest.unwrap_or(original.rlim_cur),
            ..original
        })
    }

    fn apply(&self) -> io::Result<()> {
        let Some(limit) = self.current() else {
            return Ok(());
        };
        // SAFETY: the structure is only read.
        match unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// How many files this process may have open, until this is dropped. If there are several, the
/// strictest one counts, and the original limit is back once all are gone, in whatever order.
pub struct FileLimit(u64);

impl FileLimit {
    /// No more than those that are open now.
    pub fn exhaust() -> io::Result<Self> {
        let mut limits = LIMITS.lock().unwrap_or_else(PoisonError::into_inner);
        // The first free number is what the next file would get.
        let next = {
            use std::os::fd::AsRawFd;
            std::fs::File::open("/dev/null")?.as_raw_fd() as libc::rlim_t
        };
        let mut now = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the kernel fills in the structure, which is of the right type.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut now) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let id = limits.add(next, now);
        if let Err(e) = limits.apply() {
            limits.remove(id);
            return Err(e);
        }
        Ok(Self(id))
    }
}

impl Drop for FileLimit {
    fn drop(&mut self) {
        let mut limits = LIMITS.lock().unwrap_or_else(PoisonError::into_inner);
        limits.remove(self.0);
        let _ = limits.apply();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;

    /// This only does the books: the limit itself is also that of all other tests.
    #[test]
    fn the_original_limit_is_back_once_all_others_are_gone_in_any_order() {
        let limit = |files| libc::rlimit {
            rlim_cur: files,
            rlim_max: 1 << 20,
        };
        for is_first_dropped_first in [true, false] {
            let mut limits = Limits {
                original: None,
                active: Vec::new(),
                next_id: 0,
            };
            let files = |limits: &Limits| limits.current().unwrap().rlim_cur;
            let first = limits.add(4, limit(10_000));
            assert_eq!(files(&limits), 4);
            let second = limits.add(3, limit(4));
            assert_eq!(files(&limits), 3);
            let (one, other, left) = match is_first_dropped_first {
                true => (first, second, 3),
                false => (second, first, 4),
            };
            limits.remove(one);
            assert_eq!(files(&limits), left);
            limits.remove(other);
            assert_eq!(files(&limits), 10_000);
            // The next one starts with what there is then.
            let third = limits.add(5, limit(20_000));
            assert_eq!(files(&limits), 5);
            limits.remove(third);
            assert_eq!(files(&limits), 20_000);
        }
    }

    #[test]
    fn compressor_mode_matches_sysctl_and_missing_readings_are_errors() {
        let reading = ["vm.compressor_mode", "vm.compressor.mode"]
            .into_iter()
            .map(|name| {
                std::process::Command::new("/usr/sbin/sysctl")
                    .args(["-n", name])
                    .output()
                    .unwrap()
            })
            .find(|output| output.status.success())
            .unwrap();
        let mode: u32 = std::str::from_utf8(&reading.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(Held::now().unwrap().vm_compressor_mode, mode);
        assert!(sysctl_u32(c"vm.ivm_missing_mode").is_err());
        assert!(sysctl_u32(c"hw.memsize").is_err()); // 64-bit, cannot be read as a mode.
    }

    #[test]
    fn compressor_occupancy_requires_a_complete_host_reading() {
        let words = libc::HOST_VM_INFO64_COUNT;
        assert_eq!(system_compressor_bytes().unwrap() % page_size(), 0);
        assert_eq!(compressor_bytes(words, 17).unwrap(), 17 * page_size());
        assert!(compressor_bytes(words - 1, 17).is_err());
    }

    #[test]
    fn a_list_that_cannot_be_read_to_its_end_has_no_length() {
        let error = || Err(io::Error::other("on purpose"));
        assert_eq!(count_all([Ok(()), Ok(())]).unwrap(), 2);
        assert!(count_all([Ok(()), Ok(()), error()]).is_err());
        assert!(count_all([error(), Ok(())]).is_err());
    }

    #[test]
    fn an_array_that_cannot_be_given_back_does_not_keep_the_other_one() {
        let given_back = |counts: [u32; 2], fails: u64| {
            let mut freed = Vec::new();
            let result = give_back([(10, counts[0]), (20, counts[1])], |array, size| {
                freed.push((array, size));
                i32::from(array == fails)
            });
            (result.is_ok(), freed)
        };
        assert_eq!(given_back([3, 2], 10), (false, vec![(10, 12), (20, 8)]));
        assert_eq!(given_back([3, 2], 20), (false, vec![(10, 12), (20, 8)]));
        // Control: without a failure it is the same, and what is empty was never allocated.
        assert_eq!(given_back([3, 2], 0), (true, vec![(10, 12), (20, 8)]));
        assert_eq!(given_back([0, 2], 0), (true, vec![(20, 8)]));
    }

    #[test]
    fn registered_zones_can_come_and_go_during_sampling() {
        unsafe extern "C" {
            fn malloc_create_zone(size: usize, flags: u32) -> *mut c_void;
            fn malloc_destroy_zone(zone: *mut c_void);
        }
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|workers| {
            workers.spawn(|| {
                start.wait();
                for _ in 0..100 {
                    // SAFETY: the newly registered zone is ours alone to destroy.
                    let zone = unsafe { malloc_create_zone(0, 0) };
                    assert!(!zone.is_null());
                    unsafe { malloc_destroy_zone(zone) };
                }
            });
            start.wait();
            for _ in 0..100 {
                let [count, bytes] = heap().unwrap();
                assert!(count > 0 && bytes > 0);
            }
        });
    }

    #[test]
    fn others_may_allocate_and_come_and_go_while_it_is_weighed() {
        let is_done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let busy = || {
                while !is_done.load(Relaxed) {
                    drop(std::hint::black_box(vec![1u8; 4096]));
                }
            };
            scope.spawn(busy);
            scope.spawn(busy);
            // Two at once wait for each other.
            let weigh = || (0..50).try_for_each(|_| Held::now().map(drop));
            let other = scope.spawn(weigh);
            let results = [weigh(), other.join().unwrap()];
            // Control: all of them go on, or this would never end.
            is_done.store(true, Relaxed);
            for result in results {
                result.unwrap();
            }
        });
    }
}
