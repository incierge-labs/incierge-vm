// SPDX-License-Identifier: Apache-2.0
//! System calls, and what a Rust program needs to start.

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::fmt;

use crate::abi::{
    self, DeviceCall, ENTRY_LEN, Ended, Error, Quota, Spawn, Stat, Usage, open, prot,
};
use crate::paths::{Naming, are_beside, join, private};
use crate::{host, patience};

pub const STDOUT: u64 = 1;

global_asm!(
    ".section .note.incierge, \"a\", %note",
    ".balign 4",
    ".word 12, 4, 1",
    ".asciz \"incierge-vm\"",
    ".word {version}",
    ".text",
    ".global _start",
    "_start:",
    "mov x29, xzr",
    "mov x30, xzr",
    "bl program_start",
    "brk #1",
    version = const abi::VERSION,
);

/// Any call. Returns both results.
///
/// # Safety
/// The kernel reads and writes what the arguments point to.
pub unsafe fn raw(number: u64, args: [u64; 6]) -> [u64; 2] {
    let [x0, x1, x2, x3, x4, x5] = args;
    let (first, second);
    // SAFETY: the kernel preserves all other registers. It may use memory, as the caller
    // knows and the compiler assumes.
    unsafe {
        asm!(
            "svc #0",
            in("x8") number,
            inlateout("x0") x0 => first,
            inlateout("x1") x1 => second,
            in("x2") x2,
            in("x3") x3,
            in("x4") x4,
            in("x5") x5,
            options(nostack),
        );
    }
    [first, second]
}

/// Calls whose arguments the borrows of the functions here keep valid.
fn call<const N: usize>(number: u64, args: [u64; N]) -> Result<[u64; 2], Error> {
    let mut all = [0; 6];
    all[..N].copy_from_slice(&args);
    // SAFETY: all functions here pass addresses of what they have borrowed, mutably if the
    // kernel writes there. The rest are no addresses.
    let result = unsafe { raw(number, all) };
    match Error::from_result(result[0].cast_signed()) {
        Some(error) => Err(error),
        None => Ok(result),
    }
}

fn first(result: Result<[u64; 2], Error>) -> Result<u64, Error> {
    result.map(|[value, _]| value)
}

fn at(bytes: &[u8]) -> [u64; 2] {
    [bytes.as_ptr().addr() as u64, bytes.len() as u64]
}

fn at_mut(bytes: &mut [u8]) -> [u64; 2] {
    [
        bytes.as_mut_ptr().expose_provenance() as u64,
        bytes.len() as u64,
    ]
}

pub fn exit(code: u64) -> ! {
    loop {
        let _ = call(abi::EXIT, [code]);
    }
}

// Processes.

/// A process to start.
pub struct Command<'a> {
    pub path: &'a [u8],
    /// Each ends with a zero.
    pub args: &'a [u8],
    /// Empty for the same one.
    pub workspace: &'a [u8],
    pub rights: u64,
    pub quota: Quota,
    pub stdin: u64,
    pub stdout: u64,
}

impl Command<'_> {
    pub fn spawn(&self) -> Result<u64, Error> {
        let ([path, path_len], [args, args_len]) = (at(self.path), at(self.args));
        let [workspace, workspace_len] = at(self.workspace);
        let spawn = Spawn {
            path,
            path_len,
            args,
            args_len,
            workspace,
            workspace_len,
            rights: self.rights,
            cpu_ns: self.quota.cpu_ns,
            memory_bytes: self.quota.memory_bytes,
            storage_bytes: self.quota.storage_bytes,
            processes: self.quota.processes,
            stdin: self.stdin,
            stdout: self.stdout,
        };
        first(call(abi::SPAWN, [at(&spawn.encode())[0]]))
    }

    /// Start it, and wait until it has ended.
    pub fn run(&self) -> Result<Ended, Error> {
        let id = self.spawn()?;
        wait(id).map(|(_, ended)| ended)
    }
}

/// Wait for a child, or any if this is zero.
pub fn wait(id: u64) -> Result<(u64, Ended), Error> {
    let mut ended = [0; Ended::LEN];
    let id = first(call(abi::WAIT, [id, at_mut(&mut ended)[0], 0]))?;
    Ok((id, Ended::decode(&ended)))
}

/// How a child has ended, without waiting. `None` if it has not. As with [`wait`], the kernel
/// tells this only once, and does not know the child any more after that.
pub fn try_wait(id: u64) -> Result<Option<Ended>, Error> {
    let mut ended = [0; Ended::LEN];
    let id = first(call(abi::WAIT, [id, at_mut(&mut ended)[0], 1]))?;
    Ok((id != 0).then(|| Ended::decode(&ended)))
}

pub fn kill(id: u64) -> Result<(), Error> {
    call(abi::KILL, [id]).map(drop)
}

pub fn suspend(id: u64) -> Result<(), Error> {
    call(abi::SUSPEND, [id]).map(drop)
}

pub fn resume(id: u64) -> Result<(), Error> {
    call(abi::RESUME, [id]).map(drop)
}

pub fn yield_now() {
    let _ = call(abi::YIELD, []);
}

pub fn sleep(ns: u64) {
    let _ = call(abi::SLEEP, [ns]);
}

/// The IDs of this process and of its parent.
pub fn ids() -> [u64; 2] {
    call(abi::GETPID, []).unwrap_or_default()
}

pub fn usage(id: u64) -> Result<Usage, Error> {
    let mut usage = [0; Usage::LEN];
    call(abi::RESOURCE_QUERY, [id, at_mut(&mut usage)[0]])?;
    Ok(Usage::decode(&usage))
}

/// Nanoseconds since the boot, and since 1970.
pub fn clock() -> [u64; 2] {
    call(abi::CLOCK, []).unwrap_or_default()
}

/// The execution that this machine is on, and the epoch.
pub fn identity() -> Result<(Vec<u8>, u64), Error> {
    let mut name = alloc::vec![0; abi::MAX_IDENTITY];
    let [len, epoch] = call(abi::IDENTITY, at_mut(&mut name))?;
    name.truncate(len as usize);
    Ok((name, epoch))
}

pub fn random(bytes: &mut [u8]) -> Result<(), Error> {
    call(abi::RANDOM, at_mut(bytes)).map(drop)
}

// Memory.

pub fn map(len: u64) -> Result<u64, Error> {
    first(call(abi::MEM_MAP, [len, prot::READ_WRITE]))
}

/// # Safety
/// Nothing may use this memory any more.
pub unsafe fn unmap(address: u64, len: u64) -> Result<(), Error> {
    call(abi::MEM_UNMAP, [address, len]).map(drop)
}

/// # Safety
/// Whatever is there must not be used in a way that this does not permit.
pub unsafe fn protect(address: u64, len: u64, protection: u64) -> Result<(), Error> {
    call(abi::MEM_PROTECT, [address, len, protection]).map(drop)
}

// Files.

/// An open file or directory. Closed on drop.
#[derive(Debug)]
pub struct File(pub u64);

impl Drop for File {
    fn drop(&mut self) {
        let _ = call(abi::CLOSE, [self.0]);
    }
}

impl File {
    pub fn open(path: &[u8], flags: u64) -> Result<Self, Error> {
        let [path, len] = at(path);
        first(call(abi::OPEN, [path, len, flags])).map(Self)
    }

    pub fn create(path: &[u8]) -> Result<Self, Error> {
        Self::open(
            path,
            open::READ | open::WRITE | open::CREATE | open::TRUNCATE,
        )
    }

    pub fn read(&self, into: &mut [u8]) -> Result<usize, Error> {
        let [into, len] = at_mut(into);
        first(call(abi::READ, [self.0, into, len])).map(|n| n as usize)
    }

    pub fn write_all(&self, bytes: &[u8]) -> Result<(), Error> {
        write_all(self.0, bytes)
    }

    pub fn seek(&self, offset: u64) -> Result<(), Error> {
        call(abi::SEEK, [self.0, offset]).map(drop)
    }

    pub fn truncate(&self, len: u64) -> Result<(), Error> {
        call(abi::TRUNCATE, [self.0, len]).map(drop)
    }

    pub fn sync(&self) -> Result<(), Error> {
        call(abi::FSYNC, [self.0]).map(drop)
    }

    /// The names in a directory.
    pub fn names(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut names = Vec::new();
        let mut entries = [0; 8 * ENTRY_LEN];
        loop {
            let [into, len] = at_mut(&mut entries);
            let count = first(call(abi::READDIR, [self.0, into, len]))?;
            if count == 0 {
                return Ok(names);
            }
            for entry in entries.chunks(ENTRY_LEN).take(count as usize) {
                names.push(entry[1..=usize::from(entry[0])].to_vec());
            }
        }
    }
}

pub fn write_all(file: u64, mut bytes: &[u8]) -> Result<(), Error> {
    while !bytes.is_empty() {
        let [from, len] = at(bytes);
        let written = first(call(abi::WRITE, [file, from, len]))?;
        if written == 0 {
            // It would be the same the next time, for ever.
            return Err(Error::Io);
        }
        bytes = bytes.get(written as usize..).unwrap_or(&[]);
    }
    Ok(())
}

/// All of a file.
pub fn read(path: &[u8]) -> Result<Vec<u8>, Error> {
    let file = File::open(path, open::READ)?;
    // Only a guess: something else can have this path by now. With one byte more than there
    // should be, the end is found without more memory.
    let expected = stat(path).map_or(0, |stat| stat.size as usize);
    let mut contents = alloc::vec![0; expected + 1];
    let mut len = 0;
    loop {
        if len == contents.len() {
            contents.resize(2 * len, 0);
        }
        match file.read(&mut contents[len..])? {
            0 => break,
            more => len += more,
        }
    }
    contents.truncate(len);
    Ok(contents)
}

/// Make a directory next to this file, with a name that nobody had. That it did not exist and
/// that it does now is one step, so no other process can get the same one.
///
/// If the path would be too long for the kernel there, it is further up, or has a very short
/// name if this process may not do anything there.
pub fn make_private_directory(path: &[u8]) -> Result<Vec<u8>, Error> {
    make_private_directory_with(path, 0)
}

/// The same, and what `name` would be in there, which the kernel takes as a path, too.
pub fn make_private_place(path: &[u8], name: &str) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let directory = make_private_directory_with(path, 1 + name.len())?;
    let place = join(&directory, name);
    Ok((directory, place))
}

/// `room` is how much longer paths in the directory are than its own.
fn make_private_directory_with(path: &[u8], room: usize) -> Result<Vec<u8>, Error> {
    let [process, _] = ids();
    let mut failed = None;
    for naming in [Naming::Usual, Naming::Short] {
        for n in 0_u64.. {
            let new = private(path, naming, process, n, room);
            // The kernel takes only one spelling of each path, so the bytes tell.
            if new == path {
                continue;
            }
            match mkdir(&new) {
                Ok(()) => return Ok(new),
                // Of somebody else, or left from before a crash.
                Err(Error::Exists) => {}
                // With another name, it would be the same.
                Err(error) if are_beside(&new, path) => return Err(error),
                // Most likely, what is further up is outside of the workspace.
                Err(error) => {
                    failed = failed.or(Some(error));
                    break;
                }
            }
        }
    }
    Err(failed.unwrap_or(Error::Exists))
}

/// Replace a file as a whole, on the disk. After a crash, there is either the old one or
/// this one.
pub fn replace(path: &[u8], contents: &[u8]) -> Result<(), Error> {
    let (directory, new) = make_private_place(path, "new")?;
    let replaced = File::create(&new).and_then(|file| {
        file.write_all(contents)?;
        file.sync()?;
        // Still open: until it has its name, the kernel lets nobody replace or remove it.
        rename(&new, path)?;
        Ok(file)
    });
    if replaced.is_err() {
        // Nobody else knows of it, and it takes up room.
        let _ = unlink(&new);
    }
    let _ = unlink(&directory);
    // Whatever is open can be used to make everything permanent.
    replaced?.sync()
}

/// Something that one process has at a time: an open file at a path that all of them agree
/// on. The kernel lets nobody replace or remove a file that is open, and closes those of a
/// process however that ends. So one that was left behind keeps nobody waiting.
pub struct Lock {
    path: Vec<u8>,
    /// Open until this is dropped.
    file: Option<File>,
}

impl Lock {
    /// Wait until nobody else has it, but no longer than `ns`, which includes the time that the
    /// preparations take. If it is only there after that, this does not have it, either. With 0,
    /// this does not wait: it has the lock if that is free now.
    pub fn take(path: &[u8], ns: u64) -> Result<Self, Error> {
        /// How often to look whether it is free.
        const TICK_NS: u64 = 5_000_000;
        let start = clock()[0];
        let elapsed = || clock()[0].saturating_sub(start);
        let (directory, new) = make_private_place(path, "new")?;
        let taken = File::create(&new).and_then(|file| {
            let mut file = Some(file);
            patience::retry((ns, TICK_NS), elapsed, sleep, || {
                // It is open already, so nobody can take it away once it has its name.
                match rename(&new, path) {
                    // If this is too late, it is dropped, and so free again.
                    Ok(()) => Ok(Some(Self {
                        path: path.to_vec(),
                        file: file.take(),
                    })),
                    Err(Error::Busy) => Ok(None),
                    Err(error) => Err(error),
                }
            })
        });
        // If it has got its name, there is nothing here any more.
        let _ = unlink(&new);
        let _ = unlink(&directory);
        taken?.ok_or(Error::TimedOut)
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        drop(self.file.take());
        // It takes up room. This fails if somebody else has taken it since, as it is open.
        let _ = unlink(&self.path);
    }
}

pub fn stat(path: &[u8]) -> Result<Stat, Error> {
    let mut stat = [0; Stat::LEN];
    let [path, len] = at(path);
    call(abi::STAT, [path, len, at_mut(&mut stat)[0]])?;
    Ok(Stat::decode(&stat))
}

pub fn unlink(path: &[u8]) -> Result<(), Error> {
    call(abi::UNLINK, at(path)).map(drop)
}

pub fn mkdir(path: &[u8]) -> Result<(), Error> {
    call(abi::MKDIR, at(path)).map(drop)
}

pub fn rename(old: &[u8], new: &[u8]) -> Result<(), Error> {
    let ([old, old_len], [new, new_len]) = (at(old), at(new));
    call(abi::RENAME, [old, old_len, new, new_len]).map(drop)
}

// Messages.

pub fn send(to: u64, message: &[u8]) -> Result<(), Error> {
    let [from, len] = at(message);
    call(abi::IPC_SEND, [to, from, len]).map(drop)
}

/// Wait for a message for so many nanoseconds. Returns its length, and who has sent it.
pub fn receive(into: &mut [u8], ns: u64) -> Result<(usize, u64), Error> {
    let [into, len] = at_mut(into);
    let [len, from] = call(abi::IPC_RECEIVE, [into, len, ns])?;
    Ok((len as usize, from))
}

// The host.

/// Why a device has not done what it was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It was not even asked.
    Kernel(Error),
    /// The number of the refusal in `ivm_proto`, and the reason.
    Host(u64, Vec<u8>),
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(error) => write!(f, "{error:?}"),
            Self::Host(code, why) => write!(f, "refusal {code}: {}", why.escape_ascii()),
        }
    }
}

/// Call a function of a device. For tools of the host, with a name and a class of effect.
pub fn device(
    (device, function): (u64, u64),
    (name, class): (&[u8], u64),
    body: &[u8],
) -> Result<Vec<u8>, Refusal> {
    let mut answer = alloc::vec![host::UNUSED; abi::PAGE];
    let ([name, name_len], [body, body_len]) = (at(name), at(body));
    let [into, answer_len] = at_mut(&mut answer);
    let bytes = DeviceCall {
        device,
        function,
        name,
        name_len,
        body,
        body_len,
        answer: into,
        answer_len,
        class,
    }
    .encode();
    // SAFETY: everything that the call points to is borrowed, the answer mutably.
    let [result, code] = unsafe { raw(abi::DEVICE_CALL, [at(&bytes)[0], 0, 0, 0, 0, 0]) };
    match Error::from_result(result.cast_signed()) {
        None => {
            answer.truncate(result as usize);
            Ok(answer)
        }
        Some(Error::Refused) => {
            answer.truncate(host::reason_len(&answer));
            Err(Refusal::Host(code, answer))
        }
        Some(error) => Err(Refusal::Kernel(error)),
    }
}

/// Have the host store a file. Returns the digest and the length.
pub fn blob_put(file: &File, media: &str) -> Result<([u8; 32], u64), Error> {
    let mut digest = [0; 32];
    let [media, media_len] = at(media.as_bytes());
    let into = at_mut(&mut digest)[0];
    let len = first(call(abi::BLOB_PUT, [file.0, media, media_len, into]))?;
    Ok((digest, len))
}

pub fn blob_get(digest: &[u8; 32], into: &File) -> Result<u64, Error> {
    first(call(abi::BLOB_GET, [at(digest)[0], into.0]))
}

// What Rust needs.

/// The arguments, as the kernel has passed them.
pub struct Args(pub &'static [u8]);

impl Args {
    pub fn iter(&self) -> impl Iterator<Item = &'static [u8]> {
        let block = self.0.strip_suffix(b"\0").unwrap_or(self.0);
        let has_some = !self.0.is_empty();
        block.split(|&b| b == 0).filter(move |_| has_some)
    }
}

/// Define where the program starts: `fn(Args) -> u64`, which returns the exit code.
#[macro_export]
macro_rules! main {
    ($main:path) => {
        #[unsafe(no_mangle)]
        extern "C" fn program_start(args: *const u8, len: usize) -> ! {
            // SAFETY: the kernel passes a page that nobody can change.
            let args = unsafe { ::core::slice::from_raw_parts(args, len) };
            $crate::sys::exit($main($crate::sys::Args(args)))
        }
    };
}

/// Prints at once whatever is written to it, in as few calls as possible.
pub struct Output {
    pending: [u8; 256],
    len: usize,
}

impl Output {
    pub const NEW: Self = Self {
        pending: [0; 256],
        len: 0,
    };

    pub fn flush(&mut self) {
        // There is nobody to tell.
        let _ = write_all(STDOUT, &self.pending[..self.len]);
        self.len = 0;
    }
}

impl fmt::Write for Output {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for &byte in text.as_bytes() {
            if self.len == self.pending.len() {
                self.flush();
            }
            self.pending[self.len] = byte;
            self.len += 1;
        }
        Ok(())
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.flush();
    }
}

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => {{
        let mut output = $crate::sys::Output::NEW;
        let _ = ::core::fmt::Write::write_fmt(
            &mut output,
            format_args!("{}\n", format_args!($($arg)*)),
        );
    }};
}

/// Hands out memory from pages of the kernel. Only the last piece can be returned, or grow:
/// programs here do not live long enough for more.
struct Heap(UnsafeCell<[usize; 2]>);

// SAFETY: a process has one thread.
unsafe impl Sync for Heap {}

#[global_allocator]
static HEAP: Heap = Heap(UnsafeCell::new([0, 0]));

const CHUNK: usize = 64 << 10;

impl Heap {
    #[allow(clippy::mut_from_ref)]
    fn range(&self) -> &mut [usize; 2] {
        // SAFETY: see `Sync`. No borrow outlives the function that calls this.
        unsafe { &mut *self.0.get() }
    }
}

// SAFETY: pieces are never handed out twice, unless they were returned.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let [next, end] = self.range();
        let mut start = next.next_multiple_of(layout.align());
        if *next == 0 || start + layout.size() > *end {
            // The kernel aligns to pages. Whatever needs more gets room to move up.
            let spare = layout.align().saturating_sub(abi::PAGE);
            let len = layout.size().checked_add(spare);
            let Some(len) = len.and_then(|len| len.checked_next_multiple_of(CHUNK)) else {
                return core::ptr::null_mut();
            };
            let Ok(new) = map(len as u64) else {
                return core::ptr::null_mut();
            };
            // What is left of the last chunk is lost.
            start = (new as usize).next_multiple_of(layout.align());
            *end = new as usize + len;
        }
        *next = start + layout.size();
        core::ptr::with_exposed_provenance_mut(start)
    }

    unsafe fn dealloc(&self, piece: *mut u8, layout: Layout) {
        let [next, _] = self.range();
        if piece.addr() + layout.size() == *next {
            *next = piece.addr();
        }
    }

    unsafe fn realloc(&self, piece: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let [next, end] = self.range();
        if piece.addr() + layout.size() == *next && piece.addr() + new_size <= *end {
            *next = piece.addr() + new_size;
            return piece;
        }
        // SAFETY: the caller vouches for the size, and both pieces are as long as this.
        unsafe {
            let new = self.alloc(Layout::from_size_align_unchecked(new_size, layout.align()));
            if !new.is_null() {
                piece.copy_to_nonoverlapping(new, layout.size().min(new_size));
            }
            new
        }
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("{info}");
    // An end that nobody can mistake for a result.
    // SAFETY: the kernel ends the process.
    unsafe { asm!("brk #1", options(noreturn)) }
}
