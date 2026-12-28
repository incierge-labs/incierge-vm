// SPDX-License-Identifier: Apache-2.0
//! What parents give to their children, and what is left of a call that fails halfway, on a
//! machine that is made of vectors.

use super::*;
use crate::abi::{MAX_IDENTITY, PAGE, Spawn};
use crate::elf::{self, Executable, NotExecutable};
use crate::fs::{Block, BlockDevice, DiskError, Kind, MAX_FILE, MIN_BLOCKS, MIN_SLOTS, Slot};
use crate::hal::{Answer, Protection, Request, SpaceError};
use std::boxed::Box;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

const FRAMES: usize = 2048;
const PROGRAM: &[u8] = b"/bin/program";
/// The top of the stack is there from the start.
const PLACE: u64 = abi::STACK_TOP - PAGE as u64;
const CPU_NS: u64 = 1_000_000;
/// What one page table of the last level is for.
const TABLE_REACH: u64 = 512 * PAGE as u64;

#[derive(Clone, Copy)]
struct Registers {
    call: (u64, [u64; 6]),
    /// Of the last call, once there is one.
    result: Option<[u64; 2]>,
}

impl Context for Registers {
    const EMPTY: Self = Self {
        call: (0, [0; 6]),
        result: None,
    };
    fn new(_: u64, _: u64, _: [u64; 2]) -> Self {
        Self::EMPTY
    }
    fn call(&self) -> (u64, [u64; 6]) {
        self.call
    }
    fn set_result(&mut self, result: [u64; 2]) {
        self.result = Some(result);
    }
    fn repeat_call(&mut self) {
        panic!("there is always room in the log")
    }
    fn pc(&self) -> u64 {
        0
    }
}

#[derive(Default)]
struct Platter {
    blocks: Vec<Block>,
    /// Cannot be read.
    broken: Option<usize>,
    /// Nothing can be written.
    is_read_only: bool,
}

#[derive(Clone)]
struct Disk(Rc<RefCell<Platter>>);

impl BlockDevice for Disk {
    fn blocks(&self) -> u32 {
        self.0.borrow().blocks.len() as u32
    }
    fn read(&mut self, block: u32, into: &mut Block) -> Result<(), DiskError> {
        let platter = self.0.borrow();
        if platter.broken == Some(block as usize) {
            return Err(DiskError);
        }
        *into = platter.blocks[block as usize];
        Ok(())
    }
    fn write(&mut self, block: u32, from: &Block) -> Result<(), DiskError> {
        let mut platter = self.0.borrow_mut();
        if platter.is_read_only {
            return Err(DiskError);
        }
        platter.blocks[block as usize] = *from;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), DiskError> {
        Ok(())
    }
}

struct Machine {
    frames: Vec<Block>,
    spaces: BTreeMap<u8, BTreeMap<u64, (u64, Protection)>>,
    now: u64,
    /// How long it takes to load a program.
    loading: u64,
    log_room: u64,
    /// How long the host takes to say that.
    log_delay: u64,
    /// The page tables of the last level, by what they are for, if there are any.
    tables: Option<BTreeMap<u64, u64>>,
    /// How much of that each call of the host takes.
    log_cost: u64,
    host: fn(&Request<'_>, &mut [u8]) -> Answer,
    can_protect: bool,
    generation: u64,
    /// How many random blocks there were, and after which one the machine is copied.
    blocks: u64,
    copied_after: u64,
    /// It is copied when something is written to memory next.
    is_copied_late: bool,
    /// The last machine that the host has given a seed to.
    last_seeded: u64,
    /// How long calls of the host have taken.
    waited: u64,
    /// How many bytes the console has got.
    printed: usize,
}

impl PlatformHal for Machine {
    type Context = Registers;
    type Space = u8;
    type Disk = Disk;

    fn executable(head: &[u8], len: u64) -> Result<Executable, NotExecutable> {
        Executable::parse(head, len)
    }
    fn fault_description(_: u64) -> &'static str {
        "fault"
    }
    fn frame(&self, frame: u64) -> &[u8; 4096] {
        &self.frames[frame as usize / PAGE]
    }
    fn frame_mut(&mut self, frame: u64) -> &mut [u8; 4096] {
        if std::mem::take(&mut self.is_copied_late) {
            self.generation += 1;
        }
        &mut self.frames[frame as usize / PAGE]
    }
    fn create_space(&mut self, slot: u8, _: &mut dyn FnMut() -> Option<u64>) -> Option<u8> {
        self.now += self.loading;
        self.spaces.insert(slot, BTreeMap::new());
        Some(slot)
    }
    fn map(
        &mut self,
        space: u8,
        address: u64,
        frame: u64,
        protection: Protection,
        allocate: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<(), SpaceError> {
        if let Some(tables) = &mut self.tables
            && !tables.contains_key(&(address / TABLE_REACH))
        {
            let table = allocate().ok_or(SpaceError::NoMemory)?;
            tables.insert(address / TABLE_REACH, table);
        }
        let pages = self.spaces.get_mut(&space).unwrap();
        pages.insert(address, (frame, protection));
        Ok(())
    }
    fn unmap(&mut self, space: u8, address: u64) -> Option<u64> {
        Some(self.spaces.get_mut(&space)?.remove(&address)?.0)
    }
    fn release_tables(&mut self, space: u8, address: u64, len: u64, release: &mut dyn FnMut(u64)) {
        let (Some(tables), pages) = (&mut self.tables, &self.spaces[&space]) else {
            return;
        };
        for part in address / TABLE_REACH..=(address + len - 1) / TABLE_REACH {
            let reach = part * TABLE_REACH..(part + 1) * TABLE_REACH;
            if pages.range(reach).next().is_none()
                && let Some(table) = tables.remove(&part)
            {
                release(table);
            }
        }
    }
    fn protect(&mut self, space: u8, address: u64, protection: Protection) -> bool {
        let pages = self.spaces.get_mut(&space).unwrap();
        let page = pages.get_mut(&address).filter(|_| self.can_protect);
        page.map(|page| page.1 = protection).is_some()
    }
    fn translate(&mut self, space: u8, address: u64) -> Option<(u64, Protection)> {
        let page = address / PAGE as u64 * PAGE as u64;
        self.spaces[&space].get(&page).copied()
    }
    fn activate(&mut self, _: Option<u8>) {}
    fn retire(&mut self, space: u8) {
        self.spaces.remove(&space);
    }
    fn reclaim(&mut self, _: u64) {}
    fn now(&mut self) -> u64 {
        self.now
    }
    fn unix_time(&mut self) -> Option<u64> {
        None
    }
    fn waited(&mut self) -> u64 {
        std::mem::take(&mut self.waited)
    }
    fn set_timer(&mut self, _: u64) {}
    fn take_interrupt(&mut self) -> Option<Interrupt> {
        None
    }
    fn idle(&mut self) {
        panic!("somebody is always ready")
    }
    fn print(&mut self, text: &[u8]) {
        self.printed += text.len();
    }
    fn log(&mut self, _: &[u8]) -> bool {
        true
    }
    fn log_room(&mut self) -> u64 {
        self.now += self.log_delay;
        self.waited += self.log_delay;
        self.log_room
    }
    fn ask(&mut self, request: &Request<'_>, answer: &mut [u8]) -> Answer {
        self.log_room -= self.log_cost;
        (self.host)(request, answer)
    }
    fn random(&mut self) -> Option<[u8; 32]> {
        if self.generation > self.last_seeded {
            return None;
        }
        let block = [self.generation as u8; 32];
        self.blocks += 1;
        if self.blocks == self.copied_after {
            self.generation += 1;
        }
        Some(block)
    }
    fn generation(&mut self) -> [u64; 2] {
        [self.generation, 0]
    }
    fn identity(&mut self) -> Option<([u8; MAX_IDENTITY], usize, u64)> {
        None
    }
    fn power_off(&mut self) -> ! {
        panic!("the first process has ended")
    }
    fn reset(&mut self) -> ! {
        panic!("it was reset")
    }
}

struct Os {
    kernel: Box<Kernel<'static, Machine>>,
    now: Registers,
}

impl Os {
    /// Start the first process, which may have this many children.
    fn start(processes: u64) -> Self {
        Self::start_with(processes, None)
    }

    fn start_with(processes: u64, fs: Option<Fs<'static, Disk>>) -> Self {
        let program = elf::tests::executable();
        let quota = Quota {
            cpu_ns: CPU_NS,
            memory_bytes: 6 << 20,
            storage_bytes: 1 << 20,
            processes,
        };
        let mut bytes = b"IVMBOOT\x01".to_vec();
        bytes.extend([0; 8]);
        bytes.extend(1_u64.to_le_bytes());
        bytes.extend(rights::ALL.to_le_bytes());
        bytes.extend(quota.encode());
        bytes.extend((PROGRAM.len() as u64).to_le_bytes());
        bytes.extend(1_u64.to_le_bytes());
        bytes.extend(PROGRAM);
        bytes.extend((PROGRAM.len() as u32).to_le_bytes());
        bytes.extend((program.len() as u32).to_le_bytes());
        bytes.extend(PROGRAM);
        bytes.extend(program);
        let len = bytes.len() as u64;
        bytes[8..16].copy_from_slice(&len.to_le_bytes());

        let mut kernel = Box::new(Kernel::new(Machine {
            frames: vec![[0; PAGE]; FRAMES],
            spaces: BTreeMap::new(),
            now: 1,
            loading: 0,
            log_room: 1 << 20,
            log_delay: 0,
            tables: None,
            log_cost: 0,
            host: |_, _| Answer::Nobody,
            can_protect: false,
            generation: 1,
            blocks: 0,
            copied_after: 0,
            is_copied_late: false,
            last_seeded: u64::MAX,
            waited: 0,
            printed: 0,
        }));
        kernel.frames.manage(0, (FRAMES * PAGE) as u64);
        let archive = Archive::parse(Vec::leak(bytes)).unwrap();
        let now = kernel.start(archive, fs).unwrap();
        Self { kernel, now }
    }

    /// Have the current process make a call, which it may not get a result of: it can have to
    /// wait, or end. Somebody else may be the current one afterwards.
    fn trap(&mut self, number: u64, args: [u64; 3]) {
        let [a, b, c] = args;
        self.now.call = (number, [a, b, c, 0, 0, 0]);
        self.now.result = None;
        let mut registers = self.now;
        self.kernel.trap(Trap::Call, &mut registers);
        self.now = registers;
    }

    /// The same for a call that has a result at once. Returns that of the caller, whoever goes
    /// on.
    fn call(&mut self, number: u64, args: [u64; 3]) -> Result<u64, Error> {
        let caller = self.kernel.current;
        self.trap(number, args);
        let result = self.kernel.processes[caller].context.result;
        let [result, _] = result.expect("the caller has a result");
        Error::from_result(result.cast_signed()).map_or(Ok(result), Err)
    }

    /// A page of the first process.
    fn page(&mut self, address: u64) -> &mut Block {
        let space = self.kernel.processes[0].space.unwrap();
        let (frame, _) = self.kernel.hal.translate(space, address).unwrap();
        self.kernel.hal.frame_mut(frame)
    }

    /// Open `/a`.
    fn open(&mut self, flags: u64) -> u64 {
        self.page(PLACE)[..2].copy_from_slice(b"/a");
        self.call(abi::OPEN, [PLACE, 2, flags]).unwrap()
    }

    /// The first process starts another one.
    fn spawn(&mut self, cpu_ns: u64, processes: u64) -> Result<u64, Error> {
        assert_eq!(self.kernel.current, 0);
        let wanted = Spawn {
            path: PLACE + 512,
            path_len: PROGRAM.len() as u64,
            cpu_ns,
            memory_bytes: 1 << 20,
            processes,
            stdin: abi::CONSOLE,
            stdout: abi::CONSOLE,
            ..Spawn::default()
        };
        let page = self.page(PLACE);
        let wanted = wanted.encode();
        page[..wanted.len()].copy_from_slice(&wanted);
        page[512..512 + PROGRAM.len()].copy_from_slice(PROGRAM);
        self.call(abi::SPAWN, [PLACE, 0, 0])
    }
}

#[test]
fn a_result_is_that_of_the_caller_whoever_goes_on() {
    for (descriptor, result) in [(0, Ok(0)), (99, Err(Error::BadDescriptor))] {
        let mut os = Os::start(4);
        assert_eq!(os.spawn(1000, 0), Ok(2));
        // The child goes on after the call, and has never made one itself.
        os.kernel.slice_end = 0;
        assert_eq!(os.call(abi::CLOSE, [descriptor, 0, 0]), result);
        assert_eq!(os.kernel.current, 1);
        assert_eq!(os.now.result, None);
    }
}

#[test]
fn a_parent_keeps_some_of_its_time() {
    let mut os = Os::start(4);
    assert_eq!(os.spawn(CPU_NS, 0), Err(Error::Quota));
    // What is left when it asks may not be left any more once the program is loaded.
    os.kernel.hal.loading = 20;
    assert_eq!(os.spawn(CPU_NS - 10, 0), Err(Error::Quota));
    assert_eq!(os.kernel.processes[0].cpu_left(), CPU_NS - 20);
    // Control: one nanosecond less than there is. Both are alive, and the child gets to run.
    os.kernel.hal.loading = 0;
    assert_eq!(os.spawn(CPU_NS - 21, 0), Ok(2));
    assert!(os.kernel.processes[..2].iter().all(Process::is_alive));
    os.call(abi::YIELD, [0; 3]).unwrap();
    assert_eq!(os.kernel.current, 1);
}

#[test]
fn a_parent_that_sleeps_ends_with_the_time_that_a_child_has_used() {
    // The first child uses more than its part, but only once all that the parent has.
    for (used, is_over) in [(2000, false), (CPU_NS, true)] {
        let mut os = Os::start(4);
        assert_eq!(os.spawn(1000, 0), Ok(2));
        assert_eq!(os.spawn(1000, 0), Ok(3));
        os.trap(abi::SLEEP, [1 << 40, 0, 0]);
        assert_eq!(os.kernel.current, 1);
        os.kernel.hal.now += used;
        let call = std::panic::AssertUnwindSafe(|| os.trap(abi::GETPID, [0; 3]));
        let ended = std::panic::catch_unwind(call).err();
        let why = ended.map(|why| *why.downcast::<&str>().unwrap());
        assert_eq!(why, is_over.then_some("the first process has ended"));
        if !is_over {
            // Control: the other child goes on.
            assert_eq!(os.kernel.current, 2);
            assert!(os.kernel.processes[0].is_alive());
            assert!(!os.kernel.processes[1].is_alive());
        }
    }
}

#[test]
fn random_bytes_are_all_from_the_same_machine() {
    for (copied_after, from) in [(0, 1_u8), (1, 2), (2, 2)] {
        let mut os = Os::start(1);
        os.kernel.hal.copied_after = copied_after;
        assert_eq!(os.call(abi::RANDOM, [PLACE, 64, 0]), Ok(64));
        assert_eq!(os.page(PLACE)[..64], [from; 64], "{copied_after}");
    }
}

#[test]
fn random_bytes_that_another_machine_has_are_not_left_behind() {
    const BEFORE: u8 = 0xaa;
    // The machine is copied before the process gets any, or while it does.
    for (copied_after, is_copied_late, left) in
        [(1, false, BEFORE), (2, false, BEFORE), (0, true, 0)]
    {
        for has_seed in [false, true] {
            let mut os = Os::start(1);
            os.page(PLACE)[..65].fill(BEFORE);
            let hal = &mut os.kernel.hal;
            (hal.copied_after, hal.is_copied_late) = (copied_after, is_copied_late);
            hal.last_seeded = if has_seed { 2 } else { 1 };
            // Control: with a seed, it gets those of the machine that it is on now.
            let (result, found) = match has_seed {
                true => (Ok(64), 2),
                false => (Err(Error::NoDevice), left),
            };
            assert_eq!(os.call(abi::RANDOM, [PLACE, 64, 0]), result);
            assert_eq!(os.kernel.hal.generation, 2);
            let page = os.page(PLACE);
            assert_eq!(page[..64], [found; 64], "{copied_after} {is_copied_late}");
            assert_eq!(page[64], BEFORE);
        }
    }
}

#[test]
fn a_process_pays_for_its_time_also_if_the_machine_was_copied_meanwhile() {
    for is_copied in [false, true] {
        let mut os = Os::start(1);
        let before = os.kernel.processes[0].used.cpu_ns;
        let hal = &mut os.kernel.hal;
        hal.generation += u64::from(is_copied);
        hal.now += 1000;
        // What the host has taken is not the time of the process.
        hal.waited = 300;
        assert_eq!(os.call(abi::GETPID, [0; 3]), Ok(1));
        let used = os.kernel.processes[0].used.cpu_ns - before;
        assert_eq!(used, 700, "{is_copied}");
    }
}

#[test]
fn a_call_does_not_happen_if_the_host_says_too_late_that_there_is_room() {
    // Ten nanoseconds before the deadline, the host is asked, and takes this long.
    for (delay, result) in [(9, Ok(2)), (10, Err(Error::NoEvidence))] {
        let mut os = Os::start(1);
        os.kernel.processes[0].waits_since = Some(os.kernel.hal.now);
        let hal = &mut os.kernel.hal;
        hal.now += LOG_PATIENCE_NS - 10;
        hal.waited += LOG_PATIENCE_NS - 10;
        hal.log_delay = delay;
        assert_eq!(os.spawn(1000, 0), result, "{delay}");
        assert_eq!(os.kernel.processes[0].waits_since, None);
        assert_eq!(os.kernel.processes[1].is_alive(), result.is_ok());
    }
}

#[test]
fn a_call_does_not_happen_if_the_first_look_for_room_takes_too_long() {
    // Nobody has waited before, and the host takes this long to say that there is room.
    for (delay, result) in [
        (LOG_PATIENCE_NS - 1, Ok(2)),
        (LOG_PATIENCE_NS, Err(Error::NoEvidence)),
        (LOG_PATIENCE_NS + 1, Err(Error::NoEvidence)),
    ] {
        let mut os = Os::start(1);
        assert_eq!(os.kernel.processes[0].waits_since, None);
        os.kernel.hal.log_delay = delay;
        assert_eq!(os.spawn(1000, 0), result, "{delay}");
        assert_eq!(os.kernel.processes[0].waits_since, None);
        assert_eq!(os.kernel.processes[1].is_alive(), result.is_ok());
    }
}

#[test]
fn page_tables_without_pages_do_not_count() {
    let page = PAGE as u64;
    let mut os = Os::start(1);
    os.kernel.hal.tables = Some(BTreeMap::new());
    let before = os.kernel.processes[0].used.memory_bytes;
    let free = os.kernel.frames.free();
    os.kernel.processes[0].limit.memory_bytes = before + 4 * page;
    let map =
        |os: &mut Os, pages: u64| os.call(abi::MEM_MAP, [pages * page, abi::prot::READ_WRITE, 0]);
    // Each one is at another address, so this is about several tables.
    for n in 0..1000 {
        let at = map(&mut os, 1).unwrap();
        assert_eq!(os.kernel.processes[0].used.memory_bytes, before + 2 * page);
        assert_eq!(os.call(abi::MEM_UNMAP, [at, page, 0]), Ok(0), "{n}");
        assert_eq!(os.kernel.processes[0].used.memory_bytes, before, "{n}");
    }
    assert_eq!(os.kernel.frames.free(), free);
    // Neither do those of a request that fails: there is a frame too few for the table.
    assert_eq!(map(&mut os, 4), Err(Error::Quota));
    assert_eq!(os.kernel.processes[0].used.memory_bytes, before);
    assert_eq!(os.kernel.frames.free(), free);
    // Control: a table stays for as long as there is a page that needs it.
    let at = map(&mut os, 2).unwrap();
    assert_eq!(os.call(abi::MEM_UNMAP, [at, page, 0]), Ok(0));
    assert_eq!(os.kernel.processes[0].used.memory_bytes, before + 2 * page);
    assert_eq!(os.call(abi::MEM_UNMAP, [at + page, page, 0]), Ok(0));
    assert_eq!(os.kernel.processes[0].used.memory_bytes, before);
}

#[test]
fn a_page_that_stays_as_it_is_was_not_protected() {
    let page = PAGE as u64;
    let mut os = Os::start(1);
    let at = os.call(abi::MEM_MAP, [page, abi::prot::READ_WRITE, 0]);
    let at = at.unwrap();
    let space = os.kernel.processes[0].space.unwrap();
    for (can_protect, result, protection) in [
        (false, Err(Error::BadAddress), Protection::Write),
        (true, Ok(0), Protection::Read),
    ] {
        os.kernel.hal.can_protect = can_protect;
        let protected = os.call(abi::MEM_PROTECT, [at, page, abi::prot::READ]);
        assert_eq!(protected, result);
        let (_, found) = os.kernel.hal.translate(space, at).unwrap();
        assert_eq!(found, protection);
    }
}

#[test]
fn a_child_that_has_ended_only_takes_its_own_place() {
    let mut os = Os::start(2);
    assert_eq!(os.spawn(1000, 1), Ok(2));
    // Control: as long as it runs, it could use the other place.
    assert_eq!(os.spawn(1000, 0), Err(Error::Quota));
    os.call(abi::YIELD, [0; 3]).unwrap();
    assert_eq!(os.kernel.current, 1);
    os.trap(abi::EXIT, [0; 3]);
    assert_eq!(os.kernel.current, 0);
    assert_eq!(os.spawn(1000, 0), Ok(3));
    // Nobody has asked for the first one yet, so its own place is still taken.
    assert_eq!(os.spawn(1000, 0), Err(Error::Quota));
    assert_eq!(os.call(abi::WAIT, [2, 0, 1]), Ok(2));
    assert_eq!(os.kernel.processes[0].reserved.processes, 1);
    assert_eq!(os.spawn(1000, 0), Ok(4));
}

/// A disk with the file `/a`, which has these pages, and nothing of it in memory.
fn disk_with(pages: &[Block]) -> (Disk, Fs<'static, Disk>) {
    let slots = || Vec::leak(vec![Slot::EMPTY; MIN_SLOTS]);
    let disk = Disk(Rc::new(RefCell::new(Platter {
        blocks: vec![[0; PAGE]; MIN_BLOCKS as usize + 64],
        broken: None,
        is_read_only: false,
    })));
    let mut fs = Fs::format(disk.clone(), slots()).unwrap();
    let (node, _) = fs.create(b"/a", Kind::File, u64::MAX).unwrap();
    for (n, page) in pages.iter().enumerate() {
        fs.write(node, (n * PAGE) as u64, page, u64::MAX).unwrap();
    }
    fs.finish().unwrap();
    let fs = Fs::mount(disk.clone(), slots()).unwrap();
    (disk, fs)
}

#[test]
fn what_was_read_before_an_error_is_not_lost() {
    let pages = [[1; PAGE], [2; PAGE], [3; PAGE]];
    let page = PAGE as u64;
    // The number of the page that cannot be read, and what the calls return.
    for (broken, first, second) in [
        (None, Ok(3 * page), Ok(0)),
        (Some(2), Ok(2 * page), Err(Error::Io)),
        (Some(1), Ok(page), Err(Error::Io)),
        (Some(0), Err(Error::Io), Err(Error::Io)),
    ] {
        let (disk, fs) = disk_with(&pages);
        let mut os = Os::start_with(1, Some(fs));
        let file = os.open(abi::open::READ);
        let into = os.call(abi::MEM_MAP, [3 * page, abi::prot::READ_WRITE, 0]);
        let into = into.unwrap();
        if let Some(n) = broken {
            // The last one is where it belongs, and not in the journal.
            let blocks = disk.0.borrow().blocks.clone();
            let at = blocks.iter().rposition(|block| *block == pages[n]);
            disk.0.borrow_mut().broken = at;
        }
        let read = [file, into, 3 * page];
        assert_eq!(os.call(abi::READ, read), first, "{broken:?}");
        for n in 0..first.unwrap_or(0) / page {
            assert_eq!(*os.page(into + n * page), pages[n as usize]);
        }
        assert_eq!(os.call(abi::READ, read), second, "{broken:?}");
    }
}

/// How much there is in a full part of a blob.
const PART: usize = PAGE - 8;

/// Has a blob of this many bytes.
fn blob<const SIZE: usize>(request: &Request<'_>, answer: &mut [u8]) -> Answer {
    let offset = u64::from_le_bytes(*request.body[32..].first_chunk().unwrap());
    let len = PART.min(SIZE - offset as usize);
    answer[..8].copy_from_slice(&(len as u64).to_le_bytes());
    answer[8..8 + len].fill(7);
    Answer::Done(8 + len)
}

#[test]
fn a_blob_that_is_partly_there_is_not_one_that_nobody_asked_for() {
    let part = PART as u64;
    // The first request needs all of this: there is one process, whose end is logged, too.
    let needed = EVENTS_OF_A_CALL + 1;
    for (room, result, size) in [
        (needed + 1, Ok(part + 10), part + 10),
        (needed, Err(Error::Io), part),
        // Nothing has happened, and that is what it says.
        (needed - 1, Err(Error::NoEvidence), 0),
    ] {
        let (_, fs) = disk_with(&[]);
        let mut os = Os::start_with(1, Some(fs));
        let file = os.open(abi::open::WRITE);
        os.kernel.hal.host = blob::<{ PART + 10 }>;
        (os.kernel.hal.log_room, os.kernel.hal.log_cost) = (room, 1);
        // Not as a call, which would wait for room before it begins.
        assert_eq!(os.kernel.blob_get(0, PLACE, file), result, "{room}");
        let fs = os.kernel.fs.as_mut().unwrap();
        let node = fs.lookup(b"/a").unwrap();
        assert_eq!(fs.stat(node).unwrap().1, size, "{room}");
    }
}

#[test]
fn a_blob_that_no_file_could_have_does_not_get_to_the_console_either() {
    const LIMIT: usize = MAX_FILE as usize;
    // Of one that is too long, all parts before the one that goes beyond the limit.
    const BEFORE: usize = LIMIT / PART * PART;
    type Host = fn(&Request<'_>, &mut [u8]) -> Answer;
    let cases: [(Host, Result<u64, Error>, usize); 4] = [
        (blob::<{ LIMIT - 1 }>, Ok(MAX_FILE - 1), LIMIT - 1),
        (blob::<LIMIT>, Ok(MAX_FILE), LIMIT),
        (blob::<{ LIMIT + 1 }>, Err(Error::TooLong), BEFORE),
        // The part beyond the limit is a full one.
        (blob::<{ LIMIT + PART }>, Err(Error::TooLong), BEFORE),
    ];
    for (n, (host, result, printed)) in cases.into_iter().enumerate() {
        let mut os = Os::start(1);
        (os.kernel.hal.host, os.kernel.hal.printed) = (host, 0);
        // The first descriptor is the console.
        assert_eq!(os.kernel.blob_get(0, PLACE, 0), result, "{n}");
        assert_eq!(os.kernel.hal.printed, printed, "{n}");
    }
}

#[test]
fn an_answer_that_did_not_fit_is_neither_a_digest_nor_a_blob() {
    type Host = fn(&Request<'_>, &mut [u8]) -> Answer;
    let page = PAGE as u64;
    let cases: [(Host, Result<u64, Error>, u8); 5] = [
        (
            |_, answer| {
                answer[..32].fill(7);
                Answer::Done(32)
            },
            Ok(page),
            7,
        ),
        // The size and the type can come after the digest, as long as there is room.
        (
            |_, answer| {
                answer.fill(7);
                Answer::Done(answer.len())
            },
            Ok(page),
            7,
        ),
        (
            |_, answer| Answer::Done(answer.len() + 1),
            Err(Error::Io),
            9,
        ),
        (|_, _| Answer::Done(usize::MAX), Err(Error::Io), 9),
        (|_, _| Answer::Done(31), Err(Error::Io), 9),
    ];
    for (n, (host, result, digest)) in cases.into_iter().enumerate() {
        let (_, fs) = disk_with(&[[1; PAGE]]);
        let mut os = Os::start_with(1, Some(fs));
        let file = os.open(abi::open::READ);
        os.page(PLACE)[256..288].fill(9);
        os.kernel.hal.host = host;
        // The type is the first letter of the path that was opened.
        let put = os.kernel.blob_put(0, file, (PLACE, 1), PLACE + 256);
        assert_eq!(put, result, "{n}");
        assert_eq!(os.page(PLACE)[256..288], [digest; 32], "{n}");
    }

    // Looks like a whole part, but for what the host says about it.
    let host: Host = |_, answer| {
        answer[..8].copy_from_slice(&(PART as u64).to_le_bytes());
        Answer::Done(answer.len() + 1)
    };
    let (_, fs) = disk_with(&[]);
    let mut os = Os::start_with(1, Some(fs));
    let file = os.open(abi::open::WRITE);
    os.kernel.hal.host = host;
    assert_eq!(os.kernel.blob_get(0, PLACE, file), Err(Error::Io));
    let fs = os.kernel.fs.as_mut().unwrap();
    let node = fs.lookup(b"/a").unwrap();
    assert_eq!(fs.stat(node).unwrap().1, 0);
}

/// What `/a` begins with after the machine has stopped now, and another one has started.
fn after_a_crash(disk: &Disk) -> [u8; 5] {
    let copy = Disk(Rc::new(RefCell::new(Platter {
        blocks: disk.0.borrow().blocks.clone(),
        ..Platter::default()
    })));
    let mut fs = Fs::mount(copy, Vec::leak(vec![Slot::EMPTY; MIN_SLOTS])).unwrap();
    let node = fs.lookup(b"/a").unwrap();
    let mut found = [0; 5];
    assert_eq!(fs.read(node, 0, &mut found), Ok(5));
    found
}

#[test]
fn the_host_stores_no_blob_of_a_file_that_can_still_be_lost() {
    for is_read_only in [false, true] {
        let (disk, fs) = disk_with(&[[1; PAGE]]);
        let mut os = Os::start_with(1, Some(fs));
        let file = os.open(abi::open::READ | abi::open::WRITE);
        os.page(PLACE)[128..133].copy_from_slice(b"hello");
        assert_eq!(os.call(abi::WRITE, [file, PLACE + 128, 5]), Ok(5));
        // Control: nothing else has made that permanent.
        assert_eq!(after_a_crash(&disk), [1; 5]);

        disk.0.borrow_mut().is_read_only = is_read_only;
        os.kernel.hal.host = |_, _| Answer::Done(32);
        (os.kernel.hal.log_room, os.kernel.hal.log_cost) = (1000, 1);
        // The type is the first letter of the text.
        let put = os.kernel.blob_put(0, file, (PLACE + 128, 1), PLACE + 256);
        let asked = 1000 - os.kernel.hal.log_room;
        if is_read_only {
            // The host does not even get to know of it.
            assert_eq!((put, asked), (Err(Error::Io), 0));
        } else {
            assert_eq!((put, asked), (Ok(PAGE as u64), 1));
            assert_eq!(after_a_crash(&disk), *b"hello");
        }
    }
}

#[test]
fn a_kernel_with_processes_is_not_started_again() {
    let page = PAGE as u64;
    let (_, fs) = disk_with(&[[1; PAGE]]);
    let mut os = Os::start_with(1, Some(fs));
    let file = os.open(abi::open::READ);
    // Another disk, with another file that has the same number.
    let (_, other) = disk_with(&[[2; PAGE]]);
    let archive = os.kernel.archive.unwrap();
    let again = os.kernel.start(archive, Some(other)).err();
    assert_eq!(again, Some(Error::Busy));
    // Control: the first process goes on with its own file.
    let into = os.call(abi::MEM_MAP, [page, abi::prot::READ_WRITE, 0]);
    let into = into.unwrap();
    assert_eq!(os.call(abi::READ, [file, into, page]), Ok(page));
    assert_eq!(*os.page(into), [1; PAGE]);
}
