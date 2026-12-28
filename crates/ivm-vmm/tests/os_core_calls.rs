// SPDX-License-Identifier: Apache-2.0
//! The system calls of the guest OS on a machine that is made of vectors, so that time, the
//! log, memory and the host do exactly what a test wants. Then what the guest makes of what
//! the host says, and its judge, with input that only a broken or hostile host sends.

mod common;
#[path = "common/kernel_host.rs"]
mod kernel_host;
#[path = "common/os_host.rs"]
mod os_host;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use ivm_devices::gate::Purpose;
use ivm_guest_core::abi::{self, DeviceCall, Error, PAGE, Quota, Spawn, Usage, open, rights};
use ivm_guest_core::agent::{self, Port};
use ivm_guest_core::archive::Archive;
use ivm_guest_core::elf::{Executable, NotExecutable};
use ivm_guest_core::fs::{Block, BlockDevice, DiskError, Fs, Kind, MIN_BLOCKS, MIN_SLOTS, Slot};
use ivm_guest_core::hal::{
    Answer, Context, Interrupt, PlatformHal, Protection, Request, SpaceError, Trap,
};
use ivm_guest_core::kernel::Kernel;
use ivm_guest_core::line::{Line, Wire};
use ivm_guest_user::cc;
use ivm_proto::wire::Writer;
use ivm_proto::{MediaType, TaskId, TypedBlobRef};

// What `verifier.rs` finds in the kernel.
mod sha256 {
    pub use ivm_guest_core::sha256::digest;
}
mod generation {
    #[derive(Clone, Copy)]
    pub struct Page;
}
mod hvc {
    pub mod psci {
        pub fn system_off() -> ! {
            std::panic::resume_unwind(Box::new("off"))
        }
    }
}
mod bus {
    use std::cell::RefCell;

    pub use ivm_guest_core::agent::Request;

    thread_local! {
        pub static SAID: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    pub fn call<'a>(
        _: crate::generation::Page,
        request: &Request<'_>,
        _: &'a mut [u8],
    ) -> Result<&'a [u8], i64> {
        SAID.set(request.payload.concat());
        Err(0)
    }
}
#[path = "../../ivm-guest-kernel/src/heap.rs"]
mod heap;
#[path = "../../ivm-guest-kernel/src/verifier.rs"]
mod verifier;

const MS: u64 = 1_000_000;

/// The registers of a process. `who` stays with it, for the test to tell them apart.
#[derive(Clone, Copy, Debug)]
struct Registers {
    who: u64,
    call: (u64, [u64; 6]),
    result: [u64; 2],
    has_to_repeat: bool,
}

impl Context for Registers {
    const EMPTY: Self = Self {
        who: 0,
        call: (0, [0; 6]),
        result: [0; 2],
        has_to_repeat: false,
    };
    fn new(_: u64, _: u64, _: [u64; 2]) -> Self {
        Self::EMPTY
    }
    fn call(&self) -> (u64, [u64; 6]) {
        self.call
    }
    fn set_result(&mut self, result: [u64; 2]) {
        self.result = result;
    }
    fn repeat_call(&mut self) {
        self.has_to_repeat = true;
    }
    fn pc(&self) -> u64 {
        0
    }
}

struct Ram(Vec<Block>);

impl BlockDevice for Ram {
    fn blocks(&self) -> u32 {
        self.0.len() as u32
    }
    fn read(&mut self, block: u32, into: &mut Block) -> Result<(), DiskError> {
        *into = self.0[block as usize];
        Ok(())
    }
    fn write(&mut self, block: u32, from: &Block) -> Result<(), DiskError> {
        self.0[block as usize] = *from;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), DiskError> {
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum NewTables {
    NotNeeded,
    Needed,
    Impossible,
}

type Says = fn(&Request<'_>, &mut [u8]) -> Answer;

struct Machine {
    frames: Vec<Block>,
    spaces: BTreeMap<u8, BTreeMap<u64, (u64, Protection)>>,
    now: u64,
    timer: u64,
    log_room: u64,
    tables: NewTables,
    host: Says,
    asked: usize,
}

impl PlatformHal for Machine {
    type Context = Registers;
    type Space = u8;
    type Disk = Ram;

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
        &mut self.frames[frame as usize / PAGE]
    }
    fn create_space(&mut self, slot: u8, _: &mut dyn FnMut() -> Option<u64>) -> Option<u8> {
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
        let has_tables = match self.tables {
            NewTables::NotNeeded => true,
            NewTables::Needed => allocate().is_some(),
            NewTables::Impossible => false,
        };
        if !has_tables {
            return Err(SpaceError::NoMemory);
        }
        let pages = self.spaces.get_mut(&space).unwrap();
        if pages.contains_key(&address) {
            return Err(SpaceError::Taken);
        }
        pages.insert(address, (frame, protection));
        Ok(())
    }
    fn unmap(&mut self, space: u8, address: u64) -> Option<u64> {
        Some(self.spaces.get_mut(&space)?.remove(&address)?.0)
    }
    fn protect(&mut self, space: u8, address: u64, protection: Protection) -> bool {
        let page = self.spaces.get_mut(&space).unwrap().get_mut(&address);
        page.map(|p| p.1 = protection).is_some()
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
        0
    }
    fn set_timer(&mut self, ns: u64) {
        self.timer = ns;
    }
    fn take_interrupt(&mut self) -> Option<Interrupt> {
        None
    }
    fn idle(&mut self) {
        self.now += self.timer;
    }
    fn print(&mut self, _: &[u8]) {}
    fn log(&mut self, _: &[u8]) -> bool {
        true
    }
    fn log_room(&mut self) -> u64 {
        self.log_room
    }
    fn ask(&mut self, request: &Request<'_>, answer: &mut [u8]) -> Answer {
        self.asked += 1;
        (self.host)(request, answer)
    }
    fn random(&mut self) -> Option<[u8; 32]> {
        None
    }
    fn identity(&mut self) -> Option<([u8; abi::MAX_IDENTITY], usize, u64)> {
        None
    }
    fn power_off(&mut self) -> ! {
        panic!("it is off")
    }
    fn reset(&mut self) -> ! {
        panic!("it was reset")
    }
}

/// The OS, and the registers of whoever runs.
struct Os {
    kernel: Box<Kernel<'static, Machine>>,
    now: Registers,
}

/// Where processes have something in memory. The top of the stack is there from the start.
const PLACE: u64 = abi::STACK_TOP - PAGE as u64;
const PROGRAM: &[u8] = b"/bin/program";

fn leak(bytes: Vec<u8>) -> &'static [u8] {
    Vec::leak(bytes)
}

impl Os {
    /// Start the first process, which is `who == 1`, with files `/a` and `/b`.
    fn start() -> Self {
        const FRAMES: usize = 2048;
        let program = cc::compile(&[b"void start(char *a, long n) { syscall(1, 0); }"]).unwrap();
        let quota = Quota {
            cpu_ns: u64::MAX / 2,
            memory_bytes: 4 << 20,
            storage_bytes: 1 << 20,
            processes: 8,
        };
        let mut bytes = b"IVMBOOT\x01".to_vec();
        bytes.extend([0; 8]);
        bytes.extend(1_u64.to_le_bytes());
        bytes.extend(rights::ALL.to_le_bytes());
        bytes.extend(quota.encode());
        bytes.extend((PROGRAM.len() as u32).to_le_bytes());
        bytes.extend([0; 4]);
        bytes.extend(1_u64.to_le_bytes());
        bytes.extend(PROGRAM);
        bytes.extend((PROGRAM.len() as u32).to_le_bytes());
        bytes.extend((program.len() as u32).to_le_bytes());
        bytes.extend(PROGRAM);
        bytes.extend(program);
        let len = bytes.len() as u64;
        bytes[8..16].copy_from_slice(&len.to_le_bytes());

        let disk = Ram(vec![[0; PAGE]; MIN_BLOCKS as usize + 64]);
        let slots = Vec::leak(vec![Slot::EMPTY; MIN_SLOTS]);
        let mut fs = Fs::format(disk, slots).unwrap();
        for path in [b"/a", b"/b"] {
            fs.create(path, Kind::File, u64::MAX).unwrap();
        }
        fs.finish().unwrap();
        let mut kernel = Box::new(Kernel::new(Machine {
            frames: vec![[0; PAGE]; FRAMES],
            spaces: BTreeMap::new(),
            now: 1,
            timer: 0,
            log_room: 1 << 20,
            tables: NewTables::NotNeeded,
            host: |_, _| Answer::Nobody,
            asked: 0,
        }));
        kernel.frames.manage(0, (FRAMES * PAGE) as u64);
        let archive = Archive::parse(leak(bytes)).unwrap();
        let mut now = kernel.start(archive, Some(fs)).unwrap();
        now.who = 1;
        Self { kernel, now }
    }

    /// Have the current process make a call. Afterwards, somebody else may be the current one.
    fn call(&mut self, number: u64, args: &[u64]) {
        let mut all = [0; 6];
        all[..args.len()].copy_from_slice(args);
        self.now.call = (number, all);
        self.again();
    }

    fn again(&mut self) {
        self.now.has_to_repeat = false;
        let mut registers = self.now;
        self.kernel.trap(Trap::Call, &mut registers);
        self.now = registers;
    }

    fn result(&self) -> Result<u64, Error> {
        let result = self.now.result[0];
        Error::from_result(result.cast_signed()).map_or(Ok(result), Err)
    }

    /// The same for a call that returns at once.
    fn get(&mut self, number: u64, args: &[u64]) -> Result<u64, Error> {
        let who = self.now.who;
        self.call(number, args);
        assert_eq!(self.now.who, who);
        assert!(!self.now.has_to_repeat);
        self.result()
    }

    /// Of process `who`, which is in slot `who - 1`.
    fn poke(&mut self, who: u64, address: u64, bytes: &[u8]) {
        let (frame, _) = self.kernel.hal.translate(who as u8, address).unwrap();
        let start = address as usize % PAGE;
        self.kernel.hal.frame_mut(frame)[start..start + bytes.len()].copy_from_slice(bytes);
    }

    fn peek(&mut self, who: u64, address: u64, len: usize) -> Vec<u8> {
        let (frame, _) = self.kernel.hal.translate(who as u8, address).unwrap();
        let start = address as usize % PAGE;
        self.kernel.hal.frame(frame)[start..start + len].to_vec()
    }

    fn spawn_args(&mut self) -> u64 {
        let path = PLACE + 512;
        self.poke(1, path, PROGRAM);
        let wanted = Spawn {
            path,
            path_len: PROGRAM.len() as u64,
            rights: rights::ALL,
            cpu_ns: 1 << 40,
            memory_bytes: 1 << 20,
            stdin: abi::CONSOLE,
            stdout: abi::CONSOLE,
            ..Spawn::default()
        };
        self.poke(1, PLACE, &wanted.encode());
        PLACE
    }

    /// Have the first process start another one, and then let that run.
    fn go_to_child(&mut self) {
        let at = self.spawn_args();
        assert_eq!(self.get(abi::SPAWN, &[at]), Ok(2));
        self.call(abi::YIELD, &[]);
        assert_eq!(self.now.who, 0);
        self.now.who = 2;
    }
}

#[test]
fn messages_do_not_arrive_after_the_deadline_or_from_oneself() {
    for (passed, expected) in [(0, Ok(5)), (2 * MS, Err(Error::TimedOut))] {
        let mut os = Os::start();
        os.go_to_child();
        assert_eq!(os.get(abi::IPC_SEND, &[2, PLACE, 5]), Err(Error::Denied));
        os.call(abi::IPC_RECEIVE, &[PLACE, 64, MS]);
        assert_eq!(os.now.who, 1);
        // Nobody else has run since, so only the sender can notice.
        os.kernel.hal.now += passed;
        os.poke(1, PLACE, b"hello");
        assert_eq!(os.get(abi::IPC_SEND, &[2, PLACE, 5]), Ok(0));
        assert_eq!(os.get(abi::IPC_SEND, &[1, PLACE, 5]), Err(Error::Denied));
        os.call(abi::YIELD, &[]);
        assert_eq!(os.now.who, 2);
        assert_eq!(os.result(), expected);
        // What came too late can still be asked for.
        let later = os.get(abi::IPC_RECEIVE, &[PLACE, 64, 0]);
        let expected = expected.map_or(Ok(5), |_| Err(Error::TimedOut));
        assert_eq!(later, expected);
        assert_eq!(os.peek(2, PLACE, 5), b"hello");
    }
}

#[test]
fn a_call_that_has_waited_too_long_for_the_log_fails_even_if_there_is_room_again() {
    for (passed, expected) in [(MS, Ok(2)), (3000 * MS, Err(Error::NoEvidence))] {
        let mut os = Os::start();
        let at = os.spawn_args();
        os.kernel.hal.log_room = 0;
        os.call(abi::SPAWN, &[at]);
        assert!(os.now.has_to_repeat);
        os.kernel.hal.log_room = 1 << 20;
        os.kernel.hal.now += passed;
        os.again();
        assert!(!os.now.has_to_repeat);
        assert_eq!(os.result(), expected);
        // The next call has all of the time again.
        if expected.is_err() {
            assert_eq!(os.get(abi::SPAWN, &[at]), Ok(2));
        }
    }
}

#[test]
fn a_page_without_a_table_fails_for_the_reason_that_there_is() {
    let page = PAGE as u64;
    let mut os = Os::start();
    assert_eq!(os.get(abi::RESOURCE_QUERY, &[0, PLACE]), Ok(0));
    let usage = os.peek(1, PLACE, Usage::LEN);
    let usage = Usage::decode(usage.first_chunk().unwrap());
    let left = usage.memory_limit_bytes - usage.memory_bytes;
    // There is plenty for the process, and no table all the same.
    os.kernel.hal.tables = NewTables::Impossible;
    let map = [page, abi::prot::READ_WRITE];
    assert_eq!(os.get(abi::MEM_MAP, &map), Err(Error::NoMemory));
    // All but one frame of the quota.
    os.kernel.hal.tables = NewTables::NotNeeded;
    let most = [left - page, abi::prot::READ_WRITE];
    assert!(os.get(abi::MEM_MAP, &most).is_ok());
    os.kernel.hal.tables = NewTables::Needed;
    assert_eq!(os.get(abi::MEM_MAP, &map), Err(Error::Quota));
    os.kernel.hal.tables = NewTables::NotNeeded;
    assert!(os.get(abi::MEM_MAP, &map).is_ok());
}

#[test]
fn answers_of_devices_are_complete_or_an_error() {
    let mut os = Os::start();
    let mut ask = |host: Says, answer_len: u64| {
        os.kernel.hal.host = host;
        let call = DeviceCall {
            device: 16,
            function: 1,
            answer: PLACE + 1024,
            answer_len,
            ..DeviceCall::default()
        };
        os.poke(1, PLACE, &call.encode());
        (os.get(abi::DEVICE_CALL, &[PLACE]), os.now.result[1])
    };
    let done: Says = |_, answer| {
        answer[..32].fill(7);
        Answer::Done(32)
    };
    assert_eq!(ask(done, 8), (Err(Error::TooLong), 0));
    assert_eq!(ask(done, 32), (Ok(32), 0));
    // The reason for a refusal is only for people.
    assert_eq!(
        ask(|_, _| Answer::Refused(9, 32), 8),
        (Err(Error::Refused), 9)
    );
}

#[test]
fn empty_blobs_need_somewhere_to_go_as_well() {
    let mut os = Os::start();
    os.kernel.hal.host = |_, answer| {
        answer[..8].fill(0);
        Answer::Done(8)
    };
    os.poke(1, PLACE, b"/a");
    let read_only = os.get(abi::OPEN, &[PLACE, 2, open::READ]).unwrap();
    let file = os.get(abi::OPEN, &[PLACE, 2, open::WRITE]).unwrap();
    for bad in [read_only, 9, u64::MAX] {
        assert_eq!(
            os.get(abi::BLOB_GET, &[PLACE, bad]),
            Err(Error::BadDescriptor)
        );
    }
    assert_eq!(os.kernel.hal.asked, 0);
    assert_eq!(os.get(abi::BLOB_GET, &[PLACE, file]), Ok(0));
    assert_eq!(os.kernel.hal.asked, 1);
}

#[test]
fn entries_that_nobody_was_told_of_are_listed_again() {
    let entry = abi::ENTRY_LEN as u64;
    let mut os = Os::start();
    os.poke(1, PLACE, b"/");
    let directory = os.get(abi::OPEN, &[PLACE, 1, open::READ]).unwrap();
    let page = os.get(abi::MEM_MAP, &[PAGE as u64, abi::prot::READ_WRITE]);
    let page = page.unwrap();
    // There is room for one, and then nothing is mapped.
    let last = page + PAGE as u64 - entry;
    let two = os.get(abi::READDIR, &[directory, last, 2 * entry]);
    assert_eq!(two, Err(Error::BadAddress));
    // One at a time works, up to the end of the page.
    assert_eq!(os.get(abi::READDIR, &[directory, last, entry]), Ok(1));
    assert_eq!(os.peek(1, last, 2), b"\x01a");
    assert_eq!(os.get(abi::READDIR, &[directory, page, PAGE as u64]), Ok(1));
    assert_eq!(os.peek(1, page, 2), b"\x01b");
    assert_eq!(os.get(abi::READDIR, &[directory, page, PAGE as u64]), Ok(0));
}

/// Says what the test wants it to.
struct Script(Rc<RefCell<Vec<u8>>>);

impl Wire for Script {
    fn send(&mut self, _: &[u8]) -> Result<(), i64> {
        Ok(())
    }
    fn receive(&mut self, into: &mut [u8]) -> Result<usize, i64> {
        let line = self.0.take();
        into[..line.len()].copy_from_slice(&line);
        Ok(line.len())
    }
}

fn reply(status: u8, epoch: u64, call_seq: u64, body: &[u8]) -> Vec<u8> {
    let mut reply = b"IVMR\x01".to_vec();
    reply.extend([status, 0, 0]);
    reply.extend(epoch.to_le_bytes());
    reply.extend(call_seq.to_le_bytes());
    // Every refusal names an action, and nothing else does.
    reply.extend(u32::from(status != 0).to_le_bytes());
    reply.extend((body.len() as u32).to_le_bytes());
    reply.extend(body);
    reply
}

#[test]
fn an_answer_that_is_refused_changes_nothing_about_who_this_is() {
    let says = Rc::new(RefCell::new(b"=3 first \n".to_vec()));
    let mut line = Box::new(Line::new(Script(says.clone())));
    line.open().unwrap();
    let request = agent::Request {
        op: 5,
        class: 0,
        capability: b"",
        payload: &[],
        epoch: None,
    };
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let identity = |line: &Line<Script>| {
        let mut name = [0; 128];
        let (epoch, len) = line.identity(&mut name).unwrap();
        (epoch, name[..len].to_vec())
    };
    let good = reply(0, 4, 1, b"yes");
    let with = |at: usize, byte: u8| {
        let mut bad = good.clone();
        bad[at] = byte;
        bad
    };
    let mut without_action = reply(14, 4, 1, &[0; 8]);
    without_action[24] = 0;
    let mut call_seq = 0;
    let mut call = |epoch: &str, reply: &[u8]| {
        call_seq += 1;
        let mut reply = reply.to_vec();
        if reply.len() >= 24 {
            reply[16] += call_seq - 1;
        }
        says.replace(format!("={epoch} other {}\n", hex(&reply)).into_bytes());
        let mut buffer = [0; 256];
        let result = line.call(&request, &[], &mut buffer);
        (result, identity(&line))
    };
    let first = (3, b"first".to_vec());
    let bad = [
        ("x", good.clone()),
        ("4", with(16, 9)),
        // Reserved, a flag, the length, an action after success, and an unknown one.
        ("4", with(7, 1)),
        ("4", with(6, 2)),
        ("4", with(28, 2)),
        ("4", with(24, 1)),
        ("4", reply(31, 4, 1, &[0; 8])),
        // Refusals have an action, a budget and a reason.
        ("4", without_action),
        ("4", reply(14, 4, 1, b"")),
        ("4", reply(14, 4, 1, &[0; 7])),
        ("4", reply(14, 4, 1, &[0xff; 9])),
        ("4", good[..31].to_vec()),
    ];
    for (epoch, bytes) in &bad {
        assert_eq!(call(epoch, bytes), (Err(agent::NO_REPLY), first.clone()));
    }
    let other = (4, b"other".to_vec());
    assert_eq!(call("4", &good), (Ok(35), other.clone()));
    let refusal = reply(14, 4, 1, &[0; 8]);
    assert_eq!(call("4", &refusal), (Ok(40), other));
}

/// An objective without effects.
const OBJECTIVE: &[u8; 42] =
    b"IVMO\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// A host for [`agent::run`].
struct Host<'a> {
    returned: &'a [u8],
    declared: u64,
    ticket_len: usize,
    is_always_late: bool,
    submissions: Cell<usize>,
    verifications: usize,
}

impl Port for Host<'_> {
    fn call(
        &mut self,
        request: &agent::Request<'_>,
        _: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize, i64> {
        let epoch = request.epoch.unwrap();
        let mut body = Vec::new();
        let mut status = 0;
        match request.payload[0][..2] {
            [16, 1] => {
                // The purpose names the original objective even if the blob reply changes.
                let purpose = Purpose {
                    task: TaskId::new("task").unwrap(),
                    objective: TypedBlobRef::of(OBJECTIVE, MediaType::octets()),
                    constraints: TypedBlobRef::of(&[], MediaType::octets()),
                };
                let to = Writer::new().digest(&purpose.id()).u64(1).u64(epoch);
                let to = purpose.constraints.write(to);
                body = purpose.objective.write(to).finish();
            }
            [7, 2] => {
                body.extend(self.declared.to_le_bytes());
                body.extend(self.returned);
            }
            [23, 1] => {
                self.submissions.set(self.submissions.get() + 1);
                assert!(self.submissions.get() < 1000, "it never gives up");
                body = vec![7; self.ticket_len];
                if self.is_always_late {
                    status = 14;
                    body = vec![0; 8];
                }
            }
            [21, 1] => self.verifications += 1,
            _ => {}
        }
        let reply = reply(status, epoch + u64::from(status != 0), 0, &body);
        // What was there before is not part of the reply.
        buffer.fill(0xee);
        buffer[..reply.len()].copy_from_slice(&reply);
        Ok(reply.len())
    }
    fn address(&self, _: &[u8]) -> u64 {
        0
    }
    fn identity(&self, _: &mut [u8; 128]) -> Option<(u64, usize)> {
        Some((1, 1))
    }
    fn print(&mut self, _: std::fmt::Arguments<'_>) {}
}

#[test]
fn an_agent_makes_nothing_up_and_does_not_submit_for_ever() {
    let run_with = |returned: &[u8], declared, ticket_len, is_always_late| {
        let mut host = Host {
            returned,
            declared,
            ticket_len,
            is_always_late,
            submissions: Cell::new(0),
            verifications: 0,
        };
        let is_done = agent::run(&mut host, b"task", 1);
        (is_done, host.submissions.get(), host.verifications)
    };
    let run = |declared, ticket_len, late| run_with(OBJECTIVE, declared, ticket_len, late);
    assert_eq!(run(42, 33, false), (true, 1, 1));
    // A different seed still makes a valid objective of exactly the advertised length.
    let mut replaced = *OBJECTIVE;
    replaced[4] ^= 1;
    assert!(ivm_guest_core::mission::Objective::decode(&replaced).is_some());
    assert_eq!(run_with(&replaced, 42, 33, false), (false, 0, 0));
    // The objective is not as long as the host says.
    assert_eq!(run(0, 33, false), (false, 0, 0));
    assert_eq!(run(43, 33, false), (false, 0, 0));
    // A ticket that is cut off is none.
    assert_eq!(run(42, 31, false), (false, 1, 0));
    // The epoch changes faster than anybody can submit.
    let (is_done, submissions, verifications) = run(42, 33, true);
    assert!(!is_done && verifications == 0);
    assert!((5..=32).contains(&submissions), "{submissions}");
}

/// Judge a case with `count` empty observations by rules of `(layer, kind, a)`. Returns the
/// verdicts on the structure and on the domain.
fn judge(count: u32, rules: &[(u8, u8, u64)]) -> [u8; 2] {
    let mut oracle = b"IVMO\x01\0\0\0".to_vec();
    oracle.extend((rules.len() as u32).to_le_bytes());
    oracle.extend([0; 4]);
    for (id, &(layer, kind, a)) in (1_u32..).zip(rules) {
        oracle.extend(id.to_le_bytes());
        oracle.extend([layer, kind, 0, 0]);
        oracle.extend(a.to_le_bytes());
        oracle.extend([0; 16]);
    }
    oracle.resize(0x4000, 0);
    let mut case = b"IVMC\x01\0\0\0".to_vec();
    case.resize(56, 0);
    case.extend(count.to_le_bytes());
    case.resize(64, 0);
    for _ in 0..count {
        // Of the first relation, since there is none with the number zero.
        case.push(1);
        case.extend([0; 23]);
    }
    case.resize(0x10_0000, 0);
    let run = || {
        let at = |bytes: &[u8]| bytes.as_ptr().expose_provenance() as u64;
        // SAFETY: both are as long as they have to be, and nobody writes to them.
        unsafe { verifier::run(at(&oracle), at(&case), Some(generation::Page)) }
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).unwrap_err();
    let said = bus::SAID.take();
    // After the header, the nonce, and both digests.
    said[8 + 16 + 64..][..2].try_into().unwrap()
}

#[test]
fn nothing_passes_without_an_observation_or_by_a_rule_of_no_layer() {
    const PASS: u8 = 1;
    const UNMEASURABLE: u8 = 3;
    let rules = [(0, 1, 0), (1, 1, 0)];
    assert_eq!(judge(1, &rules), [PASS; 2]);
    assert_eq!(judge(0, &rules), [UNMEASURABLE; 2]);
    assert_eq!(judge(1, &[(0, 1, 2), (1, 1, 1)]), [UNMEASURABLE, PASS]);
    for layer in [2, 255] {
        assert_eq!(judge(1, &[(0, 1, 1), (layer, 1, 1)]), [UNMEASURABLE; 2]);
        let with_both = [(0, 1, 1), (1, 1, 1), (layer, 1, 1)];
        assert_eq!(judge(1, &with_both), [UNMEASURABLE; 2]);
    }
}

#[test]
fn every_seed_fills_memory_with_another_pattern() {
    const LEN: usize = 32 << 10;
    let mut memory = vec![0_u64; LEN / 8];
    let base = memory.as_mut_ptr().expose_provenance() as u64;
    // SAFETY: this is all of `memory`, which is used by nobody else until the end.
    let mut heap = unsafe { heap::Heap::new(base, LEN as u64) };
    assert_eq!(heap.mismatches(2, 0), Some(16), "it is not there by itself");
    assert!(heap.fill(2, 0));
    assert_eq!(heap.mismatches(2, 0), Some(0));
    // This one times the factor of the pattern is one.
    for seed in [1, 0xf1de_83e1_9937_733d] {
        assert_eq!(heap.mismatches(2, seed), Some(16), "{seed:x}");
    }
    drop(memory);
}

#[test]
fn commands_that_are_not_complete_are_not_run() {
    let _guard = common::exclusive();
    kernel_host::booted(1 << 20, |host, mut machine| {
        let whole = ivm_devices::agent::encode(&["echo", "x"], &["A=b"]).unwrap();
        ivm_vmm::submit(&mut machine, &whole).unwrap();
        assert_eq!(host.go(&mut machine), (Some(0), "x\n".into()));
        let mut one_more = whole.clone();
        one_more.push(0);
        let without_env = &whole[..whole.len() - 7];
        // Two arguments, of which there is one.
        let without_arg = &whole[..16];
        for bad in [
            &one_more[..],
            &whole[..whole.len() - 1],
            without_env,
            without_arg,
        ] {
            ivm_vmm::submit(&mut machine, bad).unwrap();
            let (code, output) = host.go(&mut machine);
            assert_eq!((code, output.trim()), (Some(2), "malformed command"));
        }
    });
}

#[test]
fn the_os_boots_without_a_generation_page() {
    let _guard = common::exclusive();
    let host = os_host::Host::new("nothing");
    for generation in [None, Some(0)] {
        os_host::machine(&os_host::probe("echo hello"), &host, |stage, mut guest| {
            if let Some(address) = generation {
                guest.machine.set_reg(ivm_vmm::Reg::x(3), address);
            }
            // Without the page there are no devices. That there is a disk is of no use then.
            let stop = guest.go(stage);
            assert_eq!(stop, ivm_vmm::Stop::PowerOff, "{}", guest.describe());
            assert!(guest.output().contains("hello"), "{}", guest.output());
        });
    }
}
