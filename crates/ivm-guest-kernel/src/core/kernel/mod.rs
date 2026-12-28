// SPDX-License-Identifier: Apache-2.0
//! Processes, and what they can ask for.
//!
//! The kernel has one stack and is never interrupted. It runs when a process traps, serves
//! that completely, and goes on with a process that is ready. A process that has to wait
//! is only a note of what it waits for. So there is no moment at which a process could see
//! half of a change, and nothing to lock.
//!
//! Processes form a tree. A child gets part of the [quota](crate::abi::Quota) and of the
//! rights of its parent, and a directory inside of the parent's. When a process ends, for
//! whatever reason, so do all of its children, and everything that they have had is
//! returned. The first process has everything, and the machine is powered off with it.
//!
//! The host gets a [`record`] of every program that is started, and of how each has ended,
//! before anybody in here gets to know. If that is not possible, it does not happen: nothing
//! is started, and no device is asked for anything, unless there is room in the log for that
//! and for the ends of all processes that there are. A call that needs more waits until the
//! host has taken some events out, and fails if that takes too long. So a process that fills
//! the log up slows others down that want to log something, and that is all.
//!
//! What processes share without a quota is large enough for all of them: there is an open
//! file for each descriptor, and a place for each message that may wait.

mod calls;
mod files;
mod host;
mod memory;
mod process;
pub mod record;
#[cfg(test)]
mod tests;

use core::fmt::{self, Write};

use crate::abi::{self, Ended, Error, Quota, Reason, rights};
use crate::archive::Archive;
use crate::frames::{self, Frames};
use crate::fs::{Fs, MAX_WRITES};
use crate::hal::{Context, Interrupt, PlatformHal, Trap};
use crate::sha256;
use files::OpenFile;
use process::{Message, Path, Process, State, Wait, deadline_after};
use record::{Event, Record};

pub const MAX_PROCESSES: usize = 32;
/// One for each descriptor, and one for the console.
const MAX_FILES: usize = MAX_PROCESSES * process::MAX_DESCRIPTORS + 1;
const MAX_MESSAGES: usize = MAX_PROCESSES * process::MAX_WAITING;
/// How many events a call of a device can add to the log, and more. There can be a sync
/// before it.
const EVENTS_OF_A_CALL: u64 = MAX_WRITES + 8;
/// How long to wait for room in the log, and how often to look.
const LOG_PATIENCE_NS: u64 = 2_000_000_000;
const LOG_INTERVAL_NS: u64 = 2_000_000;
/// How long a process can run while others are ready.
pub const SLICE_NS: u64 = 5_000_000;
/// How much of its CPU time a process can use up before anybody looks.
const LONGEST_TIMER_NS: u64 = 1_000_000_000;

pub struct Kernel<'a, H: PlatformHal> {
    pub hal: H,
    pub frames: Frames,
    processes: [Process<H>; MAX_PROCESSES],
    files: [Option<OpenFile<'a>>; MAX_FILES],
    messages: [Option<Message>; MAX_MESSAGES],
    fs: Option<Fs<'a, H::Disk>>,
    archive: Option<Archive<'a>>,
    /// The process whose tables the CPU uses.
    current: usize,
    next_id: u32,
    /// When the kernel has started.
    boot: u64,
    /// Until when time was charged to somebody.
    charged: u64,
    slice_end: u64,
}

/// Prints to the console of the machine.
pub struct Console<'h, H>(pub &'h mut H);

impl<H: PlatformHal> Write for Console<'_, H> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0.print(text.as_bytes());
        Ok(())
    }
}

impl<'a, H: PlatformHal> Kernel<'a, H> {
    pub const fn new(hal: H) -> Self {
        Self {
            hal,
            frames: Frames::new(),
            processes: [const { Process::NONE }; MAX_PROCESSES],
            files: [const { None }; MAX_FILES],
            messages: [const { None }; MAX_MESSAGES],
            fs: None,
            archive: None,
            current: 0,
            next_id: 1,
            boot: 0,
            charged: 0,
            slice_end: 0,
        }
    }

    /// Say something, unless the host wants silence.
    pub fn say(&mut self, text: fmt::Arguments<'_>) {
        if self.archive.is_none_or(|a| !a.is_quiet) {
            // The console cannot fail.
            let _ = writeln!(Console(&mut self.hal), "{text}");
        }
    }

    /// Start the first process, and return its registers. [`Self::frames`] has to manage
    /// memory already. Fails if there are processes, whose descriptors stand for files in the
    /// file system that they were opened in.
    pub fn start(
        &mut self,
        archive: Archive<'a>,
        fs: Option<Fs<'a, H::Disk>>,
    ) -> Result<H::Context, Error> {
        let is_there = |p: &Process<H>| !matches!(p.state, State::None);
        if self.processes.iter().any(is_there) {
            return Err(Error::Busy);
        }
        self.archive = Some(archive);
        self.fs = fs;
        self.boot = self.hal.now();
        self.charged = self.boot;
        let available = Quota {
            memory_bytes: self.frames.free() as u64 * frames::FRAME,
            storage_bytes: match &mut self.fs {
                Some(fs) => fs.available()?,
                None => 0,
            },
            processes: MAX_PROCESSES as u64 - 1,
            cpu_ns: u64::MAX,
        };
        let wanted = archive.quota;
        let launch = memory::Launch {
            path: archive.path,
            args: archive.args,
            workspace: Path::new(b"/")?,
            rights: archive.rights & rights::ALL,
            quota: Quota {
                cpu_ns: wanted.cpu_ns,
                memory_bytes: wanted.memory_bytes.min(available.memory_bytes),
                storage_bytes: wanted.storage_bytes.min(available.storage_bytes),
                processes: wanted.processes.min(available.processes),
            },
            input: None,
            output: None,
        };
        self.launch(None, launch)?;
        let mut context = H::Context::EMPTY;
        self.switch(&mut context);
        Ok(context)
    }

    /// A process has trapped, with these registers. Replaces them by those of the process
    /// that is to go on.
    pub fn trap(&mut self, trap: Trap, context: &mut H::Context) {
        let slot = self.current;
        self.processes[slot].context = *context;
        self.charge(slot);
        let goes_on = match trap {
            // An SVC can arrive before the timer IRQ is delivered. Never dispatch
            // an expired caller, even for EXIT or a device request.
            Trap::Call if self.processes[slot].cpu_left() == 0 => false,
            Trap::Call => {
                self.processes[slot].calls += 1;
                self.call(slot)
            }
            Trap::Yield => false,
            Trap::Interrupt => self.interrupt(slot),
            Trap::Fault { class, address } => {
                self.fault(slot, class, address);
                false
            }
        };
        self.charge(slot);
        self.enforce();
        // Until its time is over, a process that has only asked for something goes on.
        if goes_on && self.processes[slot].is_ready() && self.charged < self.slice_end {
            *context = self.processes[slot].context;
            self.arm(slot, self.slice_end - self.charged);
        } else {
            self.switch(context);
        }
    }

    fn interrupt(&mut self, slot: usize) -> bool {
        match self.hal.take_interrupt() {
            Some(Interrupt::Timer) if self.hal.now() >= self.slice_end => {
                self.processes[slot].preemptions += 1;
                false
            }
            _ => true,
        }
    }

    /// Charge the time that has passed, without what the host has taken for its calls.
    fn charge(&mut self, slot: usize) {
        let now = self.hal.now();
        let waited = self.hal.waited();
        let used = now.saturating_sub(self.charged).saturating_sub(waited);
        self.charged = now;
        if self.processes[slot].is_alive() {
            let total = &mut self.processes[slot].used.cpu_ns;
            *total = total.saturating_add(used);
        }
    }

    /// End all processes that have used up their time, whether they are ready or not. What a
    /// child has used beyond its part is charged to its parent when it ends, which can leave
    /// nothing to that one, and so on. A parent that sleeps must not keep other children
    /// running then.
    fn enforce(&mut self) {
        let is_over = |p: &Process<H>| p.is_alive() && p.cpu_left() == 0;
        while let Some(slot) = self.processes.iter().position(is_over) {
            let id = self.processes[slot].id;
            self.say(format_args!("os: process {id} has used up its time"));
            self.end(slot, Reason::OverQuota, 0, 0);
        }
    }

    fn fault(&mut self, slot: usize, class: u64, address: u64) {
        let process = &self.processes[slot];
        let (id, pc) = (process.id, process.context.pc());
        self.say(format_args!(
            "os: process {id}: {} at {pc:#x}, address {address:#x}",
            H::fault_description(class)
        ));
        self.end(slot, Reason::Fault, class, address);
    }

    /// Go on with the next process that is ready, and wait until there is one.
    fn switch(&mut self, context: &mut H::Context) {
        let next = loop {
            self.wake();
            let after = (1..=MAX_PROCESSES).map(|n| (self.current + n) % MAX_PROCESSES);
            let mut ready = after.filter(|&slot| self.processes[slot].is_ready());
            if let Some(slot) = ready.next() {
                // It has time left: whoever has not was ended by `enforce`.
                break slot;
            }
            let Some(deadline) = self.next_deadline() else {
                // There is nobody who could change that.
                self.say(format_args!("os: all processes wait for each other"));
                self.hal.reset()
            };
            let now = self.hal.now();
            let left = deadline.saturating_sub(now).clamp(1, LONGEST_TIMER_NS);
            self.hal.set_timer(left);
            self.hal.idle();
            self.hal.take_interrupt();
        };
        self.current = next;
        self.hal.activate(self.processes[next].space);
        // Nobody is charged for the time that nobody has used.
        self.charged = self.hal.now();
        self.hal.waited();
        self.slice_end = self.charged.saturating_add(SLICE_NS);
        *context = self.processes[next].context;
        // All of it, even if the clock ends before.
        self.arm(next, SLICE_NS);
    }

    /// Have the timer interrupt when `slice` is over, or all of the time of the process.
    fn arm(&mut self, slot: usize, slice: u64) {
        let left = slice.min(self.processes[slot].cpu_left());
        self.hal.set_timer(left.max(1));
    }

    fn next_deadline(&self) -> Option<u64> {
        let waiting = self.processes.iter().filter(|p| !p.is_suspended);
        let deadlines = waiting.filter_map(|p| match p.state {
            State::Waiting(wait) => wait.deadline(),
            _ => None,
        });
        deadlines.min()
    }

    /// Have everybody go on whose time has come.
    fn wake(&mut self) {
        let now = self.hal.now();
        for slot in 0..MAX_PROCESSES {
            let State::Waiting(wait) = self.processes[slot].state else {
                continue;
            };
            if wait.deadline().is_some_and(|deadline| deadline <= now) {
                let result = match wait {
                    Wait::Message { .. } => Err(Error::TimedOut),
                    Wait::Room(_) => {
                        self.processes[slot].state = State::Ready;
                        continue;
                    }
                    _ => Ok([0, 0]),
                };
                self.resume_with(slot, result);
            }
        }
    }

    /// The process has what it has waited for.
    fn resume_with(&mut self, slot: usize, result: Result<[u64; 2], Error>) {
        let process = &mut self.processes[slot];
        process.state = State::Ready;
        process.set_result(result);
    }

    // The tree.

    fn find(&self, id: u32) -> Option<usize> {
        let is_it = |p: &Process<H>| p.id == id && !matches!(p.state, State::None);
        self.processes.iter().position(is_it)
    }

    /// The slot of a child. Others are not told apart from those that do not exist.
    fn child(&self, parent: usize, id: u64) -> Result<usize, Error> {
        let id = u32::try_from(id).map_err(|_| Error::NoChild)?;
        let slot = self.find(id).ok_or(Error::NoChild)?;
        if id == 0 || self.processes[slot].parent != self.processes[parent].id {
            return Err(Error::NoChild);
        }
        Ok(slot)
    }

    /// End a process and all of its children, and return everything that it has had.
    fn end(&mut self, slot: usize, reason: Reason, code: u64, address: u64) {
        let id = self.processes[slot].id;
        for child in 0..MAX_PROCESSES {
            let process = &self.processes[child];
            if process.parent == id && !matches!(process.state, State::None) {
                if process.is_alive() {
                    self.end(child, Reason::Killed, 0, 0);
                }
                self.forget(child);
            }
        }
        if let Some(space) = self.processes[slot].space.take() {
            if slot == self.current {
                self.hal.activate(None);
            }
            self.hal.retire(space);
        }
        let owner = process::owner(slot);
        let hal = &mut self.hal;
        self.frames.release_all(owner, |frame| hal.reclaim(frame));
        for descriptor in 0..process::MAX_DESCRIPTORS {
            // Those that are not open are no problem.
            let _ = self.close(slot, descriptor as u64);
        }
        for message in &mut self.messages {
            message.take_if(|m| m.to == id);
        }

        let process = &mut self.processes[slot];
        process.used.memory_bytes = 0;
        let ended = Ended {
            reason: reason as u64,
            code,
            address,
            pc: process.context.pc(),
            cpu_ns: process.used.cpu_ns,
            peak_memory_bytes: process.peak_memory_bytes,
        };
        process.state = State::Ended(ended);
        let record = Record {
            process: id,
            parent: process.parent,
            program: process.program,
            args: process.args,
            event: Event::Ended(ended),
        };
        let (used, limit, parent) = (process.used, process.limit, process.parent);
        self.log(&record);

        let Some(parent) = self.find(parent) else {
            self.shut_down(&ended)
        };
        let process = &mut self.processes[parent];
        process.reserved.cpu_ns -= limit.cpu_ns;
        process.reserved.memory_bytes -= limit.memory_bytes;
        process.reserved.storage_bytes -= limit.storage_bytes;
        // Its own children are gone. Only its place is still taken, until it is collected.
        process.reserved.processes -= limit.processes;
        process.used.cpu_ns = process.used.cpu_ns.saturating_add(used.cpu_ns);
        process.used.storage_bytes += used.storage_bytes;
        if let State::Waiting(Wait::Child { id: wanted, into }) = process.state
            && (wanted == 0 || wanted == u64::from(id))
        {
            let result = self.collect(parent, slot, into);
            self.resume_with(parent, result);
        }
    }

    /// Tell a parent how its child has ended, and forget the child.
    fn collect(&mut self, parent: usize, slot: usize, into: u64) -> Result<[u64; 2], Error> {
        let State::Ended(ended) = self.processes[slot].state else {
            return Err(Error::NoChild);
        };
        if into != 0 {
            self.copy_out(parent, into, &ended.encode())?;
        }
        let id = self.processes[slot].id;
        self.processes[parent].reserved.processes -= 1;
        self.forget(slot);
        Ok([id.into(), 0])
    }

    fn forget(&mut self, slot: usize) {
        self.processes[slot] = Process::NONE;
    }

    /// The host has to know. What it does not know must not have happened, so the machine
    /// does not go on if this fails after the fact.
    fn log(&mut self, record: &Record) {
        self.await_room(1);
        if !self.hal.log(&record.encode()) {
            self.say(format_args!("os: an event could not be logged"));
            self.hal.reset()
        }
    }

    /// Fails unless there is room in the log for `events` more, besides the ends of all
    /// processes.
    fn check_log(&mut self, events: u64) -> Result<(), Error> {
        let alive = self.processes.iter().filter(|p| p.is_alive()).count() as u64;
        if self.hal.log_room() < alive + events {
            return Err(Error::NoEvidence);
        }
        Ok(())
    }

    /// The same, for what the kernel does itself: it has nothing else to do, so it waits.
    /// Whatever is to be logged fails after that if it has been in vain.
    fn await_room(&mut self, events: u64) {
        let end = deadline_after(self.hal.now(), LOG_PATIENCE_NS);
        while self.hal.log_room() < events && self.hal.now() < end {
            self.hal.set_timer(LOG_INTERVAL_NS);
            self.hal.idle();
            self.hal.take_interrupt();
        }
    }

    /// The first process has ended.
    fn shut_down(&mut self, ended: &Ended) -> ! {
        if self.fs.is_some() {
            self.await_room(MAX_WRITES);
        }
        if let Some(fs) = &mut self.fs
            && fs.settle().is_err()
        {
            self.say(format_args!("os: the disk has failed"));
            self.hal.reset()
        }
        let (reason, code) = (ended.reason, ended.code);
        self.say(format_args!(
            "os: the first process has ended, reason {reason}, code {code}"
        ));
        self.hal.power_off()
    }
}

/// What a program is started with, as the host gets to know it.
fn digest(bytes: &[u8]) -> [u8; 32] {
    sha256::digest(bytes)
}

const _: () = assert!(MAX_PROCESSES < frames::KERNEL as usize);
const _: () = assert!(abi::STACK_SIZE.is_multiple_of(abi::PAGE));
