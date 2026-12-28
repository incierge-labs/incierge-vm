// SPDX-License-Identifier: Apache-2.0
//! The agent mode: a loop that runs one command after the other.
//!
//! The kernel enters it if the VMM passes the address of a mailbox in `X0`. The
//! protocol is that of `ivm_devices::agent`. Between two commands the machine is
//! paused inside [`next`], which is where the host checkpoints and forks it.
//!
//! Some commands attempt what the host has to stop, such as a store to the
//! registers of the tap. None can harm the kernel itself: see [`probe`](crate::probe)
//! for where they can store to.

use core::cell::UnsafeCell;

use crate::bus::{self, Request};
use crate::generation::{self, Page};
use crate::heap::Heap;
use crate::hvc::{self, tap, wag, workspace};
use crate::interrupts::Controller;
use crate::probe::{Mailbox, Target};
use crate::{Hex, control, println, uart, work};

const HVC_IMM: u16 = 0xa9e;
const NEXT: u64 = 1;
const MAILBOX_SIZE: usize = 0x8000;

const OK: u64 = 0;
const FAILED: u64 = 1;
const USAGE: u64 = 2;
const UNKNOWN: u64 = 127;

/// What the host has given to the kernel.
pub struct Machine {
    pub heap: Heap,
    pub generation: Option<Page>,
    pub controller: Option<Controller>,
}

/// Run commands forever. The VMM decides when the machine ends.
///
/// # Safety
/// `mailbox` must be the address of [`MAILBOX_SIZE`] bytes of RAM, and a multiple of 8. Nothing
/// but the host and a [`Target`] may write there, and the host only while the guest is stopped
/// in [`next`].
pub unsafe fn run(mailbox: u64, mut machine: Machine) -> ! {
    let mut status = OK;
    loop {
        let Some(len) = next(status) else {
            // There is no command, and nobody to report that to.
            panic!("the host has answered with no length of a command");
        };
        // SAFETY: the host has put `len` bytes there, which `next` has compared with the size
        // of the mailbox, and changes them only once this borrow has ended. Nobody else knows
        // where the mailbox is, so nobody uses what is behind them.
        let mailbox = unsafe { Mailbox::at(mailbox as usize, MAILBOX_SIZE, len) };
        // The host connects a new console for each command.
        uart::init();
        status = match Command::parse(mailbox) {
            Some(command) => execute(&command, &mut machine),
            None => {
                println!("malformed command");
                USAGE
            }
        };
    }
}

/// Report how the previous command went, and wait for one of the length returned. `None` if
/// the host has returned an error, or more than the mailbox has room for.
fn next(status: u64) -> Option<usize> {
    // SAFETY: the host writes to the mailbox only, which nobody borrows now.
    let len = hvc::check(unsafe { hvc::hvc::<HVC_IMM>([NEXT, status, 0, 0]) }).ok()?;
    usize::try_from(len).ok().filter(|&len| len <= MAILBOX_SIZE)
}

/// Strings, each preceded by its length in 32 bits.
#[derive(Clone)]
struct Strings<'a> {
    bytes: &'a [u8],
    left: u32,
}

impl<'a> Iterator for Strings<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        self.left = self.left.checked_sub(1)?;
        let (len, rest) = self.bytes.split_first_chunk()?;
        let (string, rest) = rest.split_at_checked(u32::from_le_bytes(*len) as usize)?;
        self.bytes = rest;
        Some(string)
    }
}

struct Command<'a> {
    /// Where all of it is.
    mailbox: Mailbox<'a>,
    name: &'a [u8],
    args: Strings<'a>,
    env: Strings<'a>,
}

impl<'a> Strings<'a> {
    /// Take `count` strings from the start of `bytes`, all of which have to be there. Also
    /// returns what follows them.
    fn read(count: u32, bytes: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let strings = Self { bytes, left: count };
        let mut rest = strings.clone();
        for _ in 0..count {
            rest.next()?;
        }
        Some((strings, rest.bytes))
    }
}

impl<'a> Command<'a> {
    fn parse(mailbox: Mailbox<'a>) -> Option<Self> {
        let (args, rest) = mailbox.command().split_first_chunk()?;
        let (env, bytes) = rest.split_first_chunk()?;
        let (mut args, bytes) = Strings::read(u32::from_le_bytes(*args), bytes)?;
        let (env, rest) = Strings::read(u32::from_le_bytes(*env), bytes)?;
        if !rest.is_empty() {
            return None;
        }
        let name = args.next()?;
        Some(Self {
            mailbox,
            name,
            args,
            env,
        })
    }

    fn target(&self, name: &[u8]) -> Option<Target<'a>> {
        Target::named(name, self.mailbox)
    }
}

fn execute(command: &Command, machine: &mut Machine) -> u64 {
    let heap = &mut machine.heap;
    let mut args = command.args.clone();
    let args = [args.next(), args.next(), args.next()];
    match (command.name, args) {
        (b"echo", _) => {
            for (n, arg) in command.args.clone().enumerate() {
                if n > 0 {
                    uart::print(b" ");
                }
                uart::print(arg);
            }
            uart::print(b"\n");
            OK
        }
        (b"env", [None, ..]) => {
            for variable in command.env.clone() {
                uart::print(variable);
                uart::print(b"\n");
            }
            OK
        }
        // Files in the workspace, which the host keeps.
        (b"write", [Some(path), Some(data), None]) => report(workspace::write(path, data)),
        (b"rm", [Some(path), None, _]) => report(workspace::remove(path)),
        (b"cat", [Some(path), None, _]) => report(cat(path)),
        // State in RAM, which checkpoints cover.
        (b"keep", [Some(text), None, _]) => match NOTE.set(text) {
            true => OK,
            false => usage(),
        },
        (b"recall", [None, ..]) => {
            uart::print(NOTE.get());
            OK
        }
        // More of it than fits into one command.
        (b"fill", [Some(pages), Some(seed), None]) => match (number(pages), number(seed)) {
            (Some(pages), Some(seed)) if heap.fill(pages, seed) => OK,
            _ => usage(),
        },
        (b"check", [Some(pages), Some(seed), None]) => {
            let seed = number(seed).zip(number(pages));
            match seed.and_then(|(seed, pages)| heap.mismatches(pages, seed)) {
                Some(mismatches) => {
                    println!("{mismatches}");
                    if mismatches == 0 { OK } else { FAILED }
                }
                None => usage(),
            }
        }
        // What differs from one copy of this machine to the next.
        (b"generation", [None, ..]) => match machine.generation.and_then(Page::read) {
            Some(generation) => {
                let [low, high] = generation.id();
                println!("id {low:016x}{high:016x}");
                println!("epoch {}", generation.epoch());
                println!("vm {}", generation.vm().as_str());
                println!("execution {}", generation.execution().as_str());
                println!("rights {}", generation.rights());
                println!("reuse {}", u32::from(generation.may_reuse()));
                println!("unix_ns {}", generation.now());
                OK
            }
            None => missing("generation page"),
        },
        (b"random", [None, ..]) => match machine.generation.and_then(generation::random) {
            Some(bytes) => {
                println!("{}", Hex(&bytes));
                OK
            }
            None => missing("generation page"),
        },
        (b"ticks", [Some(count), Some(microseconds), None]) => {
            match (number(count), number(microseconds), machine.controller) {
                // Both numbers small enough not to overflow.
                (Some(count @ ..=1_000_000), Some(microseconds @ ..=1_000_000), Some(c)) => {
                    println!("{}", c.sleep(count, microseconds));
                    OK
                }
                (_, _, None) => missing("interrupt controller"),
                _ => usage(),
            }
        }
        (b"call", [Some(tool), Some(request), None]) => {
            let mut buffer = [0; 1024];
            report(wag::call(tool, request, &mut buffer).map(uart::print))
        }
        // The devices on the bus: `bus OPERATION CLASS CAPABILITY PAYLOAD [EPOCH [COUNT]]`.
        // The host knows how to encode what they are asked, and to read what they answer.
        (b"bus", [Some(op), Some(class), Some(capability)]) => {
            let mut rest = command.args.clone().skip(3);
            let (payload, epoch, count) = (rest.next(), rest.next(), rest.next());
            if rest.next().is_some() {
                return usage();
            }
            let epoch = epoch.filter(|e| !e.is_empty()).map(number);
            let count = count.map_or(Some(1), number);
            match (byte(op), byte(class), payload, count, machine.generation) {
                (_, _, _, _, None) => missing("generation page"),
                (Some(op), Some(class), Some(payload), Some(count @ 1..), Some(page))
                    if epoch != Some(None) =>
                {
                    let request = Request {
                        op,
                        class,
                        capability,
                        payload: &[payload],
                        epoch: epoch.flatten(),
                    };
                    ask(page, &request, count)
                }
                _ => usage(),
            }
        }
        // Have the host store something that is still in the mailbox.
        (b"blob", [Some(media), Some(contents), None]) => match machine.generation {
            Some(page) => {
                let request = Request {
                    op: 2,
                    class: 1,
                    capability: b"io.blob",
                    payload: &[
                        &[7, 1, 1, 0, 0, 0, 0, 0],
                        &(contents.as_ptr().addr() as u64).to_le_bytes(),
                        &(contents.len() as u64).to_le_bytes(),
                        &(media.len() as u32).to_le_bytes(),
                        media,
                    ],
                    epoch: None,
                };
                ask(page, &request, 1)
            }
            None => missing("generation page"),
        },
        // Be in charge of other machines, or work for one that is.
        (b"manage", [None, ..]) => match machine.generation {
            Some(page) if control::run(page) => OK,
            Some(_) => FAILED,
            None => missing("generation page"),
        },
        // The same over the serial port of the board, for a host that has no bus.
        (b"serial", [Some(task), Some(strategy), None]) => {
            let strategy = number(strategy).and_then(|n| n.try_into().ok());
            match strategy {
                Some(strategy) if work::run_serial(task, strategy) => OK,
                Some(_) => FAILED,
                None => usage(),
            }
        }
        (b"work", [Some(task), Some(strategy), None]) => {
            let strategy = number(strategy).and_then(|n| n.try_into().ok());
            match (strategy, machine.generation) {
                (Some(strategy), Some(page)) if work::run(page, task, strategy) => OK,
                (Some(_), Some(_)) => FAILED,
                (_, None) => missing("generation page"),
                _ => usage(),
            }
        }
        (b"emit", [Some(kind), Some(payload), None]) => match number(kind) {
            Some(kind) => report(tap::emit_raw(kind, payload).map(drop)),
            None => usage(),
        },
        (b"peek", [Some(target), None, _]) => match command.target(target) {
            Some(target) => {
                println!("{:#x}", target.load());
                OK
            }
            None => usage(),
        },
        (b"poke", [Some(target), Some(value), None]) => {
            match (command.target(target), number(value)) {
                (Some(target), Some(value)) => {
                    target.store(value);
                    OK
                }
                _ => usage(),
            }
        }
        (b"spin", [None, ..]) => loop {
            core::hint::spin_loop();
        },
        (
            b"write" | b"rm" | b"cat" | b"keep" | b"fill" | b"check" | b"call" | b"emit" | b"peek"
            | b"poke" | b"ticks" | b"bus" | b"blob" | b"work" | b"serial" | b"manage",
            _,
        )
        | (b"env" | b"recall" | b"spin" | b"generation" | b"random", _) => usage(),
        (name, _) => {
            println!("unknown command: {}", name.escape_ascii());
            UNKNOWN
        }
    }
}

fn usage() -> u64 {
    println!("wrong arguments");
    USAGE
}

fn missing(what: &str) -> u64 {
    println!("this machine has no {what}");
    FAILED
}

fn report(result: Result<(), i64>) -> u64 {
    match result {
        Ok(()) => OK,
        Err(error) => {
            println!("error {error}");
            FAILED
        }
    }
}

/// Make a call `count` times, or until one of them fails, and print the last reply as it is.
fn ask(page: Page, request: &Request, count: u64) -> u64 {
    let mut buffer = [0; 2048];
    let mut left = count;
    loop {
        left = left.saturating_sub(1);
        match bus::call(page, request, &mut buffer) {
            Ok(reply) if bus::is_ok(reply) && left > 0 => {}
            Ok(reply) => {
                uart::print(reply);
                return if bus::is_ok(reply) { OK } else { FAILED };
            }
            Err(error) => return report(Err(error)),
        }
    }
}

fn cat(path: &[u8]) -> Result<(), i64> {
    let mut buffer = [0; 2048];
    let mut offset = 0;
    loop {
        let read = workspace::read(path, offset, &mut buffer)?;
        if read.is_empty() {
            return Ok(());
        }
        uart::print(read);
        offset += read.len() as u64;
    }
}

/// Parse a decimal number, or a hexadecimal one that starts with `0x`.
fn number(text: &[u8]) -> Option<u64> {
    let text = str::from_utf8(text).ok()?;
    match text.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}

fn byte(text: &[u8]) -> Option<u8> {
    number(text)?.try_into().ok()
}

/// A text that stays in RAM from one command to the next.
struct Note(UnsafeCell<(usize, [u8; 256])>);

// SAFETY: there is one CPU, and exception handlers do not use this.
unsafe impl Sync for Note {}

static NOTE: Note = Note(UnsafeCell::new((0, [0; 256])));

impl Note {
    /// Returns whether `text` is short enough.
    fn set(&self, text: &[u8]) -> bool {
        // SAFETY: see `Sync`. No borrow lasts longer than a command.
        let (len, note) = unsafe { &mut *self.0.get() };
        let Some(start) = note.get_mut(..text.len()) else {
            return false;
        };
        start.copy_from_slice(text);
        *len = text.len();
        true
    }

    fn get(&self) -> &[u8] {
        // SAFETY: as in `set`.
        let (len, note) = unsafe { &*self.0.get() };
        &note[..*len]
    }
}
