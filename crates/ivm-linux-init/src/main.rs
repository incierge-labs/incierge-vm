// SPDX-License-Identifier: Apache-2.0
//! The first process of a Linux guest: a shell with a few built-in commands.
//!
//! It is a static executable for the system call interface of ARM64 Linux and needs
//! no library, so an initramfs with this one file is a complete system. It prints
//! `> ` on a new line when it is ready, reads a line from the console, and runs it:
//!
//! | Command | |
//! | :--- | :--- |
//! | `cat PATH` | print a file |
//! | `write PATH TEXT` | create a file or replace its contents |
//! | `keep TEXT`, `recall` | state in the memory of this process |
//! | `mix N` | a computation that takes `N` steps and depends on what is kept |
//! | `random` | 16 bytes from the kernel |
//! | `sync HOST_MS` | reconcile wall time and read both Linux clocks |
//! | `stream N` | send N bytes of a deterministic pattern |
//! | `sleep MS` | wait for a timer |
//! | `spawn CODE` | start a process that exits with `CODE`, and wait for it |
//! | `agent TASK STRATEGY` | work on a mission, see [`ivm_guest_core::agent`] |
//! | `segv` | start a process that writes to memory of the kernel |
//! | `exec PATH` | run a program, and say how it has ended |
//! | `raw NUMBER ARGUMENT...` | do a system call in another process, see [`raw`] |
//! | `off` | power off |
//!
//! `TEXT` is everything after the one blank before it, up to the end of the line, also if
//! there are blanks at its start or its end. Around all other arguments, blanks do not matter.
#![no_std]
#![no_main]

mod linux;
mod text;

use core::arch::global_asm;
use core::fmt::Write;
use core::panic::PanicInfo;

use ivm_guest_core::line::{Line, Wire};
use linux::{Console, Error};
use text::{Input, Lines};

// The stack pointer that the kernel passes is aligned to 16 bytes.
global_asm!(
    ".global _start",
    "_start:",
    "mov x29, xzr",
    "mov x30, xzr",
    "mov x0, sp",
    "b main",
);

macro_rules! println {
    ($($arg:tt)*) => {{
        // If there is no console, there is nobody to tell.
        let _ = writeln!(Console, $($arg)*);
    }};
}

const READ_LIMIT: usize = 1024;
/// How an agent ends that could not even begin.
const NOT_BEGUN: u8 = 2;
/// The exit code of this program if it has arguments and is not the first process.
const STARTED: i32 = 42;

#[unsafe(no_mangle)]
unsafe extern "C" fn main(arguments: *const usize) -> ! {
    // SAFETY: the kernel puts their number where the stack pointer points at first.
    let count = unsafe { *arguments };
    // The first process can have arguments, too: those of the kernel that it does not know.
    if count > 1 && linux::process_id() != 1 {
        // This is one that `exec` was to start.
        linux::exit(STARTED);
    }
    for (kind, path) in [
        (c"proc", c"/proc"),
        (c"sysfs", c"/sys"),
        (c"devtmpfs", c"/dev"),
    ] {
        if let Err(error) = linux::mount(kind, path) {
            println!("mount {path:?}: {error:?}");
        }
    }
    if let Err(error) = linux::disable_echo() {
        println!("echo: {error:?}");
    }
    println!("init: process {}", linux::process_id());

    let mut kept = Text::new();
    let mut command = Text::new();
    let mut lines = Lines::<READ_LIMIT>::new();
    loop {
        let _ = Console.write_str("\n> ");
        match lines.next(|into| linux::read(0, into)) {
            // Copied, as the command may read what follows it.
            Ok(Input::Line(line)) => command.set(text::without_return(line)),
            Ok(Input::TooLong) => {
                println!("the line is too long");
                continue;
            }
            other => {
                println!("the console is gone: {other:?}");
                linux::power_off();
            }
        }
        // What has ended since the last command, which nobody has waited for.
        linux::reap_ended();
        if let Err(error) = run(command.get(), &mut kept, &mut lines) {
            println!("{error:?}");
        }
    }
}

struct Text {
    bytes: [u8; READ_LIMIT],
    len: usize,
}

impl Text {
    const fn new() -> Self {
        Self {
            bytes: [0; READ_LIMIT],
            len: 0,
        }
    }

    /// `text` is a part of a line, so it fits.
    fn set(&mut self, text: &[u8]) {
        self.bytes[..text.len()].copy_from_slice(text);
        self.len = text.len();
    }

    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn run(input: &[u8], kept: &mut Text, lines: &mut Lines<READ_LIMIT>) -> Result<(), Error> {
    let (command, text) = text::word(input);
    // For all commands but those that take a text.
    let argument = text.trim_ascii();
    match command {
        b"" => {}
        b"cat" => cat(argument)?,
        b"write" => {
            let (path, text) = text::word(text);
            let file = linux::create(path)?;
            let written = linux::write(file, text);
            linux::close(file);
            written?;
        }
        b"keep" => kept.set(text),
        b"recall" => {
            linux::write(1, kept.get())?;
            println!();
        }
        b"mix" => {
            let mut hash = 0xcbf2_9ce4_8422_2325_u64;
            for n in 0..number(argument)? {
                let byte = kept.get().get(n as usize % READ_LIMIT).unwrap_or(&0);
                hash = (hash ^ u64::from(*byte) ^ n).wrapping_mul(0x100_0000_01b3);
            }
            println!("mixed {hash:016x}");
        }
        b"random" => {
            let mut bytes = [0; 16];
            linux::random(&mut bytes)?;
            println!("random {:032x}", u128::from_be_bytes(bytes));
        }
        b"sync" => {
            let (wall, mono) = linux::sync_clock(number(argument)?)?;
            println!("{wall} {mono}");
        }
        b"stream" => {
            let pattern = core::array::from_fn::<_, 4096, _>(|i| b'A' + (i % 26) as u8);
            let mut left = number(argument)? as usize;
            while left > 0 {
                let len = left.min(pattern.len());
                linux::write(1, &pattern[..len])?;
                left -= len;
            }
        }
        b"sleep" => {
            let before = linux::monotonic_ms()?;
            linux::sleep_ms(number(argument)?)?;
            println!("slept {} ms", linux::monotonic_ms()? - before);
        }
        b"spawn" => {
            let code = number(argument)? as i32;
            let status = linux::in_child(|| linux::exit(code))?;
            println!("exit code {}", status >> 8 & 0xff);
        }
        b"segv" => {
            let status = linux::in_child(|| {
                linux::store_to_kernel();
                linux::exit(0)
            })?;
            println!("signal {}", status & 0x7f);
        }
        b"agent" => {
            let (task, strategy) = text::word(argument);
            let strategy = number(strategy.trim_ascii())
                .and_then(|strategy| u32::try_from(strategy).map_err(|_| Error::INVALID));
            let mut line = Line::new(Terminal(lines));
            let result = strategy.and_then(|strategy| {
                line.open().map_err(|_| Error::INVALID)?;
                Ok(ivm_guest_core::agent::run(&mut line, task, strategy))
            });
            // The host waits for this, and takes no error of the shell for it.
            let code = result.map_or(NOT_BEGUN, |is_done| u8::from(!is_done));
            line.close(code).map_err(|_| Error::INVALID)?;
            result?;
        }
        b"exec" => {
            let status = linux::in_child(|| {
                if let Err(error) = linux::execute(argument) {
                    println!("{error:?}");
                }
                linux::exit(127)
            })?;
            println!("exit code {} signal {}", status >> 8 & 0xff, status & 0x7f);
        }
        b"raw" => {
            linux::in_child(|| {
                if let Err(error) = raw(argument) {
                    println!("{error:?}");
                }
            })?;
        }
        b"off" => linux::power_off(),
        _ => println!("unknown command"),
    }
    Ok(())
}

/// Do the system call with this number and up to six arguments, and print the result. An
/// argument of `b` stands for the address of 512 bytes that are zero.
fn raw(words: &[u8]) -> Result<(), Error> {
    let mut buffer = [0_u64; 64];
    // There are no registers for more.
    let values = text::values::<7>(words, buffer.as_mut_ptr() as usize);
    let [number, args @ ..] = values.ok_or(Error::INVALID)?;
    // SAFETY: none in general. This is a process of its own, and does nothing afterwards but
    // print the result.
    let result = unsafe { linux::raw(number, args) };
    println!("raw {result}");
    Ok(())
}

/// The console, as a line to the host. What was already read from it together with a command
/// comes first, and what comes together with an answer remains for the shell.
struct Terminal<'a>(&'a mut Lines<READ_LIMIT>);

impl Wire for Terminal<'_> {
    fn send(&mut self, bytes: &[u8]) -> Result<(), i64> {
        linux::write(1, bytes).map_err(|_| ivm_guest_core::agent::NO_FRAME)
    }

    fn receive(&mut self, into: &mut [u8]) -> Result<usize, i64> {
        let got = self.0.read(into, |into| linux::read(0, into));
        got.map_err(|_| ivm_guest_core::agent::NO_REPLY)
    }
}

fn cat(path: &[u8]) -> Result<(), Error> {
    let file = linux::open(path)?;
    let result = text::copy(
        |into| linux::read(file, into),
        |bytes| linux::write(1, bytes),
    );
    linux::close(file);
    result
}

fn number(text: &[u8]) -> Result<u64, Error> {
    let text = str::from_utf8(text).ok();
    text.and_then(|t| t.parse().ok()).ok_or(Error::INVALID)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    println!("{info}");
    linux::exit(101)
}
