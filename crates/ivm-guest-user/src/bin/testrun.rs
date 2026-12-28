// SPDX-License-Identifier: Apache-2.0
//! `testrun <program> <tests> <scratch>`: runs a program once for each test, see
//! [`ivm_guest_user::tests`], and says which ones it passes.
//!
//! Each run is a process of its own, that has no rights at all: it can compute, and write to
//! the file that it has as its output. It gets little time and memory. So a program that
//! hangs, crashes, or wants to change its tests fails its test, and nothing else happens.
//! The output is in a directory that no other runner has, also if they share `<scratch>`.
//!
//! The exit code is 0 if all tests pass, 1 if not, and 2 if there was nothing to test.
#![no_std]
#![no_main]

extern crate alloc;

use ivm_guest_user::abi::{CONSOLE, Ended, Error, Quota, Reason};
use ivm_guest_user::paths::join;
use ivm_guest_user::sys::{self, Args, Command, File};
use ivm_guest_user::tests::{self, Test};
use ivm_guest_user::{main, println};

const QUOTA: Quota = Quota {
    cpu_ns: 200_000_000,
    memory_bytes: 2 << 20,
    storage_bytes: 64 << 10,
    processes: 0,
};

/// How long a program can take, also if it only waits. That is much more than [`QUOTA`]
/// permits it to compute, as others may have the CPU.
const PATIENCE_NS: u64 = 5_000_000_000;
/// How long to wait for the end of a program that was killed.
const CLEANUP_NS: u64 = 1_000_000_000;
/// How often to look whether it has ended.
const TICK_NS: u64 = 1_000_000;

main!(run);

fn run(args: Args) -> u64 {
    let mut args = args.iter();
    let (Some(program), Some(file), Some(scratch)) = (args.next(), args.next(), args.next()) else {
        println!("usage: testrun <program> <tests> <scratch>");
        return 2;
    };
    let file = match sys::read(file) {
        Ok(file) => file,
        Err(error) => {
            println!("testrun: {}: {error:?}", file.escape_ascii());
            return 2;
        }
    };
    let tests = match tests::parse(&file) {
        Ok(tests) => tests,
        Err(line) => {
            println!("testrun: line {line} is no test");
            return 2;
        }
    };
    let (directory, output) = match sys::make_private_place(&join(scratch, "output"), "output") {
        Ok(place) => place,
        Err(error) => {
            println!("testrun: {}: {error:?}", scratch.escape_ascii());
            return 2;
        }
    };
    let code = run_all(program, &tests, scratch, &output);
    // If this fails, it takes up room, but the results are what they are.
    let _ = sys::unlink(&directory);
    code
}

/// Returns the exit code.
fn run_all(program: &[u8], tests: &[Test<'_>], scratch: &[u8], output: &[u8]) -> u64 {
    let mut passed = 0;
    for (n, test) in tests.iter().enumerate() {
        let name = test.name.escape_ascii();
        match check(program, test, scratch, output) {
            Ok(None) => {
                passed += 1;
                println!("ok   {name}");
            }
            Ok(Some(why)) => println!("FAIL {name}: {why}"),
            // Programs that hang use up the time of the runner. That not all tests pass is
            // known by then.
            Err(Error::Quota) if passed < n => {
                println!("FAIL {name}: there is nothing left to run it with");
                return 1;
            }
            Err(error) => {
                println!("testrun: {name}: {error:?}");
                return 2;
            }
        }
    }
    println!("{passed} of {} tests pass", tests.len());
    u64::from(passed != tests.len())
}

/// Returns what is wrong, if anything is.
fn check(
    program: &[u8],
    test: &Test<'_>,
    scratch: &[u8],
    output: &[u8],
) -> Result<Option<&'static str>, Error> {
    let file = File::create(output)?;
    let result = judge(program, test, scratch, &file);
    // It can only be removed once nobody has it open.
    drop(file);
    let removed = sys::unlink(output);
    let result = result?;
    removed.map(|()| result)
}

/// Run the program with `file` as its output, and compare.
fn judge(
    program: &[u8],
    test: &Test<'_>,
    scratch: &[u8],
    file: &File,
) -> Result<Option<&'static str>, Error> {
    let command = Command {
        path: program,
        args: &test.args,
        workspace: scratch,
        rights: 0,
        quota: QUOTA,
        stdin: CONSOLE,
        stdout: file.0,
    };
    let Some(ended) = run_for(&command, PATIENCE_NS)? else {
        return Ok(Some("it takes too long"));
    };
    // The program has moved the place that it was written to, which is the same one.
    file.seek(0)?;
    let is_output = tests::is_output(&test.output, |into| file.read(into))?;
    Ok(if ended.reason == Reason::OverQuota as u64 {
        Some("it does not end")
    } else if ended.reason != Reason::Exited as u64 {
        Some("it crashes")
    } else if ended.code != test.exit {
        Some("another exit code")
    } else if !is_output {
        Some("another output")
    } else {
        None
    })
}

/// Run a command, but kill it after `ns`. Returns `None` then, and also if it has ended by
/// itself but that was only seen later: nobody can tell whether it was in time.
fn run_for(command: &Command<'_>, ns: u64) -> Result<Option<Ended>, Error> {
    let start = sys::clock()[0];
    let id = command.spawn()?;
    let is_in_time = || sys::clock()[0].saturating_sub(start) < ns;
    let failed = loop {
        match sys::try_wait(id) {
            // The kernel does not know it any more, so there is nothing to kill.
            Ok(Some(ended)) => return Ok(is_in_time().then_some(ended)),
            Ok(None) if is_in_time() => sys::sleep(TICK_NS),
            Ok(None) => break None,
            Err(error) => break Some(error),
        }
    };
    // It may have ended just now, which is too late, too. Whatever has happened, it must not
    // go on, or its output could not be removed.
    end(id)?;
    failed.map_or(Ok(None), Err)
}

/// Kill a child, and wait until it has ended, but not for ever: if it cannot be killed, that
/// is an error.
fn end(id: u64) -> Result<(), Error> {
    let start = sys::clock()[0];
    loop {
        // This also fails if it has ended by itself, which the next call tells.
        let killed = sys::kill(id);
        if sys::try_wait(id)?.is_some() {
            return Ok(());
        }
        if sys::clock()[0].saturating_sub(start) >= CLEANUP_NS {
            return Err(killed.err().unwrap_or(Error::TimedOut));
        }
        sys::sleep(TICK_NS);
    }
}
