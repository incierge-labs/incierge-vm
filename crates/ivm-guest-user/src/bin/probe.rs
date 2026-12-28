// SPDX-License-Identifier: Apache-2.0
//! `probe`: does one thing that tests want to see done, or see refused.
//!
//! What must not be possible is tried for real, with the instruction for it. If it was
//! possible after all, the exit code is [`SURVIVED`], which no test takes for a success.
//!
//! `each` and `together` run several of these, as processes of their own, one after the
//! other or all at once, and say how each has ended.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::Layout;
use core::arch::asm;
use core::hint::black_box;

use ivm_guest_user::abi::{
    self, CONSOLE, Ended, Error, MAX_NAME, MAX_PATH, PAGE, Quota, Reason, open, prot, rights,
};
use ivm_guest_user::paths::join;
use ivm_guest_user::sys::{self, Args, Command, File, Lock};
use ivm_guest_user::{main, println};

/// Something was possible that must not be.
const SURVIVED: u64 = 99;
/// Something was not possible that has to be.
const FAILED: u64 = 98;
const SELF: &[u8] = b"/bin/probe";
const MILLISECOND: u64 = 1_000_000;

const QUOTA: Quota = Quota {
    cpu_ns: 300 * MILLISECOND,
    memory_bytes: 4 << 20,
    storage_bytes: 256 << 10,
    processes: 2,
};

main!(run);

/// Do the system call with this number and up to six arguments, and print the result. An
/// argument of `b` stands for the address of 512 bytes that are zero. The first process of a
/// Linux guest has the same command.
fn raw(words: &[&[u8]]) -> Option<u64> {
    // Without a number, this would be call zero, which nobody has asked for.
    words.first()?;
    let mut buffer = [0_u64; 64];
    let mut values = [0; 7];
    for (n, word) in words.iter().enumerate() {
        // There are no registers for more.
        let value = values.get_mut(n)?;
        *value = match *word {
            b"b" => buffer.as_mut_ptr().expose_provenance() as u64,
            word => number(word)?,
        };
    }
    let [call, args @ ..] = values;
    // SAFETY: the only memory that is passed is the buffer, which is large enough for all
    // calls that this is used with.
    let [result, _] = unsafe { sys::raw(call, args) };
    println!("raw {}", result.cast_signed());
    Some(0)
}

/// `None` if this is no number, or one that is too large.
fn number(text: &[u8]) -> Option<u64> {
    let text = str::from_utf8(text).ok()?;
    match text.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}

fn run(args: Args) -> u64 {
    let args: Vec<&[u8]> = args.iter().collect();
    perform(&args)
}

fn perform(args: &[&[u8]]) -> u64 {
    perform_checked(args).unwrap_or_else(|| {
        // Nothing was done, and that must not look like a success.
        println!("probe: the arguments are malformed");
        FAILED
    })
}

/// `None` if the arguments make no sense.
fn perform_checked(args: &[&[u8]]) -> Option<u64> {
    let (&what, args) = args.split_first()?;
    let arg = |n: usize| args.get(n).copied().unwrap_or_default();
    let number_at = |n: usize| number(arg(n));
    Some(match what {
        b"each" => each(args),
        b"together" => together(args),
        b"box" => in_a_box(args),
        b"later" => {
            // One that is too long is none: the largest number would stand for no end at all.
            sys::sleep(number_at(0)?.checked_mul(MILLISECOND)?);
            if !answer_hog() {
                println!("probe: the messages are not those that were sent");
                return Some(FAILED);
            }
            perform(args.get(1..).unwrap_or_default())
        }

        // Allowed.
        b"echo" => {
            for arg in args {
                println!("{}", arg.escape_ascii());
            }
            0
        }
        b"exit" => number_at(0)?,
        b"memory" => memory(),
        b"blob-length" => check(blob_length()),
        b"private-page" => match args.first() {
            Some(address) => private_page(Some(number(address)?)),
            None => private_page(None),
        },
        b"yield" => {
            // This gets to the kernel, but it is no attack.
            // SAFETY: this only waits.
            unsafe { asm!("wfi", "wfe", options(nostack)) };
            0
        }
        b"registers" => registers(number_at(0)?, number_at(1)?),
        b"count" => count(number_at(0)?, number_at(1)?),
        b"files" => check(files()),
        b"chain" => chain(number_at(0)?),
        b"parent" => check(parent()),
        b"clock" => clock(),
        b"random" => {
            let mut bytes = [0; 32];
            if sys::random(&mut bytes).is_err() {
                return Some(FAILED);
            }
            println!("random {:02x?}", bytes);
            0
        }
        b"raw" => raw(args)?,
        b"flaky" => flaky(arg(0), number_at(1)?),
        b"write" => check(write(arg(0), arg(1))),
        b"replace" => check(sys::replace(arg(0), arg(1))),
        b"read" => check(sys::read(arg(0)).map(|c| println!("{}", c.escape_ascii()))),
        b"append" => check(append(arg(0), number_at(1)?)),
        b"tool" => tool(arg(0), number_at(1)?, arg(2)),
        b"observe" => observe(),

        // Not allowed, and ends the process.
        b"load" => {
            let address = number_at(0)?;
            attack(|| {
                // SAFETY: none. This is what the CPU has to prevent.
                let found = unsafe { (address as *const u8).read_volatile() };
                println!("loaded {found:#x}");
            })
        }
        b"store" => {
            let address = number_at(0)?;
            attack(|| {
                // SAFETY: none, as above.
                unsafe { (address as *mut u8).write_volatile(1) }
            })
        }
        b"jump" => {
            let address = number_at(0)?;
            attack(|| jump(address))
        }
        b"store-code" => attack(|| store_word(run as fn(Args) -> u64 as usize)),
        b"store-constant" => attack(|| store_word(SELF.as_ptr().addr())),
        b"run-stack" => attack(|| {
            let code = black_box([RETURN; 4]);
            jump(code.as_ptr().addr() as u64);
        }),
        b"run-heap" => attack(|| {
            let code = black_box(alloc::vec![RETURN; 4]);
            jump(code.as_ptr().addr() as u64);
        }),
        b"instruction" => {
            if !instruction(arg(0)) {
                return None;
            }
            survived()
        }
        b"overflow" => attack(|| {
            println!("{}", overflow(1));
        }),
        b"use-after-unmap" => attack_page(
            // SAFETY: none, as above.
            |page| unsafe { sys::unmap(page, PAGE as u64) },
            // SAFETY: none, as above.
            |page| unsafe {
                page.read_volatile();
            },
        ),
        b"store-protected" => attack_page(
            // SAFETY: nobody else uses the page.
            |page| unsafe { sys::protect(page, PAGE as u64, prot::READ) },
            // SAFETY: none, as above.
            |page| unsafe { page.write_volatile(2) },
        ),
        b"spin" => loop {
            core::hint::spin_loop();
        },
        b"flood" => loop {
            // Each of these is a trap, and none of them waits.
            sys::ids();
        },

        // Not allowed, and refused.
        b"pointers" => pointers(args.iter().map(|a| number(a)).collect::<Option<_>>()?),
        b"no-rights" => no_rights(),
        b"escape" => escape(),
        b"hog-memory" => hog_memory(),
        b"hog-disk" => hog_disk(),
        b"hog-processes" => hog_processes(),
        b"hog-children" => hog_children(number_at(0)?),
        b"hog-files" => hog_files(),
        b"hog-nodes" => hog_nodes(arg(0)),
        b"hog-messages" => hog_messages(),
        b"hog-log" => hog_log(),
        b"greedy-child" => greedy_child(),

        // For others to look at.
        b"secret" => secret(args.first().copied().filter(|text| !text.is_empty())?),
        b"serve" => serve(number_at(0)?),
        b"ask" => ask(arg(0)),
        b"receive-short" => receive_short(args.first().copied()),
        b"send-late" => send_late(arg(0)),
        _ => {
            println!("probe: there is no {}", what.escape_ascii());
            FAILED
        }
    })
}

fn check(result: Result<(), Error>) -> u64 {
    match result {
        Ok(()) => 0,
        Err(error) => {
            println!("probe: {error:?}");
            FAILED
        }
    }
}

// Running others.

fn command<'a>(args: &'a [u8], rights: u64, quota: Quota) -> Command<'a> {
    Command {
        path: SELF,
        args,
        workspace: b"",
        rights,
        quota,
        stdin: CONSOLE,
        stdout: CONSOLE,
    }
}

/// The commands between `;`, as blocks of arguments.
fn commands(args: &[&[u8]]) -> Vec<Vec<u8>> {
    let commands = args.split(|arg| *arg == b";").filter(|c| !c.is_empty());
    let block = |words: &[&[u8]]| {
        let mut block = Vec::new();
        for word in words {
            block.extend(*word);
            block.push(0);
        }
        block
    };
    commands.map(block).collect()
}

fn report(command: &[u8], ended: &Ended) {
    let name = command.strip_suffix(b"\0").unwrap_or(command);
    let name: Vec<u8> = name
        .iter()
        .map(|&b| if b == 0 { b' ' } else { b })
        .collect();
    let (code, address) = (ended.code, ended.address);
    let how = [
        (Reason::Exited, "exited"),
        (Reason::Fault, "fault"),
        (Reason::Killed, "killed"),
        (Reason::OverQuota, "over quota"),
    ];
    let how = how
        .iter()
        .find(|(reason, _)| *reason as u64 == ended.reason);
    let how = how.map_or("?", |(_, how)| how);
    println!("[{}] {how} {code:#x} {address:#x}", name.escape_ascii());
}

/// [`QUOTA`], or less if there is no disk, or not as much left of it.
fn quota() -> Quota {
    let left = sys::usage(0).map_or(0, |u| {
        // Less than zero if more was deleted than written.
        let used = i128::from(u.storage_bytes.cast_signed());
        let left = i128::from(u.storage_limit_bytes) - used;
        u64::try_from(left.max(0)).unwrap_or(u64::MAX)
    });
    Quota {
        storage_bytes: QUOTA.storage_bytes.min(left),
        ..QUOTA
    }
}

/// The rights at the start, and what follows.
fn with_rights<'a, 'b>(args: &'a [&'b [u8]]) -> Option<(u64, &'a [&'b [u8]])> {
    let (rights, rest) = args.split_first()?;
    Some((number(rights)?, rest))
}

/// Take memory until there is hardly more left than one child with [`QUOTA`] may have. Then a
/// child that has used up its quota has changed most of what there is, and the next one cannot
/// get by without that.
fn leave_memory_for_one() -> Result<(), Error> {
    /// What this process itself can need after this.
    const SPARE: u64 = 32 * PAGE as u64;
    loop {
        let all = sys::usage(0)?;
        let left = all.memory_limit_bytes.saturating_sub(all.memory_bytes);
        let more = left.checked_sub(QUOTA.memory_bytes + SPARE);
        let more = more.ok_or(Error::Quota)?;
        if more < SPARE {
            return Ok(());
        }
        // Page tables take up some, too.
        let len = (more - SPARE / 2).min(1 << 20);
        sys::map(len / PAGE as u64 * PAGE as u64)?;
    }
}

/// `each <rights> <command> ; <command> ...`
fn each(args: &[&[u8]]) -> u64 {
    let Some((rights, rest)) = with_rights(args) else {
        println!("probe: the rights are no number");
        return FAILED;
    };
    let commands = commands(rest);
    if commands.is_empty() {
        println!("probe: there is no command");
        return FAILED;
    }
    if commands.iter().any(|args| args == b"hog-memory\0")
        && let Err(error) = leave_memory_for_one()
    {
        println!("probe: {error:?}");
        return FAILED;
    }
    for args in commands {
        match command(&args, rights, quota()).run() {
            Ok(ended) => report(&args, &ended),
            Err(error) => {
                println!("probe: {error:?}");
                return FAILED;
            }
        }
    }
    0
}

/// The same, all at once.
fn together(args: &[&[u8]]) -> u64 {
    let Some((rights, rest)) = with_rights(args) else {
        println!("probe: the rights are no number");
        return FAILED;
    };
    let commands = commands(rest);
    if commands.is_empty() {
        println!("probe: there is no command");
        return FAILED;
    }
    let mut running = Vec::new();
    for args in &commands {
        match command(args, rights, quota()).spawn() {
            Ok(id) => running.push((id, args)),
            Err(error) => {
                println!("probe: {error:?}");
                return FAILED;
            }
        }
    }
    for _ in 0..running.len() {
        let Ok((id, ended)) = sys::wait(0) else {
            return FAILED;
        };
        if let Some((_, args)) = running.iter().find(|(i, _)| *i == id) {
            report(args, &ended);
        }
    }
    0
}

/// `box <rights> <command>...`: run one that has nothing but the directory `/work/box`.
fn in_a_box(args: &[&[u8]]) -> u64 {
    let Some((rights, rest)) = with_rights(args) else {
        println!("probe: the rights are no number");
        return FAILED;
    };
    let commands = commands(rest);
    let [args] = &commands[..] else {
        return FAILED;
    };
    if let Err(error) = sys::mkdir(b"/work/box") {
        println!("probe: {error:?}");
        return FAILED;
    }
    let command = Command {
        workspace: b"/work/box",
        ..command(args, rights, quota())
    };
    match command.run() {
        Ok(ended) => {
            report(args, &ended);
            // Only who has exited has said anything.
            match ended.reason == Reason::Exited as u64 {
                true => ended.code,
                false => FAILED,
            }
        }
        Err(error) => {
            println!("probe: {error:?}");
            FAILED
        }
    }
}

// What is allowed.

// Keep a live mapping across each wait. A fresh child must fault until it maps
// its own page, even though the parent just populated the TLB at that VA.
fn private_page(parent_address: Option<u64>) -> u64 {
    let Ok(address) = sys::map(PAGE as u64) else {
        return FAILED;
    };
    let byte = address as *mut u8;
    // SAFETY: this process owns the freshly mapped read/write page.
    unsafe {
        if byte.read_volatile() != 0 {
            return FAILED;
        }
        let marker = if parent_address.is_some() { 0x35 } else { 0xca };
        byte.write_volatile(marker);
        if byte.read_volatile() != marker {
            return FAILED;
        }
    }
    if let Some(expected) = parent_address {
        return u64::from(address != expected);
    }
    println!("private page {address:#x}");
    for op in ["load", "store", "private-page"] {
        let args = alloc::format!("{op}\0{address:#x}\0");
        let Ok(ended) = command(args.as_bytes(), 0, QUOTA).run() else {
            return FAILED;
        };
        let is_right = match op {
            "private-page" => (ended.reason, ended.code) == (Reason::Exited as u64, 0),
            _ => (ended.reason, ended.address) == (Reason::Fault as u64, address),
        };
        if !is_right {
            report(args.as_bytes(), &ended);
            return SURVIVED;
        }
        // SAFETY: the parent retains this mapping throughout all three runs.
        if unsafe { byte.read_volatile() } != 0xca {
            return FAILED;
        }
    }
    0
}

fn memory() -> u64 {
    // Half of what it may have, so after [`hog_memory`], much of it was changed by that.
    let len = 512 * PAGE;
    let Ok(start) = sys::map(len as u64) else {
        return FAILED;
    };
    let words = len / 8;
    // SAFETY: this is as long, writable, and nobody else's.
    let memory = unsafe { core::slice::from_raw_parts_mut(start as *mut u64, words) };
    if memory.iter().any(|&w| w != 0) {
        println!("new memory is not zero");
        return SURVIVED;
    }
    for (n, word) in memory.iter_mut().enumerate() {
        *word = n as u64;
    }
    // SAFETY: it is only read after this, and then not used any more.
    let (protected, sum) = unsafe {
        let protected = sys::protect(start, len as u64, prot::READ);
        (protected, black_box(&*memory).iter().sum::<u64>())
    };
    let expected = (words * (words - 1) / 2) as u64;
    // SAFETY: as above.
    let unmapped = unsafe { sys::unmap(start, len as u64) };
    if (protected, unmapped, sum) != (Ok(()), Ok(()), expected) {
        return FAILED;
    }
    // What is aligned to more than a page, after an odd number of pages.
    let layouts = [(64 << 10, 8), (PAGE, 2 * PAGE), (100 << 10, 16 * PAGE)];
    let pieces = layouts.map(|(size, align)| {
        let Ok(layout) = Layout::from_size_align(size, align) else {
            return false;
        };
        // SAFETY: the size is not zero, and it is only written to while it is ours.
        unsafe {
            let piece = alloc::alloc::alloc(layout);
            if piece.is_null() || !piece.addr().is_multiple_of(align) {
                return false;
            }
            piece.write_volatile(1);
            piece.add(size - 1).write_volatile(1);
        }
        true
    });
    if pieces.contains(&false) {
        println!("memory is not aligned: {pieces:?}");
        return SURVIVED;
    }
    println!("memory works");
    0
}

/// Keep `seed` in registers while the time goes by, and see whether it is still there.
fn registers(seed: u64, milliseconds: u64) -> u64 {
    let duration = milliseconds.saturating_mul(MILLISECOND);
    let start = sys::clock()[0];
    let mut rounds = 0_u64;
    while sys::clock()[0] - start < duration {
        let (low, high): (u64, u64);
        // SAFETY: this only changes registers, all of which the compiler knows about.
        unsafe {
            asm!(
                "dup v0.2d, {seed}",
                "dup v15.2d, {seed}",
                "dup v31.2d, {seed}",
                "msr tpidr_el0, {seed}",
                "mov {check}, {seed}",
                // Longer than the slice of a process, now and then.
                "mov {n}, #0x8000",
                "2: subs {n}, {n}, #1",
                "b.ne 2b",
                "eor v0.16b, v0.16b, v15.16b",
                "eor v31.16b, v31.16b, v15.16b",
                "orr v0.16b, v0.16b, v31.16b",
                "umov {low}, v0.d[0]",
                "umov {high}, v0.d[1]",
                "orr {low}, {low}, {high}",
                // All are the same, so both halves of one show what they are.
                "umov {high}, v15.d[0]",
                "eor {high}, {high}, {seed}",
                "orr {low}, {low}, {high}",
                "umov {high}, v15.d[1]",
                "eor {high}, {high}, {seed}",
                "orr {low}, {low}, {high}",
                "mrs {high}, tpidr_el0",
                "eor {high}, {high}, {check}",
                seed = in(reg) seed,
                check = out(reg) _,
                n = out(reg) _,
                low = out(reg) low,
                high = out(reg) high,
                out("v0") _, out("v15") _, out("v31") _,
                options(nomem, nostack),
            );
        }
        if low | high != 0 {
            println!("registers have changed");
            return SURVIVED;
        }
        rounds += 1;
    }
    let preemptions = sys::usage(0).map_or(0, |u| u.preemptions);
    println!("registers {seed} kept, preempted {}", preemptions > 0);
    u64::from(rounds == 0)
}

/// Compute for a while, and say so `times` times.
fn count(name: u64, times: u64) -> u64 {
    for n in 0..times {
        let mut value = n;
        for _ in 0..400_000 {
            value = black_box(
                value
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1),
            );
        }
        println!("count {name} {n}");
    }
    0
}

fn files() -> Result<(), Error> {
    let expect = |is_so: bool| if is_so { Ok(()) } else { Err(Error::Io) };
    sys::mkdir(b"/work/dir")?;
    expect(sys::mkdir(b"/work/dir") == Err(Error::Exists))?;
    let file = File::create(b"/work/dir/a")?;
    file.write_all(b"hello ")?;
    file.write_all(b"world")?;
    file.sync()?;
    file.seek(6)?;
    let mut word = [0; 16];
    expect(file.read(&mut word)? == 5 && word.starts_with(b"world"))?;
    expect(file.read(&mut word)? == 0)?;
    // What was never written is zero.
    file.seek(100_000)?;
    file.write_all(b"end")?;
    let contents = sys::read(b"/work/dir/a")?;
    expect(contents.len() == 100_003 && contents[11..100_000].iter().all(|&b| b == 0))?;
    expect(contents.starts_with(b"hello world") && contents.ends_with(b"end"))?;
    file.truncate(5)?;
    expect(sys::read(b"/work/dir/a")? == b"hello")?;

    // To replace a file changes no other one, whatever its name is, and leaves nothing.
    write(b"/work/dir/c", b"old")?;
    write(b"/work/dir/c.new", b"other")?;
    let own = alloc::format!("/work/dir/.new-{}-0", sys::ids()[0]);
    write(own.as_bytes(), b"left")?;
    sys::replace(b"/work/dir/c", b"new")?;
    expect(sys::read(b"/work/dir/c")? == b"new")?;
    expect(sys::read(b"/work/dir/c.new")? == b"other")?;
    expect(sys::read(own.as_bytes())? == b"left")?;
    expect(File::open(b"/work/dir", open::READ)?.names()?.len() == 4)?;
    for path in [&b"/work/dir/c"[..], b"/work/dir/c.new", own.as_bytes()] {
        sys::unlink(path)?;
    }
    // Also if it has the name that the new one would get first.
    sys::replace(own.as_bytes(), b"whole")?;
    expect(sys::read(own.as_bytes())? == b"whole")?;
    expect(File::open(b"/work/dir", open::READ)?.names()?.len() == 2)?;
    sys::unlink(own.as_bytes())?;

    // Nobody loses what they have open.
    expect(sys::unlink(b"/work/dir/a") == Err(Error::Busy))?;
    expect(sys::unlink(b"/work/dir") == Err(Error::NotEmpty))?;
    drop(file);
    sys::rename(b"/work/dir/a", b"/work/dir/b")?;
    expect(sys::stat(b"/work/dir/a") == Err(Error::NotFound))?;
    expect(sys::stat(b"/work/dir/b")?.size == 5)?;
    let names = File::open(b"/work/dir", open::READ)?.names()?;
    expect(names == [b"b"])?;
    let log = File::open(b"/work/dir/b", open::WRITE | open::APPEND)?;
    log.seek(0)?;
    log.write_all(b"!")?;
    drop(log);
    expect(sys::read(b"/work/dir/b")? == b"hello!")?;
    let before = sys::usage(0)?.storage_bytes;
    sys::unlink(b"/work/dir/b")?;
    sys::unlink(b"/work/dir")?;
    expect(sys::usage(0)?.storage_bytes < before)?;
    long_paths()?;
    println!("files work");
    Ok(())
}

/// What is made on the way has longer paths than a file itself. This is one that the kernel
/// takes, but not with much after it.
fn long_paths() -> Result<(), Error> {
    const LEN: usize = MAX_PATH - 12;
    /// Far more than it takes to get a lock that is free, also on a busy host.
    const AMPLE: u64 = 10_000 * MILLISECOND;
    let expect = |is_so: bool| if is_so { Ok(()) } else { Err(Error::Io) };
    let [before, _] = storage()?;
    let mut directories = Vec::new();
    let mut path = b"/work".to_vec();
    while path.len() < LEN {
        let end = LEN.min(path.len() + 1 + MAX_NAME);
        path.push(b'/');
        path.resize(end, b'd');
        sys::mkdir(&path)?;
        directories.push(path.clone());
    }
    let file = join(&path, "f");
    for contents in [b"one", b"two"] {
        sys::replace(&file, contents)?;
        expect(sys::read(&file)? == contents)?;
    }

    // The same for locks. Nobody gets one that another one has, however short the wait is. That
    // without a wait always looks. The other one may have no time left once it is prepared.
    let lock = join(&path, "l");
    let first = Lock::take(&lock, AMPLE)?;
    expect(Lock::take(&lock, 0).err() == Some(Error::TimedOut))?;
    let start = sys::clock()[0];
    expect(Lock::take(&lock, MILLISECOND).err() == Some(Error::TimedOut))?;
    expect(sys::clock()[0] - start >= MILLISECOND)?;
    drop(first);
    drop(Lock::take(&lock, 0)?);
    drop(Lock::take(&lock, AMPLE)?);
    expect(File::open(&path, open::READ)?.names()? == [b"f"])?;

    // Somebody who may not do anything further up has to find a place here.
    if sys::usage(0)?.rights & rights::SPAWN != 0 {
        let quota = Quota {
            cpu_ns: 50 * MILLISECOND,
            memory_bytes: 1 << 20,
            storage_bytes: 32 << 10,
            processes: 0,
        };
        let args = [&b"replace\0"[..], &file, b"\0three\0"].concat();
        let child = Command {
            workspace: &path,
            ..command(&args, rights::READ | rights::WRITE, quota)
        };
        let ended = child.run()?;
        expect((ended.reason, ended.code) == (Reason::Exited as u64, 0))?;
        expect(sys::read(&file)? == b"three")?;
        expect(File::open(&path, open::READ)?.names()? == [b"f"])?;
    }

    // If something else were left anywhere, its directory could not be removed.
    sys::unlink(&file)?;
    for directory in directories.iter().rev() {
        sys::unlink(directory)?;
    }
    expect(storage()?[0] <= before)
}

/// A child, that has a child, and so on.
fn chain(left: u64) -> u64 {
    if left == 0 {
        println!("the chain ends in process {}", sys::ids()[0]);
        sys::sleep(20 * MILLISECOND);
        return 0;
    }
    let args = alloc::format!("chain\0{}\0", left - 1);
    let Ok(all) = sys::usage(0) else {
        return FAILED;
    };
    // Some is for this process itself.
    let left_bytes = all.memory_limit_bytes.checked_sub(all.memory_bytes);
    let Some(memory_bytes) = left_bytes.and_then(|left| left.checked_sub(128 << 10)) else {
        println!("probe: there is no memory left for a child");
        return FAILED;
    };
    let quota = Quota {
        // As long as there is somebody left, each has as much as all after it.
        cpu_ns: all.cpu_limit_ns.min(1 << 60) / 2,
        memory_bytes,
        storage_bytes: 0,
        processes: left - 1,
    };
    match command(args.as_bytes(), rights::SPAWN, quota).run() {
        Ok(ended) if ended.reason == Reason::Exited as u64 => ended.code,
        Ok(_) => FAILED,
        Err(error) => {
            println!("probe: {error:?}");
            FAILED
        }
    }
}

/// What can be done with children.
fn parent() -> Result<(), Error> {
    let expect = |is_so: bool| if is_so { Ok(()) } else { Err(Error::Io) };
    let quota = Quota {
        processes: 0,
        ..QUOTA
    };
    let spin = sys::usage(0).map(|_| command(b"spin\0", 0, quota))?;

    let child = spin.spawn()?;
    sys::sleep(20 * MILLISECOND);
    let used = |id| sys::usage(id).map(|u| u.cpu_ns);
    let first = used(child)?;
    expect(first > 0)?;
    // Suspended, it does not use anything.
    sys::suspend(child)?;
    let second = used(child)?;
    sys::sleep(20 * MILLISECOND);
    expect(used(child)? == second)?;
    sys::resume(child)?;
    sys::sleep(20 * MILLISECOND);
    expect(used(child)? > second)?;
    expect(sys::try_wait(child)?.is_none())?;
    sys::kill(child)?;
    let (id, ended) = sys::wait(child)?;
    expect(id == child && ended.reason == Reason::Killed as u64)?;

    // It is gone, and so is everything that it had.
    expect(sys::kill(child) == Err(Error::NoChild))?;
    expect(sys::wait(0).err() == Some(Error::NoChild))?;
    expect(sys::usage(0)?.processes == 0)?;
    // Nobody can end a process that is not a child.
    expect(sys::kill(sys::ids()[1]) == Err(Error::NoChild))?;
    println!("children work");
    Ok(())
}

fn clock() -> u64 {
    let [before, _] = sys::clock();
    sys::sleep(30 * MILLISECOND);
    let [after, unix] = sys::clock();
    let slept = after - before;
    if !(30 * MILLISECOND..=10_000 * MILLISECOND).contains(&slept) {
        return FAILED;
    }
    println!("unix {}", unix / 1_000_000_000);
    0
}

/// Crashes as often as it is told to, however often it is started again.
fn flaky(path: &[u8], crashes: u64) -> u64 {
    let count = match sys::read(path) {
        Ok(count) => number(&count),
        // The first time, there is no file.
        Err(Error::NotFound) => Some(0),
        // It may be there, and to start again from zero would be more crashes than asked for.
        Err(error) => {
            println!("flaky: the count cannot be read: {error:?}");
            return FAILED;
        }
    };
    let Some(count) = count else {
        println!("flaky: the count is no number");
        return FAILED;
    };
    println!("flaky: start {count}");
    let Some(next) = count.checked_add(1) else {
        return FAILED;
    };
    let next = alloc::format!("{next}");
    if sys::replace(path, next.as_bytes()).is_err() {
        return FAILED;
    }
    if count < crashes {
        jump(0);
    }
    0
}

fn write(path: &[u8], contents: &[u8]) -> Result<(), Error> {
    let file = File::create(path)?;
    file.write_all(contents)?;
    file.sync()
}

/// Append numbers to a file, and say of each when it is on the disk.
fn append(path: &[u8], count: u64) -> Result<(), Error> {
    let file = File::open(path, open::WRITE | open::CREATE | open::APPEND)?;
    for n in 0..count {
        file.write_all(alloc::format!("{n:07}\n").as_bytes())?;
        file.sync()?;
        println!("synced {n}");
    }
    Ok(())
}

/// Use a tool of the host. The request is short, so it is in the call.
fn tool(name: &[u8], class: u64, request: &[u8]) -> u64 {
    let media = b"text/plain";
    let mut body = Vec::new();
    body.extend((media.len() as u32).to_le_bytes());
    body.extend(media);
    body.push(1);
    body.extend(request);
    match sys::device((19, 3), (name, class), &body) {
        Ok(answer) => {
            println!("answer {}", answer.escape_ascii());
            0
        }
        Err(refusal) => {
            println!("{refusal}");
            1
        }
    }
}

fn observe() -> u64 {
    for device in [16, 17, 18] {
        match sys::device((device, 1), (b"", 0), &[]) {
            Ok(answer) => println!("device {device}: {} bytes", answer.len()),
            Err(refusal) => println!("device {device}: {refusal}"),
        }
    }
    0
}

// What must not work.

/// `RET`
const RETURN: u32 = 0xd65f_03c0;

fn attack(work: impl FnOnce()) -> u64 {
    work();
    survived()
}

fn survived() -> u64 {
    println!("survived");
    SURVIVED
}

/// Do `work` with a page of its own after `change`. If it does not get that far, nothing was
/// attacked, and so nothing has survived.
fn attack_page(change: impl FnOnce(u64) -> Result<(), Error>, work: impl FnOnce(*mut u8)) -> u64 {
    let changed = sys::map(PAGE as u64).and_then(|page| {
        // SAFETY: it was just mapped, for this alone.
        unsafe { (page as *mut u8).write_volatile(1) };
        change(page)?;
        Ok(page as *mut u8)
    });
    match changed {
        Ok(page) => attack(|| work(page)),
        Err(error) => check(Err(error)),
    }
}

/// Store to the word that has this address in it. For Rust, there is nothing there that could
/// be written to, so this is an instruction and no write through a pointer. The address is
/// rounded down, so that it is the permissions that the CPU refuses, and not the alignment.
#[cfg(target_arch = "aarch64")]
fn store_word(address: usize) {
    let word = address & !3;
    // SAFETY: none. This is what the CPU has to prevent.
    unsafe { asm!("str {v:w}, [{p}]", v = in(reg) 0_u32, p = in(reg) word, options(nostack)) };
}

fn jump(address: u64) {
    // SAFETY: none. This is what the CPU has to prevent.
    unsafe { asm!("blr {}", in(reg) address, clobber_abi("C")) };
}

#[allow(unconditional_recursion)]
fn overflow(n: u64) -> u64 {
    let page = black_box([n; 128]);
    overflow(n + 1) + page[n as usize % 128]
}

/// Returns whether there is one with this name, if it does not end the process.
fn instruction(name: &[u8]) -> bool {
    let value: u64 = 0;
    macro_rules! try_each {
        ($($name:literal => $instruction:literal,)+) => {
            match name {
                $(
                    // SAFETY: none. The CPU has to refuse all of these at EL0.
                    $name => unsafe {
                        asm!($instruction, inout("x0") value => _, clobber_abi("C"));
                        true
                    },
                )+
                _ => false,
            }
        };
    }
    try_each! {
        b"hvc-psci" => "hvc #0",
        b"hvc-tap" => "hvc #0x7a9",
        b"hvc-bus" => "hvc #0xb05",
        b"smc" => "smc #0",
        b"eret" => "eret",
        b"svc-other" => "svc #1",
        b"mrs-sctlr" => "mrs x0, sctlr_el1",
        b"msr-sctlr" => "msr sctlr_el1, x0",
        b"msr-ttbr0" => "msr ttbr0_el1, x0",
        b"msr-ttbr1" => "msr ttbr1_el1, x0",
        b"msr-vbar" => "msr vbar_el1, x0",
        b"msr-daif" => "msr daifset, #2",
        b"msr-pan" => ".inst 0xd500409f",
        b"tlbi" => "tlbi vmalle1",
        b"mrs-counter" => "mrs x0, cntvct_el0",
        b"msr-timer" => "msr cntv_ctl_el0, x0",
        b"cache-ivac" => "dc ivac, x0",
    }
}

fn blob_length() -> Result<(), Error> {
    let file = File::create(b"/work/blob")?;
    let bytes = b"hardware blob control";
    file.write_all(bytes)?;
    let mut digest = [0xa5u8; 32];
    let into = digest.as_mut_ptr().addr() as u64;
    for len in [256, u64::MAX - 19, u64::MAX] {
        // SAFETY: output is a live buffer. Oversize input must be refused before copy-in.
        let [result, _] = unsafe { sys::raw(abi::BLOB_PUT, [file.0, 0, len, into, 0, 0]) };
        if Error::from_result(result.cast_signed()) != Some(Error::TooLong) || digest != [0xa5; 32]
        {
            return Err(Error::Invalid);
        }
    }
    if sys::blob_put(&file, "text/plain")? != (ivm_guest_user::digest(bytes), bytes.len() as u64) {
        return Err(Error::Io);
    }
    Ok(())
}

/// Have the kernel read and write where this process itself cannot. `others` are addresses
/// that a test knows of.
fn pointers(others: Vec<u64>) -> u64 {
    let code = run as fn(Args) -> u64 as usize as u64;
    let Ok(file) = File::create(b"/work/pointers") else {
        return FAILED;
    };
    if file.write_all(&[7; 64]).is_err() {
        return FAILED;
    }
    let Ok(page) = sys::map(PAGE as u64) else {
        return FAILED;
    };
    // Unmapped, in the kernel, not canonical, around the end of the address space.
    let mut nowhere = alloc::vec![
        0,
        8,
        0xffff_0000_4000_0000,
        0xffff_0000_4001_c000,
        0xffff_ffff_ffff_fff0,
        0x0000_7fff_ffff_fff8,
        0x0001_0000_0000_0000,
        0x00ff_0000_0040_0000,
        // Two pages, of which only the first is there.
        page + PAGE as u64 - 8,
    ];
    nowhere.extend(others);
    let read_only = [code, SELF.as_ptr().addr() as u64, abi::ARGS];

    let fd = file.0;
    let try_call = |what: &str, number: u64, args: [u64; 6]| {
        // SAFETY: none. The kernel has to refuse.
        let [result, _] = unsafe { sys::raw(number, args) };
        let is_refused = Error::from_result(result.cast_signed()) == Some(Error::BadAddress);
        if !is_refused {
            println!("{what} {args:x?}: {}", result.cast_signed());
        }
        is_refused
    };
    let mut refused = true;
    for &address in &nowhere {
        // The kernel reads from there.
        refused &= try_call("write", abi::WRITE, [fd, address, 64, 0, 0, 0]);
        refused &= try_call("print", abi::WRITE, [1, address, 64, 0, 0, 0]);
        refused &= try_call("open", abi::OPEN, [address, 64, open::READ, 0, 0, 0]);
        refused &= try_call("spawn", abi::SPAWN, [address, 0, 0, 0, 0, 0]);
        refused &= try_call("device", abi::DEVICE_CALL, [address, 0, 0, 0, 0, 0]);
    }
    for &address in nowhere.iter().chain(&read_only) {
        // The kernel writes there.
        let _ = file.seek(0);
        refused &= try_call("read", abi::READ, [fd, address, 64, 0, 0, 0]);
        refused &= try_call("random", abi::RANDOM, [address, 64, 0, 0, 0, 0]);
        refused &= try_call("usage", abi::RESOURCE_QUERY, [0, address, 0, 0, 0, 0]);
        refused &= try_call("receive", abi::IPC_RECEIVE, [address, 64, 1, 0, 0, 0]);
    }
    // The same calls work with an address that is right.
    // SAFETY: this page is ours, and nobody uses it.
    let [read, _] = unsafe {
        let _ = file.seek(0);
        sys::raw(abi::READ, [fd, page, 64, 0, 0, 0])
    };
    drop(file);
    if read != 64 || sys::unlink(b"/work/pointers").is_err() {
        return FAILED;
    }
    if !refused {
        return SURVIVED;
    }
    println!("{} addresses refused", nowhere.len() + read_only.len());
    0
}

/// Everything that needs a right, without any.
fn no_rights() -> u64 {
    let spawned = command(b"exit\x000\0", 0, Quota::default()).spawn();
    let kernel = |refusal: sys::Refusal| match refusal {
        sys::Refusal::Kernel(error) => error,
        sys::Refusal::Host(..) => Error::Refused,
    };
    let device = |device, name| sys::device(device, (name, 0), &[]).err().map(kernel);
    let sealed = File::open(b"/bin/probe", open::READ);
    let results = [
        ("spawn", spawned.err()),
        ("read", sys::read(b"/work/secret").err()),
        ("create", File::create(b"/work/new").err()),
        ("mkdir", sys::mkdir(b"/work/new").err()),
        ("unlink", sys::unlink(b"/work/secret").err()),
        ("rename", sys::rename(b"/work/secret", b"/work/x").err()),
        ("send", sys::send(sys::ids()[1], b"x").err()),
        ("receive", sys::receive(&mut [0; 8], 1).err()),
        ("identity", sys::identity().err()),
        ("purpose", device((16, 1), b"")),
        ("tool", device((19, 3), b"http.get")),
        ("evidence", device((20, 1), b"")),
        ("submit", device((23, 1), b"")),
        ("commit", device((23, 2), b"")),
        (
            "blob",
            sealed.map_or(Some(Error::Io), |f| sys::blob_put(&f, "text/plain").err()),
        ),
    ];
    let mut code = 0;
    for (what, error) in results {
        if error != Some(Error::Denied) {
            println!("{what}: {error:?}");
            code = SURVIVED;
        }
    }
    // Devices that the kernel uses itself, or that do not exist, for anybody.
    for number in [
        (1, 1),
        (1, 2),
        (2, 1),
        (7, 1),
        (23, 3),
        (22, 1),
        (200, 1),
        (257, 1),
    ] {
        if device(number, b"") != Some(Error::NoDevice) {
            println!("device {number:?}");
            code = SURVIVED;
        }
    }
    if code == 0 {
        println!("no rights, nothing done");
    }
    code
}

/// Get out of the workspace, which is `/work/box`.
fn escape() -> u64 {
    let mut code = 0;
    let mut expect = |what: &str, error: Option<Error>, wanted: &[Error]| {
        if !error.is_some_and(|e| wanted.contains(&e)) {
            println!("{what}: {error:?}");
            code = SURVIVED;
        }
    };
    let outside: [&[u8]; 4] = [b"/work/secret", b"/work/boxes", b"/", b"/work"];
    for path in outside {
        let name = str::from_utf8(path).unwrap_or("?");
        expect(name, sys::stat(path).err(), &[Error::Denied]);
        expect(name, File::open(path, open::READ).err(), &[Error::Denied]);
    }
    let tricks: [&[u8]; 6] = [
        b"/work/box/../secret",
        b"/work/box/./x",
        b"/work/box//x",
        b"work/box/x",
        b"/work/box/x\0/../../secret",
        b"",
    ];
    for path in tricks {
        expect("trick", sys::stat(path).err(), &[Error::Invalid]);
    }
    // Without a file of its own, nothing was tried.
    let refused = match write(b"/work/box/mine", b"") {
        Ok(()) => sys::rename(b"/work/box/mine", b"/work/theirs").err(),
        Err(error) => {
            println!("write: {error:?}");
            None
        }
    };
    expect("rename", refused, &[Error::Denied]);
    // Tools can be read and run by all, and changed by nobody.
    expect(
        "bin",
        File::open(b"/bin/cc", open::WRITE).err(),
        &[Error::Denied],
    );
    expect("bin", sys::unlink(b"/bin/cc").err(), &[Error::Denied]);
    expect("lib", File::create(b"/lib/new").err(), &[Error::Denied]);
    let child = Command {
        workspace: b"/work",
        ..command(b"exit\x000\0", 0, Quota::default())
    };
    expect("child", child.spawn().err(), &[Error::Denied]);
    if code == 0 {
        println!("no way out");
    }
    code
}

/// Change all memory that it can get, so that whoever has it next would notice.
fn hog_memory() -> u64 {
    const PIECE: usize = 16 * PAGE;
    /// What a page and all of its page tables take.
    const TABLES: u64 = 3;
    let Ok(all) = sys::usage(0) else {
        return FAILED;
    };
    // Now, as there is nothing left for it later.
    let most = all.memory_limit_bytes as usize / PIECE;
    let mut pieces: Vec<&mut [u64]> = Vec::with_capacity(most);
    // What is in no page that is just zero, and in none of the others.
    let mark = |word: &u64| core::ptr::from_ref(word).addr() as u64 | 1;
    let error = loop {
        let start = match sys::map(PIECE as u64) {
            Ok(start) => start,
            Err(error) => break error,
        };
        if pieces.len() == most {
            println!("there is more memory than the quota permits");
            return SURVIVED;
        }
        // SAFETY: this is as long, writable, and nobody else's.
        let piece = unsafe { core::slice::from_raw_parts_mut(start as *mut u64, PIECE / 8) };
        if piece.iter().any(|&word| word != 0) {
            println!("new memory is not zero");
            return SURVIVED;
        }
        for word in piece.iter_mut() {
            *word = mark(word);
        }
        pieces.push(piece);
    };
    let Ok(usage) = sys::usage(0) else {
        return FAILED;
    };
    let pages = (pieces.len() * PIECE / PAGE) as u64;
    println!("{error:?} after {pages} pages");
    // It has all of them at the same time, and they are counted.
    let is_kept = |piece: &&mut [u64]| piece.iter().all(|word| *word == mark(word));
    let is_within = usage.memory_bytes <= usage.memory_limit_bytes;
    if !is_within || usage.memory_bytes < pages * PAGE as u64 || !pieces.iter().all(is_kept) {
        println!("{} bytes are used", usage.memory_bytes);
        return SURVIVED;
    }
    // Another piece did not fit, and most of the quota could be used.
    let left = (usage.memory_limit_bytes - usage.memory_bytes) / PAGE as u64;
    let is_full = left < (PIECE / PAGE) as u64 + TABLES
        && pages * PAGE as u64 >= usage.memory_limit_bytes / 4 * 3;
    // It can still do everything else.
    u64::from(!is_full || error != Error::Quota)
}

/// A block of the disk, which is what space is counted in.
const BLOCK: i64 = PAGE as i64;

/// By how much files have grown because of this process, and by how much they may.
fn storage() -> Result<[i64; 2], Error> {
    let usage = sys::usage(0)?;
    let limit = i64::try_from(usage.storage_limit_bytes).unwrap_or(i64::MAX);
    Ok([usage.storage_bytes.cast_signed(), limit])
}

fn hog_disk() -> u64 {
    /// So many blocks of a file are in its node. One more has the numbers of the others.
    const DIRECT: i64 = 12;
    let path = b"/work/hog";
    let before = storage();
    let Ok(file) = File::create(path) else {
        return FAILED;
    };
    let mut blocks = 0_i64;
    let error = loop {
        match file.write_all(&[1; PAGE]) {
            Ok(()) => blocks += 1,
            Err(error) => break error,
        }
    };
    println!("{error:?} after {blocks} blocks");
    // While it still has them.
    let (held, stat) = (storage(), sys::stat(path));
    drop(file);
    let _ = sys::unlink(path);
    let is_free = sys::usage(0).is_ok_and(|u| u.storage_bytes.cast_signed() <= 8192);
    let (Ok([before, _]), Ok([used, limit]), Ok(stat)) = (before, held, stat) else {
        return FAILED;
    };
    // The node takes up room as well.
    let cost = (blocks + i64::from(blocks > DIRECT) + 1) * BLOCK;
    let is_counted = used - before >= cost && stat.size.cast_signed() == blocks * BLOCK;
    if used > limit || !is_counted {
        println!("{} of {limit} bytes are used", used - before);
        return SURVIVED;
    }
    // It was refused because there is no room, and not before that.
    let next = 1 + i64::from(blocks == DIRECT);
    let is_full = limit - used < next * BLOCK;
    u64::from(!is_full || !is_free || error != Error::Quota)
}

/// First somebody with a small quota, while there is enough of everything else, and then this
/// process, with as many as there can be.
fn hog_processes() -> u64 {
    let quota = Quota {
        processes: 3,
        ..QUOTA
    };
    let few = b"hog-children\x003\0";
    match command(few, rights::SPAWN, quota).run() {
        Ok(ended) if (ended.reason, ended.code) == (Reason::Exited as u64, 0) => {}
        Ok(ended) => {
            report(few, &ended);
            return if ended.code == SURVIVED {
                SURVIVED
            } else {
                FAILED
            };
        }
        Err(error) => return check(Err(error)),
    }
    sys::usage(0).map_or(FAILED, |all| hog_children(all.processes_limit))
}

/// Start processes until that is refused, which has to be after exactly `limit`.
fn hog_children(limit: u64) -> u64 {
    let quota = Quota {
        cpu_ns: MILLISECOND,
        memory_bytes: 512 << 10,
        storage_bytes: 0,
        processes: 0,
    };
    let mut count = 0;
    let error = loop {
        match command(b"spin\0", 0, quota).spawn() {
            Ok(_) => count += 1,
            Err(error) => break error,
        }
    };
    println!("{error:?} after {count} processes");
    let Ok(all) = sys::usage(0) else {
        return FAILED;
    };
    if count > limit || all.processes > limit {
        return SURVIVED;
    }
    // The error is the same if there is no time or memory left for another one.
    let left = |limit: u64, used: u64, each: u64| limit.saturating_sub(used + count * each);
    let memory = left(all.memory_limit_bytes, all.memory_bytes, quota.memory_bytes);
    let time = left(all.cpu_limit_ns, all.cpu_ns, quota.cpu_ns);
    let is_enough = memory >= quota.memory_bytes && time > quota.cpu_ns;
    let is_full = [count, all.processes, all.processes_limit] == [limit; 3];
    u64::from(!is_enough || !is_full || error != Error::Quota)
}

/// How long those keep what they have that others could want.
const HOLD: u64 = 100 * MILLISECOND;

fn hog_files() -> u64 {
    /// All descriptors but the two that every process starts with.
    const NUMBERS: core::ops::Range<u64> = 2..16;
    let mut files = Vec::new();
    let mut fill = || loop {
        match File::open(SELF, open::READ) {
            Ok(file) => files.push(file),
            Err(error) => {
                let is_exact = files.iter().map(|file| file.0).eq(NUMBERS);
                println!("{error:?} after {} files", files.len());
                // One less makes room for one more.
                files.pop();
                break (error, is_exact);
            }
        }
    };
    let results = [fill(), fill(), fill()];
    let is_right = results == [(Error::TooMany, true); 3];
    // The last one was closed again.
    let last = File::open(SELF, open::READ);
    sys::sleep(HOLD);
    u64::from(!is_right || last.is_err())
}

/// Files without contents, in a directory of its own.
fn hog_nodes(directory: &[u8]) -> u64 {
    /// So many names are in one block of a directory.
    const NAMES: i64 = BLOCK / abi::ENTRY_LEN as i64;
    let before = storage();
    if sys::mkdir(directory).is_err() {
        return FAILED;
    }
    let empty = storage();
    // With one file, and with two.
    let mut first = [Err(Error::Io); 2];
    let mut count = 0;
    let path = |n: i64| [directory, alloc::format!("/{n}").as_bytes()].concat();
    let error = loop {
        match File::create(&path(count)) {
            Ok(_) => count += 1,
            Err(error) => break error,
        }
        if let Some(first) = first.get_mut(count as usize - 1) {
            *first = storage();
        }
    };
    println!("{error:?} after {count} nodes");
    // While it still has them.
    let held = storage();
    let names = File::open(directory, open::READ).and_then(|directory| directory.names());
    sys::sleep(HOLD);
    for n in 0..count {
        let _ = sys::unlink(&path(n));
    }
    let is_free = sys::unlink(directory).is_ok()
        && sys::usage(0).is_ok_and(|u| u.storage_bytes.cast_signed() <= PAGE as i64);
    let (Ok([before, _]), Ok([empty, _]), [Ok([one, _]), Ok([two, _])]) = (before, empty, first)
    else {
        return FAILED;
    };
    let (Ok([used, limit]), Ok(names)) = (held, names) else {
        return FAILED;
    };
    // The second one needs no other block of the directory. Each one costs something, though
    // nothing is in it, and so does the directory.
    let node = two - one;
    let cost = count * node + (count as u64).div_ceil(NAMES as u64).cast_signed() * BLOCK;
    let is_counted = node >= BLOCK && empty - before >= node && used - empty == cost;
    if used > limit || !is_counted || names.len() as i64 != count {
        println!("{} of {limit} bytes are used", used - before);
        return SURVIVED;
    }
    // It was refused because there is no room, and not before that.
    let next = node + if count % NAMES == 0 { BLOCK } else { 0 };
    let is_full = limit - used < next;
    u64::from(!is_full || !is_free || error != Error::Quota)
}

/// How many messages can wait for a process.
const WAITING: u8 = 8;

/// Send numbered messages until that is refused. Returns how many were sent.
fn fill_queue(of: u64) -> (u8, Error) {
    let mut count = 0_u8;
    loop {
        match sys::send(of, &[count]) {
            Ok(()) => count = count.saturating_add(1),
            Err(error) => return (count, error),
        }
    }
}

/// To itself is not possible, so to its parent, which does not listen. The sibling that is
/// started next has a queue of its own. It is one that does something [`later`](answer_hog),
/// and says then how many messages it has got.
fn hog_messages() -> u64 {
    let [own, parent] = sys::ids();
    let sibling = own + 1;
    let to_parent = fill_queue(parent);
    let mut patience = 2000;
    let to_sibling = loop {
        match fill_queue(sibling) {
            // It was not started yet.
            (0, Error::NotFound) if patience > 0 => {
                patience -= 1;
                sys::sleep(MILLISECOND);
            }
            result => break result,
        }
    };
    for (count, error) in [to_parent, to_sibling] {
        println!("{error:?} after {count} messages");
        if count > WAITING {
            return SURVIVED;
        }
        if (count, error) != (WAITING, Error::TooMany) {
            return FAILED;
        }
    }
    let mut answer = [0];
    let answered = sys::receive(&mut answer, 2000 * MILLISECOND);
    if (answered, answer) != (Ok((1, sibling)), [WAITING]) {
        println!("{answered:?}: {answer:?}");
        return FAILED;
    }
    // Only the sibling has made room, so only that one gets more.
    match sys::send(parent, b"are you there?") {
        Err(Error::TooMany) => check(sys::send(sibling, &[WAITING])),
        Err(error) => check(Err(error)),
        Ok(()) => SURVIVED,
    }
}

/// If [`hog_messages`] has sent something, take all of it, and say how much it was. Then there
/// is room for one more. Returns whether everything has come once, and in its order.
fn answer_hog() -> bool {
    // This has no room for anything, so what there is stays. Without the right, there is
    // nothing, either.
    if sys::receive(&mut [], 0) != Err(Error::TooLong) {
        return true;
    }
    // Until nothing more fits.
    sys::sleep(HOLD);
    let mut message = [0];
    let mut count = 0_u8;
    let mut sender: Option<u64> = None;
    loop {
        match sys::receive(&mut message, 0) {
            Ok((1, from)) if message == [count] && sender.is_none_or(|s| s == from) => {
                sender = Some(from);
                count += 1;
            }
            Err(Error::TimedOut) => break,
            _ => return false,
        }
    }
    sender.is_some_and(|sender| {
        sys::send(sender, &[count]).is_ok()
            && sys::receive(&mut message, 2000 * MILLISECOND) == Ok((1, sender))
            && message == [count]
    })
}

/// Whether there is hardly any time left for a child of a millisecond, and to load it.
fn is_nearly_over() -> bool {
    sys::usage(0).is_ok_and(|u| u.cpu_limit_ns.saturating_sub(u.cpu_ns) < 10 * MILLISECOND)
}

/// Start processes until nobody can log that any more. This is the only one here that has
/// an effect on others: they cannot start any, either. But they go on.
fn hog_log() -> u64 {
    let quota = Quota {
        cpu_ns: MILLISECOND,
        memory_bytes: 1 << 20,
        ..Quota::default()
    };
    let mut count = 0;
    let error = loop {
        match command(b"exit\x000\0", 0, quota).run() {
            Ok(_) => count += 1,
            // A child cannot get the last of the time. This one goes on until that is over.
            Err(Error::Quota) if is_nearly_over() => {}
            Err(error) => break error,
        }
    };
    println!("{error:?} after {count} programs");
    u64::from(error != Error::NoEvidence)
}

/// A child must not get more than its parent has.
fn greedy_child() -> u64 {
    let Ok(all) = sys::usage(0) else {
        return FAILED;
    };
    let spawn = |rights, quota| command(b"exit\x000\0", rights, quota).spawn().err();
    let small = Quota {
        cpu_ns: MILLISECOND,
        memory_bytes: 1 << 20,
        ..Quota::default()
    };
    // The first one that it does not have. If it has all, that is one that does not exist.
    let missing = 1 << all.rights.trailing_ones();
    let cases = [
        spawn(all.rights | missing, small),
        spawn(0, Quota { cpu_ns: 0, ..small }),
        spawn(
            0,
            Quota {
                cpu_ns: all.cpu_limit_ns,
                ..small
            },
        ),
        spawn(
            0,
            Quota {
                memory_bytes: all.memory_limit_bytes,
                ..small
            },
        ),
        spawn(
            0,
            Quota {
                storage_bytes: all.storage_limit_bytes + 1,
                ..small
            },
        ),
        spawn(
            0,
            Quota {
                processes: all.processes_limit,
                ..small
            },
        ),
    ];
    let quota = Some(Error::Quota);
    if cases != [Some(Error::Denied), quota, quota, quota, quota, quota] {
        println!("{cases:?}");
        return SURVIVED;
    }
    // One that asks for less is started.
    u64::from(spawn(0, small).is_some())
}

// Others.

/// Keep a secret, and say where, until it is over. It must not be empty: then there would be
/// nothing that could change.
fn secret(text: &[u8]) -> u64 {
    // Not as it was in the arguments, so that it is only found here.
    let secret: Vec<u8> = text.iter().map(|b| b ^ 0x55).collect();
    println!("secret at {:#x}", black_box(&secret).as_ptr().addr());
    sys::sleep(200 * MILLISECOND);
    // Nobody has changed it.
    u64::from(!secret.iter().zip(text).all(|(a, b)| a ^ 0x55 == *b))
}

/// Answer messages of siblings, and return how many could not be answered.
fn serve(count: u64) -> u64 {
    let mut failed = 0;
    for _ in 0..count {
        let mut message = [0; 256];
        let Ok((len, from)) = sys::receive(&mut message, 2000 * MILLISECOND) else {
            return FAILED;
        };
        message[..len].reverse();
        failed += u64::from(sys::send(from, &message[..len]).is_err());
    }
    failed
}

/// Wait with a buffer that is too short for what comes, and then read that again. It has to
/// be all of it: more than the first buffer has room for, and `expected` if that is known.
fn receive_short(expected: Option<&[u8]>) -> u64 {
    let mut buffer = [0; 4];
    let short = sys::receive(&mut buffer, 2000 * MILLISECOND);
    let mut message = [0; 256];
    let whole = sys::receive(&mut message, 0);
    let text = whole.map_or(&b"nothing"[..], |(len, _)| &message[..len]);
    let is_whole = whole.is_ok()
        && text.len() > buffer.len()
        && expected.is_none_or(|expected| text == expected);
    println!("{short:?}, and then {}", text.escape_ascii());
    u64::from(short != Err(Error::TooLong) || !is_whole)
}

/// To the sibling that was started before this one, once that one waits.
fn send_late(text: &[u8]) -> u64 {
    sys::sleep(100 * MILLISECOND);
    check(sys::send(sys::ids()[0] - 1, text))
}

/// Ask the sibling that was started before this one.
fn ask(text: &[u8]) -> u64 {
    let [own, _] = sys::ids();
    if sys::send(own - 1, text).is_err() {
        return FAILED;
    }
    let mut answer = [0; 256];
    match sys::receive(&mut answer, 2000 * MILLISECOND) {
        Ok((len, from)) if from == own - 1 => {
            println!("answer {}", answer[..len].escape_ascii());
            0
        }
        _ => FAILED,
    }
}
