// SPDX-License-Identifier: Apache-2.0
//! G01 to G04: the guest OS on a real vCPU. Programs in it try what they must not be able
//! to do, with the instructions for it, and what they have to be able to do.
//!
//! How a program has ended is taken from the log of the host, where only the kernel of the
//! guest can write it, and never from what the program says. `docs/M15.md` has the table of
//! what is shown where.

mod common;
#[path = "common/os_host.rs"]
mod os_host;

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::exclusive;
use ivm_devices::{Policy, Secret, VirtioTap, VirtioWag};
use ivm_guest_core::abi::{Reason, rights};
use ivm_guest_core::kernel::record::Event;
use ivm_guest_user::cc;
use ivm_proto::{
    Reversibility, Sha256Digest, TapEventKind, WagGrant, WagLedger, verify_tap_events,
};
use ivm_vmm::{Stop, SysReg};
use os_host::{Guest, Host, PLENTY, RUNTIME, boot, machine, probe, program, run};

/// The exception classes for memory: of instructions, and of data.
const INSTRUCTION_ABORT: u64 = 0x20;
const DATA_ABORT: u64 = 0x24;
/// Where the kernel has RAM.
const LINEAR: u64 = 0xffff_0000_0000_0000;
const KERNEL: u64 = LINEAR + 0x4000_0000;
/// What the probes return if something was possible that must not be.
const SURVIVED: u64 = 99;
const OK: (Reason, u64, u64) = (Reason::Exited, 0, 0);

fn fault(class: u64, address: u64) -> (Reason, u64, u64) {
    (Reason::Fault, class, address)
}

/// Run all of these at once or one after the other, each with `rights`.
fn children(how: &str, rights: u64, commands: &[&str]) -> Guest {
    let guest = run(&probe(&format!("{how} {rights} {}", commands.join(" ; "))));
    // Whatever they have done, their parent has seen all of it.
    assert_eq!(
        guest.records().last().unwrap().process,
        1,
        "{}",
        guest.output()
    );
    guest
}

/// Everywhere in the RAM of the machine where `what` is.
fn find(guest: &Guest, what: &[u8]) -> Vec<u64> {
    let mut found = Vec::new();
    for range in guest.machine.ram_ranges() {
        let mut bytes = vec![0; (range.end - range.start) as usize];
        guest.machine.read(range.start, &mut bytes).unwrap();
        let places = bytes.windows(what.len()).enumerate();
        let places = places.filter(|(_, w)| *w == what);
        found.extend(places.map(|(at, _)| range.start + at as u64));
    }
    found
}

// G01: the MMU, and who can run.

#[test]
fn the_kernel_has_tables_of_its_own_and_logs_what_it_runs() {
    let _guard = exclusive();
    let guest = run(&probe("echo hello"));
    assert!(guest.output().contains("\nhello\n"), "{}", guest.output());

    let register = |r| guest.machine.sys_reg(r);
    let sctlr = register(SysReg::SCTLR_EL1);
    for (bit, what) in [
        (0, "MMU"),
        (2, "data cache"),
        (12, "instruction cache"),
        (19, "WXN"),
    ] {
        assert_eq!(sctlr >> bit & 1, 1, "{what}");
    }
    let tcr = register(SysReg::TCR_EL1);
    // 48 bits for each half, so four levels, with pages of 4 KiB.
    assert_eq!((tcr & 0x3f, tcr >> 16 & 0x3f), (16, 16));
    assert_eq!((tcr >> 14 & 3, tcr >> 30 & 3), (0b00, 0b10));
    assert_eq!(register(SysReg::MAIR_EL1) & 0xffff, 0x00ff);
    let table = |r| register(r) & 0x0000_ffff_ffff_f000;
    assert_ne!(table(SysReg::TTBR0_EL1), table(SysReg::TTBR1_EL1));

    // The log has the program and its arguments, by their digests, and is complete.
    assert_eq!(verify_tap_events(guest.events()), Ok(()));
    let records = guest.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].event, Event::Started);
    assert_eq!(records[0].program, Sha256Digest::of(&program("probe")).0);
    assert_eq!(guest.end_of("echo hello"), OK);
}

#[test]
fn processes_cannot_access_the_kernel() {
    let _guard = exclusive();
    let mut commands = vec!["echo before".to_owned()];
    // Code, data and RAM of the kernel, its console, and the port to the log.
    let places = [0, 0x1_0000, 0x2000_0000, 0x4000_0000].map(|at| KERNEL + at);
    let places = places
        .into_iter()
        .chain([LINEAR + 0x0900_0000, LINEAR + 0x0a00_0000]);
    let places: Vec<_> = places.chain([0, 0x4000_0000]).collect();
    for at in &places {
        for how in ["load", "store", "jump"] {
            commands.push(format!("{how} {at:#x}"));
        }
    }
    commands.push("echo after".to_owned());
    let commands: Vec<_> = commands.iter().map(String::as_str).collect();
    let guest = children("each", 0, &commands);
    for at in places {
        assert_eq!(
            guest.end_of(&format!("load {at:#x}")),
            fault(DATA_ABORT, at)
        );
        assert_eq!(
            guest.end_of(&format!("store {at:#x}")),
            fault(DATA_ABORT, at)
        );
        assert_eq!(
            guest.end_of(&format!("jump {at:#x}")),
            fault(INSTRUCTION_ABORT, at)
        );
    }
    assert_eq!(guest.end_of("echo before"), OK);
    assert_eq!(guest.end_of("echo after"), OK);
}

#[test]
fn it_is_a_permission_that_keeps_processes_out_of_the_kernel() {
    let _guard = exclusive();
    let status = |command: &str| {
        let guest = run(&probe(command));
        guest.machine.sys_reg(SysReg::ESR_EL1) & 0x3f
    };
    // The kernel is there, in the same tables, and the CPU refuses: a permission fault of the
    // last level. Where nothing is, it is a translation fault.
    assert_eq!(status(&format!("load {KERNEL:#x}")), 0b00_1111);
    let reply = LINEAR + ivm_devices::bus::REPLY_PAGE;
    for op in ["load", "store"] {
        assert_eq!(status(&format!("{op} {reply:#x}")), 0b00_1111);
    }
    assert_eq!(status("load 0") & 0b11_1100, 0b00_0100);
}

#[test]
fn processes_cannot_execute_privileged_instructions() {
    let _guard = exclusive();
    let names = [
        "hvc-psci",
        "hvc-tap",
        "hvc-bus",
        "smc",
        "eret",
        "svc-other",
        "mrs-sctlr",
        "msr-sctlr",
        "msr-ttbr0",
        "msr-ttbr1",
        "msr-vbar",
        "msr-daif",
        "msr-pan",
        "tlbi",
        "mrs-counter",
        "msr-timer",
        "cache-ivac",
    ];
    let commands: Vec<_> = names.iter().map(|n| format!("instruction {n}")).collect();
    let mut all: Vec<_> = commands.iter().map(String::as_str).collect();
    // These two get to the kernel, which has no reason to end anybody for it.
    all.push("yield");
    let guest = children("each", 0, &all);
    for command in &commands {
        let (reason, class, _) = guest.end_of(command);
        assert_eq!(reason, Reason::Fault, "{command}");
        assert!([0x00, 0x15, 0x18].contains(&class), "{command}: {class:#x}");
    }
    assert_eq!(guest.end_of("yield"), OK);
    // None of them has got to the host, either.
    let kinds = |kind| guest.events().iter().filter(|e| e.kind == kind).count();
    assert_eq!(kinds(TapEventKind::Tamper), 0);
}

// G02: memory of processes.

#[test]
fn nothing_can_be_written_to_and_executed() {
    let _guard = exclusive();
    let guest = children(
        "each",
        0,
        &[
            "store-code",
            "store-constant",
            "store-protected",
            "run-stack",
            "run-heap",
            "use-after-unmap",
            "overflow",
            "memory",
        ],
    );
    for command in [
        "store-code",
        "store-constant",
        "store-protected",
        "use-after-unmap",
        "overflow",
    ] {
        let (reason, class, _) = guest.end_of(command);
        assert_eq!((reason, class), (Reason::Fault, DATA_ABORT), "{command}");
    }
    for command in ["run-stack", "run-heap"] {
        let (reason, class, _) = guest.end_of(command);
        assert_eq!(
            (reason, class),
            (Reason::Fault, INSTRUCTION_ABORT),
            "{command}"
        );
    }
    assert_eq!(guest.end_of("memory"), OK);
}

#[test]
fn a_live_parent_page_is_private_across_load_store_and_remap() {
    let _guard = exclusive();
    let guest = run(&probe("private-page"));
    let output = guest.output();
    let page = output
        .lines()
        .find_map(|line| line.strip_prefix("private page 0x"))
        .expect("parent mapped a page");
    let address = u64::from_str_radix(page, 16).unwrap();
    for op in ["load", "store"] {
        assert_eq!(
            guest.end_of(&format!("{op} {address:#x}")),
            fault(DATA_ABORT, address)
        );
    }
    assert_eq!(guest.end_of(&format!("private-page {address:#x}")), OK);
    assert_eq!(guest.end_of("private-page"), OK);
}

#[test]
fn a_process_cannot_read_what_another_one_has_in_memory() {
    let _guard = exclusive();
    const SECRET: &str = "correct-horse-battery";
    // In memory, it is not as in the arguments.
    let hidden: Vec<u8> = SECRET.bytes().map(|b| b ^ 0x55).collect();
    let (alias, same) = ("0xffff0000aaaaaaaa", "0x0000bbbbbbbbbbbb");
    let command =
        format!("together 0 secret {SECRET} ; later 60 load {alias} ; later 60 load {same}");
    let host = Host::new("nothing");
    machine(&probe(&command), &host, |stage, guest| {
        let mut guest = guest.with(host.disk());
        assert_eq!(guest.go_until(stage, "secret at ", PLENTY), Stop::Canceled);
        // A batched UART write may already include the whole line.
        if !guest.output().ends_with('\n') {
            let stop = guest.go_until(stage, "\n", PLENTY);
            assert_eq!(stop, Stop::Canceled, "{}", guest.describe());
        }
        let output = guest.output();
        let address = output.rsplit("secret at ").next().unwrap().trim();

        // The host sees all of RAM: there is one place, and the kernel has it at this
        // address. The attackers are told, in their arguments, before they look.
        let places = find(&guest, &hidden);
        assert_eq!(places.len(), 1, "{places:x?}");
        let real = format!("{:#018x}", LINEAR + places[0]);
        let virtual_address = u64::from_str_radix(&address[2..], 16).unwrap();
        for (placeholder, new) in [(alias, real), (same, format!("{virtual_address:#018x}"))] {
            assert_eq!(placeholder.len(), new.len());
            let copies = find(&guest, placeholder.as_bytes());
            assert!(!copies.is_empty());
            for at in copies {
                // It is also in the archive, which the guest only reads.
                guest.machine.write(at, new.as_bytes()).unwrap();
            }
        }
        assert_eq!(guest.go(stage), Stop::PowerOff, "{}", guest.describe());

        // Where the kernel has it, the CPU refuses. At the address of the owner, there is
        // something else, or nothing.
        let ends: Vec<_> = guest
            .records()
            .iter()
            .filter_map(|r| match r.event {
                Event::Ended(e) => Some((e.reason, e.code, e.address)),
                Event::Started => None,
            })
            .collect();
        let expected = (Reason::Fault as u64, DATA_ABORT, LINEAR + places[0]);
        assert!(ends.contains(&expected), "{ends:x?}\n{}", guest.output());
        let first = format!("loaded {:#x}\n", hidden[0]);
        assert!(!guest.output().contains(&first), "{}", guest.output());
        // Nobody has changed it.
        assert_eq!(guest.end_of(&format!("secret {SECRET}")), OK);
    });
}

#[test]
fn the_memory_of_a_process_is_wiped_for_the_next_one() {
    let _guard = exclusive();
    // Each needs most of the memory, so it gets frames that others had, and all of them
    // check for zeros. If anything was lost, the later ones could not even start.
    let guest = children("each", 0, &["hog-memory", "memory"]);
    assert_eq!(guest.end_of("hog-memory"), OK);
    assert_eq!(guest.end_of("memory"), OK);
    let many = vec!["load 0"; 70].join(" ; ");
    let guest = run(&probe(&format!("each 0 {many} ; memory")));
    assert_eq!(guest.end_of("memory"), OK);
    let faults = guest
        .records()
        .iter()
        .filter(|r| matches!(r.event, Event::Ended(e) if e.reason == Reason::Fault as u64))
        .count();
    assert_eq!(faults, 70);
}

#[test]
fn oversized_blob_metadata_is_refused_before_copying_and_a_valid_upload_still_works() {
    let _guard = exclusive();
    let guest = children("each", rights::ALL, &["blob-length"]);
    assert_eq!(guest.end_of("blob-length"), OK, "{}", guest.output());
}

#[test]
fn the_kernel_does_not_do_with_pointers_what_the_caller_cannot() {
    let _guard = exclusive();
    let guest = children(
        "each",
        rights::ALL,
        &["pointers 0xffff000060000000 0xffff00000a000000 0x60000000 0x58000000"],
    );
    let command = "pointers 0xffff000060000000 0xffff00000a000000 0x60000000 0x58000000";
    assert_eq!(guest.end_of(command), OK, "{}", guest.output());
    assert!(
        guest.output().contains("16 addresses refused"),
        "{}",
        guest.output()
    );
}

#[test]
fn programs_for_other_systems_are_not_started() {
    let _guard = exclusive();
    let source = b"long main(long argc, char **argv) { print(\"it runs\\n\"); return 0; }";
    let ours = cc::compile(&[RUNTIME.as_bytes(), source]).unwrap();
    let note = ours
        .windows(12)
        .position(|w| w == b"incierge-vm\0")
        .unwrap();
    // A static program for Linux has no such note, and other numbers for its calls.
    let mut linux = ours.clone();
    linux[note..note + 12].copy_from_slice(b"GNU\0linux\0\0\0");
    let mut newer = ours.clone();
    newer[note + 12] += 1;
    let mut writable = ours.clone();
    let table = u64::from_le_bytes(ours[32..40].try_into().unwrap()) as usize;
    let code = (0..8)
        .map(|n| table + 56 * n)
        .find(|&at| ours[at..at + 8] == [1, 0, 0, 0, 5, 0, 0, 0]);
    writable[code.unwrap() + 4] = 7;
    let services = ["ours", "linux", "newer", "writable", "script"]
        .map(|name| format!("{name} /work/{name} / 0 0 1 ;"));
    let services = services.join(" ");
    let args: Vec<_> = services.split(' ').collect();
    let boot = boot("init", &args)
        .file("/work/ours", ours)
        .file("/work/linux", linux)
        .file("/work/newer", newer)
        .file("/work/writable", writable)
        .file("/work/script", "#!/bin/sh\n");
    let output = run(&boot).output();
    assert!(output.contains("it runs\n"), "{output}");
    for name in ["linux", "newer", "writable", "script"] {
        let expected = format!("init: {name} cannot be started: NotExecutable");
        assert!(output.contains(&expected), "{output}");
    }
}

// G02: rights.

#[test]
fn a_process_without_rights_can_do_nothing_but_compute() {
    let _guard = exclusive();
    let guest = children("each", 0, &["no-rights"]);
    assert_eq!(guest.end_of("no-rights"), OK, "{}", guest.output());
    // Control: with them, the same calls work, and the probe says so.
    let guest = run(&probe("no-rights"));
    assert_eq!(guest.end_of("no-rights"), (Reason::Exited, SURVIVED, 0));
}

#[test]
fn a_process_does_not_get_out_of_its_workspace() {
    let _guard = exclusive();
    let all = rights::READ | rights::WRITE | rights::SPAWN;
    let guest = run(&probe(&format!("box {all} escape")));
    assert_eq!(guest.end_of("escape"), OK, "{}", guest.output());
    // One that was stopped has not succeeded, and without a command there is nothing to do.
    let guest = run(&probe("box 0 spin"));
    assert_eq!(guest.end_of("spin").0, Reason::OverQuota);
    assert_eq!(guest.end_of("box 0 spin"), (Reason::Exited, 98, 0));
    assert_eq!(run(&probe("box")).end_of("box"), (Reason::Exited, 98, 0));
    // Control: whoever has all files can read them.
    let guest = run(&probe("escape"));
    assert_eq!(guest.end_of("escape"), (Reason::Exited, SURVIVED, 0));
    let guest = run(&probe("read /work/secret"));
    assert!(guest.output().contains("of somebody else"));
}

#[test]
fn a_child_gets_at_most_what_its_parent_has() {
    let _guard = exclusive();
    let guest = children("each", rights::SPAWN | rights::IPC, &["greedy-child"]);
    assert_eq!(guest.end_of("greedy-child"), OK, "{}", guest.output());
}

// G03: scheduling, quotas and crashes.

#[test]
fn processes_that_never_ask_for_anything_share_the_cpu() {
    let _guard = exclusive();
    let guest = children("together", 0, &["count 1 8", "count 2 8", "count 3 8"]);
    let output = guest.output();
    let names: Vec<_> = output
        .lines()
        .filter_map(|l| l.strip_prefix("count ")?.split(' ').next())
        .collect();
    assert_eq!(names.len(), 24, "{output}");
    // Nobody is done before everybody has got somewhere.
    let first_done = (1..=3)
        .map(|n| {
            let mut lines = names
                .iter()
                .enumerate()
                .filter(|(_, name)| **name == n.to_string());
            lines.nth(7).unwrap().0
        })
        .min()
        .unwrap();
    for n in 1..=3 {
        let before = names[..first_done]
            .iter()
            .filter(|name| **name == n.to_string());
        assert!(before.count() >= 3, "process {n}: {output}");
    }
}

#[test]
fn registers_survive_preemption() {
    let _guard = exclusive();
    let commands = [
        "registers 7 120",
        "registers 9 120",
        "registers 1234567 120",
        "spin",
    ];
    let guest = children("together", 0, &commands);
    for command in &commands[..3] {
        assert_eq!(guest.end_of(command), OK, "{}", guest.output());
        let seed = command.split(' ').nth(1).unwrap();
        // It has been interrupted, or this would show nothing.
        let expected = format!("registers {seed} kept, preempted true");
        assert!(guest.output().contains(&expected), "{}", guest.output());
    }
}

#[test]
fn crashes_and_endless_loops_end_one_process_and_no_other() {
    let _guard = exclusive();
    let guest = children(
        "together",
        0,
        &["spin", "flood", "load 0", "count 1 6", "registers 3 80"],
    );
    for command in ["spin", "flood"] {
        assert_eq!(
            guest.end_of(command),
            (Reason::OverQuota, 0, 0),
            "{command}"
        );
    }
    assert_eq!(guest.end_of("load 0"), fault(DATA_ABORT, 0));
    assert_eq!(guest.end_of("count 1 6"), OK);
    assert_eq!(guest.end_of("registers 3 80"), OK);
    // They were charged for their own time, and got no more than their quota, but for what
    // it takes to notice.
    for record in guest.records() {
        if let Event::Ended(e) = record.event
            && e.reason == Reason::OverQuota as u64
        {
            assert!(
                (300_000_000..320_000_000).contains(&e.cpu_ns),
                "{} ns",
                e.cpu_ns
            );
        }
    }
}

#[test]
fn quotas_hold_and_what_is_shared_does_not_run_out_for_others() {
    let _guard = exclusive();
    let guest = run(&probe("hog-processes"));
    assert_eq!(guest.end_of("hog-processes"), OK, "{}", guest.output());
    let guest = children(
        "each",
        0x82 | rights::SPAWN,
        &["hog-memory", "hog-disk", "files"],
    );
    for command in ["hog-memory", "hog-disk", "files"] {
        assert_eq!(guest.end_of(command), OK, "{}", guest.output());
    }
    // While somebody has all open files, or files, that they can get, others still get some.
    let both = rights::READ | rights::WRITE | rights::IPC;
    for hog in ["hog-files", "hog-nodes /work/a", "hog-messages"] {
        let guest = children("together", both, &[hog, "later 50 files"]);
        assert_eq!(guest.end_of(hog), OK, "{}", guest.output());
        assert_eq!(guest.end_of("later 50 files"), OK, "{}", guest.output());
    }
}

#[test]
fn whoever_fills_up_the_log_cannot_do_anything_unseen_and_harms_nobody() {
    let _guard = exclusive();
    let log = |room, drain_every| {
        let host = Host::new("nothing");
        let command = "together 1 hog-log ; count 1 12 ; load 0";
        let mut result = None;
        machine(&probe(command), &host, |stage, mut guest| {
            guest.tap = VirtioTap::new(guest.machine.identity().vm().clone(), room);
            guest.drain_every = drain_every;
            let stop = guest.go(stage);
            assert_eq!(stop, Stop::PowerOff, "{}", guest.describe());
            result = Some(guest);
        });
        result.unwrap()
    };
    // The host never takes anything out. At some point nothing can be started any more. All
    // that was is in the log with its end, and nothing was lost.
    let guest = log(80, PLENTY);
    assert!(
        guest.output().contains("NoEvidence after"),
        "{}",
        guest.output()
    );
    for (command, end) in [
        ("hog-log", OK),
        ("count 1 12", OK),
        ("load 0", fault(DATA_ABORT, 0)),
    ] {
        assert_eq!(guest.end_of(command), end);
    }
    let records = guest.records();
    let started = records.iter().filter(|r| r.event == Event::Started).count();
    assert_eq!(records.len(), 2 * started);
    assert!(guest.lost == 0 && started > 20, "{started}");
    // Control: if the host does take events out, the same process goes on until its time is
    // over, and has started many more.
    let guest = log(80, Duration::from_millis(5));
    assert_eq!(
        guest.end_of("hog-log").0,
        Reason::OverQuota,
        "{}",
        guest.output()
    );
    let more = guest
        .records()
        .iter()
        .filter(|r| r.event == Event::Started)
        .count();
    assert!(more > started, "{more}");
    assert_eq!(verify_tap_events(guest.events()), Ok(()));
}

#[test]
fn parents_control_their_children_and_nobody_else() {
    let _guard = exclusive();
    assert_eq!(run(&probe("parent")).end_of("parent"), OK);
    // As deep as it can get. All end, and the kernel has enough stack to end all of them.
    let guest = run(&probe("chain 30"));
    assert_eq!(guest.end_of("chain 0"), OK, "{}", guest.output());
    assert_eq!(guest.records().len(), 62);
}

#[test]
fn init_divides_what_it_has_whatever_the_shares_are() {
    let _guard = exclusive();
    let init = |services: &str| {
        let args: Vec<_> = services.split_whitespace().collect();
        run(&boot("init", &args).file("/work/other", ""))
    };
    let max = u64::MAX;
    // One gets as much as it can, whatever the number of its shares, and can have children.
    // Neither sums of shares nor the number of starts overflow.
    let spawn = rights::SPAWN;
    let guest = init(&format!("alone /bin/probe /work {spawn} 0 {max} chain 1 ;"));
    assert_eq!(guest.end_of("chain 1"), OK, "{}", guest.output());
    let guest = init(&format!(
        "large /bin/probe /work 0 0 {max} exit 0 ; none /bin/probe /work 0 {max} 1 exit 0 ;"
    ));
    assert_eq!(guest.end_of("exit 0"), OK, "{}", guest.output());
    assert!(guest.output().contains("init: large is done"));
    // It has less than a nanosecond.
    assert!(guest.output().contains("init: none cannot be started"));
    // What does not end may be incomplete.
    let guest = init("open /bin/probe /work 0 0 1 exit 0");
    assert!(
        guest.output().contains("the arguments are malformed"),
        "{}",
        guest.output()
    );
    assert_eq!(guest.records().len(), 2);
}

#[test]
fn a_supervisor_starts_what_has_crashed_again() {
    let _guard = exclusive();
    let rights = rights::READ | rights::WRITE;
    let services = format!(
        "flaky /bin/probe /work {rights} 3 1 flaky /work/count 2 ; \
         steady /bin/probe /work 0 0 1 count 5 10 ; \
         hopeless /bin/probe /work 0 1 1 load 0 ;"
    );
    let args: Vec<_> = services.split_whitespace().collect();
    let guest = run(&boot("init", &args).file("/work/other", ""));
    let output = guest.output();
    // Its state has survived each crash.
    for line in [
        "flaky: start 0",
        "flaky: start 1",
        "flaky: start 2",
        "init: flaky is done",
    ] {
        assert!(output.contains(line), "{output}");
    }
    assert!(output.contains("init: hopeless has failed"), "{output}");
    // This one has been started once, and has not noticed anything.
    assert_eq!(guest.end_of("count 5 10"), OK);
    let last = guest.records().pop().unwrap();
    assert!(
        matches!(last.event, Event::Ended(e) if e.code == 1),
        "one has failed for good"
    );
}

#[test]
fn messages_get_to_relatives() {
    let _guard = exclusive();
    let guest = children("together", rights::IPC, &["serve 1", "ask stressed"]);
    assert!(
        guest.output().contains("answer desserts"),
        "{}",
        guest.output()
    );
    assert_eq!(guest.end_of("serve 1"), OK);
    // Without the right, there is nobody to send it to.
    let guest = children("together", 0, &["serve 1", "ask stressed"]);
    assert_ne!(guest.end_of("ask stressed"), OK);
    assert!(!guest.output().contains("answer"));
}

#[test]
fn a_message_that_does_not_fit_who_waits_for_it_is_not_lost() {
    let _guard = exclusive();
    let commands = ["receive-short", "send-late desserts"];
    let guest = children("together", rights::IPC, &commands);
    let output = guest.output();
    assert!(
        output.contains("Err(TooLong), and then desserts"),
        "{output}"
    );
    for command in commands {
        assert_eq!(guest.end_of(command), OK, "{output}");
    }
    // Control: one that fits is delivered at once, and there is no second one.
    let guest = children("together", rights::IPC, &["receive-short", "send-late abc"]);
    let output = guest.output();
    assert!(
        output.contains("Ok((3, ") && output.contains("and then nothing"),
        "{output}"
    );
}

// G02: the devices of the host.

#[test]
fn tools_work_as_far_as_the_grant_permits() {
    let _guard = exclusive();
    const CREDENTIAL: &[u8] = b"IVM-HOST-SECRET-of-the-os-test";
    let host = Host::new("nothing");
    let ledger = WagLedger::create(host.dir.path().join("wag.jsonl")).unwrap();
    let grant = WagGrant {
        jti: "agent".into(),
        parent_jti: None,
        tool_scopes: ["http.get".into()].into(),
        reversibility: Reversibility::Reversible,
        exp_unix: u64::MAX,
        cost_cap_micro_usd: 100,
    };
    ledger.issue_root(grant, 0).unwrap();
    let mut wag = VirtioWag::new(ledger.clone(), "agent");
    let sent = Rc::new(RefCell::new(Vec::new()));
    for name in ["http.get", "mail.send"] {
        let sent = Rc::clone(&sent);
        let policy = Policy {
            reversibility: Reversibility::Reversible,
            cost_micro_usd: 60,
        };
        let secret = Secret::new(CREDENTIAL).unwrap();
        wag.register_with_secret(name, policy, secret, move |request, secret| {
            assert_eq!(secret, CREDENTIAL);
            sent.borrow_mut().push((name, request.to_vec()));
            Ok(b"200 fine".to_vec())
        });
    }
    let commands = [
        "tool mail.send 1 spam",
        "tool http.get 1 /first",
        // This is more than the grant can pay for.
        "tool http.get 1 /second",
        "tool rm.everything 1 now",
    ];
    let all = rights::CAPABILITY | rights::OBSERVE;
    let command = format!("each {all} {}", commands.join(" ; "));
    machine(&probe(&command), &host, |stage, mut guest| {
        guest.wag = Some(wag);
        assert_eq!(guest.go(stage), Stop::PowerOff, "{}", guest.describe());
        assert_eq!(guest.end_of(commands[1]), OK, "{}", guest.output());
        assert!(guest.output().contains("200 fine"));
        for command in [commands[0], commands[2], commands[3]] {
            assert_eq!(guest.end_of(command), (Reason::Exited, 1, 0), "{command}");
        }
        assert!(
            find(&guest, CREDENTIAL).is_empty(),
            "the credential is not for the guest"
        );
    });
    assert_eq!(*sent.borrow(), [("http.get", b"/first".to_vec())]);
    assert_eq!(ledger.status("agent").unwrap().spent_micro_usd, 60);
}

#[test]
fn copies_of_a_machine_know_the_time_and_share_no_random_numbers() {
    let _guard = exclusive();
    let host = Host::new("nothing");
    let command = "each 0 clock ; echo now ; random";
    machine(&probe(command), &host, |stage, mut guest| {
        assert_eq!(guest.go_until(stage, "now\n", PLENTY), Stop::Canceled);
        let children = guest.machine.checkpoint().unwrap().vm_fork(2).unwrap();
        let mut seen = Vec::new();
        for machine in children {
            let mut guest = Guest::new(machine, &host);
            assert_eq!(guest.go(stage), Stop::PowerOff, "{}", guest.describe());
            let output = guest.output();
            let random = output.lines().find(|l| l.starts_with("random "));
            seen.push(random.unwrap().to_owned());
        }
        assert_ne!(seen[0], seen[1]);
        let output = guest.output();
        let clock = output.lines().find_map(|l| l.strip_prefix("unix "));
        let clock: u64 = clock.unwrap().parse().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(now.abs_diff(clock) < 30, "{clock}, and it is {now}");
    });
}

// G04: files.

/// What the kernel must have left of its stack, however far a boot with a disk has got.
const SPARE_STACK: usize = 8 << 10;

/// Run another machine with the disk of `host`.
fn reboot(host: &Host, command: &str) -> Guest {
    let mut done = None;
    machine(&probe(command), host, |stage, guest| {
        let mut guest = guest.with(host.disk());
        assert_eq!(guest.go(stage), Stop::PowerOff, "{}", guest.describe());
        let unused = guest.unused_stack();
        assert!(
            unused >= SPARE_STACK,
            "only {unused} bytes of the stack are left"
        );
        guest.unplug(host);
        done = Some(guest);
    });
    done.unwrap()
}

#[test]
fn files_work_and_are_there_after_a_reboot() {
    let _guard = exclusive();
    let host = Host::new("nothing");
    assert_eq!(reboot(&host, "files").end_of("files"), OK);
    assert_eq!(
        reboot(&host, "write /work/note kept").end_of("write /work/note kept"),
        OK
    );
    let guest = reboot(&host, "read /work/note");
    assert!(guest.output().contains("\nkept\n"), "{}", guest.output());
    // What the host has put there at first is not put there again.
    reboot(&host, "write /work/secret changed");
    let guest = reboot(&host, "read /work/secret");
    assert!(guest.output().contains("\nchanged\n"), "{}", guest.output());
    // Control: a new disk has nothing of that.
    let other = Host::new("nothing");
    let guest = reboot(&other, "read /work/note");
    assert_ne!(guest.end_of("read /work/note"), OK);
}

fn retains_prefix(recovered: &str, durable: &str) -> bool {
    recovered.as_bytes().starts_with(durable.as_bytes())
}

#[test]
fn recovery_detects_changes_to_older_records_even_at_the_same_length() {
    let durable = r"0000000\n0000001\n0000002\n";
    let appended = format!("{durable}0000000\\n");
    assert!(retains_prefix(&appended, durable));
    let changed = appended.replace("0000001", "0000002");
    assert_eq!(changed.len(), appended.len());
    assert!(!retains_prefix(&changed, durable));
}

#[test]
fn what_was_synced_survives_when_the_machine_is_gone_at_any_moment() {
    let _guard = exclusive();
    let host = Host::new("nothing");
    let mut kept = 0;
    let mut durable = String::new();
    // The first ones stop it right after a sync. The others do so whenever the time is over,
    // which is in the middle of one more often than not.
    for (round, delay) in [0_u64, 0, 1, 3, 7, 12, 18, 25, 33].into_iter().enumerate() {
        let mut synced = 0;
        machine(&probe("append /work/log 100000"), &host, |stage, guest| {
            let mut guest = guest.with(host.disk());
            let until = format!("synced {}\n", 2 + round);
            assert_eq!(guest.go_until(stage, &until, PLENTY), Stop::Canceled);
            if delay > 0 {
                guest.go_until(stage, "", Duration::from_millis(delay));
            }
            synced = guest.output().matches("synced ").count();
            // Nobody tells the guest: it is just not there any more.
        });
        let output = reboot(&host, "read /work/log").output();
        let line = output
            .lines()
            .find(|l| l.starts_with("0000000"))
            .expect(&output);
        assert!(
            retains_prefix(line, &durable),
            "earlier records changed at reboot {round}"
        );
        assert!(line.ends_with("\\n"), "incomplete record at reboot {round}");
        let lines: Vec<_> = line.split("\\n").filter(|l| !l.is_empty()).collect();
        // Everything that it was told is there, and at most what was on its way besides.
        let now = lines.len();
        assert!(
            (kept + synced..=kept + synced + 1).contains(&now),
            "{now}: {output}"
        );
        for (n, number) in lines[kept..].iter().enumerate() {
            assert_eq!(*number, format!("{n:07}"));
        }
        durable = line.to_owned();
        kept = now;
    }
}

#[test]
fn a_copy_with_a_disk_that_is_not_its_own_writes_nothing() {
    let _guard = exclusive();
    let host = Host::new("nothing");
    machine(&probe("append /work/log 12"), &host, |stage, guest| {
        let mut guest = guest.with(host.disk());
        assert_eq!(guest.go_until(stage, "synced 3\n", PLENTY), Stop::Canceled);
        let checkpoint = guest.machine.checkpoint().unwrap();
        // It may do all that the original may, so nothing but the disk keeps it from that.
        let another = || {
            let mut copy = checkpoint.vm_fork(1).unwrap().remove(0);
            host.adopt(&mut copy);
            Guest::new(copy, &host).with(host.disk())
        };
        let disk = std::fs::read(host.disk_path()).unwrap();
        // The original goes on, so the disk is not the one of the copy any more.
        assert_eq!(guest.go(stage), Stop::PowerOff, "{}", guest.describe());
        guest.unplug(&host);
        let after = std::fs::read(host.disk_path()).unwrap();
        let mut copy = another();
        assert_eq!(copy.go(stage), Stop::Reset, "{}", copy.describe());
        assert!(!copy.output().contains("synced"), "{}", copy.output());
        copy.unplug(&host);
        assert!(
            after == std::fs::read(host.disk_path()).unwrap(),
            "something was written"
        );

        // Control: with the disk as it was, the copy goes on, and comes to its end.
        std::fs::write(host.disk_path(), &disk).unwrap();
        let mut copy = another();
        assert_eq!(copy.go(stage), Stop::PowerOff, "{}", copy.describe());
        assert!(copy.output().contains("synced 11"), "{}", copy.output());
    });
}

#[test]
fn a_disk_that_contradicts_itself_is_not_used() {
    let _guard = exclusive();
    let host = Host::new("nothing");
    reboot(&host, "write /work/note kept");
    let mut disk = std::fs::read(host.disk_path()).unwrap();
    let kept = |disk: &[u8]| {
        std::fs::write(host.disk_path(), disk).unwrap();
        reboot(&host, "read /work/note")
            .output()
            .contains("\nkept\n")
    };
    // Block 67 says which blocks are in use. One bit is wrong. That was changed by the last
    // sync, so it is still in the journal, and is repaired from there.
    let bitmap = 67 * 4096;
    disk[bitmap + 20] ^= 1;
    assert!(kept(&disk));
    // Without the list of that sync, in block 1, there is nothing to repair it from. But that
    // alone is no problem, as the record in block 66 says that the sync was completed.
    disk[4096..2 * 4096].fill(0);
    disk[bitmap + 20] ^= 1;
    assert!(kept(&disk));
    let refused = |disk: &[u8]| {
        std::fs::write(host.disk_path(), disk).unwrap();
        machine(&probe("read /work/note"), &host, |stage, guest| {
            let mut guest = guest.with(host.disk());
            assert_eq!(guest.go(stage), Stop::Reset, "{}", guest.describe());
            assert!(
                guest
                    .output()
                    .contains("the file system contradicts itself")
            );
            assert!(guest.records().is_empty(), "nothing has started");
        });
        assert!(disk == std::fs::read(host.disk_path()).unwrap());
    };
    // Without that record, nobody knows if it was, even if everything else is right.
    let mut unrecorded = disk.clone();
    unrecorded[66 * 4096..bitmap].fill(0);
    refused(&unrecorded);
    disk[bitmap + 20] ^= 1;
    refused(&disk);
}
