// SPDX-License-Identifier: Apache-2.0
//! What a machine learns before its first instruction after it was copied, restored or
//! rewound, and the decision test V06. The test binary must be signed with
//! `entitlements.plist`.

#[macro_use]
mod common;
/// The generator of the guest kernel, which is the same code on the host.
#[path = "../../ivm-guest-kernel/src/generation.rs"]
#[allow(dead_code)]
mod guest_generation;
#[path = "common/kernel_host.rs"]
mod kernel_host;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ivm_devices::Workspace;
use ivm_devices::generation::{self, Generation, MAY_ACT_IRREVERSIBLY, MAY_COMMIT};
use ivm_proto::{BranchAuthority, BranchIdentity, Epoch, VmId};
use ivm_vmm::{
    Access, CheckpointFile, ChildVm, Error, Exit, Fault, KernelImage, PAGE_SIZE, Perms,
    RamExchange, Reg, Stop, SysReg, Vcpu, Vm, adopt,
};

use common::{DATA, Nothing, PLENTY, RAM, STACK_TOP, exclusive, vm_with};
use kernel_host::{Host, booted, booted_with};

const ROOT: u32 = MAY_COMMIT | MAY_ACT_IRREVERSIBLY;

/// What the first five instructions after a pause have loaded: half of the ID, the
/// epoch, the rights, and the first words of the seed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Seen {
    id: u64,
    epoch: u64,
    rights: u32,
    seed: [u64; 2],
}

/// Loads those over and over, and pauses.
fn observer() -> Vm {
    let mut vm = vm_with(guest!(
        "10:",
        "ldr x1, [x2]",
        "ldr x3, [x2, #0x18]",
        "ldr w4, [x2, #0x30]",
        "ldp x5, x6, [x2, #0x40]",
        "hvc #1",
        "b 10b",
    ));
    vm.map_ram(generation::BASE, generation::SIZE, Perms::R)
        .unwrap();
    vm
}

fn observe(vcpu: &mut Vcpu) -> Seen {
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    let x = |n| vcpu.reg(Reg::x(n)).unwrap();
    Seen {
        id: x(1),
        epoch: x(3),
        rights: x(4) as u32,
        seed: [x(5), x(6)],
    }
}

fn boot(vm: &Vm) -> Vcpu<'_> {
    let mut vcpu = Vcpu::new(vm, RAM, STACK_TOP).unwrap();
    vcpu.set_reg(Reg::x(2), generation::BASE).unwrap();
    vcpu
}

fn page<R>(
    read: impl FnOnce(u64, &mut [u8]) -> ivm_vmm::Result<()>,
    look: impl FnOnce(Generation<'_>) -> R,
) -> R {
    let mut page = [0; generation::LEN];
    read(generation::BASE, &mut page).unwrap();
    look(Generation::decode(&page).unwrap())
}

#[test]
fn the_first_instruction_of_every_copy_sees_a_new_generation() {
    let _guard = exclusive();
    let vm = observer();
    let mut vcpu = boot(&vm);
    let first = observe(&mut vcpu);
    assert_eq!((first.epoch, first.rights), (1, ROOT));
    assert_eq!(observe(&mut vcpu), first, "nothing changes by itself");

    let old = u64::from_le_bytes([0xa5; 8]);
    vm.write(DATA, &old.to_le_bytes()).unwrap();
    let checkpoint = vcpu.checkpoint().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("machine");
    checkpoint.save(&path).unwrap();
    let exchange = RamExchange::open().unwrap();
    let ticket = exchange.offer(&checkpoint, &[std::process::id()]).unwrap();

    let mut machines = checkpoint.vm_fork(32).unwrap();
    let file = CheckpointFile::open(&path).unwrap();
    machines.extend(file.load().unwrap().vm_fork(2).unwrap());
    machines.extend(adopt(&ticket).unwrap().vm_fork(2).unwrap());
    // These say that they are the same VM, but so does the original, which still exists.
    machines.push(file.load().unwrap().thaw());
    machines.push(file.load().unwrap().thaw());
    machines.push(adopt(&ticket).unwrap().thaw());
    machines.push(checkpoint.thaw());

    let mut seen = HashSet::from([first.clone()]);
    for machine in &mut machines {
        // Control: its RAM still has the old one. No instruction gets to see that.
        let stale = page(
            |a, b| machine.read(a, b),
            |g| g.id[..8] == first.id.to_le_bytes(),
        );
        assert!(stale);
        let now = machine.enter(&mut vcpu, observe).unwrap();
        // Neither the authority to commit nor the epoch is in what was copied.
        assert_eq!(now.rights, 0);
        assert!(!machine.identity().may_commit());
        assert!(now.epoch > first.epoch);
        assert_eq!(now.epoch, machine.epoch().0);
        page(
            |a, b| machine.read(a, b),
            |g| {
                assert_eq!(g.id[..8], now.id.to_le_bytes());
                assert_eq!(g.vm, machine.identity().vm().as_str());
                assert_eq!(g.execution, machine.identity().execution().as_str());
            },
        );
        assert!(seen.insert(now));
        // Control: whatever else was in RAM is the same in all of them.
        let mut word = [0; 8];
        machine.read(DATA, &mut word).unwrap();
        assert_eq!(word, old.to_le_bytes());
    }
    let distinct = |part: fn(&Seen) -> u64| seen.iter().map(part).collect::<HashSet<_>>().len();
    assert_eq!(distinct(|s| s.id), machines.len() + 1);
    assert_eq!(distinct(|s| s.epoch), machines.len() + 1);
    assert_eq!(distinct(|s| s.seed[0]), machines.len() + 1);
    assert_eq!(distinct(|s| s.seed[1]), machines.len() + 1);
    assert_eq!(observe(&mut vcpu), first, "the original has not changed");
}

#[test]
fn the_rights_of_a_vm_are_those_of_one_machine_at_a_time() {
    let _guard = exclusive();
    let vm = observer();
    let mut vcpu = boot(&vm);
    vcpu.set_epoch(Epoch(5)).unwrap();
    let first = observe(&mut vcpu);
    assert_eq!((first.epoch, first.rights), (5, ROOT));
    let root = vcpu.identity().clone();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("machine");
    vcpu.checkpoint().unwrap().save(&path).unwrap();
    let file = CheckpointFile::open(&path).unwrap();
    // There are no rights in the file that somebody could take from it.
    let saved = file.load().unwrap();
    assert_eq!(saved.identity().vm(), root.vm());
    assert_eq!(saved.identity().authority(), BranchAuthority::Hypothesis);

    // It cannot pass for the execution, or work in the epoch, that it is a copy of.
    let mut restored = saved.thaw();
    let superseded = |result| matches!(result, Err(Error::Superseded(_)));
    assert!(superseded(restored.assume_identity(root.clone())));
    for earlier in [1, 4, 5] {
        assert!(superseded(restored.set_epoch(Epoch(earlier))));
    }
    assert!(restored.epoch() > Epoch(5));
    assert_eq!(restored.enter(&mut vcpu, observe).unwrap().rights, 0);
    assert_eq!(
        observe(&mut vcpu),
        first,
        "none of this concerns the original"
    );

    // Once the host has it take the place of the original, that has no rights any more.
    restored.assume_identity(root.resume()).unwrap();
    restored.set_epoch(Epoch(6)).unwrap();
    assert!(!vcpu.identity().may_commit() && !vcpu.identity().may_act_irreversibly());
    let now = restored.enter(&mut vcpu, observe).unwrap();
    assert_eq!((now.epoch, now.rights), (6, ROOT));
    let then = observe(&mut vcpu);
    assert_eq!((then.epoch, then.rights), (5, 0), "it is told at once");
    assert_ne!(then.id, first.id);

    // The same again, with the next. They do not come back when their holder ends.
    let mut next = file.load().unwrap().thaw();
    next.assume_identity(root.resume()).unwrap();
    assert_eq!(next.enter(&mut vcpu, observe).unwrap().rights, ROOT);
    assert_eq!(restored.enter(&mut vcpu, observe).unwrap().rights, 0);
    drop(next);
    assert_eq!(restored.enter(&mut vcpu, observe).unwrap().rights, 0);
    assert_eq!(observe(&mut vcpu).rights, 0);
    // One that goes on in the same epoch, as the original has ended, is another execution,
    // and if the original has not ended, it has lost its rights.
    let mut resumed = file.load().unwrap().thaw();
    assert!(superseded(resumed.succeed(root.clone(), Epoch(5))));
    assert!(superseded(resumed.succeed(root.resume(), Epoch(4))));
    assert_eq!(resumed.enter(&mut vcpu, observe).unwrap().rights, 0);
    vcpu.set_epoch(Epoch(5)).unwrap();
    let mut other = file.load().unwrap().thaw();
    other.succeed(root.resume(), Epoch(5)).unwrap();
    resumed.succeed(root.resume(), Epoch(5)).unwrap();
    let now = resumed.enter(&mut vcpu, observe).unwrap();
    assert_eq!((now.epoch, now.rights), (5, ROOT));
    assert_eq!(other.enter(&mut vcpu, observe).unwrap().rights, 0);
    assert_eq!(observe(&mut vcpu).rights, 0);
    // What is made of those without rights has none either.
    let checkpoint = vcpu.checkpoint().unwrap();
    vcpu.vm_rewind(&checkpoint).unwrap();
    assert_eq!(observe(&mut vcpu).rights, 0);
}

#[test]
fn rewinding_restores_neither_the_epoch_nor_the_random_numbers() {
    let _guard = exclusive();
    let vm = observer();
    let mut vcpu = boot(&vm);
    let first = observe(&mut vcpu);
    let checkpoint = vcpu.checkpoint().unwrap();
    let execution = vcpu.identity().execution().clone();
    vcpu.set_epoch(Epoch(7)).unwrap();
    assert!(vcpu.set_epoch(Epoch(6)).is_err(), "epochs only grow");
    let second = observe(&mut vcpu);
    assert_eq!(second.epoch, 7);
    assert_ne!(second.id, first.id);

    let mut seen = HashSet::from([first.clone(), second]);
    let mut epoch = 7;
    for changed in [0, common::RAM_SIZE / 2] {
        vm.write(DATA, &vec![1; changed]).unwrap();
        vcpu.vm_rewind(&checkpoint).unwrap();
        let now = observe(&mut vcpu);
        assert!(
            now.epoch > epoch,
            "not that of the checkpoint, nor the last"
        );
        epoch = now.epoch;
        // It may repeat what it has done, so it may do nothing irreversible.
        assert_eq!(now.rights, MAY_COMMIT);
        assert_ne!(vcpu.identity().execution(), &execution);
        assert!(seen.insert(now));
    }
    // A checkpoint has the epoch it was taken in, but no copy does. The host may choose.
    assert_eq!(checkpoint.epoch().0, first.epoch);
    let mut copy = checkpoint.vm_fork(1).unwrap().remove(0);
    assert!(copy.enter(&mut vcpu, observe).unwrap().epoch > first.epoch);
    assert!(copy.set_epoch(checkpoint.epoch()).is_err());
    copy.set_epoch(Epoch(8)).unwrap();
    assert_eq!(copy.enter(&mut vcpu, observe).unwrap().epoch, 8);
}

#[test]
fn guests_cannot_change_their_generation() {
    let _guard = exclusive();
    let mut vm = vm_with(guest!("str x1, [x2, #0x30]", "hvc #1"));
    vm.map_ram(generation::BASE, generation::SIZE, Perms::R)
        .unwrap();
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(1), u64::MAX).unwrap();
    // Also when stores to other pages are only trapped to note them.
    let checkpoint = vcpu.checkpoint().unwrap();
    for rights in [ROOT, MAY_COMMIT] {
        let fault = Fault {
            access: Access::Write,
            ipa: generation::BASE + 0x30,
            pc: RAM,
        };
        let stop = vcpu.run(&mut Nothing, PLENTY).unwrap();
        assert_eq!(stop, Stop::Fault(fault));
        page(|a, b| vm.read(a, b), |g| assert_eq!(g.rights, rights));
        vcpu.vm_rewind(&checkpoint).unwrap();
    }
    // Control: the same store to other RAM works.
    vcpu.set_reg(Reg::x(2), DATA).unwrap();
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
}

/// An executable with one segment, which has `code` at `base`.
fn elf(base: u64, flags: u32, code: &[u8]) -> Vec<u8> {
    const HEADERS: u64 = 64 + 56;
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    // An executable for ARM64, and version 1.
    elf.extend([2, 0, 183, 0, 1, 0, 0, 0]);
    // The entry point, the program headers, and no sections.
    elf.extend([base, 64, 0].map(u64::to_le_bytes).concat());
    elf.extend([0; 4]);
    elf.extend([64_u16, 56, 1, 0, 0, 0].map(u16::to_le_bytes).concat());
    elf.extend([1, flags].map(u32::to_le_bytes).concat());
    let len = code.len() as u64;
    let words = [HEADERS, base, base, len, len, PAGE_SIZE as u64];
    elf.extend(words.map(u64::to_le_bytes).concat());
    assert_eq!(elf.len() as u64, HEADERS);
    elf.extend(code);
    elf
}

#[test]
fn a_kernel_at_the_address_of_the_page_is_not_overwritten() {
    let _guard = exclusive();
    let code = guest!("hvc #1", "b .");
    let image = KernelImage::parse(&elf(generation::BASE, 0b101, code)).unwrap();
    let mut vm = Vm::new().unwrap();
    image.load(&mut vm).unwrap();
    let mut vcpu = Vcpu::new(&vm, image.entry(), 0).unwrap();
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    // Nor is it in a copy, which has to be told as well.
    let mut copy = vcpu.vm_fork(1).unwrap().remove(0);
    copy.set_reg(Reg::PC, image.entry());
    let exit = copy.enter(&mut vcpu, |vcpu| vcpu.run_once().unwrap());
    assert_eq!(exit.unwrap(), Exit::Hvc { imm: 1 });
    let mut contents = vec![0; code.len()];
    copy.read(generation::BASE, &mut contents).unwrap();
    assert_eq!(contents, code);
    drop(vcpu);
    drop(vm);
    // Control: the page that the host has mapped there is written.
    let vm = observer();
    observe(&mut boot(&vm));
    page(|a, b| vm.read(a, b), |g| assert_eq!(g.rights, ROOT));
}

#[test]
fn telling_a_machine_takes_microseconds() {
    let _guard = exclusive();
    let vm = observer();
    let mut vcpu = boot(&vm);
    let mut median = |announce: bool| {
        let mut times: Vec<_> = (0..1001)
            .map(|_| {
                if announce {
                    vcpu.set_epoch(Epoch(2)).unwrap();
                }
                let start = Instant::now();
                observe(&mut vcpu);
                start.elapsed()
            })
            .collect();
        times.sort_unstable();
        times[500]
    };
    let (without, with) = (median(false), median(true));
    println!("a run takes {without:?}, and {with:?} with a new generation");
    assert!(with < without + Duration::from_micros(100));
}

#[test]
fn the_generator_of_the_kernel_is_chacha20() {
    // RFC 8439, A.1, test vector 1.
    let expected = [
        0xade0_b876,
        0x903d_f1a0,
        0xe56a_5d40,
        0x28bd_8653,
        0xb819_d2bd,
        0x1aed_8da0,
        0xccef_36a8,
        0xc70d_778b,
        0x7c59_41da,
        0x8d48_5751,
        0x3fe0_2477,
        0x374a_d8b8,
        0xf4b8_436a,
        0x1ca1_1815,
        0x69b6_87c3,
        0x8665_eeb2,
    ];
    assert_eq!(guest_generation::chacha20(&[0; 8]), expected);
    assert_ne!(guest_generation::chacha20(&[1; 8]), expected);
}

/// The lines that the command `generation` prints.
fn told(host: &mut Host<'_>, machine: &mut ChildVm) -> BTreeMap<String, String> {
    let output = host.ok(machine, &["generation"]);
    let lines = output.lines().map(|line| line.split_once(' ').unwrap());
    lines.map(|(k, v)| (k.to_owned(), v.to_owned())).collect()
}

fn unix_ns() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_nanos() as u64
}

#[test]
fn the_guest_kernel_notices_that_it_is_a_copy() {
    let _guard = exclusive();
    booted(0, |host, mut machine| {
        let drawn = host.ok(&mut machine, &["random"]);
        assert_ne!(host.ok(&mut machine, &["random"]), drawn);
        host.ok(&mut machine, &["keep", "the same"]);
        let checkpoint = machine.checkpoint().unwrap();
        thread::sleep(Duration::from_millis(50));

        let mut numbers = HashSet::from([host.ok(&mut machine, &["random"])]);
        for mut copy in checkpoint.vm_fork(8).unwrap() {
            assert_eq!(host.ok(&mut copy, &["recall"]), "the same", "control");
            assert!(numbers.insert(host.ok(&mut copy, &["random"])));
            assert!(numbers.insert(host.ok(&mut copy, &["random"])));
            let before = unix_ns();
            let told = told(host, &mut copy);
            let after = unix_ns();
            assert_eq!(told["vm"], copy.identity().vm().as_str());
            assert_eq!(told["execution"], copy.identity().execution().as_str());
            assert_eq!((&*told["rights"], &*told["reuse"]), ("0", "0"));
            // Not 50 ms behind, as its counter is.
            let time: u64 = told["unix_ns"].parse().unwrap();
            let tolerance = 5_000_000;
            assert!((before - tolerance..after + tolerance).contains(&time));
            copy.set_may_reuse(true);
            let epoch = copy.epoch().next();
            copy.set_epoch(epoch).unwrap();
            let told = self::told(host, &mut copy);
            assert_eq!(told["epoch"], epoch.to_string());
            assert_eq!(told["reuse"], "1");
        }
    });
    // Without the page it does not make anything up.
    booted_with(0, &[(Reg::x(3), 0)], |host, mut machine| {
        for command in ["random", "generation"] {
            let (code, output) = host.exec(&mut machine, &[command]);
            assert_ne!(code, Some(0));
            assert_eq!(output, "this machine has no generation page\n");
        }
    });
}

/// All that the guest can observe but what changes on purpose, which is the page with
/// the generation, and the counter.
#[derive(PartialEq)]
struct Everything {
    registers: Vec<(String, u64)>,
    ram: Vec<(u64, Vec<u8>)>,
    files: BTreeMap<String, Vec<u8>>,
    output: String,
}

fn everything(machine: &ChildVm, files: &Path, output: String) -> Everything {
    let general = (0..=30).map(Reg::x).chain([Reg::PC, Reg::CPSR]);
    let general = general.map(|r| (format!("{r:?}"), machine.reg(r)));
    // When the timer was last to expire is a time.
    let system = SysReg::ALL.iter().filter(|&&r| r != SysReg::CNTV_CVAL_EL0);
    let system = system.map(|&r| (format!("{r:?}"), machine.sys_reg(r)));
    let ram = machine
        .ram_ranges()
        .into_iter()
        .filter(|range| range.start != generation::BASE)
        .map(|range| {
            let mut bytes = vec![0; (range.end - range.start) as usize];
            machine.read(range.start, &mut bytes).unwrap();
            (range.start, bytes)
        })
        .collect();
    let files = fs::read_dir(files).unwrap().map(|entry| {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        (name, fs::read(entry.path()).unwrap())
    });
    Everything {
        registers: general.chain(system).collect(),
        ram,
        files: files.collect(),
        output,
    }
}

/// Work whose result depends on RAM and files from before, and changes both.
fn work(host: &mut Host<'_>, machine: &mut ChildVm, files: &Path) -> Everything {
    host.workspace = Some(Workspace::open(files).unwrap());
    let mut output = String::new();
    for argv in [
        &["check", "300", "5"][..],
        &["recall"],
        &["cat", "before"],
        &["fill", "120", "6"],
        &["write", "after", "made by the work"],
        &["rm", "gone"],
        &["keep", "after"],
        &["check", "300", "6"],
        &["ticks", "2", "1000"],
        &["recall"],
        &["peek", "scratch"],
    ] {
        let (code, text) = host.exec(machine, argv);
        output += &format!("{argv:?}: {code:?} {text}\n");
    }
    everything(machine, files, output)
}

#[test]
fn decision_test_work_continues_equally_after_saving_and_after_restoring() {
    let _guard = exclusive();
    booted(300 * PAGE_SIZE, |host, mut machine| {
        // It is the one that works on a task, in the first epoch.
        let root = BranchIdentity::root(VmId::mint());
        machine.assume_identity(root.clone()).unwrap();
        machine.set_epoch(Epoch(1)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (files, copy) = (dir.path().join("files"), dir.path().join("copy"));
        fs::create_dir(&files).unwrap();
        host.workspace = Some(Workspace::open(&files).unwrap());
        for argv in [
            &["fill", "300", "5"][..],
            &["keep", "from before"],
            &["write", "before", "on the disk"],
            &["write", "gone", "soon"],
        ] {
            host.ok(&mut machine, argv);
        }
        let drawn = host.ok(&mut machine, &["random"]);
        let before = told(host, &mut machine);

        // The files and the machine are saved while it is paused, so they agree.
        let path = dir.path().join("machine");
        machine.checkpoint().unwrap().save(&path).unwrap();
        clone_files(&files, &copy);

        let original = work(host, &mut machine, &files);
        assert!(original.output.contains("from before"));
        drop(host.workspace.take());

        let file = CheckpointFile::open(&path).unwrap();
        let mut restored = file.load().unwrap().thaw();
        // The restored one takes its place, in the next.
        restored.assume_identity(root.resume()).unwrap();
        restored.set_epoch(Epoch(2)).unwrap();
        let result = work(host, &mut restored, &copy);
        assert_eq!(result.output, original.output);
        assert_eq!(result.files, original.files);
        for (one, other) in result.registers.iter().zip(&original.registers) {
            assert_eq!(one, other);
        }
        for (one, other) in result.ram.iter().zip(&original.ram) {
            assert!(one == other, "RAM at {:#x} differs", one.0);
        }
        assert!(result == original);

        // Control: other work, or other state, is noticed.
        let mut other = file.load().unwrap().vm_fork(1).unwrap().remove(0);
        host.workspace = Some(Workspace::open(&copy).unwrap());
        host.ok(&mut other, &["keep", "from elsewhere"]);
        assert!(work(host, &mut other, &copy) != original);

        // What is meant to differ, does.
        let now = told(host, &mut restored);
        assert_ne!(now["id"], before["id"]);
        assert_eq!((&*before["epoch"], &*now["epoch"]), ("1", "2"));
        let time = |told: &BTreeMap<String, String>| told["unix_ns"].parse::<u64>().unwrap();
        assert!(time(&now) > time(&before));
        let numbers = [&mut machine, &mut restored, &mut other].map(|m| host.ok(m, &["random"]));
        assert!(numbers.iter().all(|n| *n != drawn));
        assert!(numbers[0] != numbers[1] && numbers[1] != numbers[2] && numbers[0] != numbers[2]);
        // The old machine works for an epoch that has passed, and has lost its rights to
        // the restored one. A copy has none.
        assert!(machine.epoch() < restored.epoch());
        assert_eq!(before["rights"], ROOT.to_string());
        assert_eq!(now["rights"], ROOT.to_string());
        assert_eq!(told(host, &mut machine)["rights"], "0");
        assert!(restored.identity().may_commit() && !machine.identity().may_commit());
        assert_eq!(other.identity().authority(), BranchAuthority::Hypothesis);
        assert_eq!(told(host, &mut other)["rights"], "0");
    });
}

/// Copy a directory of files as the host does.
fn clone_files(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        // `clonefile`, on APFS.
        fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}
