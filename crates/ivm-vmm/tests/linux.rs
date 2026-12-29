// SPDX-License-Identifier: Apache-2.0
//! Boots an unmodified ARM64 Linux kernel on the same VMM as `ivm-guest-kernel`: there
//! is no QEMU and no firmware. The test binary must be signed with `entitlements.plist`.

#[macro_use]
mod common;
#[path = "common/kernel_host.rs"]
mod kernel_host;
#[path = "common/linux_guest.rs"]
mod linux_guest;

use std::collections::HashSet;
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ivm_vmm::{
    CancelHandle, CheckpointFile, ChildVm, Error, Handler, Hvf, HypervisorBackend, LINUX_RAM,
    LinuxGuest, LinuxImage, PAGE_SIZE, Quota, Resource, Sibling, Stop, Vcpu, Vm, run_siblings,
};

use common::{Nothing, exclusive};

const PLENTY: Duration = Duration::from_secs(10);
const RAM: usize = 128 << 20;
const PROMPT: &[u8] = b"\n> ";

fn guest(command_line: &str) -> LinuxGuest<'_> {
    LinuxGuest {
        image: linux_guest::kernel(),
        initramfs: linux_guest::initramfs(),
        command_line,
        ram_bytes: RAM,
    }
}

/// Pauses the guest once it waits for a command.
struct AtPrompt(CancelHandle);

impl Handler for AtPrompt {
    fn sent(&mut self, output: &[u8]) {
        if output.ends_with(PROMPT) {
            self.0.cancel().unwrap();
        }
    }
}

/// Run `test` with a Linux guest that waits for its first command, and what it has
/// printed until then.
fn booted(test: impl FnOnce(&mut Vcpu<'_>, ChildVm, String)) {
    let _guard = exclusive();
    let mut vm = Vm::new().unwrap();
    let entry = guest("console=ttyS0 panic=-1").load(&mut vm).unwrap();
    let mut vcpu = entry.power_on(&vm).unwrap();
    let mut machine = vcpu.checkpoint().unwrap().vm_fork(1).unwrap().remove(0);
    let log = to_prompt(&mut vcpu, &mut machine);
    test(&mut vcpu, machine, log);
}

/// Continue until the next prompt. Returns what was printed since the last one.
#[track_caller]
fn to_prompt(vcpu: &mut Vcpu<'_>, machine: &mut ChildVm) -> String {
    let before = machine.board().unwrap().output().len();
    let mut handler = AtPrompt(vcpu.cancel_handle());
    let stop = machine.run(vcpu, &mut handler, PLENTY).unwrap();
    let output = &machine.board().unwrap().output()[before..];
    let text = String::from_utf8_lossy(output).replace('\r', "");
    assert_eq!(stop, Stop::Canceled, "{text}");
    text.strip_suffix("\n> ").unwrap().to_owned()
}

fn give(machine: &mut ChildVm, line: &str) {
    let board = machine.board_mut().unwrap();
    board.send(format!("{line}\n").as_bytes()).unwrap();
}

#[track_caller]
fn sh(vcpu: &mut Vcpu<'_>, machine: &mut ChildVm, line: &str) -> String {
    give(machine, line);
    to_prompt(vcpu, machine)
}

/// The part of the output that no message of the kernel is in.
fn answer(output: &str) -> String {
    let lines = output.lines().filter(|line| !line.starts_with('['));
    lines.collect::<Vec<_>>().join("\n").trim().to_owned()
}

fn host_fact(name: &str) -> String {
    let output = Command::new("/usr/sbin/sysctl").args(["-n", name]).output();
    String::from_utf8(output.unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn the_same_vmm_boots_linux_and_the_guest_kernel() {
    booted(|vcpu, mut linux, log| {
        assert!(log.contains("Linux version 6."), "{log}");
        for part in ["psci: PSCIv1.1", "ttyS0", "init: process 1"] {
            assert!(log.contains(part), "{part}: {log}");
        }
        assert!(!log.contains("Oops") && !log.contains("WARNING"), "{log}");
        assert_eq!(answer(&sh(vcpu, &mut linux, "cat /proc/1/comm")), "init");
        let version = answer(&sh(vcpu, &mut linux, "cat /proc/version"));
        assert!(version.starts_with("Linux version"));
        let usage = linux.usage().unwrap();
        assert!(usage.interrupts > 0 && usage.peak_ram_bytes < RAM as u64);
        let model = host_fact("machdep.cpu.brand_string");
        let system = host_fact("kern.osproductversion");
        println!(
            "{model}, macOS {system}, {}: {version}: {usage:?}",
            Hvf::NAME
        );
        give(&mut linux, "off");
        assert_eq!(
            linux.run(vcpu, &mut Nothing, PLENTY).unwrap(),
            Stop::PowerOff
        );
    });
    let _guard = exclusive();
    kernel_host::booted(0, |host, mut machine| {
        assert_eq!(
            host.ok(&mut machine, &["echo", "own kernel"]),
            "own kernel\n"
        );
    });
}

#[test]
fn processes_files_and_timers_work() {
    booted(|vcpu, mut linux, _| {
        let mut sh = |line: &str| answer(&sh(vcpu, &mut linux, line));
        assert_eq!(sh("write /tmpfile some text"), "");
        assert_eq!(sh("cat /tmpfile"), "some text");
        assert_eq!(sh("cat /nothing"), "error 2", "ENOENT");
        assert_eq!(sh("spawn 42"), "exit code 42");
        // The kernel is protected from its processes, and goes on.
        assert_eq!(sh("segv"), "signal 11");
        assert_eq!(sh("spawn 0"), "exit code 0");
        let slept = sh("sleep 50");
        let ms: u64 = slept.split(' ').nth(1).unwrap().parse().unwrap();
        assert!((50..500).contains(&ms), "{slept}");
        let interrupts = sh("cat /proc/interrupts");
        assert!(interrupts.contains("arch_timer") && interrupts.contains("ttyS0"));
        assert_eq!(sh("cat /sys/class/rtc/rtc0/name"), "rtc-pl031 9020000.rtc");
    });
}

#[test]
fn an_idle_guest_does_not_use_the_cpu() {
    booted(|vcpu, mut linux, _| {
        let before = linux.usage().unwrap().cpu_time;
        let limit = Duration::from_millis(200);
        assert_eq!(
            linux.run(vcpu, &mut Nothing, limit).unwrap(),
            Stop::TimedOut
        );
        let used = linux.usage().unwrap().cpu_time - before;
        assert!(used < limit / 10, "{used:?}");
    });
}

#[test]
fn branches_of_linux_are_independent_and_know_that_they_are_copies() {
    booted(|vcpu, mut linux, _| {
        sh(vcpu, &mut linux, "keep before");
        sh(vcpu, &mut linux, "write /file before");
        // The kernel takes up to a second to have mixed the first numbers.
        let checkpoint = linux.checkpoint().unwrap();
        thread::sleep(Duration::from_millis(1100));
        let mut branches = checkpoint.vm_fork(4).unwrap();
        assert_eq!(branches[0].private_bytes().unwrap(), 0);

        let mut numbers = HashSet::new();
        for (n, branch) in branches.iter_mut().enumerate() {
            let output = sh(vcpu, branch, "random");
            assert!(
                output.contains("crng reseeded due to virtual machine fork"),
                "{output}"
            );
            assert!(numbers.insert(answer(&output)));
            assert_eq!(answer(&sh(vcpu, branch, "recall")), "before");
            sh(vcpu, branch, &format!("keep branch {n}"));
            sh(vcpu, branch, &format!("write /file branch {n}"));
            // The clock is a device, and has not stood still.
            let seconds = answer(&sh(vcpu, branch, "cat /sys/class/rtc/rtc0/since_epoch"));
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let seconds: u64 = seconds.parse().unwrap();
            assert!(now.as_secs().abs_diff(seconds) <= 1);
        }
        // One of them is dropped, and one fails. The others do not notice.
        drop(branches.remove(3));
        branches[2].terminate(Stop::Canceled).unwrap();
        for (n, branch) in branches.iter_mut().enumerate().take(2) {
            let expected = format!("branch {n}");
            assert_eq!(answer(&sh(vcpu, branch, "recall")), expected);
            assert_eq!(answer(&sh(vcpu, branch, "cat /file")), expected);
        }
        assert_eq!(answer(&sh(vcpu, &mut linux, "recall")), "before");
        assert_eq!(answer(&sh(vcpu, &mut linux, "cat /file")), "before");
        assert!(numbers.insert(answer(&sh(vcpu, &mut linux, "random"))));
    });
}

#[test]
fn without_the_generation_copies_of_linux_draw_the_same_numbers() {
    // This is what the test above would not find if it did not depend on the page.
    let _guard = exclusive();
    let mut vm = Vm::new().unwrap();
    let entry = guest("console=ttyS0 panic=-1").load(&mut vm).unwrap();
    let mut ram = vec![0; RAM];
    vm.read(LINUX_RAM, &mut ram).unwrap();
    let name = b"microsoft,vmgenid";
    let places = ram.windows(name.len()).enumerate();
    let places: Vec<_> = places
        .filter(|(_, w)| w == name)
        .map(|(at, _)| at)
        .collect();
    assert!(places.len() >= 2, "in the driver and in the device tree");
    for (n, at) in places.into_iter().enumerate() {
        // Different everywhere, so that they do not find each other.
        let other = format!("nothing-{n:09}");
        vm.write(LINUX_RAM + at as u64, other.as_bytes()).unwrap();
    }
    let mut vcpu = entry.power_on(&vm).unwrap();
    let mut linux = vcpu.checkpoint().unwrap().vm_fork(1).unwrap().remove(0);
    to_prompt(&mut vcpu, &mut linux);
    let mut branches = linux.checkpoint().unwrap().vm_fork(2).unwrap();
    let numbers = [0, 1].map(|n| answer(&sh(&mut vcpu, &mut branches[n], "random")));
    assert!(numbers[0].starts_with("random "));
    assert_eq!(numbers[0], numbers[1]);
}

#[test]
fn restored_linux_continues_with_the_same_results() {
    booted(|vcpu, mut linux, _| {
        sh(vcpu, &mut linux, "keep state of the process");
        sh(vcpu, &mut linux, "write /file state of the kernel");
        // It has not read this when it is saved.
        give(&mut linux, "recall");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("linux");
        linux.checkpoint().unwrap().save(&path).unwrap();

        let work = |vcpu: &mut Vcpu<'_>, machine: &mut ChildVm| {
            let mut results = vec![answer(&to_prompt(vcpu, machine))];
            for line in ["mix 1000000", "cat /file", "write /file new", "cat /file"] {
                results.push(answer(&sh(vcpu, machine, line)));
            }
            results
        };
        let original = work(vcpu, &mut linux);
        assert_eq!(original[0], "state of the process");
        assert_eq!(original[4], "new");
        let file = CheckpointFile::open(&path).unwrap();
        let mut restored = file.load().unwrap().thaw();
        assert_eq!(work(vcpu, &mut restored), original);
        // Control: the result depends on the state.
        sh(vcpu, &mut restored, "keep other state");
        assert_ne!(answer(&sh(vcpu, &mut restored, "mix 1000000")), original[1]);
        let numbers = [&mut linux, &mut restored].map(|m| answer(&sh(vcpu, m, "random")));
        assert_ne!(numbers[0], numbers[1]);
        assert!(linux.epoch() < restored.epoch());
    });
}

#[test]
fn a_linux_that_fails_is_stopped_alone() {
    booted(|vcpu, mut linux, _| {
        sh(vcpu, &mut linux, "keep healthy");
        let checkpoint = linux.checkpoint().unwrap();
        let mut machines = checkpoint.vm_fork(3).unwrap();
        // A process that computes for hours, a panic, and one that is done soon.
        give(&mut machines[0], "mix 99999999999999");
        machines[0].set_quota(Quota {
            cpu_time: Some(Duration::from_millis(200)),
            io_bytes: None,
        });
        give(&mut machines[1], "write /proc/sysrq-trigger c");
        give(&mut machines[2], "off");
        let mut handlers = [const { Nothing }; 3];
        let mut siblings: Vec<Sibling> = machines
            .iter_mut()
            .zip(&mut handlers)
            .map(|(machine, handler)| Sibling { machine, handler })
            .collect();
        let slice = Duration::from_millis(5);
        let stops = run_siblings(vcpu, &mut siblings, slice, PLENTY);
        let stops: Vec<Stop> = stops.into_iter().map(|s| s.unwrap()).collect();
        let output = |n: usize| String::from_utf8_lossy(machines[n].board().unwrap().output());
        assert_eq!(stops[0], Stop::OverQuota(Resource::CpuTime));
        assert_eq!(stops[1], Stop::Reset, "{}", output(1));
        assert!(output(1).contains("Kernel panic"));
        assert_eq!(stops[2], Stop::PowerOff);
        assert_eq!(answer(&sh(vcpu, &mut linux, "recall")), "healthy");
    });
}

#[test]
fn what_is_no_bootable_kernel_is_refused() {
    let _guard = exclusive();
    let mut header = vec![0; 4096];
    header[8..16].copy_from_slice(&0_u64.to_le_bytes());
    header[16..24].copy_from_slice(&4096_u64.to_le_bytes());
    header[24..32].copy_from_slice(&0b1010_u64.to_le_bytes());
    header[56..60].copy_from_slice(b"ARM\x64");
    LinuxImage::parse(&header).unwrap();
    let with = |at: usize, bytes: &[u8]| {
        let mut file = header.clone();
        file[at..at + bytes.len()].copy_from_slice(bytes);
        file
    };
    let cases = [
        ("no magic", with(56, b"ELF!")),
        ("compressed", with(0, &[0x1f, 0x8b])),
        ("big endian", with(24, &[0b1011])),
        ("64 KiB pages", with(24, &[0b1110])),
        ("longer than it says", with(16, &4095_u64.to_le_bytes())),
        ("too large", with(16, &u64::MAX.to_le_bytes())),
        ("misplaced", with(8, &(2_u64 << 20).to_le_bytes())),
        ("cut off", header[..63].to_vec()),
        ("empty", Vec::new()),
    ];
    for (what, file) in cases {
        let refused = LinuxImage::parse(&file).map(drop);
        assert!(matches!(refused, Err(Error::InvalidLinux(_))), "{what}");
    }

    let small = LinuxGuest {
        ram_bytes: 16 << 20,
        ..guest("")
    };
    let mut vm = Vm::new().unwrap();
    assert!(matches!(small.load(&mut vm), Err(Error::InvalidLinux(_))));
    assert!(vm.ram_ranges().is_empty(), "nothing was mapped");
    let entry = guest("").load(&mut vm).unwrap();
    assert!(vm.is_ram(LINUX_RAM + (RAM - PAGE_SIZE) as u64));

    // Control: a kernel whose code was destroyed does not get anywhere.
    let mut vcpu = entry.power_on(&vm).unwrap();
    vm.write(LINUX_RAM, &vec![0; 16 << 20]).unwrap();
    let limit = Duration::from_millis(100);
    let stop = vcpu.run(&mut Nothing, limit).unwrap();
    assert_ne!(stop, Stop::PowerOff);
    assert!(vcpu.board().unwrap().output().is_empty());
}

#[test]
fn linux_serial_drains_multiple_mib_without_loss() {
    struct Reader(CancelHandle);
    impl Handler for Reader {
        fn sent(&mut self, bytes: &[u8]) {
            if bytes.len() == 256 << 10 || bytes.ends_with(PROMPT) {
                self.0.cancel().unwrap();
            }
        }
    }
    booted(|vcpu, mut linux, _| {
        const N: usize = (2 << 20) + 137;
        let mut reader = Reader(vcpu.cancel_handle());
        linux.board_mut().unwrap().drain_output();
        give(&mut linux, &format!("stream {N}"));
        let mut received = Vec::new();
        while received.len() < N + 4 {
            assert_eq!(
                linux
                    .run(vcpu, &mut reader, Duration::from_secs(60))
                    .unwrap(),
                Stop::Canceled
            );
            let board = linux.board_mut().unwrap();
            assert!(board.output().len() <= 1 << 20);
            received.extend(board.drain_output());
            if received.ends_with(PROMPT) {
                break;
            }
        }
        let payload = received.strip_suffix(b"\r\n> ").unwrap();
        let expected: Vec<_> = (0..N).map(|i| b'A' + (i % 4096 % 26) as u8).collect();
        assert_eq!(payload.len(), N);
        assert_eq!(
            ivm_proto::Sha256Digest::of(payload),
            ivm_proto::Sha256Digest::of(&expected)
        );
    });
}

#[test]
fn linux_wall_catches_up_but_monotonic_excludes_suspension() {
    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }
    fn sync(cpu: &mut Vcpu<'_>, machine: &mut ChildVm, wall: u64) -> (u64, u64) {
        let log = sh(cpu, machine, &format!("sync {wall}"));
        assert!(!log.contains("stall") && !log.contains("WARNING"), "{log}");
        let clocks = answer(&log);
        let (real, mono) = clocks.split_once(' ').unwrap();
        (real.parse().unwrap(), mono.parse().unwrap())
    }
    booted(|cpu, mut linux, _| {
        let (_, running) = sync(cpu, &mut linux, now());
        sh(cpu, &mut linux, "sleep 100");
        let (before, mono) = sync(cpu, &mut linux, now());
        assert!(mono >= running + 100);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paused");
        linux.checkpoint().unwrap().save(&path).unwrap();
        let deadline = now() + 2000;
        thread::sleep(Duration::from_millis(2100));
        let saved = CheckpointFile::open(&path).unwrap().load().unwrap();
        let mut branch = saved.vm_fork(1).unwrap().pop().unwrap();
        for guest in [&mut saved.thaw(), &mut branch] {
            let (after, next) = sync(cpu, guest, now());
            assert!(now() >= deadline && after >= before + 2000 && after.abs_diff(now()) < 2000);
            assert!((mono..mono + 1000).contains(&next), "{mono} -> {next}");
            let (back, last) = sync(cpu, guest, after - 60000);
            assert!(back < after - 59000 && last >= next);
            let rtc = answer(&sh(cpu, guest, "cat /sys/class/rtc/rtc0/since_epoch"));
            assert!(rtc.parse::<u64>().unwrap().abs_diff(now() / 1000) <= 1);
            sh(cpu, guest, "sleep 50");
            assert!(sync(cpu, guest, now()).1 >= last + 50);
        }
    });
}
