// SPDX-License-Identifier: Apache-2.0
//! 10,000 real machines and 1,000 real snapshots, `docs/DEFINITION_OF_DONE.md`, section 5.
//! No attempt is left out, and all are written to `target/assurance`. The test binary must be
//! signed with `entitlements.plist`, as `scripts/verify_gate.sh` does.

#[macro_use]
#[path = "../../ivm-vmm/tests/common/mod.rs"]
mod guest;
#[path = "../../ivm-vmm/tests/common/kernel_host.rs"]
mod kernel_host;

use std::time::{Duration, Instant};

use guest::{DATA, PLENTY, RAM, RAM_SIZE, STACK_TOP, exclusive, read_u64};
use ivm_assurance::endurance::{Bounds, Campaign, Report};
use ivm_assurance::resources::Counted;
use ivm_vmm::{CheckpointFile, Perms, Reg, Stop, Vcpu, Vm, VmCheckpoint};
use kernel_host::booted;

/// Every block that anybody in here allocates is counted, and has to be given back.
#[global_allocator]
static ALLOCATOR: Counted = Counted;

const MACHINES: usize = 10_000;
const SNAPSHOTS: usize = 1_000;
/// How many come on top of these, before them.
const WARM_UP: usize = 2;

/// Fixed before the first attempt. None of these is for a leak: of what can leak, nothing at all
/// may be left. A leak of a page table (16 KiB) for each machine would be 80 MiB in the second
/// half.
const MACHINE_BOUNDS: Bounds = Bounds {
    p50: Duration::from_millis(5),
    p95: Duration::from_millis(15),
    anonymous: 2 << 20,
    page_tables: 4 << 20,
    footprint: 64 << 20,
};
const SNAPSHOT_BOUNDS: Bounds = Bounds {
    p50: Duration::from_millis(100),
    p95: Duration::from_millis(250),
    anonymous: 2 << 20,
    page_tables: 64 << 10,
    footprint: 4 << 20,
};

/// Write down everything, whether or not it is good, and only then judge it.
#[track_caller]
fn conclude(campaign: &Campaign, planned: usize, bounds: &Bounds) -> Report {
    let report = campaign.report();
    let dir = ivm_assurance::evidence().unwrap();
    let name = &report.name;
    let log = campaign
        .write_log(&dir.join(format!("{name}.csv")))
        .unwrap();
    let held = campaign
        .write_held(&dir.join(format!("{name}_held.csv")))
        .unwrap();
    let violations = report.violations(bounds);
    let summary = serde_json::json!({
        "report": report,
        "bounds": bounds,
        "log_sha256": log,
        "held_sha256": held,
        "violations": violations,
    });
    let text = serde_json::to_string_pretty(&summary).unwrap();
    std::fs::write(dir.join(format!("{name}.json")), &text).unwrap();
    println!("{text}");
    assert_eq!(violations, [""; 0]);
    assert_eq!((report.attempts, report.succeeded), (planned, planned));
    report
}

/// Create a VM, have its CPU compute something that depends on `n`, and destroy it. All of
/// that is measured.
fn live_and_die(n: usize) -> Result<Duration, String> {
    let code = guest!(
        "mov x2, #0",
        "10:",
        "add x2, x2, x1",
        "sub x1, x1, #1",
        "cbnz x1, 10b",
        "str x2, [x3]",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
    );
    let input = n as u64 + 1;
    let start = Instant::now();
    let sum = (|| {
        let mut vm = Vm::new()?;
        vm.map_ram(RAM, RAM_SIZE, Perms::RWX)?;
        // Nothing is left of the machine before it.
        let old = read_u64(&vm, DATA);
        vm.write(RAM, code)?;
        let mut vcpu = Vcpu::new(&vm, RAM, STACK_TOP)?;
        vcpu.set_reg(Reg::x(1), input)?;
        vcpu.set_reg(Reg::x(3), DATA)?;
        let stop = vcpu.run(&mut guest::Nothing, PLENTY)?;
        drop(vcpu);
        Ok::<_, ivm_vmm::Error>((old, stop, read_u64(&vm, DATA)))
    })();
    let elapsed = start.elapsed();
    match sum.map_err(|e| e.to_string())? {
        (0, Stop::PowerOff, sum) if sum == input * (input + 1) / 2 => Ok(elapsed),
        other => Err(format!("{other:?}")),
    }
}

/// Create a machine that has something in its RAM, and destroy all but a checkpoint of it.
fn kept(n: usize) -> ivm_vmm::Result<VmCheckpoint> {
    let mut vm = Vm::new()?;
    vm.map_ram(RAM, RAM_SIZE, Perms::RWX)?;
    vm.write(DATA, &(n as u64 + 1).to_le_bytes())?;
    Vcpu::new(&vm, RAM, STACK_TOP)?.checkpoint()
}

#[test]
fn ten_thousand_machines_are_created_and_destroyed() {
    let _guard = exclusive();
    let mut campaign = Campaign::new("machines", MACHINES);
    campaign.warm_up(WARM_UP, live_and_die).unwrap();
    campaign.run(live_and_die).unwrap();
    conclude(&campaign, MACHINES, &MACHINE_BOUNDS);
}

#[test]
fn a_thousand_snapshots_are_saved_and_restored() {
    let _guard = exclusive();
    booted(1 << 20, |host, mut machine| {
        let dir = tempfile::tempdir().unwrap();
        let mut campaign = Campaign::new("snapshots", SNAPSHOTS);
        // What is restored goes on, and is saved the next time.
        let mut round = |n: usize| {
            let path = dir.path().join(n.to_string());
            let text = format!("snapshot-{n}");
            host.ok(&mut machine, &["keep", &text]);
            let start = Instant::now();
            let error = |e: ivm_vmm::Error| e.to_string();
            let id = machine
                .checkpoint()
                .and_then(|c| c.save(&path))
                .map_err(error)?;
            let saved = start.elapsed();
            // Both of these must be gone once it is restored.
            host.ok(&mut machine, &["keep", "changed"]);
            host.ok(&mut machine, &["fill", "4", "9"]);
            let start = Instant::now();
            let file = CheckpointFile::open(&path).map_err(error)?;
            let mut restored = file.load().map_err(error)?.thaw();
            let elapsed = saved + start.elapsed();
            let is_same = file.id() == id;
            let found = host.ok(&mut restored, &["recall"]);
            let old = host.ok(&mut machine, &["recall"]);
            machine = restored;
            std::fs::remove_file(&path).map_err(|e| e.to_string())?;
            match is_same && found == text && old == "changed" {
                true => Ok(elapsed),
                false => Err(format!("{is_same} {found:?} {old:?}")),
            }
        };
        // The framework has a table of what is mapped, and changes its size when one machine takes
        // the place of another. The allocator can have two blocks for that, of 224 and 256 bytes,
        // and use them in turns. So each attempt does all of it twice, after which the table is
        // where it was, and the slower one counts. Whatever either of them leaks is still there
        // when it is weighed.
        let mut save_and_restore = |n: usize| Ok(round(2 * n)?.max(round(2 * n + 1)?));
        campaign.warm_up(WARM_UP, &mut save_and_restore).unwrap();
        campaign.run(save_and_restore).unwrap();
        conclude(&campaign, SNAPSHOTS, &SNAPSHOT_BOUNDS);
    });
}

const FEW: usize = 200;
const FEW_BOUNDS: Bounds = Bounds {
    p50: Duration::from_millis(20),
    p95: Duration::from_millis(100),
    anonymous: 32 << 20,
    page_tables: 32 << 20,
    footprint: 64 << 20,
};

/// Like the campaigns above, but short. The warm-up does nothing wrong.
fn few(attempt: impl FnMut(usize) -> Result<Duration, String>) -> Report {
    let mut campaign = Campaign::new("control", FEW);
    campaign.warm_up(WARM_UP, live_and_die).unwrap();
    campaign.warm_up(WARM_UP, keep_nothing).unwrap();
    campaign.run(attempt).unwrap();
    campaign.report()
}

#[track_caller]
fn expect(report: &Report, what: &str) {
    let found = report.violations(&FEW_BOUNDS);
    assert!(found.iter().any(|v| v.contains(what)), "{what}: {found:?}");
}

fn keep_nothing(n: usize) -> Result<Duration, String> {
    let start = Instant::now();
    drop(kept(n).map_err(|e| e.to_string())?);
    Ok(start.elapsed())
}

/// 16 bytes that a library has allocated, and not this code.
struct Foreign(*mut libc::c_void);

impl Foreign {
    fn new() -> Self {
        // SAFETY: this has no preconditions.
        let block = unsafe { libc::malloc(16) };
        assert!(!block.is_null());
        Self(block)
    }
}

impl Drop for Foreign {
    fn drop(&mut self) {
        // SAFETY: it is from `malloc`, and was not freed.
        unsafe { libc::free(self.0) };
    }
}

/// A thread that has not ended has a port.
struct Waiting(
    std::sync::mpsc::Sender<()>,
    Option<std::thread::JoinHandle<()>>,
);

impl Waiting {
    fn new() -> Self {
        let (end, ended) = std::sync::mpsc::channel();
        let wait = move || {
            let _ = ended.recv();
        };
        Self(end, Some(std::thread::spawn(wait)))
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.send(()).unwrap();
        self.1.take().unwrap().join().unwrap();
    }
}

/// Whatever leaks once in a single attempt is noticed, whichever that is, also the very first.
/// Without this, that there are no violations above would say nothing.
#[test]
fn a_single_leak_in_any_attempt_is_noticed() {
    let _guard = exclusive();
    for good in [live_and_die, keep_nothing] {
        let report = few(good);
        assert_eq!(report.violations(&FEW_BOUNDS), [""; 0], "{report:?}");
    }
    let every = |_: usize| true;
    let patterns: [(&str, &dyn Fn(usize) -> bool); 4] = [
        ("every", &every),
        ("first", &|n| n == 0),
        ("middle", &|n| n == FEW / 2),
        ("last", &|n| n == FEW - 1),
    ];
    for (when, leaks) in patterns {
        println!("{when}");
        // Each leaks one thing of its kind, and gives it back only once this is over.
        fn leaking<T>(leaks: &dyn Fn(usize) -> bool, leak: impl Fn(usize) -> T) -> Report {
            let mut leaked = Vec::with_capacity(FEW);
            few(|n| {
                if leaks(n) {
                    leaked.push(leak(n));
                }
                live_and_die(n)
            })
        }
        let report = leaking(leaks, |_| std::fs::File::open("/dev/null").unwrap());
        expect(&report, "descriptors went");
        let report = leaking(leaks, |n| Box::new([n; 2]));
        expect(&report, "own blocks went");
        expect(&report, "own bytes went");
        expect(&report, "heap blocks went");
        let report = leaking(leaks, |_| Foreign::new());
        expect(&report, "heap blocks went");
        // Not ours, so whoever looks only at that does not see it.
        assert_eq!(report.held_after.own_blocks, report.held_least.own_blocks);
        // A checkpoint keeps the RAM of its machine after that was destroyed.
        let report = leaking(leaks, |n| kept(n).unwrap());
        expect(&report, "mapped went");
        expect(&report, "regions went");
        let report = leaking(leaks, |_| Waiting::new());
        expect(&report, "ports went");
    }

    // It does not help to give something else back.
    let mut earlier = Some(Box::new([0u64; 2]));
    let mut leaked = Vec::with_capacity(1);
    let report = few(|n| {
        match n {
            50 => drop(earlier.take()),
            60 => leaked.push(Box::new([n; 2])),
            _ => {}
        }
        live_and_die(n)
    });
    assert_eq!(report.held_before.own_blocks, report.held_after.own_blocks);
    expect(&report, "own blocks went");

    // Nor to do it before the campaign.
    let mut files = Vec::with_capacity(WARM_UP);
    let mut campaign = Campaign::new("control", FEW);
    let warm_up = campaign.warm_up(WARM_UP, |n| {
        files.push(std::fs::File::open("/dev/null").unwrap());
        live_and_die(n)
    });
    warm_up.unwrap();
    campaign.run(live_and_die).unwrap();
    expect(&campaign.report(), "the first use took descriptors");
    let mut campaign = Campaign::new("control", FEW);
    let warm_up = campaign.warm_up(WARM_UP, |_| Err("on purpose".into()));
    assert!(warm_up.is_err());
}

#[test]
fn failures_and_limits_that_are_exceeded_are_noticed() {
    let _guard = exclusive();
    // One that fails, and one that panics, are still among all.
    let failing = few(|n| match n {
        7 => Err("on purpose".into()),
        9 => panic!("on purpose"),
        _ => live_and_die(n),
    });
    assert_eq!(
        (failing.attempts, failing.succeeded, failing.failed),
        (FEW, FEW - 2, 2)
    );
    assert_eq!(
        failing.first_errors,
        ["7: on purpose", "9: it has panicked"]
    );
    expect(&failing, "2 have failed");
    // So is a slow one: 11 of 200 are more than 5 percent.
    let slow = few(|n| match n {
        0..11 => Ok(Duration::from_secs(1)),
        _ => live_and_die(n),
    });
    expect(&slow, "p95 is");
    // One that is not even attempted is missing.
    let mut short = Campaign::new("control", FEW);
    short.warm_up(WARM_UP, live_and_die).unwrap();
    short.run_until(1, live_and_die).unwrap();
    expect(&short.report(), "1 of 200 were attempted");

    // What has a limit, because it is not all given back at once.
    let good = few(live_and_die);
    assert_eq!(good.violations(&FEW_BOUNDS), [""; 0], "{good:?}");
    let mut bad = good.clone();
    bad.held_after.anonymous = bad.held_before.anonymous + FEW_BOUNDS.anonymous + 1;
    expect(&bad, "anonymous went");
    let mut bad = good.clone();
    bad.held_after.page_tables = bad.held_halfway.page_tables + FEW_BOUNDS.page_tables + 1;
    expect(&bad, "page tables went");
    let mut bad = good;
    bad.held_after.footprint = bad.held_before.footprint + FEW_BOUNDS.footprint + 1;
    expect(&bad, "footprint went");
}
