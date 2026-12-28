// SPDX-License-Identifier: Apache-2.0
//! Rewinding by copying back what was changed, and merging copy-on-write layers. The
//! test binary must be signed with `entitlements.plist`.

#[macro_use]
mod common;

use std::time::{Duration, Instant};

use ivm_vmm::{
    CHAIN_LIMIT, ChildVm, Exit, Interrupt, PAGE_SIZE, Perms, RamExchange, Reg, SysReg, Vcpu, Vm,
    VmCheckpoint, adopt,
};

use common::{RAM, RAM_SIZE, STACK_TOP, exclusive, power_off, vm_with};

const PAGE: u64 = PAGE_SIZE as u64;
/// Where the RAM is that is changed.
const DATA: u64 = 0x8000_0000;

/// Stores X1 to X3 addresses, a page apart, from X2 on. Pauses before each round.
fn writer(pages: usize) -> Vm {
    let mut vm = vm_with(guest!(
        "10:",
        "hvc #1",
        "cbz x3, 10b",
        "20:",
        "str x1, [x2]",
        "add x2, x2, #4, lsl #12",
        "subs x3, x3, #1",
        "b.ne 20b",
        "b 10b",
    ));
    vm.map_ram(DATA, pages * PAGE_SIZE, Perms::RW).unwrap();
    vm
}

fn boot(vm: &Vm) -> Vcpu<'_> {
    let mut vcpu = Vcpu::new(vm, RAM, STACK_TOP).unwrap();
    pause(&mut vcpu);
    vcpu
}

#[track_caller]
fn pause(vcpu: &mut Vcpu) {
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
}

/// Have the guest store `value` to `count` pages from number `page` on.
#[track_caller]
fn store(vcpu: &mut Vcpu, page: usize, count: usize, value: u64) {
    vcpu.set_reg(Reg::x(1), value).unwrap();
    vcpu.set_reg(Reg::x(2), DATA + page as u64 * PAGE).unwrap();
    vcpu.set_reg(Reg::x(3), count as u64).unwrap();
    pause(vcpu);
}

/// The first word of each page.
fn words(pages: usize, read: impl Fn(u64, &mut [u8]) -> ivm_vmm::Result<()>) -> Vec<u64> {
    let word = |page: usize| {
        let mut bytes = [0; 8];
        read(DATA + page as u64 * PAGE, &mut bytes).unwrap();
        u64::from_le_bytes(bytes)
    };
    (0..pages).map(word).collect()
}

fn all(pages: usize, read: impl Fn(u64, &mut [u8]) -> ivm_vmm::Result<()>) -> Vec<u8> {
    let mut bytes = vec![0; pages * PAGE_SIZE];
    read(DATA, &mut bytes).unwrap();
    bytes
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort_unstable();
    times[times.len() / 2]
}

/// From a single page to all of the smaller RAM, together and scattered: how many pages have
/// changed, each how far from the next.
const CHANGES: [(usize, usize); 7] = [
    (1, 1),
    (8, 1),
    (31, 1),
    (65, 1),
    (300, 1),
    (1024, 1),
    (256, 4),
];

/// How long a rewind takes after each of [`CHANGES`], with so many pages of RAM.
fn time_rewinds(pages: usize) -> [Duration; CHANGES.len()] {
    let vm = writer(pages);
    // All of it is in use.
    vm.write(DATA, &vec![0x5a; pages * PAGE_SIZE]).unwrap();
    let mut vcpu = boot(&vm);
    let checkpoint = vcpu.checkpoint().unwrap();
    let mut rewind = |(dirty, apart): (usize, usize)| {
        let round = |_| {
            match apart {
                1 => store(&mut vcpu, 0, dirty, 1),
                _ => (0..dirty).for_each(|n| store(&mut vcpu, n * apart, 1, 1)),
            }
            assert_eq!(vm.dirty_pages(), Some(dirty));
            let start = Instant::now();
            vcpu.vm_rewind(&checkpoint).unwrap();
            let elapsed = start.elapsed();
            assert_eq!(vm.dirty_pages(), Some(0));
            elapsed
        };
        let rounds = if dirty > 1024 { 5 } else { 31 };
        let time = median((0..rounds).map(round).collect());
        println!("{pages} pages, {dirty} dirty, {apart} apart: {time:?}");
        time
    };
    let times = CHANGES.map(&mut rewind);
    rewind((pages, 1));
    assert!(all(pages, |a, b| vm.read(a, b)).iter().all(|&b| b == 0x5a));
    times
}

/// Whether the times are those of rewinds that only touch what has changed.
fn check_times(small: &[Duration], large: &[Duration]) -> Result<(), &'static str> {
    // 16 times the RAM makes no difference, for which there is a lot of room here.
    let mut both = small.iter().zip(large);
    if !both.all(|(small, large)| *large < *small * 4 + Duration::from_micros(50)) {
        return Err("it depends on the size of the RAM");
    }
    // More dirty pages do.
    if large[2] <= large[0] * 2 || large[6] <= large[1] * 2 {
        return Err("it does not depend on what has changed");
    }
    if large.iter().any(|&time| time >= Duration::from_millis(2)) {
        return Err("it takes 2 ms or more");
    }
    Ok(())
}

/// Other processes can only add to the times. So the fastest round counts for each case, and
/// there are more rounds for a while if that is not good enough yet.
#[test]
fn a_rewind_costs_what_was_changed_and_not_what_there_is() {
    const PATIENCE: Duration = Duration::from_secs(60);
    let _guard = exclusive();
    let start = Instant::now();
    let mut best = [[Duration::MAX; CHANGES.len()]; 2];
    loop {
        // 256 MiB in the second case.
        for (best, pages) in best.iter_mut().zip([1024, 16 << 10]) {
            for (best, time) in best.iter_mut().zip(time_rewinds(pages)) {
                *best = time.min(*best);
            }
        }
        let Err(why) = check_times(&best[0], &best[1]) else {
            break;
        };
        assert!(start.elapsed() < PATIENCE, "{why}: {best:?}");
    }
}

/// The check above would find a rewind that copies all of the RAM, or is too slow.
#[test]
fn times_of_rewinds_that_do_too_much_are_noticed() {
    let us = |times: [u64; CHANGES.len()]| times.map(Duration::from_micros);
    let small = us([20, 40, 150, 45, 100, 250, 1300]);
    assert_eq!(check_times(&small, &small), Ok(()));
    for (large, why) in [
        // 16 times as long, for 16 times the RAM.
        (small.map(|time| time * 16), "size of the RAM"),
        (us([120; CHANGES.len()]), "what has changed"),
        (us([20, 40, 150, 45, 100, 250, 2000]), "2 ms"),
    ] {
        let found = check_times(&small, &large).unwrap_err();
        assert!(found.contains(why), "{found}, and not {why}");
    }
}

#[test]
fn ram_of_which_parts_were_replaced_can_be_handed_over() {
    let _guard = exclusive();
    const PAGES: usize = 1024;
    let vm = writer(PAGES);
    vm.write(DATA, &vec![1; PAGES * PAGE_SIZE]).unwrap();
    let mut vcpu = boot(&vm);
    let checkpoint = vcpu.checkpoint().unwrap();
    let before = vcpu.usage().unwrap().peak_ram_bytes;
    for round in 0..20 {
        store(&mut vcpu, 100 + 40 * round, 90, 2);
        vcpu.vm_rewind(&checkpoint).unwrap();
        assert!(all(PAGES, |a, b| vm.read(a, b)).iter().all(|&b| b == 1));
    }
    let peak = vcpu.usage().unwrap().peak_ram_bytes;
    assert!((before..before + before / 2).contains(&peak), "{peak}");
    store(&mut vcpu, 7, 1, 3);
    let expected = all(PAGES, |a, b| vm.read(a, b));
    let exchange = RamExchange::open().unwrap();
    let now = vcpu.checkpoint().unwrap();
    let ticket = exchange.offer(&now, &[std::process::id()]).unwrap();
    let adopted = adopt(&ticket).unwrap();
    assert!(all(PAGES, |a, b| adopted.read(a, b)) == expected);
}

#[test]
fn any_sequence_of_stores_checkpoints_and_rewinds_is_like_in_the_model() {
    let _guard = exclusive();
    const PAGES: usize = 160;
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = move |limit: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 33) as usize % limit
    };
    for chain_limit in [Some(CHAIN_LIMIT), Some(3), None] {
        let vm = writer(PAGES);
        vm.set_chain_limit(chain_limit);
        let mut vcpu = boot(&vm);
        let mut model = vec![0; PAGES];
        let mut saved: Vec<(VmCheckpoint, Vec<u64>)> = Vec::new();
        let mut branches: Vec<(ChildVm, Vec<u64>)> = Vec::new();
        for value in 1..=1500 {
            let page = random(PAGES);
            // Often a few pages, and sometimes many.
            let count = match random(8) {
                0 => PAGES - page,
                _ => 1 + random(4.min(PAGES - page)),
            };
            match random(12) {
                0..=3 => {
                    store(&mut vcpu, page, count, value);
                    model[page..page + count].fill(value);
                }
                4 => {
                    vm.write(DATA + page as u64 * PAGE, &value.to_le_bytes())
                        .unwrap();
                    model[page] = value;
                }
                5 | 6 => saved.push((vcpu.checkpoint().unwrap(), model.clone())),
                7 | 8 if !saved.is_empty() => {
                    // Mostly the last one.
                    let back = random(4).min(saved.len() - 1) / 3 * random(saved.len());
                    let (checkpoint, then) = &saved[saved.len() - 1 - back];
                    vcpu.vm_rewind(checkpoint).unwrap();
                    model.clone_from(then);
                }
                9 if !saved.is_empty() => {
                    let (checkpoint, then) = &saved[random(saved.len())];
                    let branch = checkpoint.vm_fork(1).unwrap().remove(0);
                    branches.push((branch, then.clone()));
                }
                10 if !branches.is_empty() => {
                    let which = random(branches.len());
                    let (branch, model) = &mut branches[which];
                    // It has a log of its own, if it takes a checkpoint itself.
                    branch
                        .enter(&mut vcpu, |vcpu| {
                            store(vcpu, page, count, value);
                            let checkpoint = vcpu.checkpoint().unwrap();
                            store(vcpu, 0, 2, value + 1);
                            vcpu.vm_rewind(&checkpoint).unwrap();
                        })
                        .unwrap();
                    model[page..page + count].fill(value);
                }
                _ => {
                    while saved.len() > 8 {
                        saved.swap_remove(random(saved.len()));
                    }
                    branches.truncate(4);
                }
            }
            assert!(words(PAGES, |a, b| vm.read(a, b)) == model, "step {value}");
        }
        for (checkpoint, then) in &saved {
            assert!(words(PAGES, |a, b| checkpoint.read(a, b)) == *then);
        }
        for (branch, then) in &branches {
            assert!(words(PAGES, |a, b| branch.read(a, b)) == *then);
        }
        if let Some(limit) = chain_limit {
            assert!(vm.chain_depth() <= limit);
        }
    }
}

#[test]
fn page_tables_that_were_selected_without_a_store_are_forgotten() {
    let _guard = exclusive();
    // The guest has two sets of tables for the same virtual address, and the TLB does
    // not know which it is from, as both have address space ID 0.
    const TABLES: u64 = 0x6000_0000;
    const VIRTUAL: u64 = RAM + 100 * PAGE;
    let page = |ipa: u64| ipa | 0b11 | 0b11 << 8 | 1 << 10;
    let mut vm = vm_with(guest!("10:", "ldr x1, [x2]", "hvc #1", "b 10b"));
    vm.map_ram(TABLES, 4 * PAGE_SIZE, Perms::RW).unwrap();
    let write = |ipa: u64, value: u64| vm.write(ipa, &value.to_le_bytes()).unwrap();
    for (set, target, value) in [(0, 1, 0xaaaa), (1, 2, 0xbbbb)] {
        let level_2 = TABLES + 2 * set * PAGE;
        let level_3 = level_2 + PAGE;
        write(level_2 + 8 * (RAM >> 25), level_3 | 0b11);
        write(level_3, page(RAM));
        write(level_3 + 8 * 100, page(RAM + target * PAGE));
        write(RAM + target * PAGE, value);
    }
    let mut vcpu = Vcpu::new(&vm, RAM, STACK_TOP).unwrap();
    let tcr = 28 | 1 << 8 | 1 << 10 | 0b11 << 12 | 0b10 << 14 | 1 << 23 | 1 << 32;
    let sctlr = vcpu.sys_reg(SysReg::SCTLR_EL1).unwrap();
    for (reg, value) in [
        (SysReg::MAIR_EL1, 0xff),
        (SysReg::TCR_EL1, tcr),
        (SysReg::TTBR0_EL1, TABLES),
        (SysReg::SCTLR_EL1, sctlr | 1 | 1 << 2 | 1 << 12),
    ] {
        vcpu.set_sys_reg(reg, value).unwrap();
    }
    vcpu.set_reg(Reg::x(2), VIRTUAL).unwrap();
    pause(&mut vcpu);
    assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 0xaaaa);
    let checkpoint = vcpu.checkpoint().unwrap();
    for _ in 0..50 {
        // Until the TLB has the other one, as nothing invalidates it here.
        vcpu.set_sys_reg(SysReg::TTBR0_EL1, TABLES + 2 * PAGE)
            .unwrap();
        let mut changes = 0;
        while vcpu.reg(Reg::x(1)).unwrap() != 0xbbbb && changes < 1000 {
            pause(&mut vcpu);
            changes += 1;
        }
        assert_eq!(vm.dirty_pages(), Some(0));
        vcpu.vm_rewind(&checkpoint).unwrap();
        pause(&mut vcpu);
        assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 0xaaaa);
    }
}

/// How long it takes to get at every page of the RAM of a checkpoint, at best.
fn time_to_find(checkpoint: &VmCheckpoint, pages: usize) -> Duration {
    let time = |_| {
        // Every time with a mapping that is new, so that all pages are looked up.
        let branch = checkpoint.vm_fork(1).unwrap().remove(0);
        let start = Instant::now();
        // One word of each, as copying them would take longer than finding them.
        words(pages, |a, b| branch.read(a, b));
        start.elapsed()
    };
    (0..15).map(time).min().unwrap()
}

#[test]
fn chains_of_generations_stay_short_and_fast() {
    let _guard = exclusive();
    const PAGES: usize = 1024;
    let mut oldest = Vec::new();
    for chain_limit in [Some(CHAIN_LIMIT), None] {
        let vm = writer(PAGES);
        vm.set_chain_limit(chain_limit);
        vm.write(DATA, &vec![1; PAGES * PAGE_SIZE]).unwrap();
        let mut vcpu = boot(&vm);
        let mut model = words(PAGES, |a, b| vm.read(a, b));
        // All of them are kept, so the host cannot merge anything by itself.
        let mut generations: Vec<(VmCheckpoint, Vec<u64>)> = Vec::new();
        for generation in 1..=128_usize {
            // Every generation has pages of its own, spread over all RAM.
            let page = generation * 7 % (PAGES - 4);
            store(&mut vcpu, page, 4, generation as u64);
            model[page..page + 4].fill(generation as u64);
            generations.push((vcpu.checkpoint().unwrap(), model.clone()));
            let depth = vm.chain_depth();
            match chain_limit {
                Some(limit) => assert!(depth <= limit, "{depth}"),
                None => assert_eq!(depth, generation as u32),
            }
            if [1, 8, 32, 128].contains(&generation) {
                // Each generation is a layer that the older ones are below.
                let [first, last] = [0, generation - 1].map(|n| {
                    let (checkpoint, _) = &generations[n];
                    time_to_find(checkpoint, PAGES)
                });
                println!(
                    "limit {chain_limit:?}, generation {generation}: all pages of the \
                     first found in {first:?}, of the last in {last:?}"
                );
                if generation == 128 {
                    oldest.push(first);
                }
            }
        }

        let (first, then) = &mut generations[0];
        let contents = all(PAGES, |a, b| first.read(a, b));
        first.compact().unwrap();
        assert_eq!(first.chain_depth(), 0);
        assert!(all(PAGES, |a, b| first.read(a, b)) == contents);
        let compacted = time_to_find(first, PAGES);
        println!("limit {chain_limit:?}: after compacting the first {compacted:?}");
        if chain_limit.is_none() {
            oldest.push(compacted);
        }
        // It can be used as before, and a branch of it does not change it.
        let mut branch = first.vm_fork(1).unwrap().remove(0);
        branch.enter(&mut vcpu, |v| store(v, 0, 2, 999)).unwrap();
        assert!(words(PAGES, |a, b| first.read(a, b)) == *then);
        vcpu.vm_rewind(first).unwrap();
        assert!(words(PAGES, |a, b| vm.read(a, b)) == *then);

        // Every generation is still what it was, also without those before it.
        while let Some((checkpoint, model)) = generations.pop() {
            assert!(words(PAGES, |a, b| checkpoint.read(a, b)) == model);
            if generations.len() > 64 {
                generations.remove(0);
            }
        }
    }
    let [limited, unlimited, compacted] = oldest[..] else {
        unreachable!()
    };
    // Control: without a limit it is slow to use old generations.
    assert!(limited < unlimited, "{oldest:?}");
    assert!(compacted < unlimited / 2, "{oldest:?}");
}

#[test]
fn branches_that_save_themselves_again_and_again_have_short_chains_too() {
    let _guard = exclusive();
    let vm = writer(8);
    let mut vcpu = boot(&vm);
    let mut branch = vcpu.vm_fork(1).unwrap().remove(0);
    let mut kept = Vec::new();
    let mut deepest = 0;
    for value in 1..=200 {
        branch.enter(&mut vcpu, |v| store(v, 3, 1, value)).unwrap();
        kept.push(branch.checkpoint().unwrap());
        deepest = deepest.max(branch.chain_depth());
    }
    assert!(
        (CHAIN_LIMIT / 2..=CHAIN_LIMIT).contains(&deepest),
        "{deepest}"
    );
    for (checkpoint, value) in kept.iter().zip(1..) {
        assert_eq!(words(8, |a, b| checkpoint.read(a, b))[3], value);
    }
}

#[test]
fn a_store_is_noted_while_an_interrupt_is_pending() {
    let _guard = exclusive();
    const PAGES: usize = 64;
    let vm = writer(PAGES);
    let mut vcpu = boot(&vm);
    let mut checkpoint = vcpu.checkpoint().unwrap();
    let interrupts = [None, Some(Interrupt::Irq), Some(Interrupt::Fiq)];
    for (value, interrupt) in (1..).zip(interrupts) {
        for page in 0..PAGES as u64 {
            if let Some(interrupt) = interrupt {
                vcpu.raise(interrupt);
            }
            for (n, argument) in [(1, value), (2, DATA + page * PAGE), (3, 1)] {
                vcpu.set_reg(Reg::x(n), argument).unwrap();
            }
            // If the store is not noted, or the guest goes on elsewhere, this is another exit.
            // One that never comes would hang, so somebody else ends that.
            let handle = vcpu.cancel_handle();
            let watchdog = std::thread::spawn(move || {
                std::thread::park_timeout(Duration::from_secs(1));
                handle.cancel()
            });
            let exit = vcpu.run_once().unwrap();
            watchdog.thread().unpark();
            watchdog.join().unwrap().unwrap();
            vcpu.discard_cancel();
            assert_eq!(exit, Exit::Hvc { imm: 1 }, "{interrupt:?}, page {page}");
        }
        // All pages have changed, and going back undoes all of them.
        let written = || words(PAGES, |a, b| vm.read(a, b));
        assert_eq!(written(), [value; PAGES], "{interrupt:?}");
        vcpu.vm_rewind(&checkpoint).unwrap();
        assert_eq!(written(), [0; PAGES], "{interrupt:?}");
        checkpoint = vcpu.checkpoint().unwrap();
    }
}

#[test]
fn the_layout_shows_which_pages_are_in_which_layer() {
    let _guard = exclusive();
    let vm = vm_with(power_off());
    let vcpu = Vcpu::new(&vm, RAM, STACK_TOP).unwrap();
    let whole = RAM_SIZE / PAGE_SIZE;
    for page in 0..whole as u64 {
        vm.write(RAM + page * PAGE_SIZE as u64 + 64, &[1]).unwrap();
    }
    let first = vcpu.checkpoint().unwrap();
    let layout = first.layout().unwrap();
    assert_eq!((layout.pages, layout.extents), (whole, 1));
    assert_eq!(layout.fragmentation(), 0.0);
    // The kernel keeps the old contents of a page that changes in a layer of its own, where
    // the earlier checkpoint finds it. The later one still is in one piece.
    vm.write(RAM + 2 * PAGE_SIZE as u64, &[2]).unwrap();
    let second = vcpu.checkpoint().unwrap();
    let layouts = [&first, &second].map(|c| c.layout().unwrap());
    assert_eq!(layouts.map(|l| l.pages), [whole; 2]);
    assert_eq!(layouts.map(|l| l.extents), [3, 1]);
    assert_eq!(layouts[0].fragmentation(), 2.0 / 3.0);
}
