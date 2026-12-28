// SPDX-License-Identifier: Apache-2.0
//! How `ivm-vmm` scales: with RAM, branches, changed pages, generations and workloads.
//!
//! The guest times each of its stores itself, with the counter of the CPU: the first one to
//! a page after a fork, which has to copy it, and then another one to the same page.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use ivm_vmm::{ChildVm, Exit, PAGE_SIZE, Perms, Reg, Vcpu, Vm, VmCheckpoint};
use serde::{Deserialize, Serialize};

use crate::stats::{Stats, measured};
use crate::trials::HOST_SECOND_MICRO_USD;
use crate::{Result, ensure};

const CODE: u64 = 0x4000_0000;
const TIMES: u64 = 0x5000_0000;
const DATA: u64 = 0x8000_0000;
const PAGE: u64 = PAGE_SIZE as u64;
const MIB: usize = 1 << 20;

pub const RAM_MIB: [usize; 4] = [16, 64, 256, 1024];
pub const FANOUT: [usize; 4] = [1, 8, 32, 128];
pub const DIRTY_PERCENT: [usize; 5] = [0, 1, 10, 50, 100];
pub const DEPTHS: [u32; 4] = [1, 8, 32, 128];

/// Each latency from end to end is of at least so many branches.
const MIN_BRANCHES: usize = 8;
/// So many branches are measured of each generation, and so many pages that each changes.
const LINEAGE_BRANCHES: usize = 16;
const LINEAGE_WRITES: usize = 256;
/// All pages of the machine with the generations, and how many each of these changes.
const LINEAGE_PAGES: usize = 4096;
const LINEAGE_CHANGES: u64 = 16;
/// From one page that a branch of a generation changes to the next one.
const LINEAGE_STRIDE: u64 = (LINEAGE_PAGES / LINEAGE_WRITES) as u64;
/// What a branch may have copied besides the pages that it was to change, such as those with
/// the times.
const OTHER_BYTES: usize = 40 * PAGE_SIZE;
/// Private memory of branches that are kept at the same time. All branches of a cell exist
/// at once, but before one begins its work, the oldest of those that are done are dropped if
/// all would need more than this with it. Otherwise it would be measured how the host swaps.
/// Only a single branch may need more.
const KEPT_BYTES: usize = 2048 * MIB;

/// Waits for the host, and then does a job: reads a word every X12 bytes from X11 on, X8
/// times, and adds them to X14. Takes X9 steps of X14 = X14 * X15 + X16. Stores X1 to X3
/// pages from X2 on, X7 bytes apart, and notes at X6 how many ticks of the counter each takes.
const GUEST: [u32; 23] = [
    0xd4000022, // 10: hvc #1
    0xb40000c8, // cbz x8, 2f
    0xf940016d, // 1: ldr x13, [x11]
    0x8b0d01ce, // add x14, x14, x13
    0x8b0c016b, // add x11, x11, x12
    0xf1000508, // subs x8, x8, #1
    0x54ffff81, // b.ne 1b
    0xb4000089, // 2: cbz x9, 4f
    0x9b0f41ce, // 3: madd x14, x14, x15, x16
    0xf1000529, // subs x9, x9, #1
    0x54ffffc1, // b.ne 3b
    0xb4fffea3, // 4: cbz x3, 10b
    0xd5033fdf, // 20: isb
    0xd53be044, // mrs x4, cntvct_el0
    0xf9000041, // str x1, [x2]
    0xd5033fdf, // isb
    0xd53be045, // mrs x5, cntvct_el0
    0xcb0400a5, // sub x5, x5, x4
    0xf80084c5, // str x5, [x6], #8
    0x8b070042, // add x2, x2, x7
    0xf1000463, // subs x3, x3, #1
    0x54fffee1, // b.ne 20b
    0x17ffffea, // b 10b
];

const FACTOR: u64 = 0x5851_f42d_4c95_7f2d;
const TERM: u64 = 0x1405_7b7e_f767_814f;
const STEPS: u64 = 1_000_000;

/// Of the counter, in ns. It has 24 MHz.
const NS_PER_TICK: f64 = 1e9 / 24e6;

/// What a branch does before it changes its share of the pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Workload {
    /// Nothing.
    Write,
    /// It reads from each page of all RAM.
    Scan,
    /// A computation of a million steps that needs no memory.
    Compute,
}

impl Workload {
    pub const ALL: [Self; 3] = [Self::Write, Self::Scan, Self::Compute];

    /// How many pages of `pages` it reads, how many steps it takes, and the result.
    fn plan(self, pages: u64) -> (u64, u64, u64) {
        match self {
            Self::Write => (0, 0, 0),
            Self::Scan => (pages, 0, pages * (pages - 1) / 2),
            Self::Compute => {
                let step = |x: u64, _| x.wrapping_mul(FACTOR).wrapping_add(TERM);
                (0, STEPS, (0..STEPS).fold(0, step))
            }
        }
    }
}

/// Of one branch, from the checkpoint to the result, and until its memory is free again.
/// The checkpoint and the fork are shared equally among the branches.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndToEnd {
    pub time: Stats,
    /// For the time of the host, at p50, p95, p99 and max.
    pub cost_micro_usd: [f64; 4],
}

impl EndToEnd {
    fn of(times: Vec<Duration>) -> Result<Self> {
        let time = Stats::of(times).ok_or("nothing was measured")?;
        Ok(Self {
            time,
            cost_micro_usd: Self::cost(time),
        })
    }

    fn cost(time: Stats) -> [f64; 4] {
        [time.p50_us, time.p95_us, time.p99_us, time.max_us]
            .map(|us| us / 1e6 * HOST_SECOND_MICRO_USD)
    }

    fn complete(&self, samples: usize) -> bool {
        measured(&self.time, samples)
            && self.time.p50_us > 0.0
            && self.cost_micro_usd == Self::cost(self.time)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cell {
    pub ram_mib: usize,
    pub fanout: usize,
    pub dirty_percent: usize,
    /// Pages that each branch has changed.
    pub dirty_pages: usize,
    /// To make all branches of a checkpoint. The median.
    pub fork_us: f64,
    /// `None` if no pages are changed.
    pub first_write: Option<Stats>,
    /// Control: the same stores again, which copy nothing.
    pub second_write: Option<Stats>,
    /// That a branch had after its work. All have the same.
    pub private_bytes_each: usize,
    /// How many of the branches were kept after their work, until the last one was done.
    pub kept: usize,
    pub end_to_end: BTreeMap<Workload, EndToEnd>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Generation {
    /// Of checkpoints that are all kept.
    pub generations: u32,
    /// Whether layers are merged, as they are by default.
    pub merges: bool,
    /// Whether the branches are of the first checkpoint. All later generations are between it
    /// and the memory that they have in common: the kernel keeps what they have changed in
    /// layers of its own for each, where the earlier ones have to look for it. Otherwise,
    /// they are of the last checkpoint.
    pub is_oldest: bool,
    /// Layers that a page may have to be looked for in, as `ivm-vmm` counts them.
    pub chain_depth: u32,
    /// The layer that the kernel has to go down to for some page, as it says itself.
    pub deepest_page: u32,
    /// Runs of neighbouring pages in the same layer.
    pub extents: usize,
    pub pages: usize,
    /// How many of all neighbouring pages are in different layers.
    pub fragmentation_rate: f64,
    pub fork_us: f64,
    pub first_write: Stats,
    pub second_write: Stats,
    pub end_to_end: EndToEnd,
    /// By how much the medians of the first store, and of a branch from end to end, are
    /// above those of the first generation. Negative if they are below.
    pub first_write_degradation: f64,
    pub end_to_end_degradation: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scaling {
    pub cells: Vec<Cell>,
    pub lineage: Vec<Generation>,
    /// Resolution of the times.
    pub tick_ns: f64,
    pub kept_bytes: usize,
}

impl Scaling {
    /// Check each registered key once. Reject extra keys before using any
    /// externally supplied dimensions in arithmetic.
    pub fn defects(&self, is_quick: bool) -> Vec<String> {
        let mut defects = Vec::new();
        if self.kept_bytes != KEPT_BYTES || self.tick_ns != NS_PER_TICK {
            defects.push("incorrect retention limit or timer resolution".into());
        }
        for cell in &self.cells {
            if !sizes(is_quick).contains(&cell.ram_mib)
                || !FANOUT.contains(&cell.fanout)
                || !DIRTY_PERCENT.contains(&cell.dirty_percent)
            {
                defects.push(format!("unexpected scaling cell: {cell:?}"));
            }
        }
        for &ram in sizes(is_quick) {
            for fanout in FANOUT {
                for dirty in DIRTY_PERCENT {
                    let key = (ram, fanout, dirty);
                    let mut matches = self
                        .cells
                        .iter()
                        .filter(|c| (c.ram_mib, c.fanout, c.dirty_percent) == key);
                    if !matches.next().is_some_and(Cell::is_complete) || matches.next().is_some() {
                        defects.push(format!(
                            "scaling of {key:?} was not measured exactly once and completely"
                        ));
                    }
                }
            }
        }
        for g in &self.lineage {
            if !DEPTHS.contains(&g.generations) {
                defects.push(format!("unexpected generation: {}", g.generations));
            }
        }
        for (merges, is_oldest) in [(true, false), (true, true), (false, false), (false, true)] {
            let mut base = None;
            for generations in DEPTHS {
                let key = (merges, is_oldest, generations);
                let mut matches = self
                    .lineage
                    .iter()
                    .filter(|g| (g.merges, g.is_oldest, g.generations) == key);
                let row = matches.next();
                if generations == 1 {
                    base = row;
                }
                if matches.next().is_some()
                    || !row.zip(base).is_some_and(|(g, first)| g.complete(first))
                {
                    defects.push(format!(
                        "generation {key:?} was not measured exactly once and completely"
                    ));
                }
            }
        }
        defects
    }
}

impl Generation {
    fn complete(&self, base: &Self) -> bool {
        // Code, timing buffer and data each occupy one region.
        let pages = 1 + MIB / PAGE_SIZE + LINEAGE_PAGES;
        let stores = LINEAGE_BRANCHES * LINEAGE_WRITES;
        let degradation = |time: Stats, first: Stats| time.p50_us / first.p50_us - 1.0;
        self.pages == pages
            && (3..=pages).contains(&self.extents)
            && self.fragmentation_rate == (self.extents - 3) as f64 / (pages - 3) as f64
            && (self.fragmentation_rate > 0.0) == (self.is_oldest && self.generations > 1)
            && (if self.merges {
                self.chain_depth <= ivm_vmm::CHAIN_LIMIT && self.chain_depth <= self.generations
            } else {
                self.chain_depth == self.generations
            })
            && self.fork_us.is_finite()
            && self.fork_us > 0.0
            && self.end_to_end.complete(LINEAGE_BRANCHES)
            && measured(&self.first_write, stores)
            && self.first_write.p50_us > 0.0
            && measured(&self.second_write, stores)
            && self.first_write_degradation.is_finite()
            && self.first_write_degradation == degradation(self.first_write, base.first_write)
            && self.end_to_end_degradation.is_finite()
            && self.end_to_end_degradation
                == degradation(self.end_to_end.time, base.end_to_end.time)
    }
}

impl Cell {
    /// Whether every branch was measured, and every page that it has changed, with each
    /// workload.
    fn is_complete(&self) -> bool {
        let branches = self.fanout * MIN_BRANCHES.div_ceil(self.fanout);
        let pages = (self.ram_mib * MIB / PAGE_SIZE * self.dirty_percent).div_ceil(100);
        let stores = branches * pages;
        let is_all = |of: &Option<Stats>| match of {
            None => stores == 0,
            Some(time) => measured(time, stores),
        };
        let is_timed = |w: &Workload| {
            let of = self.end_to_end.get(w);
            of.is_some_and(|e| e.complete(branches))
        };
        self.dirty_pages == pages
            && self.fork_us.is_finite()
            && self.fork_us > 0.0
            && is_all(&self.first_write)
            && is_all(&self.second_write)
            && self.kept == kept(self.fanout, pages * PAGE_SIZE)
            && self.private_bytes_each.is_multiple_of(PAGE_SIZE)
            && (pages * PAGE_SIZE..=pages * PAGE_SIZE + OTHER_BYTES)
                .contains(&self.private_bytes_each)
            && Workload::ALL.iter().all(is_timed)
    }
}

fn sizes(is_quick: bool) -> &'static [usize] {
    &RAM_MIB[..if is_quick { 2 } else { RAM_MIB.len() }]
}

fn machine(ram: usize) -> Result<Vm> {
    let mut vm = Vm::new()?;
    vm.map_ram(CODE, PAGE_SIZE, Perms::RWX)?;
    vm.map_ram(TIMES, MIB, Perms::RW)?;
    vm.map_ram(DATA, ram, Perms::RW)?;
    vm.write(CODE, &GUEST.map(u32::to_le_bytes).concat())?;
    // All of it is in use, and each page is different.
    let mut chunk = vec![0x5a_u8; MIB];
    for at in (0..ram).step_by(MIB) {
        for (n, page) in chunk.chunks_mut(PAGE_SIZE).enumerate() {
            page[..8].copy_from_slice(&((at / PAGE_SIZE + n) as u64).to_le_bytes());
        }
        vm.write(DATA + at as u64, &chunk)?;
    }
    Ok(vm)
}

fn pause(vcpu: &mut Vcpu<'_>) -> Result<()> {
    match vcpu.run_once()? {
        Exit::Hvc { imm: 1 } => Ok(()),
        exit => Err(format!("the guest has done something else: {exit:?}").into()),
    }
}

/// Have the guest store `value` to `count` pages. Returns how long each store has taken.
fn store(
    vm: &Vm,
    vcpu: &mut Vcpu<'_>,
    value: u64,
    count: usize,
    stride: u64,
) -> Result<Vec<Duration>> {
    work(vcpu, (0, 0), value, count, stride)?;
    times(vm, count)
}

/// Have the guest read from `reads` pages, take `steps`, and store. Returns what it has
/// computed.
fn work(
    vcpu: &mut Vcpu<'_>,
    job: (u64, u64),
    value: u64,
    count: usize,
    stride: u64,
) -> Result<u64> {
    work_from(DATA, vcpu, job, value, count, stride)
}

/// The same, with the first store to `first`.
fn work_from(
    first: u64,
    vcpu: &mut Vcpu<'_>,
    (reads, steps): (u64, u64),
    value: u64,
    count: usize,
    stride: u64,
) -> Result<u64> {
    for (reg, value) in [
        (1, value),
        (2, first),
        (3, count as u64),
        (6, TIMES),
        (7, stride),
        (8, reads),
        (9, steps),
        (11, DATA),
        (12, PAGE),
        (14, 0),
        (15, FACTOR),
        (16, TERM),
    ] {
        vcpu.set_reg(Reg::x(reg), value)?;
    }
    pause(vcpu)?;
    Ok(vcpu.reg(Reg::x(14))?)
}

/// How long the last `count` stores have taken.
fn times(vm: &Vm, count: usize) -> Result<Vec<Duration>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut bytes = vec![0; count * 8];
    vm.read(TIMES, &mut bytes)?;
    let (ticks, _) = bytes.as_chunks::<8>();
    let time = |t: &[u8; 8]| u64::from_le_bytes(*t) as f64 * NS_PER_TICK;
    Ok(ticks
        .iter()
        .map(|t| Duration::from_nanos(time(t) as u64))
        .collect())
}

fn word(checkpoint: &VmCheckpoint, address: u64) -> Result<u64> {
    let mut bytes = [0; 8];
    checkpoint.read(address, &mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn us(time: Duration) -> f64 {
    time.as_nanos() as f64 / 1000.0
}

fn median(mut of: Vec<f64>) -> f64 {
    of.sort_by(f64::total_cmp);
    of[of.len() / 2]
}

fn timed_drop<T>(what: T) -> Duration {
    let started = Instant::now();
    drop(what);
    started.elapsed()
}

/// Check every destination and its original page before a later pass can
/// overwrite either. With no writes, check that the first page stayed intact.
fn verify_stores(
    count: usize,
    stride: u64,
    value: u64,
    mut read: impl FnMut(u64) -> Result<(u64, u64)>,
) -> Result<()> {
    for n in 0..count.max(1) {
        let offset = n as u64 * stride;
        let expected = if count == 0 { 0 } else { value };
        ensure(
            read(DATA + offset)? == (expected, offset / PAGE),
            "a branch missed a store or changed its parent",
        )?;
    }
    Ok(())
}

fn check_pass(
    branch: &ChildVm,
    parent: &VmCheckpoint,
    count: usize,
    stride: u64,
    value: u64,
) -> Result<()> {
    verify_stores(count, stride, value, |at| {
        let mut bytes = [0; 8];
        branch.read(at, &mut bytes)?;
        Ok((u64::from_le_bytes(bytes), word(parent, at)?))
    })
}

const CONTROL_BIT: u64 = 1 << 48;

/// What was measured of a workload.
#[derive(Default)]
struct Samples {
    forks: Vec<f64>,
    first: Vec<Duration>,
    second: Vec<Duration>,
    end_to_end: Vec<Duration>,
    private_bytes_each: usize,
    kept: usize,
}

/// How many of `fanout` branches can have private memory at once, if each changes `each` bytes.
fn kept(fanout: usize, each: usize) -> usize {
    fanout.min((KEPT_BYTES / (each + OTHER_BYTES)).max(1))
}

/// Fork `fanout` branches of `checkpoint` at once, and have each do `workload` and change `dirty_pages`.
/// Repeat that until there are [`MIN_BRANCHES`].
fn branches(
    vm: &Vm,
    vcpu: &mut Vcpu<'_>,
    (checkpoint, taking, pages): (&VmCheckpoint, Duration, usize),
    fanout: usize,
    dirty_pages: usize,
    workload: Workload,
) -> Result<Samples> {
    let mut samples = Samples::default();
    let (reads, steps, expected) = workload.plan(pages as u64);
    // As far apart as they can be.
    let stride = (pages / dirty_pages.max(1)) as u64 * PAGE;
    let last = DATA + dirty_pages.saturating_sub(1) as u64 * stride;
    let each = dirty_pages * PAGE_SIZE;
    samples.kept = kept(fanout, each);
    for _ in 0..MIN_BRANCHES.div_ceil(fanout) {
        let started = Instant::now();
        let waiting = checkpoint.vm_fork(fanout)?;
        let forking = started.elapsed();
        samples.forks.push(us(forking));
        let share = (taking + forking) / fanout as u32;
        let from = samples.end_to_end.len();
        let mut done = VecDeque::new();
        for (n, mut branch) in waiting.into_iter().enumerate() {
            // Before this one needs memory of its own.
            if done.len() >= samples.kept {
                let (n, branch, own) = done.pop_front().expect("there are more than none");
                if !done.is_empty() {
                    check_pass(&branch, checkpoint, dirty_pages, stride, own)?;
                }
                samples.end_to_end[from + n] += timed_drop(branch);
            }
            let value = 1 << 32 | n as u64;
            let started = Instant::now();
            let (result, untimed) = branch.enter(vcpu, |vcpu| -> Result<_> {
                let result = work(vcpu, (reads, steps), value, dirty_pages, stride)?;
                let done = Instant::now();
                if workload == Workload::Write {
                    samples.first.extend(times(vm, dirty_pages)?);
                }
                Ok((result, done.elapsed()))
            })??;
            let mut found = [0; 8];
            branch.read(last, &mut found)?;
            samples.end_to_end.push(share + started.elapsed() - untimed);
            // It has done its work, and has its own value, and the parent still has its own.
            let own = if dirty_pages == 0 { 0 } else { value };
            ensure(result == expected, "a branch has computed something else")?;
            ensure(
                u64::from_le_bytes(found) == own && word(checkpoint, last)? == (last - DATA) / PAGE,
                "a branch has changed another one or its parent",
            )?;
            let private = branch.private_bytes()?;
            // Nothing is copied but the pages that have changed, and those with the times.
            ensure(
                (each..=each + OTHER_BYTES).contains(&private),
                format!("{private} bytes were copied for {each} that were changed"),
            )?;
            check_pass(&branch, checkpoint, dirty_pages, stride, value)?;
            samples.private_bytes_each = samples.private_bytes_each.max(private);
            let own = if workload == Workload::Write {
                let control = value | CONTROL_BIT;
                samples.second.extend(
                    branch.enter(vcpu, |cpu| store(vm, cpu, control, dirty_pages, stride))??,
                );
                check_pass(&branch, checkpoint, dirty_pages, stride, control)?;
                ensure(
                    branch.private_bytes()? == private,
                    "a repeated store copied more pages",
                )?;
                control
            } else {
                value
            };
            done.push_back((n, branch, own));
        }
        // Those that were kept still have what they have written, whatever the others did.
        for (n, branch, own) in done {
            check_pass(&branch, checkpoint, dirty_pages, stride, own)?;
            samples.end_to_end[from + n] += timed_drop(branch);
        }
    }
    Ok(samples)
}

/// All cells for this much RAM.
fn cells(ram_mib: usize, to: &mut Vec<Cell>) -> Result<()> {
    let ram = ram_mib * MIB;
    let pages = ram / PAGE_SIZE;
    let vm = machine(ram)?;
    let mut vcpu = Vcpu::new(&vm, CODE, CODE)?;
    pause(&mut vcpu)?;
    let started = Instant::now();
    let checkpoint = vcpu.checkpoint()?;
    let parent = (&checkpoint, started.elapsed(), pages);
    for fanout in FANOUT {
        for dirty_percent in DIRTY_PERCENT {
            let dirty_pages = (pages * dirty_percent).div_ceil(100);
            let mut run = |w| branches(&vm, &mut vcpu, parent, fanout, dirty_pages, w);
            let mut end_to_end = BTreeMap::new();
            let write = run(Workload::Write)?;
            for workload in [Workload::Scan, Workload::Compute] {
                end_to_end.insert(workload, EndToEnd::of(run(workload)?.end_to_end)?);
            }
            end_to_end.insert(Workload::Write, EndToEnd::of(write.end_to_end)?);
            to.push(Cell {
                ram_mib,
                fanout,
                dirty_percent,
                dirty_pages,
                fork_us: median(write.forks),
                first_write: Stats::of(write.first),
                second_write: Stats::of(write.second),
                private_bytes_each: write.private_bytes_each,
                kept: write.kept,
                end_to_end,
            });
        }
    }
    Ok(())
}

/// The pages that a generation changes: all over the RAM, but between those that are timed,
/// which so come from the oldest layer.
fn changed_by(generation: u32) -> impl Iterator<Item = u64> {
    let generation = u64::from(generation);
    (0..LINEAGE_CHANGES).map(move |n| {
        let block = (generation + n * LINEAGE_CHANGES) % LINEAGE_WRITES as u64;
        block * LINEAGE_STRIDE + 1 + generation % (LINEAGE_STRIDE - 1)
    })
}

/// Checkpoints of checkpoints. Each generation changes 16 pages of its own.
fn lineage(merges: bool, to: &mut Vec<Generation>) -> Result<()> {
    const WRITES: usize = LINEAGE_WRITES;
    let vm = machine(LINEAGE_PAGES * PAGE_SIZE)?;
    if !merges {
        vm.set_chain_limit(None);
    }
    let mut vcpu = Vcpu::new(&vm, CODE, CODE)?;
    pause(&mut vcpu)?;
    let mut kept = Vec::new();
    let start = to.len();
    for generation in 1..=DEPTHS[DEPTHS.len() - 1] {
        let value = u64::from(generation);
        let mut at = DATA;
        for page in changed_by(generation) {
            at = DATA + page * PAGE;
            vm.write(at, &value.to_le_bytes())?;
        }
        // The guest writes, too, but only to a page that has changed anyway.
        work_from(at, &mut vcpu, (0, 0), value, 1, PAGE)?;
        kept.push(vcpu.checkpoint()?);
        if !DEPTHS.contains(&generation) {
            continue;
        }
        for is_oldest in [false, true] {
            let checkpoint = &kept[if is_oldest { 0 } else { kept.len() - 1 }];
            let layout = checkpoint.layout()?;
            let (mut first, mut second) = (Vec::new(), Vec::new());
            let (mut fork, mut times) = (Vec::new(), Vec::new());
            for _ in 0..LINEAGE_BRANCHES {
                let started = Instant::now();
                let mut branch = checkpoint.vm_fork(1)?.remove(0);
                fork.push(us(started.elapsed()));
                let stride = LINEAGE_STRIDE * PAGE;
                let value = 1 << 40;
                first.extend(
                    branch.enter(&mut vcpu, |cpu| store(&vm, cpu, value, WRITES, stride))??,
                );
                let elapsed = started.elapsed();
                check_pass(&branch, checkpoint, WRITES, stride, value)?;
                let private = branch.private_bytes()?;
                // At the chain limit a fork gets independent RAM. Those pages
                // are resident without a copy-on-write fault on the first store.
                if merges && checkpoint.chain_depth() + 1 >= ivm_vmm::CHAIN_LIMIT {
                    ensure(
                        branch.chain_depth() == 0 && branch.resident_bytes()? >= WRITES * PAGE_SIZE,
                        "missing resident pages after a flattened fork",
                    )?;
                } else {
                    ensure(
                        private >= WRITES * PAGE_SIZE,
                        "missing private pages after first store",
                    )?;
                }
                let control = value | CONTROL_BIT;
                second.extend(
                    branch.enter(&mut vcpu, |cpu| store(&vm, cpu, control, WRITES, stride))??,
                );
                check_pass(&branch, checkpoint, WRITES, stride, control)?;
                ensure(
                    branch.private_bytes()? == private,
                    "a repeated store copied more pages",
                )?;
                times.push(elapsed + timed_drop(branch));
            }
            let mut of = Generation {
                generations: generation,
                merges,
                is_oldest,
                chain_depth: vm.chain_depth(),
                deepest_page: layout.deepest,
                extents: layout.extents,
                pages: layout.pages,
                fragmentation_rate: layout.fragmentation(),
                fork_us: median(fork),
                first_write: Stats::of(first).ok_or("nothing was measured")?,
                second_write: Stats::of(second).ok_or("nothing was measured")?,
                end_to_end: EndToEnd::of(times)?,
                first_write_degradation: 0.0,
                end_to_end_degradation: 0.0,
            };
            if let Some(base) = to.get(start + usize::from(is_oldest)) {
                let above = |of: &Stats, base: &Stats| of.p50_us / base.p50_us - 1.0;
                of.first_write_degradation = above(&of.first_write, &base.first_write);
                of.end_to_end_degradation = above(&of.end_to_end.time, &base.end_to_end.time);
            }
            to.push(of);
        }
    }
    Ok(())
}

/// Measure everything, or only what has up to 64 MiB of RAM.
pub fn measure(is_quick: bool) -> Result<Scaling> {
    let mut scaling = Scaling {
        cells: Vec::new(),
        lineage: Vec::new(),
        tick_ns: NS_PER_TICK,
        kept_bytes: KEPT_BYTES,
    };
    for &ram in sizes(is_quick) {
        cells(ram, &mut scaling.cells)?;
        eprintln!("scaling: {ram} MiB");
    }
    for merges in [true, false] {
        lineage(merges, &mut scaling.lineage)?;
    }
    Ok(scaling)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_later_store_cannot_supply_the_first_pass() {
        let pass = |values: [u64; 3], expected| {
            verify_stores(3, 2 * PAGE, expected, |at| {
                let page = (at - DATA) / PAGE;
                Ok((values[page as usize / 2], page))
            })
        };
        assert!(pass([9; 3], 9).is_ok());
        assert!(pass([9, 9, 4], 9).is_err());
        let own = 9 | CONTROL_BIT;
        assert!(pass([own + 1, own, own], own).is_err());
        assert!(pass([9, 2, 9], 9).is_err());
        assert!(pass([9; 3], 9 | CONTROL_BIT).is_err());
        assert!(pass([9 | CONTROL_BIT; 3], 9 | CONTROL_BIT).is_ok());
    }

    #[test]
    fn the_p95_rank_first_differs_from_the_maximum_at_twenty_samples() {
        for samples in [19, 20] {
            let times = (1..=samples as u64).map(Duration::from_micros);
            let mut time = Stats::of(times).unwrap();
            assert!(measured(&time, samples));
            assert_eq!(time.p95_us, 19.0);
            time.p95_us = time.max_us - 1.0;
            assert_eq!(measured(&time, samples), samples == 20);
        }
    }

    #[test]
    fn scaling_rejects_extra_rows_and_inconsistent_derived_values() {
        fn lower_p95(measurement: &mut EndToEnd, samples: usize) {
            let time = &mut measurement.time;
            assert_eq!(time.samples, samples);
            time.p95_us = time.p50_us.midpoint(time.max_us);
            assert!(time.p50_us <= time.p95_us && time.p95_us < time.max_us);
            measurement.cost_micro_usd = EndToEnd::cost(*time);
        }

        let path = crate::repository().join("docs/compare.json");
        let report: crate::report::Report =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let scaling = report.scaling;
        assert!(scaling.defects(false).is_empty());
        let changes: &[fn(&mut Scaling)] = &[
            |s| s.cells.push(s.cells[0].clone()),
            |s| s.lineage.push(s.lineage[0].clone()),
            |s| s.cells[0].fanout = usize::MAX,
            |s| s.cells[0].kept = s.cells[0].fanout + 1,
            |s| {
                let cell = s.cells.iter_mut().find(|c| c.fanout == 8).unwrap();
                lower_p95(cell.end_to_end.get_mut(&Workload::Write).unwrap(), 8);
            },
            |s| lower_p95(&mut s.lineage[0].end_to_end, 16),
            |s| {
                s.cells[0]
                    .end_to_end
                    .get_mut(&Workload::Write)
                    .unwrap()
                    .cost_micro_usd = [-1.0; 4]
            },
            |s| s.kept_bytes += 1,
            |s| s.tick_ns = f64::NAN,
            |s| s.lineage[0].end_to_end.cost_micro_usd[3] += 1.0,
            |s| s.lineage[2].first_write_degradation += 1.0,
            |s| s.lineage[2].second_write.p95_us = -1.0,
        ];
        for change in changes {
            let mut wrong = scaling.clone();
            change(&mut wrong);
            assert!(!wrong.defects(false).is_empty());
        }
    }

    #[test]
    fn branches_that_are_kept_never_need_more_than_the_limit() {
        for ram in RAM_MIB {
            for fanout in FANOUT {
                for dirty in DIRTY_PERCENT {
                    let each = (ram * MIB / PAGE_SIZE * dirty).div_ceil(100) * PAGE_SIZE;
                    let kept = kept(fanout, each);
                    assert!((1..=fanout).contains(&kept));
                    let all = kept * (each + OTHER_BYTES);
                    assert!(all <= KEPT_BYTES, "{ram} {fanout} {dirty}: {all}");
                }
            }
        }
        // The pages with the times count, too, so there is no room for a second one.
        assert_eq!(kept(8, 1024 * MIB), 1);
        // Control: what has room is kept.
        assert_eq!((kept(8, 0), kept(8, 64 * MIB)), (8, 8));
    }

    #[test]
    fn no_generation_changes_a_page_that_is_timed() {
        let timed: Vec<u64> = (0..LINEAGE_WRITES as u64)
            .map(|n| n * LINEAGE_STRIDE)
            .collect();
        for generation in 1..=DEPTHS[DEPTHS.len() - 1] {
            let mut changed: Vec<u64> = changed_by(generation).collect();
            assert!(changed.iter().all(|page| *page < LINEAGE_PAGES as u64));
            assert!(
                changed.iter().all(|page| !timed.contains(page)),
                "{generation}"
            );
            // Control: there are as many as it says.
            changed.sort_unstable();
            changed.dedup();
            assert_eq!(changed.len() as u64, LINEAGE_CHANGES);
        }
    }

    #[test]
    fn a_generation_without_all_of_its_samples_is_not_complete() {
        let stats = |samples| Stats {
            samples,
            p50_us: 1.0,
            p95_us: 1.0,
            p99_us: 1.0,
            max_us: 1.0,
        };
        let stores = LINEAGE_BRANCHES * LINEAGE_WRITES;
        let defects = |first, second, branches| {
            let generation = Generation {
                generations: 1,
                merges: true,
                is_oldest: false,
                chain_depth: 1,
                deepest_page: 1,
                extents: 3,
                pages: 1 + MIB / PAGE_SIZE + LINEAGE_PAGES,
                fragmentation_rate: 0.0,
                fork_us: 1.0,
                first_write: stats(first),
                second_write: stats(second),
                end_to_end: EndToEnd {
                    time: stats(branches),
                    cost_micro_usd: EndToEnd::cost(stats(branches)),
                },
                first_write_degradation: 0.0,
                end_to_end_degradation: 0.0,
            };
            let scaling = Scaling {
                cells: Vec::new(),
                lineage: vec![generation],
                tick_ns: NS_PER_TICK,
                kept_bytes: KEPT_BYTES,
            };
            let what = "generation (true, false, 1) ";
            let defects = scaling.defects(true);
            defects.iter().filter(|d| d.starts_with(what)).count()
        };
        assert_eq!(defects(stores, stores, LINEAGE_BRANCHES), 0);
        assert_eq!(defects(1, 0, 1), 1);
        assert_eq!(defects(stores - 1, stores, LINEAGE_BRANCHES), 1);
        assert_eq!(defects(stores, 0, LINEAGE_BRANCHES), 1);
        assert_eq!(defects(stores, stores, LINEAGE_BRANCHES - 1), 1);
    }
}
