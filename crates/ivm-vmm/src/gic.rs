// SPDX-License-Identifier: Apache-2.0
//! A virtual interrupt controller: an Arm GICv2 (IHI 0048) for one CPU.
//!
//! It is emulated here rather than by the framework. That way its state is a value:
//! it is part of checkpoints, every branch has its own, and it is the same on every
//! hypervisor. Linux and `ivm-guest-kernel` have drivers for it.
//!
//! There is one security state, so all interrupts are in one group, and no
//! virtualization extension.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Guest physical address of the distributor.
pub const DISTRIBUTOR: u64 = 0x0800_0000;
/// Guest physical address of the CPU interface.
pub const CPU_INTERFACE: u64 = 0x0801_0000;
/// Size of each of the two windows.
pub const WINDOW: u64 = 0x1_0000;

/// The virtual timer: private interrupt 11, as in the Arm base architecture.
pub const VTIMER: u32 = 27;
/// The first interrupt of a device outside of the CPU.
pub const FIRST_SHARED: u32 = 32;

const COUNT: usize = 96;
const WORDS: usize = COUNT / 32;
/// What there is to acknowledge if there is nothing.
const SPURIOUS: u32 = 1023;
/// Lower than any priority: nothing is being served.
const IDLE: u16 = 0x100;
/// Those that software causes, in the first word. They can neither be disabled nor
/// reconfigured.
const OF_SOFTWARE: u32 = 0xffff;
/// Deactivating an interrupt takes a store of its own.
const SEPARATE_DEACTIVATION: u32 = 1 << 9;
const DISTRIBUTOR_CONTROL: u32 = 1;
const INTERFACE_CONTROL: u32 = 1 | SEPARATE_DEACTIVATION;

/// One bit for each interrupt.
type Bits = [u32; WORDS];

fn get(bits: &Bits, n: u32) -> bool {
    bits[n as usize / 32] >> (n % 32) & 1 != 0
}

fn set(bits: &mut Bits, n: u32, value: bool) {
    let bit = 1 << (n % 32);
    let word = &mut bits[n as usize / 32];
    *word = if value { *word | bit } else { *word & !bit };
}

/// The state of the controller. One that contradicts itself is not deserialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Saved")]
pub struct Gic {
    distributor: u32,
    enabled: Bits,
    /// Happened, and not taken yet.
    latched: Bits,
    /// The input lines, as the devices drive them.
    lines: Bits,
    active: Bits,
    /// Triggered by an edge, rather than for as long as the line is high.
    edge: Bits,
    /// One for each interrupt. Lower is more urgent.
    priorities: Vec<u8>,
    interface: u32,
    mask: u8,
    binary_point: u8,
    /// Taken by the CPU, and not ended yet, the most urgent last.
    serving: Vec<u32>,
    /// How many interrupts the CPU has taken and nobody has counted yet.
    #[serde(skip)]
    taken: u64,
}

/// A [`Gic`] as it was saved, which nobody has checked yet.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    distributor: u32,
    enabled: Bits,
    latched: Bits,
    lines: Bits,
    active: Bits,
    edge: Bits,
    priorities: Vec<u8>,
    interface: u32,
    mask: u8,
    binary_point: u8,
    serving: Vec<u32>,
}

impl TryFrom<Saved> for Gic {
    type Error = Error;

    fn try_from(saved: Saved) -> Result<Self> {
        let mut gic = Self {
            distributor: saved.distributor,
            enabled: saved.enabled,
            latched: saved.latched,
            lines: saved.lines,
            active: saved.active,
            edge: saved.edge,
            priorities: saved.priorities,
            interface: saved.interface,
            mask: saved.mask,
            binary_point: saved.binary_point,
            serving: saved.serving,
            taken: 0,
        };
        // As with a write to ICFGR1, ignore the read-only PPI bits in an
        // imported distributor image. SGI trigger bits must still be set.
        gic.edge[0] &= OF_SOFTWARE;
        gic.check()?;
        Ok(gic)
    }
}

impl Default for Gic {
    fn default() -> Self {
        Self {
            distributor: 0,
            enabled: [OF_SOFTWARE, 0, 0],
            latched: [0; _],
            lines: [0; _],
            active: [0; _],
            edge: [OF_SOFTWARE, 0, 0],
            priorities: vec![0; COUNT],
            interface: 0,
            mask: 0,
            binary_point: 0,
            serving: Vec::new(),
            taken: 0,
        }
    }
}

impl Gic {
    /// Check a state that comes from a file.
    pub(crate) fn check(&self) -> Result<()> {
        let sound = self.priorities.len() == COUNT
            && self.distributor & !DISTRIBUTOR_CONTROL == 0
            && self.interface & !INTERFACE_CONTROL == 0
            && self.binary_point <= 7
            && self.enabled[0] & OF_SOFTWARE == OF_SOFTWARE
            && self.edge[0] == OF_SOFTWARE
            && self.serving.len() <= COUNT
            && self.serving.iter().all(|&n| (n as usize) < COUNT)
            // Otherwise `acknowledge` could make it longer than that.
            && (1..self.serving.len()).all(|n| !self.serving[..n].contains(&self.serving[n]));
        if sound {
            Ok(())
        } else {
            let why = "the interrupt controller contradicts itself";
            Err(Error::InvalidCheckpoint(why.into()))
        }
    }

    /// Drive the input line of a device. An edge is remembered. There are 96 lines, and
    /// others are not connected to anything.
    pub fn set_line(&mut self, n: u32, high: bool) {
        if n as usize >= COUNT {
            return;
        }
        if high && !get(&self.lines, n) && get(&self.edge, n) {
            set(&mut self.latched, n, true);
        }
        set(&mut self.lines, n, high);
    }

    /// Whether the input line of a device is high.
    pub(crate) fn line(&self, n: u32) -> bool {
        (n as usize) < COUNT && get(&self.lines, n)
    }

    /// What a device does that signals by an edge. As for [`Self::set_line`], nothing
    /// happens if there is no such line.
    pub fn pulse(&mut self, n: u32) {
        if n as usize >= COUNT {
            return;
        }
        set(&mut self.latched, n, true);
    }

    /// Whether the controller interrupts the CPU now.
    pub fn interrupts(&self) -> bool {
        self.next().is_some()
    }

    pub(crate) fn uncharged(&self) -> u64 {
        self.taken
    }

    /// How many interrupts the CPU has taken since the last call.
    pub(crate) fn count_taken(&mut self) -> u64 {
        std::mem::take(&mut self.taken)
    }

    /// By word: what is pending.
    fn pending(&self, word: usize) -> u32 {
        self.latched[word] | self.lines[word] & !self.edge[word]
    }

    fn running(&self) -> u16 {
        let last = self.serving.last();
        last.map_or(IDLE, |&n| self.priorities[n as usize].into())
    }

    /// The interrupt that the CPU has to take next.
    fn next(&self) -> Option<u32> {
        if self.distributor & 1 == 0 || self.interface & 1 == 0 {
            return None;
        }
        let mut best = None;
        let mut limit = u16::from(self.mask);
        for word in 0..WORDS {
            let mut ready = self.pending(word) & self.enabled[word] & !self.active[word];
            while ready != 0 {
                let n = word as u32 * 32 + ready.trailing_zeros();
                ready &= ready - 1;
                let priority = self.priorities[n as usize].into();
                if priority < limit {
                    (best, limit) = (Some(n), priority);
                }
            }
        }
        // The upper bits of the priority decide whether it interrupts another one, and the
        // others only which comes first.
        let group = |priority: u16| priority & (0xfe_u16 << self.binary_point) & 0xff;
        let running = self.running();
        best.filter(|_| running == IDLE || group(limit) < group(running))
    }

    fn acknowledge(&mut self) -> u32 {
        let Some(n) = self.next() else {
            return SPURIOUS;
        };
        set(&mut self.latched, n, false);
        set(&mut self.active, n, true);
        // It can still be in there if the guest has deactivated it by hand, and never said
        // that it was done. Each is there once, so there are never more than exist.
        self.serving.retain(|&s| s != n);
        self.serving.push(n);
        self.taken = self.taken.saturating_add(1);
        n
    }

    /// The CPU is done with interrupt `n`.
    fn end(&mut self, n: u32) {
        let Some(at) = self.serving.iter().rposition(|&s| s == n) else {
            return;
        };
        self.serving.remove(at);
        if self.interface & SEPARATE_DEACTIVATION == 0 {
            set(&mut self.active, n, false);
        }
    }

    /// Serve a load of `size` bytes, or return `None` if the controller is not there.
    pub fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        if let Some(offset) = window(ipa, CPU_INTERFACE) {
            return Some(self.interface_read(offset).into());
        }
        let offset = window(ipa, DISTRIBUTOR)?;
        if !matches!(size, 1 | 2 | 4) || !offset.is_multiple_of(size.into()) {
            return Some(0);
        }
        let byte = |n: u64| u64::from(self.distributor_byte(offset + n)) << (8 * n);
        Some((0..size.into()).map(byte).sum())
    }

    /// Serve a store of `size` bytes, or return `None` if the controller is not there.
    pub fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        if let Some(offset) = window(ipa, CPU_INTERFACE) {
            self.interface_write(offset, value as u32);
            return Some(());
        }
        let offset = window(ipa, DISTRIBUTOR)?;
        if !matches!(size, 1 | 2 | 4) || !offset.is_multiple_of(size.into()) {
            return Some(());
        }
        if let Some(first) = index(offset, 0x400, COUNT) {
            // One byte for each interrupt.
            let bytes = value.to_le_bytes();
            let end = COUNT.min(first + usize::from(size));
            self.priorities[first..end].copy_from_slice(&bytes[..end - first]);
        } else if (0xf10..0xf30).contains(&offset) {
            // CPENDSGIR/SPENDSGIR have one byte per SGI. Only CPU 0 exists.
            for n in 0..u32::from(size) {
                if value >> (8 * n) & 1 != 0 {
                    set(
                        &mut self.latched,
                        (offset as u32 & 0xf) + n,
                        offset >= 0xf20,
                    );
                }
            }
        } else if size == 4 {
            self.distributor_write(offset, value as u32);
        }
        Some(())
    }

    fn interface_read(&mut self, offset: u64) -> u32 {
        match offset {
            0x00 => self.interface,
            0x04 => self.mask.into(),
            0x08 => self.binary_point.into(),
            0x0c => self.acknowledge(),
            0x14 => self.running().min(0xff).into(),
            0x18 => self.next().unwrap_or(SPURIOUS),
            0xfc => 0x0202_143b,
            _ => 0,
        }
    }

    fn interface_write(&mut self, offset: u64, value: u32) {
        match offset {
            0x00 => self.interface = value & INTERFACE_CONTROL,
            0x04 => self.mask = value as u8,
            0x08 => self.binary_point = value as u8 & 7,
            0x10 => self.end(value & 0x3ff),
            0x1000 if self.interface & SEPARATE_DEACTIVATION != 0 => {
                let n = value & 0x3ff;
                if (n as usize) < COUNT {
                    set(&mut self.active, n, false);
                }
            }
            _ => {}
        }
    }

    fn distributor_byte(&self, offset: u64) -> u8 {
        if let Some(n) = index(offset, 0x400, COUNT) {
            return self.priorities[n];
        }
        if index(offset, 0x800, COUNT).is_some() {
            // Everything goes to the only CPU.
            return 1;
        }
        let word = self.distributor_word(offset & !3);
        word.to_le_bytes()[offset as usize % 4]
    }

    fn distributor_word(&self, offset: u64) -> u32 {
        let (bank, word) = (offset & !0x7f, (offset & 0x7f) as usize / 4);
        match offset {
            0x000 => return self.distributor,
            0x004 => return WORDS as u32 - 1,
            0x008 => return 0x0200_143b,
            // It is a GICv2.
            0xfe8 => return 0x2b,
            0xc00..0xd00 => return self.trigger(offset),
            0xf10..0xf20 => return self.requested(offset - 0xf10),
            0xf20..0xf30 => return self.requested(offset - 0xf20),
            _ if word >= WORDS => return 0,
            _ => {}
        }
        match bank {
            0x100 | 0x180 => self.enabled[word],
            0x200 | 0x280 => self.pending(word),
            0x300 | 0x380 => self.active[word],
            _ => 0,
        }
    }

    /// Two bits for each interrupt, the upper one of which says if it is an edge.
    fn trigger(&self, offset: u64) -> u32 {
        let first = (offset as u32 - 0xc00) * 4;
        let bits = (0..16).filter(|n| first + n < COUNT as u32 && get(&self.edge, first + n));
        bits.fold(0, |word, n| word | 0b10 << (2 * n))
    }

    /// Which CPU has requested each of four interrupts: a byte each.
    fn requested(&self, offset: u64) -> u32 {
        let bits = (0..4).filter(|n| get(&self.latched, offset as u32 + n));
        bits.fold(0, |word, n| word | 1 << (8 * n))
    }

    fn distributor_write(&mut self, offset: u64, value: u32) {
        let (bank, word) = (offset & !0x7f, (offset & 0x7f) as usize / 4);
        match offset {
            0x000 => return self.distributor = value & DISTRIBUTOR_CONTROL,
            0xc00..0xd00 => {
                let first = (offset as u32 - 0xc00) * 4;
                for n in 0..16 {
                    if (FIRST_SHARED..COUNT as u32).contains(&(first + n)) {
                        set(&mut self.edge, first + n, value >> (2 * n) & 0b10 != 0);
                    }
                }
                return;
            }
            0xf00 => {
                // To the CPUs in a list, to all others, or to the one that asks.
                let to_itself = match value >> 24 & 3 {
                    0 => value >> 16 & 1 != 0,
                    filter => filter == 2,
                };
                if to_itself {
                    self.pulse(value & 0xf);
                }
                return;
            }
            _ if word >= WORDS => return,
            _ => {}
        }
        // The first 16 have registers of their own for this.
        let of_software = if word == 0 { OF_SOFTWARE } else { 0 };
        match bank {
            0x100 => self.enabled[word] |= value,
            0x180 => self.enabled[word] &= !value | of_software,
            0x200 => self.latched[word] |= value & !of_software,
            0x280 => self.latched[word] &= !value | of_software,
            0x300 => self.active[word] |= value,
            0x380 => self.active[word] &= !value,
            _ => {}
        }
    }
}

fn window(ipa: u64, base: u64) -> Option<u64> {
    ipa.checked_sub(base).filter(|&offset| offset < WINDOW)
}

fn index(offset: u64, base: u64, count: usize) -> Option<usize> {
    let index = usize::try_from(offset.checked_sub(base)?).ok()?;
    (index < count).then_some(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: u32 = 40;

    fn write(gic: &mut Gic, ipa: u64, value: u64) {
        gic.mmio_write(ipa, 4, value).unwrap();
    }

    fn acknowledge(gic: &mut Gic) -> u32 {
        gic.mmio_read(CPU_INTERFACE + 0xc, 4).unwrap() as u32
    }

    fn end(gic: &mut Gic, n: u32) {
        write(gic, CPU_INTERFACE + 0x10, n.into());
    }

    fn enable(gic: &mut Gic, n: u32) {
        let register = DISTRIBUTOR + 0x100 + u64::from(n / 32 * 4);
        write(gic, register, 1 << (n % 32));
    }

    /// As a driver sets it up, with all priorities at 0xa0.
    fn ready() -> Gic {
        let mut gic = Gic::default();
        write(&mut gic, DISTRIBUTOR, 1);
        write(&mut gic, CPU_INTERFACE, 1);
        write(&mut gic, CPU_INTERFACE + 4, 0xf0);
        for n in (0..COUNT as u64).step_by(4) {
            write(&mut gic, DISTRIBUTOR + 0x400 + n, 0xa0a0_a0a0);
        }
        gic
    }

    #[test]
    fn private_lines_stay_level_triggered_while_shared_lines_can_change() {
        let mut gic = ready();
        for offset in [0xc04, 0xc08] {
            write(&mut gic, DISTRIBUTOR + offset, 0xffff_ffff);
        }
        assert_eq!(gic.mmio_read(DISTRIBUTOR + 0xc04, 4), Some(0));
        assert_eq!(gic.mmio_read(DISTRIBUTOR + 0xc08, 4), Some(0xaaaa_aaaa));
        for n in [VTIMER, FIRST_SHARED] {
            enable(&mut gic, n);
            gic.set_line(n, true);
            assert_eq!(acknowledge(&mut gic), n);
            end(&mut gic, n);
            assert_eq!(gic.interrupts(), n == VTIMER);
            gic.set_line(n, false);
        }
        gic.check().unwrap();
        set(&mut gic.edge, VTIMER, true);
        assert!(gic.check().is_err());
        let saved = serde_json::to_vec(&gic).unwrap();
        let mut restored: Gic = serde_json::from_slice(&saved).unwrap();
        assert_eq!(restored.mmio_read(DISTRIBUTOR + 0xc04, 4), Some(0));
    }

    #[test]
    fn pending_sgi_writes_use_only_the_addressed_bytes_and_cpu() {
        for size in [1, 2, 4] {
            let mut gic = ready();
            for first in (0..16).step_by(usize::from(size)) {
                let pend = DISTRIBUTOR + 0xf20 + first;
                let clear = DISTRIBUTOR + 0xf10 + first;
                gic.mmio_write(pend, size, 0xfefe_fefe).unwrap();
                assert_eq!(acknowledge(&mut gic), SPURIOUS);
                gic.mmio_write(pend, size, u64::MAX).unwrap();
                let bits = ((1 << size) - 1) << first;
                assert_eq!(gic.mmio_read(DISTRIBUTOR + 0x200, 4), Some(bits));
                gic.mmio_write(clear, size, 0xfefe_fefe).unwrap();
                assert_eq!(gic.mmio_read(pend, 1), Some(1));
                gic.mmio_write(clear, size, u64::MAX).unwrap();
                assert_eq!(gic.mmio_read(DISTRIBUTOR + 0x200, 4), Some(0));
                assert_eq!(acknowledge(&mut gic), SPURIOUS);
            }
        }
    }

    #[test]
    fn pending_interrupt_charges_saturate_until_collected() {
        let mut gic = ready();
        gic.taken = u64::MAX - 1;
        for _ in 0..2 {
            gic.pulse(1);
            assert_eq!(acknowledge(&mut gic), 1);
            end(&mut gic, 1);
        }
        assert_eq!(gic.count_taken(), u64::MAX);
        gic.pulse(1);
        assert_eq!(acknowledge(&mut gic), 1);
        assert_eq!(gic.count_taken(), 1);
    }

    #[test]
    fn a_level_is_pending_for_as_long_as_the_line_is_high() {
        let mut gic = ready();
        gic.set_line(LINE, true);
        assert!(!gic.interrupts(), "it is not enabled");
        enable(&mut gic, LINE);
        assert!(gic.interrupts());
        assert_eq!(acknowledge(&mut gic), LINE);
        assert!(!gic.interrupts(), "it is being served");
        assert_eq!(acknowledge(&mut gic), SPURIOUS);
        end(&mut gic, LINE);
        assert!(gic.interrupts(), "nobody has served the device");
        gic.set_line(LINE, false);
        assert!(!gic.interrupts());
        assert_eq!((gic.count_taken(), gic.count_taken()), (1, 0));
    }

    #[test]
    fn lines_that_do_not_exist_are_not_connected() {
        let mut gic = ready();
        let before = gic.clone();
        for n in [COUNT as u32, COUNT as u32 + 1, u32::MAX] {
            gic.set_line(n, true);
            gic.pulse(n);
            assert_eq!(gic, before, "{n}");
        }
        // Control: the last one is.
        let last = COUNT as u32 - 1;
        enable(&mut gic, last);
        gic.pulse(last);
        assert_eq!(acknowledge(&mut gic), last);
    }

    #[test]
    fn an_edge_is_taken_once() {
        let mut gic = ready();
        write(&mut gic, DISTRIBUTOR + 0xc00 + 8, 0b10 << 16);
        assert_eq!(gic.mmio_read(DISTRIBUTOR + 0xc08, 4), Some(0b10 << 16));
        enable(&mut gic, LINE);
        gic.set_line(LINE, true);
        gic.set_line(LINE, false);
        assert_eq!(acknowledge(&mut gic), LINE);
        // Another one meanwhile is not lost.
        gic.pulse(LINE);
        assert!(!gic.interrupts());
        end(&mut gic, LINE);
        assert_eq!(acknowledge(&mut gic), LINE);
        end(&mut gic, LINE);
        assert_eq!(acknowledge(&mut gic), SPURIOUS);
    }

    #[test]
    fn urgent_ones_preempt_and_masked_ones_wait() {
        let mut gic = ready();
        for n in [LINE, LINE + 1] {
            enable(&mut gic, n);
        }
        gic.set_line(LINE, true);
        assert_eq!(acknowledge(&mut gic), LINE);
        gic.set_line(LINE + 1, true);
        assert!(!gic.interrupts(), "it is not more urgent");
        let priority = DISTRIBUTOR + 0x400 + u64::from(LINE) + 1;
        gic.mmio_write(priority, 1, 0x20).unwrap();
        assert_eq!(acknowledge(&mut gic), LINE + 1);
        end(&mut gic, LINE + 1);
        end(&mut gic, LINE);
        write(&mut gic, CPU_INTERFACE + 4, 0x20);
        assert!(!gic.interrupts(), "the mask excludes both");
        write(&mut gic, CPU_INTERFACE + 4, 0x21);
        assert_eq!(acknowledge(&mut gic), LINE + 1);
    }

    #[test]
    fn the_binary_point_decides_who_preempts() {
        // The priority of the second one, when the first has 0xa0.
        for (point, priority, preempts) in [
            (0, 0x9e, true),
            (0, 0xa0, false),
            (3, 0x90, true),
            (3, 0x98, true),
            (4, 0x90, true),
            (5, 0x90, false),
            (5, 0x70, true),
            (6, 0x70, true),
            (6, 0x80, false),
            (7, 0x00, false),
        ] {
            let what = format!("{point}, {priority:#x}");
            let mut gic = ready();
            write(&mut gic, CPU_INTERFACE + 8, point);
            for n in [LINE, LINE + 1] {
                enable(&mut gic, n);
            }
            let register = DISTRIBUTOR + 0x400 + u64::from(LINE) + 1;
            gic.mmio_write(register, 1, priority).unwrap();
            gic.set_line(LINE, true);
            assert_eq!(acknowledge(&mut gic), LINE);
            gic.set_line(LINE + 1, true);
            assert_eq!(gic.interrupts(), preempts, "{what}");
            let next = if preempts { LINE + 1 } else { SPURIOUS };
            assert_eq!(acknowledge(&mut gic), next, "{what}");
            if !preempts {
                // It is only late.
                end(&mut gic, LINE);
                gic.set_line(LINE, false);
                assert_eq!(acknowledge(&mut gic), LINE + 1, "{what}");
            }
        }
        // Nothing is being served, so all that the mask lets through are taken.
        let mut gic = ready();
        write(&mut gic, CPU_INTERFACE + 8, 7);
        enable(&mut gic, LINE);
        gic.set_line(LINE, true);
        assert_eq!(acknowledge(&mut gic), LINE);
        let broken = Gic {
            binary_point: 8,
            ..Gic::default()
        };
        assert!(broken.check().is_err());
    }

    #[test]
    fn software_can_interrupt_its_own_cpu() {
        let mut gic = ready();
        for (request, arrives) in [
            (1 << 16 | 5, true),
            (2 << 24 | 5, true),
            (1 << 24 | 5, false),
        ] {
            write(&mut gic, DISTRIBUTOR + 0xf00, request);
            assert_eq!(gic.interrupts(), arrives, "{request:#x}");
            if arrives {
                assert_eq!(acknowledge(&mut gic), 5);
                end(&mut gic, 5);
            }
        }
    }

    #[test]
    fn interrupts_that_never_end_take_up_no_more_and_more_memory() {
        let mut gic = ready();
        let turns = 10 * COUNT;
        for turn in 0..turns {
            // The one that is next has the higher priority, and is not active any more.
            let (n, other) = (turn as u64 % 2, (turn as u64 + 1) % 2);
            gic.mmio_write(DISTRIBUTOR + 0x400 + n, 1, 0x10).unwrap();
            gic.mmio_write(DISTRIBUTOR + 0x400 + other, 1, 0xf0)
                .unwrap();
            write(&mut gic, DISTRIBUTOR + 0x380, 1 << n);
            write(&mut gic, DISTRIBUTOR + 0xf00, 0x0200_0000 | n);
            assert_eq!(u64::from(acknowledge(&mut gic)), n);
        }
        assert_eq!(gic.count_taken(), turns as u64);
        assert_eq!(gic.serving.len(), 2);
        gic.check().unwrap();
    }

    #[test]
    fn deactivation_can_be_separate() {
        let mut gic = ready();
        write(&mut gic, CPU_INTERFACE, 1 | 1 << 9);
        enable(&mut gic, LINE);
        gic.set_line(LINE, true);
        assert_eq!(acknowledge(&mut gic), LINE);
        end(&mut gic, LINE);
        assert!(!gic.interrupts());
        write(&mut gic, CPU_INTERFACE + 0x1000, LINE.into());
        assert!(gic.interrupts());
    }

    #[test]
    fn a_state_that_contradicts_itself_is_not_deserialized() {
        use serde_json::{Value, json};
        let mut gic = ready();
        enable(&mut gic, LINE);
        gic.set_line(LINE, true);
        let good = serde_json::to_value(&gic).unwrap();
        let open = |saved: Value| serde_json::from_value::<Gic>(saved);
        for (field, value) in [
            ("priorities", json!([])),
            ("priorities", json!(vec![0; COUNT + 1])),
            ("serving", json!([COUNT])),
            ("serving", json!(vec![0; COUNT + 1])),
            ("serving", json!(vec![0; COUNT])),
            ("serving", json!([1, 0, 1])),
            ("binary_point", json!(8)),
            ("distributor", json!(2)),
            ("interface", json!(4)),
            // The fifth one of software is off, or has a level.
            ("enabled", json!([0xffdf, 0, 0])),
            ("edge", json!([0xffdf, 0, 0])),
            ("unknown", json!(0)),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(open(bad).is_err(), "{field}");
        }
        let mut supported = good.clone();
        supported["interface"] = json!(1 | SEPARATE_DEACTIVATION);
        open(supported).unwrap();
        // Control: all others can be on or off, and have edges or levels.
        for field in ["enabled", "edge"] {
            for value in [json!([0xffff, 0, 0]), json!(vec![u32::MAX; WORDS])] {
                let mut other = good.clone();
                other[field] = value;
                open(other).unwrap();
            }
        }
        // Control: each of them can be served once, at the same time.
        let mut full = good.clone();
        full["serving"] = json!((0..COUNT).collect::<Vec<_>>());
        open(full).unwrap();
        // Control: what was saved is the same again, and works.
        let mut same = open(good).unwrap();
        assert_eq!(same, gic);
        assert_eq!(same.mmio_read(DISTRIBUTOR + 0x400, 1), Some(0xa0));
        assert_eq!(acknowledge(&mut same), LINE);
    }

    #[test]
    fn no_access_breaks_it() {
        let mut gic = ready();
        for window in [DISTRIBUTOR, CPU_INTERFACE] {
            for offset in (0..0x1100).chain([WINDOW - 1]) {
                for size in [1, 2, 4, 8] {
                    for value in [u64::MAX, 0x0302_0100] {
                        assert!(gic.mmio_write(window + offset, size, value).is_some());
                        assert!(gic.mmio_read(window + offset, size).is_some());
                        gic.check().unwrap();
                    }
                }
            }
        }
        assert_eq!(gic.mmio_read(DISTRIBUTOR - 1, 1), None);
        assert_eq!(gic.mmio_read(CPU_INTERFACE + WINDOW, 1), None);
        let broken = Gic {
            serving: vec![COUNT as u32],
            ..Gic::default()
        };
        assert!(broken.check().is_err());
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(20)]
    fn icfgr_trigger_policy() {
        let mut gic = Gic::default();
        let word: u32 = kani::any();
        // Exercise every implemented SPI configuration word, with arbitrary
        // prior trigger bits. Both private registers have fixed readback.
        let spi: u64 = kani::any();
        kani::assume((2..=5).contains(&spi));
        gic.edge[1] = kani::any();
        gic.edge[2] = kani::any();
        for addr in [0xc00, 0xc04, 0xc00 + 4 * spi] {
            gic.mmio_write(DISTRIBUTOR + addr, 4, word.into()).unwrap();
        }
        assert_eq!(gic.distributor_word(0xc00), 0xaaaa_aaaa);
        assert_eq!(gic.distributor_word(0xc04), 0);
        assert_eq!(gic.distributor_word(0xc00 + 4 * spi), word & 0xaaaa_aaaa);
        kani::cover!(spi == 5 && word == u32::MAX, "highest SPI word set");
        kani::cover!(spi == 2 && word == 0, "first SPI word cleared");
    }

    // Array equality may lower to a bytewise memcmp of all 12 bytes.
    #[kani::proof]
    #[kani::unwind(20)]
    fn pending_byte_bounds() {
        let mut gic = Gic::default();
        let before: Bits = kani::any();
        gic.latched = before;
        let lane: u32 = kani::any();
        kani::assume(lane < 16);
        let pend: bool = kani::any();
        let byte: u8 = kani::any();
        let addr = DISTRIBUTOR + if pend { 0xf20 } else { 0xf10 } + u64::from(lane);
        gic.mmio_write(addr, 1, u64::from(byte)).unwrap();
        let mask = u32::from(byte & 1) << lane;
        let expected = if pend {
            before[0] | mask
        } else {
            before[0] & !mask
        };
        assert_eq!(gic.latched, [expected, before[1], before[2]]);
        kani::cover!(lane == 15 && pend && expected != before[0], "set last lane");
        kani::cover!(
            lane == 0 && !pend && expected != before[0],
            "clear first lane"
        );
    }
}
