// SPDX-License-Identifier: Apache-2.0
//! Whether there is room for more, decided on what the host really has.
//!
//! Resources are reserved when a job starts, for everything it can use at the same
//! time. So a job that runs never waits for resources that another one holds, and
//! what is promised never exceeds what is there. A VM uses its RAM only little by
//! little, so what was promised and is not used yet counts as well.

use std::io;
use std::ops::{Add, AddAssign, Sub};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::sys;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub ram_bytes: u64,
    pub vcpus: u32,
}

impl Resources {
    #[must_use]
    pub fn times(self, count: u32) -> Self {
        Self {
            ram_bytes: self.ram_bytes.saturating_mul(count.into()),
            vcpus: self.vcpus.saturating_mul(count),
        }
    }

    fn fits(self, room: Self) -> bool {
        self.ram_bytes <= room.ram_bytes && self.vcpus <= room.vcpus
    }
}

impl Add for Resources {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        Self {
            ram_bytes: self.ram_bytes.saturating_add(other.ram_bytes),
            vcpus: self.vcpus.saturating_add(other.vcpus),
        }
    }
}

impl AddAssign for Resources {
    fn add_assign(&mut self, other: Self) {
        *self = *self + other;
    }
}

impl Sub for Resources {
    type Output = Self;
    fn sub(self, other: Self) -> Self {
        Self {
            ram_bytes: self.ram_bytes.saturating_sub(other.ram_bytes),
            vcpus: self.vcpus.saturating_sub(other.vcpus),
        }
    }
}

/// The host at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Terrain {
    pub total_ram_bytes: u64,
    /// Without what the VMs use now.
    pub available_ram_bytes: u64,
    pub cpus: u32,
}

impl Terrain {
    pub fn measure() -> io::Result<Self> {
        Ok(Self {
            total_ram_bytes: sys::total_memory()?,
            available_ram_bytes: sys::available_memory()?,
            cpus: std::thread::available_parallelism()?.get() as u32,
        })
    }
}

/// What the operator permits. The host sets a limit in any case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// For all VMs together. `None` for whatever the host has.
    pub ram_bytes: Option<u64>,
    pub vcpus: Option<u32>,
    /// To leave to everything else on the host.
    pub headroom_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            ram_bytes: None,
            vcpus: None,
            headroom_bytes: 1 << 30,
        }
    }
}

impl Limits {
    /// RAM for all VMs together, on a host that has `total` bytes.
    pub(crate) fn most_ram(&self, total: u64) -> u64 {
        let host = total.saturating_sub(self.headroom_bytes);
        self.ram_bytes.unwrap_or(u64::MAX).min(host)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    Admit,
    /// Something has to end first.
    Wait(String),
    /// It would not fit even if it was alone.
    Never(String),
}

/// RAM that nobody uses, and that was not promised to anybody.
pub(crate) fn free_ram(
    terrain: &Terrain,
    limits: &Limits,
    reserved: Resources,
    resident_bytes: u64,
) -> u64 {
    let promised = reserved.ram_bytes.saturating_sub(resident_bytes);
    terrain
        .available_ram_bytes
        .saturating_sub(limits.headroom_bytes)
        .saturating_sub(promised)
}

/// Whether `wanted`, which has to wait, only does so because somebody uses the RAM, and not
/// because it is reserved for jobs. Then it helps if idle machines give theirs back.
pub(crate) fn waits_for_free_ram(
    terrain: &Terrain,
    limits: &Limits,
    reserved: Resources,
    wanted: Resources,
) -> bool {
    let unused = Terrain {
        available_ram_bytes: u64::MAX,
        ..*terrain
    };
    admit(&unused, limits, reserved, 0, wanted) == Admission::Admit
}

/// Decide whether `wanted` can be promised, when `reserved` is already, of which the
/// VMs use `resident_bytes` now.
pub fn admit(
    terrain: &Terrain,
    limits: &Limits,
    reserved: Resources,
    resident_bytes: u64,
    wanted: Resources,
) -> Admission {
    let most = Resources {
        ram_bytes: limits.most_ram(terrain.total_ram_bytes),
        vcpus: limits.vcpus.unwrap_or(u32::MAX).min(terrain.cpus),
    };
    if !wanted.fits(most) {
        return Admission::Never(format!("it needs {wanted:?}, and there are {most:?}"));
    }
    let room = most - reserved;
    if !wanted.fits(room) {
        return Admission::Wait(format!(
            "it needs {wanted:?}, and {room:?} are not reserved"
        ));
    }
    let free = free_ram(terrain, limits, reserved, resident_bytes);
    if wanted.ram_bytes > free {
        let needed = wanted.ram_bytes;
        return Admission::Wait(format!(
            "it needs {needed} bytes of RAM, and {free} are free"
        ));
    }
    Admission::Admit
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;
    const TERRAIN: Terrain = Terrain {
        total_ram_bytes: 16 * GIB,
        available_ram_bytes: 8 * GIB,
        cpus: 8,
    };

    fn resources(gib: u64, vcpus: u32) -> Resources {
        Resources {
            ram_bytes: gib * GIB,
            vcpus,
        }
    }

    #[test]
    fn exactly_what_is_there_can_be_promised_and_no_more() {
        let limits = Limits {
            headroom_bytes: 2 * GIB,
            ..Limits::default()
        };
        let none = Resources::default();
        let decide =
            |reserved, resident, wanted| admit(&TERRAIN, &limits, reserved, resident * GIB, wanted);
        assert_eq!(decide(none, 0, resources(6, 8)), Admission::Admit);
        assert!(matches!(
            decide(none, 0, resources(7, 1)),
            Admission::Wait(_)
        ));
        // The host has it, but not if anything else is to run.
        assert!(matches!(
            decide(none, 0, resources(15, 1)),
            Admission::Never(_)
        ));
        assert!(matches!(
            decide(none, 0, resources(1, 9)),
            Admission::Never(_)
        ));
        // What was promised counts until it is used, and is then not available.
        let reserved = resources(4, 2);
        assert_eq!(decide(reserved, 0, resources(2, 6)), Admission::Admit);
        assert!(matches!(
            decide(reserved, 0, resources(3, 1)),
            Admission::Wait(_)
        ));
        assert_eq!(decide(reserved, 4, resources(6, 1)), Admission::Admit);
        assert!(matches!(
            decide(reserved, 0, resources(1, 7)),
            Admission::Wait(_)
        ));
    }

    #[test]
    fn idle_machines_are_only_in_the_way_if_the_ram_is_not_reserved() {
        let limits = Limits {
            headroom_bytes: 2 * GIB,
            ..Limits::default()
        };
        let waits = |reserved, wanted| waits_for_free_ram(&TERRAIN, &limits, reserved, wanted);
        // There would be 14 GiB for jobs, and others use 8 of all.
        assert!(waits(Resources::default(), resources(7, 1)));
        assert!(!waits(resources(10, 1), resources(7, 1)), "reserved");
        assert!(!waits(resources(1, 8), resources(7, 1)), "no CPU");
        let free = |reserved, resident| free_ram(&TERRAIN, &limits, reserved, resident * GIB);
        assert_eq!(free(Resources::default(), 0), 6 * GIB);
        assert_eq!(free(resources(4, 1), 1), 3 * GIB);
        assert_eq!(free(resources(9, 1), 0), 0);
    }

    #[test]
    fn the_operator_can_only_lower_the_limits_of_the_host() {
        let limits = Limits {
            ram_bytes: Some(GIB),
            vcpus: Some(100),
            headroom_bytes: 0,
        };
        let decide = |wanted| admit(&TERRAIN, &limits, Resources::default(), 0, wanted);
        assert_eq!(decide(resources(1, 8)), Admission::Admit);
        assert!(matches!(decide(resources(2, 1)), Admission::Never(_)));
        assert!(matches!(decide(resources(1, 9)), Admission::Never(_)));
    }

    #[test]
    fn the_terrain_is_that_of_this_host() {
        let _alone = sys::MEMORY_IN_USE.lock().unwrap_or_else(|e| e.into_inner());
        let terrain = Terrain::measure().unwrap();
        assert!(terrain.available_ram_bytes < terrain.total_ram_bytes);
        assert!(terrain.available_ram_bytes > 64 << 20, "{terrain:?}");
        assert!(terrain.cpus > 0);
        // Memory in use is not available. The number can be a second old, see
        // `sys::available_memory`. Other processes use and return memory, too, so this looks
        // several times with it and without it.
        const SIZE: usize = 1 << 30;
        let sample = || {
            std::thread::sleep(std::time::Duration::from_millis(1200));
            Terrain::measure().unwrap().available_ram_bytes
        };
        let me = std::process::id();
        let mut changes = [0; 3];
        let mut quiet = 0;
        for window in 1..=7 {
            let without = sample();
            let before = sys::footprint(me).unwrap();
            let memory = sys::TestMapping::new(SIZE);
            let with = sample();
            let peak = sys::footprint(me).unwrap();
            assert!(peak >= before + SIZE as u64 * 9 / 10);
            drop(memory);
            assert!(sys::footprint(me).unwrap() < before + SIZE as u64 / 2);
            // Compare two unloaded samples independently of the tested
            // delta. Reject an unrelated transient larger than our mapping.
            let released = sample();
            let drift = without.abs_diff(released);
            if drift > SIZE as u64 / 2 || with.abs_diff(without) > peak - before + SIZE as u64 {
                eprintln!("window {window}: idle drift {drift}, loaded {with} bytes");
                continue;
            }
            changes[quiet] = without.saturating_sub(with);
            quiet += 1;
            if quiet == changes.len() {
                break;
            }
        }
        assert_eq!(quiet, changes.len(), "too few quiet RAM windows");
        changes.sort_unstable();
        assert!(changes[1] > SIZE as u64 / 4, "{changes:?}");
    }
}
