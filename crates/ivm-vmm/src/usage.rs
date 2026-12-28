// SPDX-License-Identifier: Apache-2.0
//! What a machine uses, and how much it may.
//!
//! Every machine has an account of its own, also if machines take turns on one vCPU.
//! The account is not part of the state of the machine: rewinding it does not give
//! back what was used, and a copy starts at zero.

use std::ops::AddAssign;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// What a machine has used since it was started, forked or loaded from a file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    /// For how long the CPU has executed the guest. Neither waiting for an interrupt
    /// nor the time that the host needs to serve the guest are in this.
    pub cpu_time: Duration,
    /// The most RAM of the host that the RAM of the guest has taken up, including what
    /// it shares with other machines. If it was rewound, what it had until then is an
    /// estimate, and can be too high by what it had copied.
    pub peak_ram_bytes: u64,
    /// How often the host had to serve the guest.
    pub exits: u64,
    /// Interrupts that the guest has taken from the interrupt controller.
    pub interrupts: u64,
    pub hypercalls: u64,
    /// Accesses to registers of devices, and the bytes that were read and written.
    pub mmio_reads: u64,
    pub mmio_writes: u64,
    pub mmio_read_bytes: u64,
    pub mmio_write_bytes: u64,
    /// What devices have copied out of the RAM of the guest, and into it.
    pub io_out_bytes: u64,
    pub io_in_bytes: u64,
}

impl Usage {
    /// Total bytes moved between the guest and devices, saturated at u64::MAX.
    pub fn io_bytes(&self) -> u64 {
        self.mmio_read_bytes
            .saturating_add(self.mmio_write_bytes)
            .saturating_add(self.io_out_bytes)
            .saturating_add(self.io_in_bytes)
    }

    /// The first resource of which this has used up all that `quota` permits.
    pub(crate) fn exhausts(&self, quota: &Quota) -> Option<Resource> {
        if quota.cpu_time.is_some_and(|limit| self.cpu_time >= limit) {
            Some(Resource::CpuTime)
        } else if quota.io_bytes.is_some_and(|limit| self.io_bytes() >= limit) {
            Some(Resource::Io)
        } else {
            None
        }
    }
}

impl AddAssign for Usage {
    /// Of machines that existed at the same time, so that the peaks add up as well.
    fn add_assign(&mut self, other: Self) {
        self.cpu_time = self.cpu_time.saturating_add(other.cpu_time);
        self.peak_ram_bytes = self.peak_ram_bytes.saturating_add(other.peak_ram_bytes);
        self.exits = self.exits.saturating_add(other.exits);
        self.interrupts = self.interrupts.saturating_add(other.interrupts);
        self.hypercalls = self.hypercalls.saturating_add(other.hypercalls);
        self.mmio_reads = self.mmio_reads.saturating_add(other.mmio_reads);
        self.mmio_writes = self.mmio_writes.saturating_add(other.mmio_writes);
        self.mmio_read_bytes = self.mmio_read_bytes.saturating_add(other.mmio_read_bytes);
        self.mmio_write_bytes = self.mmio_write_bytes.saturating_add(other.mmio_write_bytes);
        self.io_out_bytes = self.io_out_bytes.saturating_add(other.io_out_bytes);
        self.io_in_bytes = self.io_in_bytes.saturating_add(other.io_in_bytes);
    }
}

/// How much a machine may use in total. How much RAM it has is fixed when it is made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Quota {
    pub cpu_time: Option<Duration>,
    /// Of [`Usage::io_bytes`]. The access that gets there is still served.
    pub io_bytes: Option<u64>,
}

/// Something that a [`Quota`] limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    CpuTime,
    Io,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_overflow_cannot_restore_quota() {
        let quota = Quota {
            cpu_time: None,
            io_bytes: Some(u64::MAX),
        };
        let mut usage = Usage {
            mmio_read_bytes: u64::MAX - 4,
            mmio_write_bytes: 1,
            io_in_bytes: 1,
            io_out_bytes: 1,
            ..Usage::default()
        };
        assert_eq!(usage.io_bytes(), u64::MAX - 1);
        assert_eq!(usage.exhausts(&quota), None);
        usage.mmio_read_bytes = u64::MAX;
        assert_eq!(usage.io_bytes(), u64::MAX);
        assert_eq!(usage.exhausts(&quota), Some(Resource::Io));
        usage.mmio_write_bytes = 0;
        usage.io_out_bytes = 0;
        assert_eq!(usage.exhausts(&quota), Some(Resource::Io));
    }

    #[test]
    fn every_account_field_accumulates_and_saturates_independently() {
        let scaled = |cpu_time, count| Usage {
            cpu_time,
            peak_ram_bytes: count,
            exits: count,
            interrupts: count,
            hypercalls: count,
            mmio_reads: count,
            mmio_writes: count,
            mmio_read_bytes: count,
            mmio_write_bytes: count,
            io_out_bytes: count,
            io_in_bytes: count,
        };
        let unit = scaled(Duration::from_nanos(1), 1);
        let mut usage = unit;
        usage += unit;
        assert_eq!(usage, scaled(Duration::from_nanos(2), 2));
        let full = scaled(Duration::MAX, u64::MAX);
        usage = full;
        usage.exits = 0;
        usage += unit;
        assert_eq!(usage, Usage { exits: 1, ..full });
    }

    #[test]
    fn a_quota_is_exhausted_when_all_of_it_is_used() {
        let usage = Usage {
            cpu_time: Duration::from_millis(5),
            mmio_read_bytes: 1,
            mmio_write_bytes: 2,
            io_in_bytes: 3,
            io_out_bytes: 4,
            ..Usage::default()
        };
        let quota = |ms: Option<u64>, io_bytes| Quota {
            cpu_time: ms.map(Duration::from_millis),
            io_bytes,
        };
        assert_eq!(usage.exhausts(&Quota::default()), None);
        assert_eq!(usage.exhausts(&quota(Some(6), Some(11))), None);
        assert_eq!(
            usage.exhausts(&quota(Some(5), None)),
            Some(Resource::CpuTime)
        );
        assert_eq!(usage.exhausts(&quota(None, Some(10))), Some(Resource::Io));
    }
}
