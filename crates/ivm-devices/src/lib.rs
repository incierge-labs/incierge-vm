// SPDX-License-Identifier: Apache-2.0
//! Lv.4 agent-native virtual devices.
//!
//! * [`VirtioTap`]: the guest's one-way port into the host-owned execution log.
//! * [`VirtioWag`]: lets the guest use tools without ever seeing the credentials.
//! * [`Workspace`]: the files that the host keeps for the guest.
//! * [`Uart`]: a serial console that the guest can write to.
//! * [`agent`]: how a guest kernel gets its commands.
//! * [`bus`]: the port that the devices of [`io`] and governance share: see [`gate`] for
//!   the Done Gate and what goes with it, and [`blobs`] for contents that do not fit.
//! * [`topology`]: which machine has which of these, and [`egress`]: what may leave.
//! * [`generation`]: tells a guest that it was copied or restored, and gives it a new
//!   identity, time and randomness.
//! * [`Serial`] and [`rtc`]: a console and a clock that Linux has drivers for.
//!
//! Devices know nothing about the hypervisor. The VMM forwards trapped accesses
//! to them and gives them access to guest RAM through [`GuestMemory`]
//! and, if they have to change it, [`GuestMemoryMut`].
#![forbid(unsafe_code)]

pub mod agent;
pub mod blobs;
pub mod bus;
pub mod egress;
pub mod gate;
pub mod generation;
pub mod io;
mod ring;
pub mod rtc;
mod secret;
pub mod serial;
pub mod tap;
pub mod topology;
pub mod uart;
pub mod verifier;
pub mod wag;
pub mod workspace;

pub use blobs::{BlobStore, Shelf};
pub use bus::Bus;
pub use egress::MediaPolicy;
pub use gate::DoneGate;
pub use ring::{Loss, TapRing};
pub use secret::{MIN_SECRET_LEN, Secret, SecretTooShort, is_exposed, redact};
pub use serial::Serial;
pub use tap::VirtioTap;
pub use topology::{Port, TopologyViolation, VmRole};
pub use uart::Uart;
pub use wag::{HeldCall, Policy, VirtioWag};
pub use workspace::{Access, Workspace};

#[cfg(test)]
mod testing;

/// Guest RAM, as devices see it.
pub trait GuestMemory {
    /// Copy guest RAM at guest physical address `ipa` into `buf`. Returns
    /// whether all of it is RAM; if not, the contents of `buf` are unspecified.
    #[must_use]
    fn read(&self, ipa: u64, buf: &mut [u8]) -> bool;
}

/// Guest RAM, as devices see it that answer in it.
pub trait GuestMemoryMut: GuestMemory {
    /// Explicitly reserved for bus replies. Ordinary writable RAM is ineligible.
    fn bus_reply(&self, _ipa: u64, _len: usize) -> bool {
        false
    }
    /// Whether the `len` bytes at `ipa` are all RAM that the guest itself may
    /// write to. A device must not change any other for it.
    #[must_use]
    fn is_writable(&self, ipa: u64, len: usize) -> bool;

    /// Copy `data` into guest RAM at `ipa`. Returns whether it was
    /// [writable](Self::is_writable); if not, nothing has changed.
    #[must_use]
    fn write(&self, ipa: u64, data: &[u8]) -> bool;
}
