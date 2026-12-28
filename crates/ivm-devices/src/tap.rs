// SPDX-License-Identifier: Apache-2.0
//! The guest's one-way port into the host-owned execution log.
//!
//! The guest can append events and read the head of the chain, and nothing
//! else. There are two equivalent ways to append one:
//!
//! * `HVC #`[`HVC_IMM`] with [`EMIT`] in `X0`, the kind in `X1`, and the guest
//!   physical address and length of the payload in `X2` and `X3`. The result is
//!   in `X0`.
//! * A 64-bit store to the register [`DOORBELL`] of the address of a
//!   descriptor in RAM: the kind and the length, 32 bits each, directly
//!   followed by the payload. The result is in the register [`STATUS`].
//!
//! The result is the sequence number of the event or, as a negative number, one
//! of the errors below. The payload is copied while the guest is stopped, so
//! nothing the guest does to its RAM later affects the event.
//!
//! The guest can emit [`EXEC`], [`MUTATION`] and [`EGRESS`] events. All other
//! kinds are observations of the host, which a guest cannot forge. Attempts to
//! do so, and stores to anything but the doorbell, are logged as
//! [`TapEventKind::Tamper`]. Requests that make no sense are logged as
//! [`TapEventKind::Denied`].
//!
//! The registers are not those of a virtio transport: there is no virtqueue in
//! guest RAM, as its rings would be the guest's to rewrite.

use std::fmt;

use ivm_proto::{Sha256Digest, TapEvent, TapEventKind, VmId};
use serde_json::json;

use crate::GuestMemory;
use crate::ring::{Loss, TapRing};

/// Guest physical address of the registers.
pub const BASE: u64 = 0x0a00_0000;
/// Size of the window that belongs to the device: one 16 KiB page.
pub const SIZE: u64 = 0x4000;

/// Register offset, read-only, 32 bits: [`MAGIC_VALUE`].
pub const MAGIC: u64 = 0x00;
/// Register offset, read-only, 32 bits: the version of this interface, 1.
pub const VERSION: u64 = 0x04;
/// Register offset, write-only, 64 bits: emit the event described at the
/// address written.
pub const DOORBELL: u64 = 0x08;
/// Register offset, read-only, 64 bits: the result of the last store to
/// [`DOORBELL`].
pub const STATUS: u64 = 0x10;
/// Register offset, read-only, 64 bits: how many events were ever logged.
pub const COUNT: u64 = 0x18;
/// Register offset, read-only, 32 bytes: the hash of the last event.
pub const HEAD: u64 = 0x20;
/// Register offset, read-only, 64 bits: how many events the guest can still emit
/// before the host has to drain the log. Observations of the host use up the same room.
pub const ROOM: u64 = 0x40;
const REGISTERS_END: usize = 0x48;

/// `ITAP` in ASCII.
pub const MAGIC_VALUE: u32 = u32::from_le_bytes(*b"ITAP");

/// The immediate of the `HVC` instruction that reaches the tap.
pub const HVC_IMM: u16 = 0x7a9;
/// The only function there is.
pub const EMIT: u64 = 1;

/// The kinds a guest can emit.
pub const EXEC: u64 = 1;
pub const MUTATION: u64 = 2;
pub const EGRESS: u64 = 3;
/// The kinds only the host logs.
pub const LIFECYCLE: u64 = 4;
pub const DENIED: u64 = 5;
pub const TAMPER: u64 = 6;

/// Error: there is no such function.
pub const NOT_SUPPORTED: u64 = -1i64 as u64;
/// Error: the kind is unknown, the payload too long, or not all of it RAM.
pub const INVALID: u64 = -2i64 as u64;
/// Error: only the host logs events of this kind.
pub const FORBIDDEN: u64 = -3i64 as u64;
/// Error: the host has to drain the log first.
pub const FULL: u64 = -4i64 as u64;

/// The longest payload, in bytes.
pub const MAX_PAYLOAD: u64 = 4096;

/// Offset of `ipa` in the window of the device, if it is there.
pub fn offset(ipa: u64) -> Option<u64> {
    ipa.checked_sub(BASE).filter(|&offset| offset < SIZE)
}

/// The tap device of one VM, and its log.
///
/// Everything here is ordinary host memory, which is never mapped into a guest.
/// It is not part of checkpoints either: rewinding a VM does not rewind its log.
#[derive(Debug)]
pub struct VirtioTap {
    ring: TapRing,
    status: u64,
}

impl VirtioTap {
    /// A tap whose log holds up to `capacity` events between two drains.
    ///
    /// # Panics
    /// If `capacity < 2`.
    pub fn new(vm: VmId, capacity: usize) -> Self {
        Self {
            ring: TapRing::new(vm, capacity),
            status: 0,
        }
    }

    /// Serve `HVC #`[`HVC_IMM`]. `args` are `X0` to `X7`; the result is for
    /// `X0`.
    pub fn hypercall(&mut self, memory: &impl GuestMemory, args: &[u64; 8]) -> u64 {
        let [function, kind, ipa, len, ..] = *args;
        if function != EMIT {
            self.observe(
                TapEventKind::Tamper,
                json!({"attempt": "hypercall", "function": function}),
            );
            return NOT_SUPPORTED;
        }
        self.emit(memory, kind, ipa, len)
    }

    /// Serve a load of `size` bytes, at most 8. What is not a readable register
    /// reads as zero.
    pub fn mmio_read(&self, offset: u64, size: u8) -> u64 {
        let mut registers = [0; REGISTERS_END];
        let mut set = |at: u64, bytes: &[u8]| {
            registers[at as usize..][..bytes.len()].copy_from_slice(bytes);
        };
        set(MAGIC, &MAGIC_VALUE.to_le_bytes());
        set(VERSION, &1u32.to_le_bytes());
        set(STATUS, &self.status.to_le_bytes());
        set(COUNT, &self.ring.count().to_le_bytes());
        set(HEAD, &self.ring.head().0);
        set(ROOM, &(self.ring.guest_room() as u64).to_le_bytes());

        let mut value = [0; 8];
        let loaded = registers.iter().skip(offset as usize);
        for (to, from) in value.iter_mut().zip(loaded).take(size.into()) {
            *to = *from;
        }
        u64::from_le_bytes(value)
    }

    /// Serve a store of `size` bytes. Any but a 64-bit one to [`DOORBELL`] is
    /// logged and has no other effect.
    pub fn mmio_write(&mut self, memory: &impl GuestMemory, offset: u64, size: u8, value: u64) {
        if (offset, size) == (DOORBELL, 8) {
            self.status = self.ring_doorbell(memory, value);
            return;
        }
        self.observe(
            TapEventKind::Tamper,
            json!({"attempt": "mmio_write", "offset": offset, "size": size, "value": value}),
        );
    }

    /// Log something the host noticed or did. Returns the sequence number, or
    /// `None` if the log is full, in which case it is counted as lost.
    ///
    /// The event is the text of `payload`. What it means is up to whoever logs it and
    /// whoever reads the log: the device prescribes no format.
    pub fn observe(&mut self, kind: TapEventKind, payload: impl fmt::Display) -> Option<u64> {
        self.ring.push_host(kind, payload.to_string().into_bytes())
    }

    /// Like [`Self::observe`], for observations in a binary format.
    pub fn record(&mut self, kind: TapEventKind, payload: Vec<u8>) -> Option<u64> {
        self.ring.push_host(kind, payload)
    }

    /// How many more calls of [`Self::observe`] are going to succeed.
    pub fn room(&self) -> usize {
        self.ring.room()
    }

    /// Take the events logged so far. See [`TapRing::drain`].
    pub fn drain(&mut self) -> Vec<TapEvent> {
        self.ring.drain()
    }

    /// The events not drained yet, oldest first.
    pub fn events(&self) -> impl Iterator<Item = &TapEvent> {
        self.ring.events()
    }

    /// Hash of the last event ever logged.
    pub fn head(&self) -> Sha256Digest {
        self.ring.head()
    }

    /// The events lost since the last drain because the log was full.
    pub fn loss(&self) -> Loss {
        self.ring.loss()
    }

    fn ring_doorbell(&mut self, memory: &impl GuestMemory, descriptor: u64) -> u64 {
        let mut header = [0; 8];
        let payload = descriptor.checked_add(header.len() as u64);
        let (Some(payload), true) = (payload, memory.read(descriptor, &mut header)) else {
            return self.deny("the descriptor is not in RAM", descriptor, 0);
        };
        let [k0, k1, k2, k3, l0, l1, l2, l3] = header;
        let kind = u32::from_le_bytes([k0, k1, k2, k3]);
        let len = u32::from_le_bytes([l0, l1, l2, l3]);
        self.emit(memory, kind.into(), payload, len.into())
    }

    fn emit(&mut self, memory: &impl GuestMemory, kind: u64, ipa: u64, len: u64) -> u64 {
        let kind = match kind {
            EXEC => TapEventKind::Exec,
            MUTATION => TapEventKind::Mutation,
            EGRESS => TapEventKind::Egress,
            LIFECYCLE | DENIED | TAMPER => {
                self.observe(
                    TapEventKind::Tamper,
                    json!({"attempt": "forge", "kind": kind}),
                );
                return FORBIDDEN;
            }
            _ => return self.deny("the kind is unknown", ipa, len),
        };
        if len > MAX_PAYLOAD {
            return self.deny("the payload is too long", ipa, len);
        }
        let mut payload = vec![0; len as usize];
        if !payload.is_empty() && !memory.read(ipa, &mut payload) {
            return self.deny("the payload is not in RAM", ipa, len);
        }
        self.ring.push_guest(kind, payload).unwrap_or(FULL)
    }

    fn deny(&mut self, reason: &str, ipa: u64, len: u64) -> u64 {
        self.observe(
            TapEventKind::Denied,
            json!({"denied": "emit", "reason": reason, "ipa": ipa, "len": len}),
        );
        INVALID
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ivm_proto::verify_tap_events;

    /// RAM that starts at address 0x1000.
    struct Ram(Vec<u8>);

    impl GuestMemory for Ram {
        fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
            let source = ipa
                .checked_sub(0x1000)
                .and_then(|start| self.0.get(start as usize..)?.get(..buf.len()));
            source.map(|s| buf.copy_from_slice(s)).is_some()
        }
    }

    fn tap() -> VirtioTap {
        VirtioTap::new(VmId::new("vm").unwrap(), 64)
    }

    fn emit(tap: &mut VirtioTap, ram: &Ram, kind: u64, ipa: u64, len: u64) -> u64 {
        tap.hypercall(ram, &[EMIT, kind, ipa, len, 0, 0, 0, 0])
    }

    #[test]
    fn requests_at_the_limits_are_logged_and_those_beyond_denied() {
        let mut tap = tap();
        let ram = Ram(vec![7; 8192]);
        let end = 0x1000 + 8192;
        assert_eq!(emit(&mut tap, &ram, EXEC, 0x1000, MAX_PAYLOAD), 0);
        assert_eq!(emit(&mut tap, &ram, EGRESS, end - 1, 1), 1);
        assert_eq!(emit(&mut tap, &ram, MUTATION, 0, 0), 2);
        let bad = [
            (EXEC, 0x1000, MAX_PAYLOAD + 1),
            (EXEC, 0x1000, u64::MAX),
            (EXEC, end - 1, 2),
            (EXEC, u64::MAX, 2),
            (0, 0x1000, 1),
            (TAMPER + 1, 0x1000, 1),
        ];
        for (kind, ipa, len) in bad {
            assert_eq!(emit(&mut tap, &ram, kind, ipa, len), INVALID);
        }
        let log = tap.drain();
        assert_eq!(verify_tap_events(&log), Ok(()));
        assert_eq!(log[0].payload, [7; MAX_PAYLOAD as usize]);
        assert_eq!(log.len(), 3 + bad.len());
        assert!(log[3..].iter().all(|e| e.kind == TapEventKind::Denied));
    }

    #[test]
    fn doorbell_takes_a_descriptor_and_reports_the_result() {
        let mut tap = tap();
        let mut descriptor = vec![0; 16];
        descriptor.extend(2u32.to_le_bytes());
        descriptor.extend(3u32.to_le_bytes());
        descriptor.extend(b"abc");
        let ram = Ram(descriptor);
        tap.observe(TapEventKind::Lifecycle, json!("boot"));
        tap.mmio_write(&ram, DOORBELL, 8, 0x1010);
        assert_eq!(tap.mmio_read(STATUS, 8), 1);
        for bad in [0x1014, 0x5000, u64::MAX - 7, u64::MAX] {
            tap.mmio_write(&ram, DOORBELL, 8, bad);
            assert_eq!(tap.mmio_read(STATUS, 8), INVALID, "{bad:#x}");
        }
        let log = tap.drain();
        assert_eq!(log.len(), 6);
        assert_eq!(log[1].kind, TapEventKind::Mutation);
        assert_eq!(log[1].payload, b"abc");
    }

    #[test]
    fn no_store_but_the_doorbell_changes_a_register() {
        let mut tap = tap();
        let ram = Ram(vec![0; 64]);
        assert_eq!(emit(&mut tap, &ram, EXEC, 0x1000, 4), 0);
        let mut stores = 0;
        for offset in (0..0x48).chain([SIZE - 1]) {
            for size in [1, 2, 4, 8] {
                if (offset, size) == (DOORBELL, 8) {
                    continue;
                }
                tap.mmio_write(&ram, offset, size, 0xff);
                stores += 1;
                assert_eq!(tap.mmio_read(COUNT, 8), 1 + stores);
                assert_eq!(tap.mmio_read(STATUS, 8), 0);
                assert_eq!(tap.mmio_read(MAGIC, 4), u64::from(MAGIC_VALUE));
                let room = 48 - tap.events().count() as u64;
                assert_eq!(tap.mmio_read(ROOM, 8), room);
                let head = tap.head().0;
                assert_eq!(tap.events().last().unwrap().hash.0, head);
                for (n, word) in head.chunks(8).enumerate() {
                    let word = u64::from_le_bytes(word.try_into().unwrap());
                    assert_eq!(tap.mmio_read(HEAD + 8 * n as u64, 8), word);
                }
                let log = tap.drain();
                assert_eq!(log.last().unwrap().kind, TapEventKind::Tamper);
            }
        }
        // Loads stay within the registers, however they are aligned.
        let room = tap.mmio_read(ROOM, 8);
        let last = u64::from(tap.head().0[31]);
        assert_eq!(tap.mmio_read(HEAD + 31, 8), last | room << 8);
        assert_eq!(tap.mmio_read(ROOM + 7, 8), 0);
        assert_eq!(tap.mmio_read(SIZE - 1, 8), 0);
    }

    #[test]
    fn a_guest_knows_how_much_it_can_still_log() {
        let mut tap = VirtioTap::new(VmId::new("vm").unwrap(), 8);
        let ram = Ram(vec![0; 64]);
        for left in (0..6).rev() {
            assert!(emit(&mut tap, &ram, EXEC, 0x1000, 4) < 6);
            assert_eq!(tap.mmio_read(ROOM, 8), left);
        }
        assert_eq!(emit(&mut tap, &ram, EXEC, 0x1000, 4), FULL);
        // The host can use the rest, which is no news to the guest.
        assert!(
            tap.observe(TapEventKind::Lifecycle, json!("still"))
                .is_some()
        );
        assert_eq!(tap.mmio_read(ROOM, 8), 0);
        tap.drain();
        // One is for the event that says how many were lost.
        assert_eq!(tap.mmio_read(ROOM, 8), 5);
        assert!(emit(&mut tap, &ram, EXEC, 0x1000, 4) > 6);
    }

    #[test]
    fn observations_are_logged_as_the_text_that_they_are() {
        let mut tap = tap();
        tap.observe(TapEventKind::Lifecycle, "no format at all");
        tap.observe(TapEventKind::Lifecycle, format_args!("{:#x}", 255));
        let log = tap.drain();
        assert_eq!(log[0].payload, b"no format at all");
        assert_eq!(log[1].payload, b"0xff");
    }

    #[test]
    fn window_has_exact_bounds() {
        assert_eq!(offset(BASE), Some(0));
        assert_eq!(offset(BASE + SIZE - 1), Some(SIZE - 1));
        assert_eq!(offset(BASE - 1), None);
        assert_eq!(offset(BASE + SIZE), None);
    }
}
