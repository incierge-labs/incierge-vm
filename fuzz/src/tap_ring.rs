// SPDX-License-Identifier: Apache-2.0
//! The log that a guest writes to and must not be able to change.

use ivm_devices::{GuestMemory, Loss, VirtioTap, tap};
use ivm_proto::{TapEventKind, VmId, verify_tap_events};

use crate::Input;

const RAM: u64 = 0x1000;

struct Ram(Vec<u8>);

impl GuestMemory for Ram {
    fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
        let start = ipa.checked_sub(RAM).and_then(|at| usize::try_from(at).ok());
        let source = start.and_then(|at| self.0.get(at..)?.get(..buf.len()));
        source.map(|s| buf.copy_from_slice(s)).is_some()
    }
}

/// Every operation either occupies one slot or contributes to a loss
/// marker. Invalid guest requests are observations made by the host.
struct Model {
    capacity: usize,
    queued: usize,
    lost: Loss,
}

impl Model {
    fn append(&mut self, guest: bool) -> bool {
        let limit = if guest {
            self.capacity * 3 / 4
        } else {
            self.capacity
        };
        if self.queued < limit {
            self.queued += 1;
            true
        } else {
            if guest {
                self.lost.guest += 1;
            } else {
                self.lost.host += 1;
            }
            false
        }
    }
}

fn guest_event(ram: &Ram, kind: u64, ipa: u64, len: u64) -> Option<(TapEventKind, Vec<u8>)> {
    let kind = match kind {
        1 => TapEventKind::Exec,
        2 => TapEventKind::Mutation,
        3 => TapEventKind::Egress,
        _ => return None,
    };
    if len > tap::MAX_PAYLOAD {
        return None;
    }
    let mut payload = vec![0; len as usize];
    (payload.is_empty() || ram.read(ipa, &mut payload)).then_some((kind, payload))
}

fn descriptor(ram: &Ram, address: u64) -> Option<(TapEventKind, Vec<u8>)> {
    let mut header = [0; 8];
    if !ram.read(address, &mut header) {
        return None;
    }
    let kind = u32::from_le_bytes(header[..4].try_into().unwrap());
    let len = u32::from_le_bytes(header[4..].try_into().unwrap());
    guest_event(ram, kind.into(), address.checked_add(8)?, len.into())
}

fn drain(tap: &mut VirtioTap, model: &mut Model) -> Vec<ivm_proto::TapEvent> {
    let queued: Vec<_> = tap.events().cloned().collect();
    assert_eq!(queued.len(), model.queued);
    let lost = std::mem::take(&mut model.lost);
    assert_eq!(tap.loss(), lost, "loss accounting disagrees with attempts");
    model.queued = usize::from(lost != Loss::default());
    let batch = tap.drain();
    assert_eq!(batch, queued);
    assert_eq!(tap.loss(), Default::default());
    let mut next = tap.events();
    if lost.guest != 0 || lost.host != 0 {
        let marker = next.next().expect("loss must be reported");
        assert_eq!(marker.kind, TapEventKind::Denied);
        let counts: serde_json::Value = serde_json::from_slice(&marker.payload).unwrap();
        assert_eq!(counts["lost"]["guest"], lost.guest);
        assert_eq!(counts["lost"]["host"], lost.host);
    }
    assert!(next.next().is_none());
    batch
}

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let capacity = 2 + usize::from(input.u8() % 30);
    let ram = Ram(input.bytes(64).to_vec());
    let mut tap = VirtioTap::new(VmId::new("vm").unwrap(), capacity);
    let mut model = Model {
        capacity,
        queued: 0,
        lost: Loss::default(),
    };
    let mut log = Vec::new();
    let mut accepted = Vec::new();
    while !input.is_empty() {
        let step = input.u8();
        let queued = model.queued;
        let seq = (log.len() + queued) as u64;
        match step % 5 {
            0 | 1 => {
                let (kind, ipa, len) = (input.u8() % 9, RAM + u64::from(input.u8()), input.u8());
                let extra = if step & 0x80 != 0 { input.u64() } else { 0 };
                let (ipa, len) = (ipa.wrapping_add(extra), u64::from(len) | extra);
                let before = tap.loss();
                let result = tap.hypercall(&ram, &[tap::EMIT, kind.into(), ipa, len, 0, 0, 0, 0]);
                let wanted = guest_event(&ram, kind.into(), ipa, len);
                let fits = model.append(wanted.is_some());
                if let Some((logged_as, wanted)) = wanted
                    && fits
                {
                    assert_eq!(result, log.len() as u64 + queued as u64);
                    accepted.push((result, logged_as, wanted));
                } else {
                    // An error, which no sequence number can be taken for.
                    assert!(result > u64::MAX - 4096, "{result:#x}");
                    let after = tap.loss();
                    assert!(tap.events().count() > queued || after != before);
                }
            }
            2 => {
                let payload = input.bytes(4).to_vec();
                let fits = model.append(false);
                let result = tap.record(TapEventKind::Lifecycle, payload.clone());
                assert_eq!(result, fits.then_some(seq));
                if fits {
                    accepted.push((seq, TapEventKind::Lifecycle, payload));
                }
            }
            3 => {
                let (offset, size, value) = (input.u8().into(), 1 << (step >> 6), input.u64());
                tap.mmio_write(&ram, offset, size, value);
                let wanted = if (offset, size) == (tap::DOORBELL, 8) {
                    descriptor(&ram, value)
                } else {
                    None
                };
                let fits = model.append(wanted.is_some());
                if let Some((kind, payload)) = wanted {
                    let result = tap.mmio_read(tap::STATUS, 8);
                    assert_eq!(result, if fits { seq } else { tap::FULL });
                    if fits {
                        accepted.push((seq, kind, payload));
                    }
                }
            }
            _ => log.extend(drain(&mut tap, &mut model)),
        }
        assert_eq!(tap.loss(), model.lost);
        assert_eq!(tap.events().count(), model.queued);
        assert!(tap.events().count() <= capacity);
        assert_eq!(
            tap.mmio_read(tap::COUNT, 8),
            (log.len() + tap.events().count()) as u64
        );
    }
    log.extend(drain(&mut tap, &mut model));
    log.extend(drain(&mut tap, &mut model));
    assert_eq!(tap.events().count(), 0);
    assert_eq!(tap.mmio_read(tap::COUNT, 8), log.len() as u64);
    // Nothing is gone or changed, and what the guest was told is so.
    assert_eq!(verify_tap_events(&log), Ok(()));
    assert!(log.iter().zip(0..).all(|(event, n)| event.seq == n));
    for (seq, kind, payload) in accepted {
        let event = &log[seq as usize];
        assert_eq!((event.kind, &event.payload), (kind, &payload));
    }
    // Control: the same check notices any event that is altered.
    if let Some(event) = log.first_mut() {
        event.payload.push(0);
        assert!(verify_tap_events(&log).is_err());
    }
}

#[test]
fn host_suffix_and_deferred_loss_are_both_drained() {
    let mut data = vec![0; 65];
    data.extend([2, 1, 2, 3, 4, 2, 5, 6, 7, 8]);
    check(&data);
    data.extend([2, 9, 10, 11, 12]);
    check(&data);
}

#[test]
fn reserved_slots_and_both_sources_of_loss_survive_multiple_drains() {
    let mut data = vec![0; 65];
    data.extend([0, 1, 0, 0, 0, 1, 0, 0]);
    data.extend([2, 1, 2, 3, 4, 2, 5, 6, 7, 8, 4]);
    // The deferred marker takes the guest slot, leaving one host slot.
    data.extend([0, 2, 0, 0, 2, 9, 10, 11, 12, 4]);
    check(&data);
}

#[test]
#[should_panic(expected = "loss accounting disagrees with attempts")]
fn a_silently_dropped_host_record_is_detected() {
    let mut tap = VirtioTap::new(VmId::new("vm").unwrap(), 2);
    let mut model = Model {
        capacity: 2,
        queued: 0,
        lost: Loss::default(),
    };
    for payload in [1, 2] {
        assert!(model.append(false));
        tap.record(TapEventKind::Lifecycle, vec![payload]).unwrap();
    }
    // Omit the third attempt on the device side alone.
    assert!(!model.append(false));
    drain(&mut tap, &mut model);
}
