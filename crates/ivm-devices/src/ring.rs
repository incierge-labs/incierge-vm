// SPDX-License-Identifier: Apache-2.0
//! The host-owned, hash-chained ring buffer behind the tap.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use ivm_proto::{Sha256Digest, TapEvent, TapEventKind, VmId, link_tap_event};
use serde_json::json;

/// Events that were refused because the ring was full.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Loss {
    /// Events the guest emitted. It was told that they were refused.
    pub guest: u64,
    /// Observations of the host, such as tamper attempts.
    pub host: u64,
}

/// A bounded queue of [`TapEvent`]s in host memory.
///
/// It never overwrites an event: a guest could otherwise erase its traces by
/// emitting more. Slots become free only when the host [drains](Self::drain)
/// them. The chain continues across drains, so the drained batches, put
/// together, verify as one log.
///
/// The last quarter of the slots is reserved for observations of the host, so
/// that a guest cannot hide what it does next by filling the ring. What does
/// not fit even so is counted, and the count is chained on the next drain.
#[derive(Debug)]
pub struct TapRing {
    vm: VmId,
    events: VecDeque<TapEvent>,
    capacity: usize,
    next_seq: u64,
    head: Sha256Digest,
    loss: Loss,
}

impl TapRing {
    /// # Panics
    /// If `capacity < 2`: guest and host need a slot each.
    pub fn new(vm: VmId, capacity: usize) -> Self {
        assert!(capacity >= 2, "a tap ring has at least two slots");
        Self {
            vm,
            events: VecDeque::new(),
            capacity,
            next_seq: 0,
            head: Sha256Digest::ZERO,
            loss: Loss::default(),
        }
    }

    /// Append an event on behalf of the guest. Returns its sequence number, or
    /// `None` if there is no slot for it.
    pub(crate) fn push_guest(&mut self, kind: TapEventKind, payload: Vec<u8>) -> Option<u64> {
        if self.guest_room() == 0 {
            self.loss.guest += 1;
            return None;
        }
        Some(self.append(kind, payload))
    }

    /// Append an observation of the host. Returns its sequence number, or
    /// `None` if there is no slot for it.
    pub fn push_host(&mut self, kind: TapEventKind, payload: Vec<u8>) -> Option<u64> {
        if self.events.len() >= self.capacity {
            self.loss.host += 1;
            return None;
        }
        Some(self.append(kind, payload))
    }

    /// Take all events out, oldest first. If any were refused since the last
    /// drain, an event that says how many is the first of the next batch.
    pub fn drain(&mut self) -> Vec<TapEvent> {
        let drained = self.events.drain(..).collect();
        let loss = std::mem::take(&mut self.loss);
        if loss != Loss::default() {
            let payload = json!({"lost": {"guest": loss.guest, "host": loss.host}});
            self.append(TapEventKind::Denied, payload.to_string().into_bytes());
        }
        drained
    }

    /// The events not drained yet, oldest first.
    pub fn events(&self) -> impl Iterator<Item = &TapEvent> {
        self.events.iter()
    }

    /// Hash of the last event ever appended, or [`Sha256Digest::ZERO`].
    pub fn head(&self) -> Sha256Digest {
        self.head
    }

    /// How many events were ever appended.
    pub fn count(&self) -> u64 {
        self.next_seq
    }

    /// How many observations of the host there are slots for.
    pub fn room(&self) -> usize {
        self.capacity - self.events.len()
    }

    /// How many events of the guest there are slots for.
    pub(crate) fn guest_room(&self) -> usize {
        let reserved = self.capacity.div_ceil(4);
        (self.capacity - reserved).saturating_sub(self.events.len())
    }

    /// The events refused since the last drain.
    pub fn loss(&self) -> Loss {
        self.loss
    }

    fn append(&mut self, kind: TapEventKind, payload: Vec<u8>) -> u64 {
        let seq = self.next_seq;
        let event = link_tap_event(&self.vm, seq, self.head, kind, payload, now_unix_ms());
        self.head = event.hash;
        self.next_seq += 1;
        self.events.push_back(event);
        seq
    }
}

fn now_unix_ms() -> u64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ivm_proto::verify_tap_events;

    fn ring(capacity: usize) -> TapRing {
        TapRing::new(VmId::new("vm").unwrap(), capacity)
    }

    #[test]
    fn chain_continues_across_drains() {
        let mut ring = ring(4);
        let mut log = Vec::new();
        for i in 0..10u8 {
            assert_eq!(ring.push_guest(TapEventKind::Exec, vec![i]), Some(i.into()));
            if i % 3 == 2 {
                log.extend(ring.drain());
            }
        }
        log.extend(ring.drain());
        assert_eq!(verify_tap_events(&log), Ok(()));
        let payloads: Vec<_> = log.iter().map(|e| e.payload[0]).collect();
        assert_eq!(payloads, (0..10).collect::<Vec<_>>());
        assert_eq!(log.last().unwrap().hash, ring.head());

        // Control: a batch that goes missing breaks the chain.
        log.drain(3..6);
        assert!(verify_tap_events(&log).is_err());
    }

    #[test]
    fn flooding_neither_evicts_events_nor_hides_what_follows() {
        let mut ring = ring(8);
        ring.push_guest(TapEventKind::Exec, b"evidence".to_vec());
        let accepted = (0..100)
            .filter(|_| ring.push_guest(TapEventKind::Exec, vec![]).is_some())
            .count();
        assert_eq!(accepted, 5, "two of the eight slots are reserved");
        for _ in 0..3 {
            ring.push_host(TapEventKind::Tamper, vec![]);
        }
        assert_eq!(ring.loss(), Loss { guest: 95, host: 1 });

        let mut log = ring.drain();
        assert_eq!(log.len(), 8);
        assert_eq!(log[0].payload, b"evidence");
        assert!(log[6..].iter().all(|e| e.kind == TapEventKind::Tamper));

        // The loss itself is on the record, once.
        assert_eq!(ring.loss(), Loss::default());
        log.extend(ring.drain());
        assert_eq!(log.len(), 9);
        assert_eq!(log[8].kind, TapEventKind::Denied);
        assert_eq!(log[8].payload, br#"{"lost":{"guest":95,"host":1}}"#);
        assert_eq!(verify_tap_events(&log), Ok(()));
        assert!(ring.drain().is_empty());
    }
}
