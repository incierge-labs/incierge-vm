// SPDX-License-Identifier: Apache-2.0
//! The hash chain linking the [`TapEvent`]s of one VM.
//!
//! Each event's hash covers all its other fields, including the hash of its
//! predecessor. The chain is unkeyed: it proves that a log is internally
//! consistent, not who wrote it. Truncation is detected by comparing the last
//! hash with a trusted head, such as [`ExecReceipt::tap_head`].
//!
//! [`ExecReceipt::tap_head`]: crate::types::ExecReceipt::tap_head

use sha2::{Digest, Sha256};

use crate::types::{Sha256Digest, TapEvent, TapEventKind, VmId};

/// An append-only, in-memory tap log for one VM.
#[derive(Debug)]
pub struct TapChain {
    vm: VmId,
    events: Vec<TapEvent>,
}

impl TapChain {
    pub fn new(vm: VmId) -> Self {
        Self {
            vm,
            events: Vec::new(),
        }
    }

    /// Append an event and return the new head.
    pub fn append(
        &mut self,
        kind: TapEventKind,
        payload: Vec<u8>,
        at_unix_ms: u64,
    ) -> Sha256Digest {
        let seq = self.events.len() as u64;
        let event = link_tap_event(&self.vm, seq, self.head(), kind, payload, at_unix_ms);
        let head = event.hash;
        self.events.push(event);
        head
    }

    /// Hash of the last event, or [`Sha256Digest::ZERO`] if there is none.
    pub fn head(&self) -> Sha256Digest {
        self.events.last().map_or(Sha256Digest::ZERO, |e| e.hash)
    }

    /// Events with `seq >= from_seq`.
    pub fn since(&self, from_seq: u64) -> &[TapEvent] {
        let start = usize::try_from(from_seq).unwrap_or(usize::MAX);
        self.events.get(start..).unwrap_or_default()
    }
}

/// Make the event that follows the one with hash `prev`, for logs that do not
/// keep all their events in memory as [`TapChain`] does.
pub fn link_tap_event(
    vm: &VmId,
    seq: u64,
    prev: Sha256Digest,
    kind: TapEventKind,
    payload: Vec<u8>,
    at_unix_ms: u64,
) -> TapEvent {
    let mut event = TapEvent {
        vm: vm.clone(),
        seq,
        at_unix_ms,
        kind,
        payload,
        prev,
        hash: Sha256Digest::ZERO,
    };
    event.hash = event_hash(&event);
    event
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("tap chain is broken at event {seq}")]
pub struct BrokenTapChain {
    pub seq: u64,
}

/// Verify a contiguous run of events of one VM, as returned by `tap_read`.
/// A run starting at `seq` 0 must also start the chain.
pub fn verify_tap_events(events: &[TapEvent]) -> Result<(), BrokenTapChain> {
    let mut previous: Option<&TapEvent> = None;
    for event in events {
        let linked = match previous {
            Some(p) => {
                event.vm == p.vm && Some(event.seq) == p.seq.checked_add(1) && event.prev == p.hash
            }
            None => event.seq != 0 || event.prev == Sha256Digest::ZERO,
        };
        if !linked || event.hash != event_hash(event) {
            return Err(BrokenTapChain { seq: event.seq });
        }
        previous = Some(event);
    }
    Ok(())
}

fn event_hash(event: &TapEvent) -> Sha256Digest {
    let kind: &[u8] = match event.kind {
        TapEventKind::Lifecycle => b"lifecycle",
        TapEventKind::Exec => b"exec",
        TapEventKind::Mutation => b"mutation",
        TapEventKind::Egress => b"egress",
        TapEventKind::Wag => b"wag",
        TapEventKind::Denied => b"denied",
        TapEventKind::Tamper => b"tamper",
    };
    let mut hasher = Sha256::new();
    // Length prefixes keep adjacent variable-length fields unambiguous.
    for field in [event.vm.as_str().as_bytes(), kind, &event.payload] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.update(event.seq.to_le_bytes());
    hasher.update(event.at_unix_ms.to_le_bytes());
    hasher.update(event.prev.0);
    Sha256Digest(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain() -> TapChain {
        let mut chain = TapChain::new(VmId::new("vm").unwrap());
        for i in 0..4u8 {
            chain.append(TapEventKind::Exec, vec![i], 1000 + u64::from(i));
        }
        chain
    }

    #[test]
    fn intact_runs_verify_and_since_selects_by_seq() {
        let chain = chain();
        assert_eq!(verify_tap_events(chain.since(0)), Ok(()));
        let tail = chain.since(2);
        assert_eq!(tail.iter().map(|e| e.seq).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(verify_tap_events(tail), Ok(()));
        assert_eq!(tail.last().unwrap().hash, chain.head());
        assert!(chain.since(4).is_empty());
        assert!(chain.since(u64::MAX).is_empty());
    }

    #[test]
    fn any_edit_reorder_or_removal_is_detected() {
        let good = chain().since(0).to_vec();
        let edits: [fn(&mut Vec<TapEvent>); 9] = [
            |e| e[1].payload = b"x".to_vec(),
            |e| e[1].kind = TapEventKind::Denied,
            |e| e[1].at_unix_ms += 1,
            |e| e[1].vm = VmId::new("other").unwrap(),
            |e| e[1].seq = 7,
            |e| e[1].prev = Sha256Digest::ZERO,
            |e| e.swap(1, 2),
            |e| drop(e.remove(1)),
            // Rehashing the edited event only moves the break to its successor.
            |e| {
                e[1].payload = b"x".to_vec();
                e[1].hash = event_hash(&e[1]);
            },
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut events = good.clone();
            edit(&mut events);
            assert!(verify_tap_events(&events).is_err(), "edit {i} undetected");
        }
        // A chain that claims to start at 0 cannot hang off something earlier.
        let mut forged = vec![good[0].clone()];
        forged[0].prev = good[1].hash;
        forged[0].hash = event_hash(&forged[0]);
        assert_eq!(verify_tap_events(&forged), Err(BrokenTapChain { seq: 0 }));
    }
}
