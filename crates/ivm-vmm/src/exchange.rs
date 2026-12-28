// SPDX-License-Identifier: Apache-2.0
//! Forking a machine into other processes.
//!
//! macOS gives a process one hardware VM, so branches that are to run at the same
//! time need a process each. The process that has the machine offers a frozen copy
//! of its RAM, as Mach memory entries, to the processes that are named, and each of
//! them maps it copy-on-write. No page is copied before it is written to, and
//! nobody can write to the pages that are shared.
//!
//! What is not RAM travels in the [`RamTicket`], by whatever way the processes talk
//! to each other. The ticket is of no use to a process that it was not made for.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use ivm_proto::{Sha256Digest, random_hex};
use serde::{Deserialize, Serialize};

use crate::checkpoint::{MachineDescriptor, VmCheckpoint};
use crate::error::{Error, Result};
use crate::mach::{self, Listener, MAX_ENTRIES, MemoryEntry, Stopper, Wanted};

/// How long the other process may take to answer.
const TIMEOUT_MS: u32 = 10_000;

/// Everything about a machine on offer but its RAM, and where to get that.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RamTicket {
    service: String,
    id: u64,
    machine: MachineDescriptor,
}

impl RamTicket {
    /// For [`RamExchange::withdraw`].
    pub fn id(&self) -> u64 {
        self.id
    }
}

struct Offer {
    /// Process IDs.
    to: Vec<u32>,
    /// Of the machine that this is the RAM of. Regions of another one can be as long.
    machine: Sha256Digest,
    entries: Vec<MemoryEntry>,
    /// What the entries refer to. Nobody writes to it.
    _ram: VmCheckpoint,
}

#[derive(Default)]
struct Offers {
    next: u64,
    open: HashMap<u64, Offer>,
}

/// Offers RAM to other processes, until it is dropped.
pub struct RamExchange {
    service: String,
    offers: Arc<Mutex<Offers>>,
    stopper: Stopper,
    thread: Option<JoinHandle<()>>,
}

fn lock(offers: &Mutex<Offers>) -> MutexGuard<'_, Offers> {
    offers.lock().unwrap_or_else(PoisonError::into_inner)
}

impl RamExchange {
    pub fn open() -> Result<Self> {
        let service = format!("jp.incierge.ivm.ram.{}", random_hex());
        let listener = Listener::open(&service)?;
        let stopper = listener.stopper();
        let offers = Arc::<Mutex<Offers>>::default();
        let shared = Arc::clone(&offers);
        let thread = thread::Builder::new()
            .name("ivm-ram-exchange".into())
            .spawn(move || {
                // Fails only if the port is broken, and then nobody gets RAM.
                let _ = listener.serve(|process, wanted, hand_over| {
                    let offers = lock(&shared);
                    let offer = offers.open.get(&wanted.id);
                    let is_for =
                        |o: &&Offer| o.to.contains(&process) && o.machine == wanted.machine;
                    if let Some(offer) = offer.filter(is_for) {
                        hand_over(&offer.entries);
                    }
                });
            })
            .map_err(Error::Allocation)?;
        Ok(Self {
            service,
            offers,
            stopper,
            thread: Some(thread),
        })
    }

    /// Let the processes `to` have copies of `checkpoint`, until
    /// [`Self::withdraw`]. They keep what they have got.
    ///
    /// The caller must know that these processes exist: another could get the ID
    /// of one that has ended.
    pub fn offer(&self, checkpoint: &VmCheckpoint, to: &[u32]) -> Result<RamTicket> {
        // Whoever gets it checks the same, so it is better to know now.
        let machine = checkpoint.descriptor();
        machine.check()?;
        // The entries are of a copy that nobody else has. The caller can thaw the checkpoint,
        // and write to its pages, as long as the offer is open.
        let ram = checkpoint.duplicate()?;
        let entries = ram.memory_entries()?;
        if entries.len() > MAX_ENTRIES {
            let why = format!("it has more than {MAX_ENTRIES} regions of RAM");
            return Err(Error::InvalidCheckpoint(why));
        }
        // The reply without any entries is the refusal.
        if entries.is_empty() {
            return Err(Error::InvalidCheckpoint("it has no RAM".into()));
        }
        let offer = Offer {
            to: to.to_vec(),
            machine: machine.digest()?,
            entries,
            _ram: ram,
        };
        let mut offers = lock(&self.offers);
        let id = offers.next;
        offers.next += 1;
        offers.open.insert(id, offer);
        Ok(RamTicket {
            service: self.service.clone(),
            id,
            machine,
        })
    }

    /// Give it to nobody any more.
    pub fn withdraw(&self, id: u64) {
        lock(&self.offers).open.remove(&id);
    }
}

impl Drop for RamExchange {
    fn drop(&mut self) {
        // Otherwise the thread would never end.
        if self.stopper.stop().is_ok()
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
    }
}

/// Get the machine that a [`RamExchange`] of another process, or of this one,
/// offers to this process. Fails with [`Error::NotOffered`] if the ticket describes any
/// other machine than the one whose RAM it is for.
pub fn adopt(ticket: &RamTicket) -> Result<VmCheckpoint> {
    let wanted = Wanted {
        id: ticket.id,
        machine: ticket.machine.digest()?,
    };
    let entries = mach::request(&ticket.service, &wanted, TIMEOUT_MS)?;
    VmCheckpoint::from_entries(&ticket.machine, &entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::tests::checkpoint;
    use crate::mandate::MAX_SAVED_EPOCH;

    #[test]
    fn what_becomes_of_the_original_does_not_change_an_offer() {
        const AT: u64 = 0x4000_0000;
        let exchange = RamExchange::open().unwrap();
        let original = checkpoint();
        let ticket = exchange.offer(&original, &[std::process::id()]).unwrap();
        let early = adopt(&ticket).unwrap();
        let mut machine = original.thaw();
        machine.write(AT, b"gone").unwrap();
        let mut contents = [0; 4];
        for adopted in [early, adopt(&ticket).unwrap()] {
            adopted.read(AT, &mut contents).unwrap();
            assert_eq!(&contents, b"kept");
        }
        // Control: the machine itself has changed.
        machine.read(AT, &mut contents).unwrap();
        assert_eq!(&contents, b"gone");
    }

    #[test]
    fn a_machine_does_not_get_the_ram_of_another() {
        let exchange = RamExchange::open().unwrap();
        let to = [std::process::id()];
        let offer = || {
            let ticket = exchange.offer(&checkpoint(), &to).unwrap();
            serde_json::to_value(ticket).unwrap()
        };
        let take = |ticket| adopt(&serde_json::from_value(ticket).unwrap());
        // Their regions are the same, and their identities are not.
        let (first, second) = (offer(), offer());
        let mut mixed = first.clone();
        mixed["machine"] = second["machine"].clone();
        assert!(matches!(take(mixed), Err(Error::NotOffered)));
        // Nor does one whose registers were changed on the way.
        let mut changed = first.clone();
        changed["machine"]["regs"][0] = 1.into();
        assert!(matches!(take(changed), Err(Error::NotOffered)));
        // Control: both can be adopted as they are.
        for ticket in [first, second] {
            take(ticket).unwrap();
        }
    }

    #[test]
    fn only_what_can_be_adopted_is_offered() {
        let exchange = RamExchange::open().unwrap();
        let to = [std::process::id()];
        let ticket = exchange.offer(&checkpoint(), &to).unwrap();
        adopt(&ticket).unwrap();
        let empty = checkpoint().without_ram();
        assert!(matches!(
            exchange.offer(&empty, &to),
            Err(Error::InvalidCheckpoint(_))
        ));
        let mut late = checkpoint();
        late.put_in(MAX_SAVED_EPOCH);
        adopt(&exchange.offer(&late, &to).unwrap()).unwrap();
        late.put_in(MAX_SAVED_EPOCH.next());
        assert!(matches!(
            exchange.offer(&late, &to),
            Err(Error::InvalidCheckpoint(_))
        ));
        assert_eq!(lock(&exchange.offers).open.len(), 2);
    }
}
