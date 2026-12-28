// SPDX-License-Identifier: Apache-2.0
//! Which execution of a VM has its rights, and in which epoch it works.
//!
//! There can be several machines that say they are the same VM: the original, and those
//! that were restored from its checkpoints. In this process, at most one of them has the
//! rights of the VM, the last that the host has given them to. Other processes are kept
//! apart by the epoch, which the ledger of the host compares.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use ivm_proto::{Epoch, VmId};

use crate::error::{Error, Result};

type Holders = HashMap<VmId, Arc<AtomicBool>>;

fn holders() -> MutexGuard<'static, Holders> {
    static HOLDERS: LazyLock<Mutex<Holders>> = LazyLock::new(Mutex::default);
    HOLDERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The rights of a VM, until somebody else gets them.
pub(crate) struct Mandate {
    vm: VmId,
    is_valid: Arc<AtomicBool>,
}

impl Mandate {
    /// Take the rights from whoever has them.
    pub fn take(vm: VmId) -> Self {
        let is_valid = Arc::new(AtomicBool::new(true));
        let mut holders = holders();
        if let Some(before) = holders.insert(vm.clone(), Arc::clone(&is_valid)) {
            // While the lock is held: if the one before is dropped now, it must not believe
            // that the entry is still its own.
            before.store(false, Ordering::Relaxed);
        }
        drop(holders);
        Self { vm, is_valid }
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid.load(Ordering::Relaxed)
    }
}

impl Drop for Mandate {
    fn drop(&mut self) {
        let mut holders = holders();
        // Nobody gets them back who has lost them before.
        if self.is_valid() {
            holders.remove(&self.vm);
        }
    }
}

/// The latest epoch that this process has seen, but for those in [`LATE`].
static LATEST: AtomicU64 = AtomicU64::new(0);

/// The latest one after an epoch that only a file or another process can have had, as it is
/// later than all that the host may assign and all that this process has come up with. Such a
/// machine must not take the epochs away that all others need, so it gets one after
/// [`LATE_FROM`]. [`LATEST`] never gets there, and no epoch is given to two machines.
static LATE: AtomicU64 = AtomicU64::new(0);

/// Later ones are not accepted from files, as there would soon be no more. A copy of a machine
/// that is in this very epoch still gets a later one, and can run, but no checkpoint can be
/// taken of it, see [`check_savable`].
pub(crate) const MAX_SAVED_EPOCH: Epoch = Epoch(u64::MAX / 2);

/// Later ones are not accepted from the host. All that [`epoch_after`] returns are later than
/// what the host has assigned to any machine, and it has to be possible to save them: there is
/// room for 2^61 of them before [`LATE_FROM`], and for as many after it.
pub(crate) const MAX_ASSIGNED_EPOCH: Epoch = Epoch(MAX_SAVED_EPOCH.0 / 2);

/// Divides what is between the two above. [`LATEST`] is at most [`MAX_ASSIGNED_EPOCH`] and one
/// more for each copy of a machine, so it stays below this.
const LATE_FROM: Epoch =
    Epoch(MAX_ASSIGNED_EPOCH.0 + (MAX_SAVED_EPOCH.0 - MAX_ASSIGNED_EPOCH.0) / 2);

/// Whether the host may assign `epoch`. This has to be known before it is
/// [noted](note_epoch), as that cannot be undone, and affects all machines.
pub(crate) fn check_epoch(epoch: Epoch) -> Result<()> {
    if epoch > MAX_ASSIGNED_EPOCH {
        return Err(Error::EpochTooLate(epoch));
    }
    Ok(())
}

/// Whether others would accept a checkpoint of a machine in `epoch`. If not, there must not be
/// one: whoever has it could neither save nor offer it.
pub(crate) fn check_savable(epoch: Epoch) -> Result<()> {
    if epoch > MAX_SAVED_EPOCH {
        return Err(Error::EpochTooLate(epoch));
    }
    Ok(())
}

/// The host has assigned `epoch`, so [`epoch_after`] does not return it any more.
pub(crate) fn note_epoch(epoch: Epoch) {
    LATEST.fetch_max(epoch.0, Ordering::Relaxed);
}

/// One that is later than `epoch` and all that are known. The host assigns epochs from
/// its ledger, but until it has, no copy may work under the epoch of its original.
pub(crate) fn epoch_after(epoch: Epoch) -> Epoch {
    successor(&LATEST, &LATE, epoch)
}

fn successor(latest: &AtomicU64, late: &AtomicU64, epoch: Epoch) -> Epoch {
    let is_known = epoch.0 <= latest.load(Ordering::Relaxed);
    if epoch <= MAX_ASSIGNED_EPOCH || is_known {
        next_after(latest, epoch)
    } else {
        next_after(late, epoch.max(LATE_FROM))
    }
}

/// # Panics
/// If there is no later one. To begin again would give a copy the epoch of another machine.
fn next_after(latest: &AtomicU64, epoch: Epoch) -> Epoch {
    let mut last = latest.fetch_max(epoch.0, Ordering::Relaxed).max(epoch.0);
    loop {
        let next = last.checked_add(1).expect("epochs do not run out");
        match latest.compare_exchange_weak(last, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Epoch(next),
            Err(actual) => last = actual,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_execution_at_a_time_has_the_rights() {
        let vm = VmId::mint();
        let first = Mandate::take(vm.clone());
        let other = Mandate::take(VmId::mint());
        assert!(first.is_valid());
        let second = Mandate::take(vm.clone());
        assert!(!first.is_valid() && second.is_valid());
        assert!(other.is_valid(), "that is of another VM");
        // Whoever has lost them does not take them along, nor get them back.
        drop(first);
        let third = Mandate::take(vm.clone());
        assert!(!second.is_valid());
        drop(third);
        assert!(!second.is_valid());
        assert!(!holders().contains_key(&vm));
    }

    #[test]
    fn whoever_loses_the_rights_does_not_unregister_the_next_one() {
        let vm = VmId::mint();
        for round in 0..2000 {
            let first = Mandate::take(vm.clone());
            let start = std::sync::Barrier::new(2);
            let second = std::thread::scope(|scope| {
                scope.spawn(|| {
                    start.wait();
                    drop(first);
                });
                start.wait();
                Mandate::take(vm.clone())
            });
            assert!(second.is_valid());
            let third = Mandate::take(vm.clone());
            assert!(!second.is_valid() && third.is_valid(), "{round}");
        }
    }

    #[test]
    fn epochs_are_later_than_all_before() {
        let one = epoch_after(Epoch(100));
        let two = epoch_after(Epoch(1));
        assert!(Epoch(100) < one && one < two);
        note_epoch(Epoch(1000));
        assert!(epoch_after(two) > Epoch(1000));
    }

    #[test]
    fn epochs_never_begin_again() {
        // Not the ones of this process, which other tests need.
        let latest = AtomicU64::new(7);
        assert_eq!(next_after(&latest, Epoch(3)), Epoch(8));
        assert_eq!(next_after(&latest, Epoch(u64::MAX - 1)), Epoch(u64::MAX));
        for _ in 0..2 {
            let next = std::panic::catch_unwind(|| next_after(&latest, Epoch(1)));
            assert!(next.is_err());
            assert_eq!(latest.load(Ordering::Relaxed), u64::MAX);
        }
    }

    #[test]
    fn a_checkpoint_cannot_use_up_the_epochs_of_others() {
        let (latest, late) = (AtomicU64::new(7), AtomicU64::new(0));
        let after = |epoch| successor(&latest, &late, epoch);
        let copies = [(); 3].map(|()| after(MAX_SAVED_EPOCH));
        assert!(MAX_SAVED_EPOCH < copies[0]);
        assert!(copies[0] < copies[1] && copies[1] < copies[2]);
        // So do copies of those.
        assert!(after(copies[0]) > copies[2]);
        assert_eq!(after(Epoch::FIRST), Epoch(8));
        // Control: what the host may assign counts for all, and so does what comes after.
        let next = after(MAX_ASSIGNED_EPOCH);
        assert_eq!(next, MAX_ASSIGNED_EPOCH.next());
        assert_eq!(after(next), next.next());
        assert_eq!(after(Epoch::FIRST), next.next().next());
    }

    #[test]
    fn no_epoch_is_given_twice() {
        let (latest, late) = (AtomicU64::new(0), AtomicU64::new(0));
        let after = |epoch| {
            let next = successor(&latest, &late, epoch);
            assert!(epoch < next && next < MAX_SAVED_EPOCH);
            next
        };
        let last = MAX_ASSIGNED_EPOCH;
        // The second one makes the epoch known that the first one was after.
        let mut given = vec![after(last.next()), after(last), after(last.next())];
        // The same with those that were given, whichever counter they are from.
        for n in 0..100 {
            given.push(after(given[n]));
            given.push(after(Epoch(last.0 + n as u64)));
        }
        let count = given.len();
        given.sort_unstable();
        given.dedup();
        assert_eq!(given.len(), count);
    }

    #[test]
    fn the_host_cannot_use_up_the_epochs() {
        check_epoch(MAX_ASSIGNED_EPOCH).unwrap();
        for epoch in [
            MAX_ASSIGNED_EPOCH.next(),
            MAX_SAVED_EPOCH,
            MAX_SAVED_EPOCH.next(),
            Epoch(u64::MAX),
        ] {
            let refused = check_epoch(epoch);
            assert!(matches!(refused, Err(Error::EpochTooLate(e)) if e == epoch));
        }
        // After the last one that it can assign, others still get epochs that can be saved.
        let latest = AtomicU64::new(MAX_ASSIGNED_EPOCH.0);
        for _ in 0..1000 {
            let next = next_after(&latest, Epoch::FIRST);
            assert!(MAX_ASSIGNED_EPOCH < next && next < MAX_SAVED_EPOCH);
        }
    }
}
