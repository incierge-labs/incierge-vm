// SPDX-License-Identifier: Apache-2.0
//! What belongs to a machine besides its registers and its RAM, and goes with it from
//! and to the hardware.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ivm_devices::generation::{self, Generation};
use ivm_proto::{BranchIdentity, Epoch, ExecutionId, Minted, VmId};
use serde::{Deserialize, Serialize};

use crate::board::{Board, GENERATION_INTERRUPT};
use crate::error::{Error, Result};
use crate::mandate::{Mandate, check_epoch, epoch_after, note_epoch};
use crate::usage::{Quota, Usage};

/// Bytes from the generator of the host, which the hardware seeds.
pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| Error::Randomness(e.to_string()))?;
    Ok(bytes)
}

/// Interrupt lines that the host has raised. The hardware only learns of them when the
/// machine is entered, so no other machine can get them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Raised {
    pub irq: bool,
    pub fiq: bool,
}

/// How many executions a machine knows one by one.
const RECENT: usize = 16;

/// The executions that a machine has its state from. A machine can be saved and restored any
/// number of times, so this must not grow with each: only the latest are kept, and all that
/// were minted before them count as past as well. None of the past is ever forgotten that way.
/// What it costs is that an identity which is older than the last [`RECENT`] executions is
/// refused, also if nobody has used it. The host has to mint one for the machine as it is now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Past {
    /// In order, after places that are not in use yet.
    recent: [Option<Minted>; RECENT],
    /// This and all that were minted earlier are past.
    until: Option<Minted>,
    /// Names that somebody has chosen have no order, so all of them are kept.
    named: BTreeSet<ExecutionId>,
}

impl Past {
    fn contains(&self, id: &ExecutionId) -> bool {
        match Minted::of(id) {
            Some(minted) => self.has(minted),
            None => self.named.contains(id),
        }
    }

    fn has(&self, minted: Minted) -> bool {
        Some(minted) <= self.until || self.recent.contains(&Some(minted))
    }

    fn insert(&mut self, id: &ExecutionId) {
        match Minted::of(id) {
            Some(minted) => self.add(minted),
            None => {
                self.named.insert(id.clone());
            }
        }
    }

    fn add(&mut self, minted: Minted) {
        if self.has(minted) {
            return;
        }
        // Whichever is the earliest now is no longer known by itself.
        let mut earliest = Some(minted);
        if self.recent[0] < earliest {
            std::mem::swap(&mut self.recent[0], &mut earliest);
            self.recent.sort_unstable();
        }
        self.until = self.until.max(earliest);
    }

    fn merge(&mut self, other: &Self) {
        self.until = self.until.max(other.until);
        other.recent.iter().flatten().for_each(|&m| self.add(m));
        self.named.extend(other.named.iter().cloned());
    }
}

/// Exclusions travel with the state, including through saved checkpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lineage {
    restored: BTreeMap<VmId, Epoch>,
    past: Past,
    assigned: BTreeMap<VmId, Epoch>,
    /// What the checkpoint went by that this was moved with last, see [`Machine::depart`]. It
    /// is as impossible as the past, but nothing has ever run by that name. It is later than
    /// the execution that goes on, so [`Past`] cannot have it: after enough moves, that
    /// would take the one that goes on for past as well.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    away: Option<ExecutionId>,
}

impl Lineage {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self
            .restored
            .values()
            .any(|&e| e > crate::mandate::MAX_SAVED_EPOCH)
            || self.assigned.values().any(|&e| check_epoch(e).is_err())
        {
            return Err(Error::InvalidCheckpoint("invalid inherited epoch".into()));
        }
        Ok(())
    }

    fn excludes(&self, id: &ExecutionId) -> bool {
        self.away.as_ref() == Some(id) || self.past.contains(id)
    }

    fn remember(&mut self, source: &Machine) {
        let execution = source.given.execution();
        if source.lineage.away.as_ref() != Some(execution) {
            self.past.insert(execution);
        }
        let latest = self
            .restored
            .entry(source.given.vm().clone())
            .or_insert(source.epoch);
        *latest = (*latest).max(source.epoch);
    }

    fn merge(&mut self, source: &Machine) {
        self.remember(source);
        self.past.merge(&source.lineage.past);
        // Whoever merges becomes another execution, which is later than this.
        if let Some(away) = &source.lineage.away {
            self.past.insert(away);
        }
        for (own, inherited) in [
            (&mut self.restored, &source.lineage.restored),
            (&mut self.assigned, &source.lineage.assigned),
        ] {
            for (vm, &epoch) in inherited {
                let latest = own.entry(vm.clone()).or_insert(epoch);
                *latest = (*latest).max(epoch);
            }
        }
    }
}

fn mandate(identity: &BranchIdentity) -> Option<Mandate> {
    identity
        .may_commit()
        .then(|| Mandate::take(identity.vm().clone()))
}

pub(crate) struct Machine {
    /// As the host has given it.
    given: BranchIdentity,
    /// The same without authority.
    stripped: BranchIdentity,
    /// `None` if there is no authority in `given`.
    mandate: Option<Mandate>,
    pub lineage: Lineage,
    /// Of the task that it works on.
    epoch: Epoch,
    /// The host cannot set an earlier one.
    earliest: Epoch,
    /// Whether the guest may use results of earlier work.
    pub may_reuse: bool,
    /// The guest does not know yet what it is now.
    pub announce: bool,
    /// The rights that the guest was told of.
    told: u32,
    /// The guest has executed something, and may remember what it was.
    pub started: bool,
    /// The guest has entered under the current execution identity.
    pub ran: bool,
    pub raised: Raised,
    pub board: Option<Board>,
    pub usage: Usage,
    /// Keep fractional nanoseconds across exits, rewinds and machine exchanges.
    cpu_ticks: u64,
    pub unmeasured_cpu: bool,
    pub quota: Quota,
}

impl Machine {
    /// One that starts from nothing, with the rights of `identity`.
    pub fn new(identity: BranchIdentity) -> Self {
        Self {
            mandate: mandate(&identity),
            stripped: identity.stripped(),
            given: identity,
            lineage: Lineage::default(),
            epoch: Epoch::FIRST,
            earliest: Epoch::FIRST,
            may_reuse: false,
            announce: true,
            told: 0,
            started: false,
            ran: false,
            raised: Raised::default(),
            board: None,
            usage: Usage::default(),
            cpu_ticks: 0,
            unmeasured_cpu: false,
            quota: Quota::default(),
        }
    }

    /// What a checkpoint knows of this. That includes no rights.
    pub fn freeze(&self) -> Self {
        Self {
            epoch: self.epoch,
            lineage: self.lineage.clone(),
            may_reuse: self.may_reuse,
            started: self.started,
            raised: self.raised,
            board: self.board.as_ref().map(Board::fork),
            ..Self::new(self.stripped.clone())
        }
    }

    /// What a checkpoint knows of this if the machine is to be moved with it, and not copied. It
    /// goes by the name of another execution, so what is made of it can become this very one
    /// again, in this epoch. All that this one cannot be, it cannot be either.
    pub fn depart(&self) -> Self {
        let away = self.stripped.resume();
        let mut departed = self.freeze();
        // Instead of the name of the last move, by which nothing has ever run.
        departed.lineage.away = Some(away.execution().clone());
        departed.given = away.clone();
        departed.stripped = away;
        departed
    }

    /// The reverse, for one from elsewhere. `identity` loses its rights.
    pub fn frozen(identity: &BranchIdentity, epoch: Epoch) -> Self {
        Self {
            epoch,
            ..Self::new(identity.stripped())
        }
    }

    /// Of another VM with the state of this one, which is not to use up what the original
    /// may. It has no rights, and an epoch of its own.
    pub fn fork(&self) -> Self {
        self.copy(self.stripped.fork())
    }

    /// The same, by the name of the original.
    pub fn restore(&self) -> Self {
        self.copy(self.stripped.rewind())
    }

    fn copy(&self, identity: BranchIdentity) -> Self {
        let mut copy = Self {
            given: identity.clone(),
            stripped: identity,
            epoch: epoch_after(self.epoch),
            earliest: self.epoch.next(),
            ..self.freeze()
        };
        copy.lineage.remember(self);
        copy
    }

    /// Of this machine once its state is that of `earlier`. Neither what was used, nor
    /// the limits go back, and the epoch is a later one, also than that of `earlier` if that
    /// is the same VM. From now on this is a copy of `earlier` as well, and can be neither
    /// that execution nor the one that it was until now, however often it is put back again.
    pub fn rewind(&mut self, earlier: &Self) {
        self.lineage.past.insert(self.given.execution());
        self.lineage.merge(earlier);
        let identity = self.identity().rewind();
        self.give(identity);
        let vm = self.given.vm();
        let floor = self
            .origin_epoch(vm)
            .max(self.lineage.assigned.get(vm).copied());
        let before = self.epoch.max(floor.unwrap_or(self.epoch));
        self.earliest = self.epoch.next();
        self.epoch = epoch_after(before);
        self.started = earlier.started;
        self.raised = earlier.raised;
        self.charge_interrupts();
        match (&mut self.board, &earlier.board) {
            (Some(board), Some(earlier)) => board.rewind(earlier),
            (board, earlier) => *board = earlier.as_ref().map(Board::fork),
        }
    }

    pub fn check_accounting(&self) -> Result<()> {
        if self.unmeasured_cpu {
            return Err(Error::UnmeasuredCpu);
        }
        Ok(())
    }

    pub fn charge_cpu(&mut self, ticks: u64, to_ns: fn(u64) -> u64) {
        // Charge the difference of cumulative conversions. Previously charged
        // time must not be revalued if another backend runs this machine.
        let total = self.cpu_ticks.saturating_add(ticks);
        let elapsed = to_ns(total);
        let delta = if total == u64::MAX || elapsed == u64::MAX {
            // Start a new interval before the conversion counter saturates.
            self.cpu_ticks = 0;
            to_ns(ticks)
        } else {
            let previous = std::mem::replace(&mut self.cpu_ticks, total);
            elapsed.saturating_sub(to_ns(previous))
        };
        self.usage.cpu_time = self
            .usage
            .cpu_time
            .saturating_add(Duration::from_nanos(delta));
    }

    pub fn current_usage(&self) -> Result<Usage> {
        self.check_accounting()?;
        let mut usage = self.usage;
        if let Some(board) = &self.board {
            usage.interrupts = usage.interrupts.saturating_add(board.gic.uncharged());
        }
        Ok(usage)
    }

    pub fn charge_interrupts(&mut self) {
        if let Some(board) = &mut self.board {
            self.usage.interrupts = self
                .usage
                .interrupts
                .saturating_add(board.gic.count_taken());
        }
    }

    /// What it is, with the rights that it has now. It loses those of the VM as soon as
    /// another machine gets them.
    pub fn identity(&self) -> &BranchIdentity {
        match &self.mandate {
            Some(mandate) if mandate.is_valid() => &self.given,
            _ => &self.stripped,
        }
    }

    fn give(&mut self, identity: BranchIdentity) {
        // A move can replace an unused name many times without running the guest.
        if self.ran && identity.execution() != self.given.execution() {
            self.lineage.past.insert(self.given.execution());
            self.ran = false;
        }
        self.mandate = mandate(&identity);
        self.stripped = identity.stripped();
        self.given = identity;
        self.announce = true;
    }

    /// The latest epoch of all that it has had its state from and that are the VM `vm`.
    fn origin_epoch(&self, vm: &VmId) -> Option<Epoch> {
        self.lineage.restored.get(vm).copied()
    }

    /// Fails if `identity` is an execution that this one only continues from.
    fn check_execution(&self, identity: &BranchIdentity) -> Result<()> {
        if self.lineage.excludes(identity.execution()) {
            return Err(Error::Superseded("execution"));
        }
        Ok(())
    }

    /// Have it be what the host says. If that includes the rights of the VM, any other
    /// machine loses them. It cannot be the execution that it is a copy of, and if it is
    /// to be the same VM, its epoch has to be a later one.
    pub fn assume(&mut self, identity: BranchIdentity) -> Result<()> {
        self.check_execution(&identity)?;
        let origin = self.origin_epoch(identity.vm());
        if origin.is_some_and(|origin| self.epoch <= origin) {
            return Err(Error::Superseded("epoch"));
        }
        if identity.vm() != self.given.vm() {
            let floor = self
                .lineage
                .assigned
                .get(identity.vm())
                .copied()
                .unwrap_or(Epoch::FIRST);
            if self.epoch < floor {
                return Err(Error::Superseded("epoch"));
            }
            self.earliest = floor;
        }
        self.give(identity);
        Ok(())
    }

    /// Take the place of a machine that has ended, which is up to the host to know. Then it
    /// may even go on in the same epoch, but not as the same execution. Whoever had the
    /// rights of the VM loses them all the same. As the same VM, it does not go back to an
    /// epoch before the one that the host has assigned to it last.
    pub fn succeed(&mut self, identity: BranchIdentity, epoch: Epoch) -> Result<()> {
        self.check_execution(&identity)?;
        let origin = self.origin_epoch(identity.vm());
        if origin.is_some_and(|origin| epoch < origin) {
            return Err(Error::Superseded("epoch"));
        }
        self.enter_epoch(identity.vm().clone(), epoch)?;
        self.give(identity);
        Ok(())
    }

    /// Work in an epoch that the host has assigned.
    fn enter_epoch(&mut self, vm: VmId, epoch: Epoch) -> Result<()> {
        if self
            .lineage
            .assigned
            .get(&vm)
            .is_some_and(|&floor| epoch < floor)
        {
            return Err(Error::Superseded("epoch"));
        }
        check_epoch(epoch)?;
        note_epoch(epoch);
        self.epoch = epoch;
        self.earliest = epoch;
        self.lineage.assigned.insert(vm, epoch);
        Ok(())
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Epochs only ever grow. That of a copy has to be later than that of the original,
    /// if it is the same VM.
    pub fn set_epoch(&mut self, epoch: Epoch) -> Result<()> {
        let origin = self.origin_epoch(self.given.vm());
        if epoch < self.earliest || origin.is_some_and(|origin| epoch <= origin) {
            return Err(Error::Superseded("epoch"));
        }
        self.enter_epoch(self.given.vm().clone(), epoch)?;
        self.announce = true;
        Ok(())
    }

    fn rights(&self) -> u32 {
        let identity = self.identity();
        let mut rights = 0;
        if identity.may_commit() {
            rights |= generation::MAY_COMMIT;
        }
        if identity.may_act_irreversibly() {
            rights |= generation::MAY_ACT_IRREVERSIBLY;
        }
        rights
    }

    /// Whether the guest has to be told what it is before it goes on.
    pub fn is_outdated(&self) -> bool {
        self.announce || self.told != self.rights()
    }

    /// The [page](generation) that tells the guest what it is now, with a new ID and
    /// seed. `counter` is the guest's own. If the guest was running and has an interrupt
    /// controller, it is interrupted as well.
    pub fn announcement(&mut self, counter: u64) -> Result<[u8; generation::LEN]> {
        let (identity, rights) = (self.identity(), self.rights());
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let page = Generation {
            id: random()?,
            epoch: self.epoch.0,
            unix_ns: now.map_or(0, |t| t.as_nanos() as u64),
            counter,
            rights,
            may_reuse: self.may_reuse,
            seed: random()?,
            vm: identity.vm().as_str(),
            execution: identity.execution().as_str(),
        }
        .encode();
        self.told = rights;
        // There is nothing new for a guest that is about to boot. The driver of Linux
        // even fails if it is interrupted while it is being set up.
        if self.started
            && let Some(board) = &mut self.board
        {
            board.gic.pulse(GENERATION_INTERRUPT);
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn superseded(result: Result<()>) -> bool {
        matches!(result, Err(Error::Superseded("epoch")))
    }

    #[test]
    fn equal_tick_samples_charge_nothing_and_keep_the_fraction() {
        let mut machine = Machine::new(BranchIdentity::root(VmId::mint()));
        for (ticks, ns) in [(0, 0), (1, 41), (0, 41), (2, 125)] {
            machine.charge_cpu(ticks, |count| count * 125 / 3);
            assert_eq!(machine.usage.cpu_time, Duration::from_nanos(ns));
        }
    }

    #[test]
    fn fractional_nanoseconds_are_charged_across_rewind() {
        let mut machine = Machine::new(BranchIdentity::root(VmId::mint()));
        machine.quota.cpu_time = Some(Duration::from_nanos(125));
        let scale = |ticks: u64| ticks * 125 / 3;
        machine.charge_cpu(1, scale);
        let frozen = machine.freeze();
        machine.charge_cpu(1, scale);
        assert_eq!(machine.usage.cpu_time, Duration::from_nanos(83));
        assert_eq!(machine.usage.exhausts(&machine.quota), None);
        machine.rewind(&frozen);
        machine.charge_cpu(1, scale);
        assert_eq!(machine.usage.cpu_time, Duration::from_nanos(125));
        assert_eq!(
            machine.usage.exhausts(&machine.quota),
            Some(crate::Resource::CpuTime)
        );
        let mut child = frozen.fork();
        child.charge_cpu(1, scale);
        assert_eq!(child.usage.cpu_time, Duration::from_nanos(41));
        child.charge_cpu(1, |ticks| ticks);
        assert_eq!(child.usage.cpu_time, Duration::from_nanos(42));
    }

    #[test]
    fn a_machine_does_not_go_back_to_an_epoch_before_its_own() {
        let root = BranchIdentity::root(VmId::mint());
        let original = Machine::new(root.clone());
        let mut machine = original.restore();
        // It has an epoch from the start, but no host has assigned that.
        machine.succeed(root.resume(), Epoch(5)).unwrap();
        machine.succeed(root.resume(), Epoch(5)).unwrap();
        assert!(superseded(machine.succeed(root.resume(), Epoch(4))));
        machine.set_epoch(Epoch(6)).unwrap();
        let execution = machine.identity().execution().clone();
        assert!(superseded(machine.succeed(root.resume(), Epoch(5))));
        assert_eq!(machine.epoch(), Epoch(6));
        assert_eq!(*machine.identity().execution(), execution);
        // Control: later is fine, and so is the first one of another VM.
        machine.succeed(root.resume(), Epoch(7)).unwrap();
        let other = BranchIdentity::root(VmId::mint());
        machine.succeed(other.clone(), Epoch(1)).unwrap();
        assert!(machine.identity().may_commit());
        assert_eq!(machine.epoch(), Epoch(1));
        assert!(superseded(machine.succeed(root.resume(), Epoch(2))));
        assert!(superseded(machine.assume(root.resume())));
        assert_eq!(machine.identity(), &other);
        machine.set_epoch(Epoch(8)).unwrap();
        machine.assume(root.resume()).unwrap();
        assert!(superseded(machine.set_epoch(Epoch(6))));
        machine.succeed(root.resume(), Epoch(7)).unwrap();
        assert!(superseded(machine.succeed(other.resume(), Epoch(7))));
    }

    #[test]
    fn only_executions_that_ran_are_remembered_on_reassignment() {
        for succeed in [false, true] {
            let first = BranchIdentity::root(VmId::mint());
            let mut machine = Machine::new(first.clone());
            machine.assume(first.resume()).unwrap();
            machine.succeed(first.clone(), Epoch(5)).unwrap();
            assert_eq!(machine.lineage.past, Past::default());

            machine.ran = true;
            machine.assume(first.clone()).unwrap();
            assert!(superseded(machine.succeed(first.resume(), Epoch(4))));
            assert_eq!(machine.lineage.past, Past::default());
            let second = first.resume();
            if succeed {
                machine.succeed(second.clone(), Epoch(6)).unwrap();
            } else {
                machine.assume(second.clone()).unwrap();
            }
            assert!(!machine.ran);
            let mut restored = machine.freeze().restore();
            for current in [&mut machine, &mut restored] {
                assert!(matches!(
                    current.assume(first.clone()),
                    Err(Error::Superseded("execution"))
                ));
                assert!(matches!(
                    current.succeed(first.clone(), Epoch(7)),
                    Err(Error::Superseded("execution"))
                ));
                current.succeed(first.resume(), Epoch(7)).unwrap();
            }
            assert!(!machine.lineage.past.contains(second.execution()));
        }
    }

    #[test]
    fn a_machine_that_was_put_back_is_none_of_the_executions_before() {
        let refused = |result| matches!(result, Err(Error::Superseded("execution")));
        let template = Machine::new(BranchIdentity::root(VmId::mint()));
        let mut machine = template.fork();
        let first = BranchIdentity::root(VmId::mint());
        machine.assume(first.clone()).unwrap();
        let checkpoint = machine.freeze();
        let second = first.resume();
        machine.assume(second.clone()).unwrap();
        machine.rewind(&checkpoint);

        let now = machine.identity().clone();
        // That of the checkpoint, the one just before, and still that of the template.
        for before in [&first, &second, template.identity()] {
            assert!(refused(machine.assume(before.clone())));
            assert!(refused(machine.succeed(before.clone(), Epoch(1 << 40))));
            assert_eq!(machine.identity(), &now);
        }
        // Nor does it work in the epoch of the checkpoint again.
        assert!(checkpoint.epoch() < machine.epoch());
        assert!(superseded(machine.set_epoch(checkpoint.epoch())));
        // Control: it can be another execution of the same VM.
        machine.assume(first.resume()).unwrap();
        assert!(machine.identity().may_commit());
    }

    #[test]
    fn no_rewind_makes_a_machine_forget_what_it_was_before_another() {
        let refused = |result| matches!(result, Err(Error::Superseded("execution")));
        let template = Machine::new(BranchIdentity::root(VmId::mint()));
        let other = Machine::new(BranchIdentity::root(VmId::mint()));
        let mut machine = Machine::new(BranchIdentity::root(VmId::mint())).fork();
        let first = BranchIdentity::root(VmId::mint());
        machine.assume(first.clone()).unwrap();
        machine.rewind(&other);
        let second = machine.identity().clone();
        machine.rewind(&template);
        let third = machine.identity().clone();
        machine.rewind(&template);

        let now = machine.identity().clone();
        for before in [
            &first,
            &second,
            &third,
            other.identity(),
            template.identity(),
        ] {
            assert!(refused(machine.assume(before.clone())));
            assert!(refused(machine.succeed(before.clone(), Epoch(1 << 40))));
            assert_eq!(machine.identity(), &now);
        }
        // Control: another execution of the same VM is fine.
        machine.assume(first.resume()).unwrap();
        assert!(machine.identity().may_commit());
    }

    #[test]
    fn inherited_rewind_exclusions_and_epoch_floors_survive_another_copy() {
        let old = BranchIdentity::root(VmId::mint());
        let mut source = Machine::new(old.clone());
        source.set_epoch(Epoch(9)).unwrap();
        let mut middle = Machine::new(BranchIdentity::root(VmId::mint()));
        let replaced = middle.identity().clone();
        middle.rewind(&source.freeze());
        let mut next = Machine::new(BranchIdentity::root(VmId::mint()));
        next.rewind(&middle.freeze());
        let mut child = next.freeze().fork();
        for id in [
            old.clone(),
            replaced,
            middle.identity().clone(),
            next.identity().clone(),
        ] {
            assert!(matches!(
                child.assume(id),
                Err(Error::Superseded("execution"))
            ));
        }
        assert!(superseded(child.succeed(old.resume(), Epoch(8))));
        child.succeed(old.resume(), Epoch(9)).unwrap();
    }

    #[test]
    fn only_a_machine_that_is_moved_comes_back_as_the_same_execution() {
        let root = BranchIdentity::root(VmId::mint());
        let mut machine = Machine::new(root.clone());
        let mut sizes = BTreeSet::new();
        for n in 0..3 * RECENT {
            machine.set_epoch(Epoch(20 + n as u64)).unwrap();
            let (now, epoch) = (machine.identity().clone(), machine.epoch());
            let away = machine.depart();
            assert!(away.mandate.is_none() && !away.identity().may_commit());
            assert_ne!(away.identity().execution(), now.execution());
            let mut back = away.restore();
            // Neither in an earlier epoch, nor as what it was before that.
            assert!(superseded(back.succeed(now.clone(), Epoch(epoch.0 - 1))));
            if n > 0 {
                assert!(matches!(
                    back.succeed(root.clone(), epoch),
                    Err(Error::Superseded("execution"))
                ));
            }
            back.succeed(now.clone(), epoch).unwrap();
            assert_eq!((back.identity(), back.epoch()), (&now, epoch));
            assert!(back.identity().may_commit() && !machine.identity().may_commit());
            // A copy cannot, whichever of the two it is of.
            for of in [&machine, &back] {
                let mut copy = of.freeze().restore();
                assert!(matches!(
                    copy.succeed(now.clone(), epoch),
                    Err(Error::Superseded("execution"))
                ));
            }
            machine = back;
            machine.rewind(&machine.freeze());
            if n >= RECENT {
                sizes.insert(serde_json::to_string(&machine.lineage.past).unwrap().len());
                assert_eq!(machine.lineage.restored.len(), 1);
            }
        }
        assert_eq!(sizes.len(), 1, "{sizes:?}");
    }

    #[test]
    fn any_number_of_moves_leaves_a_machine_the_execution_that_it_is() {
        let refused = |result| matches!(result, Err(Error::Superseded("execution")));
        let template = Machine::new(BranchIdentity::root(VmId::mint()));
        let mut machine = template.fork();
        let first = BranchIdentity::root(VmId::mint());
        machine.assume(first.clone()).unwrap();
        machine.rewind(&machine.freeze());
        let (now, epoch) = (machine.identity().clone(), machine.epoch());
        let past = machine.lineage.past.clone();
        let mut sizes = BTreeSet::new();
        for n in 0..5 * RECENT {
            let away = machine.depart();
            // It is saved in between.
            let text = serde_json::to_string(&away.lineage).unwrap();
            // With the first move, the host assigns an epoch, which is kept for each VM.
            if n > 0 {
                sizes.insert(text.len());
            }
            assert_eq!(
                serde_json::from_str::<Lineage>(&text).unwrap(),
                away.lineage
            );
            let mut back = away.restore();
            // Nor can it be what the checkpoint goes by, or any that it was before.
            for before in [&first, template.identity(), away.identity()] {
                assert!(refused(back.succeed(before.clone(), epoch)), "{n}");
                assert!(refused(back.assume(before.clone())), "{n}");
            }
            back.succeed(now.clone(), epoch)
                .unwrap_or_else(|e| panic!("move {n}: {e}"));
            assert_eq!((back.identity(), back.epoch()), (&now, epoch));
            assert!(refused(back.freeze().restore().succeed(now.clone(), epoch)));
            machine = back;
            assert_eq!(machine.lineage.past, past);
        }
        assert_eq!(sizes.len(), 1, "{sizes:?}");
        // Once it is put back it is another execution, however often it was moved.
        let away = machine.depart();
        machine.rewind(&away);
        for before in [&now, &first, template.identity(), away.identity()] {
            assert!(refused(machine.succeed(before.clone(), Epoch(1 << 40))));
        }
        let mut back = machine.depart().restore();
        assert!(refused(back.succeed(now, Epoch(1 << 40))));
        back.succeed(machine.identity().clone(), machine.epoch())
            .unwrap();
    }

    #[test]
    fn any_number_of_restores_is_remembered_in_the_same_space() {
        let root = BranchIdentity::root(VmId::mint());
        let mut machine = Machine::new(root.clone());
        let mut earlier = vec![root.clone()];
        let mut sizes = BTreeSet::new();
        let unused = root.resume();
        for n in 1..=1000 {
            machine = machine.freeze().restore();
            // It may be the host that names it, or a machine that is put back.
            match n % 3 {
                0 => machine.assume(root.resume()).unwrap(),
                1 => {
                    earlier.push(machine.identity().clone());
                    machine.rewind(&machine.freeze());
                }
                _ => {}
            }
            if n > RECENT {
                let past = &machine.lineage.past;
                assert!(past.named.is_empty());
                sizes.insert(serde_json::to_string(past).unwrap().len());
            }
            if n == 2 {
                // This was not used, and what is known one by one does not include it.
                machine.freeze().restore().assume(unused.clone()).unwrap();
            }
            earlier.push(machine.identity().clone());
        }
        assert_eq!(sizes.len(), 1, "{sizes:?}");
        // The last one is what it is now.
        earlier.pop();
        let text = serde_json::to_string(&machine.lineage).unwrap();
        assert_eq!(
            serde_json::from_str::<Lineage>(&text).unwrap(),
            machine.lineage
        );
        for id in earlier.into_iter().chain([unused]) {
            assert!(matches!(
                machine.assume(id.clone()),
                Err(Error::Superseded("execution"))
            ));
            assert!(matches!(
                machine.succeed(id, machine.epoch()),
                Err(Error::Superseded("execution"))
            ));
        }
        machine.assume(root.resume()).unwrap();
    }

    #[test]
    fn the_past_is_complete_in_whatever_order_it_is_learned() {
        let ids: Vec<_> = (0..5 * RECENT).map(|_| ExecutionId::mint()).collect();
        let chosen = ExecutionId::new("exec-1").unwrap();
        let learn = |ids: &mut dyn Iterator<Item = &ExecutionId>| {
            let mut past = Past::default();
            ids.for_each(|id| past.insert(id));
            past
        };
        let forwards = learn(&mut ids.iter());
        let backwards = learn(&mut ids.iter().rev());
        let mut merged = learn(&mut ids.iter().step_by(2));
        let mut odd = learn(&mut ids.iter().skip(1).step_by(2));
        odd.insert(&chosen);
        merged.merge(&odd);
        assert!(merged.contains(&chosen) && !forwards.contains(&chosen));
        for past in [&forwards, &backwards, &merged] {
            assert!(ids.iter().all(|id| past.contains(id)));
            assert_eq!(past.recent, forwards.recent);
            assert!(!past.contains(&ExecutionId::mint()));
        }
        // As long as there is room, nothing else is taken for past.
        let few = learn(&mut ids.iter().step_by(2).take(RECENT));
        for (n, id) in ids.iter().enumerate() {
            assert_eq!(few.contains(id), n % 2 == 0 && n < 2 * RECENT, "{n}");
        }
    }

    #[test]
    fn an_epoch_that_is_too_late_changes_nothing() {
        let root = BranchIdentity::root(VmId::mint());
        let mut machine = Machine::new(root.clone());
        let late = Epoch(u64::MAX);
        assert!(matches!(
            machine.set_epoch(late),
            Err(Error::EpochTooLate(_))
        ));
        let refused = machine.succeed(root.resume(), late);
        assert!(matches!(refused, Err(Error::EpochTooLate(_))));
        assert_eq!(machine.epoch(), Epoch::FIRST);
        assert_eq!(machine.identity(), &root);
        // Others get epochs that can be saved.
        assert!(epoch_after(Epoch(1)) < crate::mandate::MAX_SAVED_EPOCH);
        // Control: another one is accepted.
        machine.set_epoch(Epoch(2)).unwrap();
    }
}
