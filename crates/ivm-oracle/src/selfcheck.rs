// SPDX-License-Identifier: Apache-2.0
//! Checks this system itself, by what must hold after any sequence of operations.
//!
//! [`run`] applies random operations to a family of machines, each of which has a grant of
//! its own: fork, spend, revoke, rewind and replay. After each,
//!
//! * no money was made or lost: what was ever charged and what is still available add up to
//!   the budget of the root, by accounts that this keeps itself;
//! * no grant has given away more than it has, and what each has reserved is what its open
//!   children may spend;
//! * no machine has changed but the one that was meant, and a copy is equal to its original
//!   but for its name;
//! * no epoch has gone back, no execution has a name twice, and only the root may commit;
//! * what was spent is still spent after the machine has gone back;
//! * the same machine with the same input ends up with the same RAM and registers.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use ivm_devices::verifier::Status;
use ivm_proto::{
    BranchAuthority, Epoch, GrantStatus, Reversibility, Sha256Digest, WagError, WagGrant, WagLedger,
};
use ivm_vmm::{ChildVm, Handler, HypervisorBackend, Stop, Vcpu, VmCheckpoint};

use crate::metamorphic::Random;
use crate::trial::{self, Outcome, Program, TrialError, state_digest};

const TIMEOUT: Duration = Duration::from_secs(5);
/// More would only take longer.
const MAX_MACHINES: usize = 6;

/// Something does not hold that has to.
#[derive(Debug, thiserror::Error)]
pub enum Violation {
    #[error("step {step}, {operation}: {what}")]
    Broken {
        step: usize,
        operation: &'static str,
        what: String,
    },
    /// The check itself could not go on, so nothing is known.
    #[error("the check could not go on: {0}")]
    Machine(#[from] TrialError),
    #[error("the check could not go on: {0}")]
    Ledger(#[from] WagError),
    /// A machine that was to be compared has not come to a good end, so nothing is known.
    #[error(
        "the check could not go on: a machine has ended as {status:?} with exit code {exit}, \
         so nothing was compared"
    )]
    Unfinished { status: Status, exit: u32 },
}

impl From<ivm_vmm::Error> for Violation {
    fn from(e: ivm_vmm::Error) -> Self {
        Self::Machine(e.into())
    }
}

/// How often each operation was performed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    pub forks: u64,
    pub spends: u64,
    /// Spends that had to be refused, and were.
    pub overspends: u64,
    pub revokes: u64,
    pub rewinds: u64,
    pub replays: u64,
}

struct Nothing;
impl Handler for Nothing {}

struct Member {
    machine: ChildVm,
    jti: String,
    state: Sha256Digest,
    epoch: Epoch,
    /// The name of its execution, which only a rewind changes.
    execution: String,
    /// Where it was before, and what it was like.
    earlier: (VmCheckpoint, Sha256Digest),
}

struct Family<'a> {
    program: &'a Program,
    ledger: &'a WagLedger,
    members: Vec<Member>,
    /// All that there ever were.
    executions: BTreeSet<String>,
    budget: u64,
    charged: u64,
    names: u64,
}

/// Whether what is left and what was charged make up `budget`.
///
/// Of a grant that is overdrawn, nothing is left, and not less than that. So this alone does
/// not notice one: see [`check_grants`].
pub fn is_conserved(budget: u64, charged: u64, grants: &[GrantStatus]) -> bool {
    let left: u128 = grants
        .iter()
        .map(|g| u128::from(g.available_micro_usd()))
        .sum();
    left + u128::from(charged) == u128::from(budget)
}

/// Whether each grant keeps to its cap, and has reserved exactly the caps of its open children.
/// Nothing in here saturates, so what is overdrawn is not taken for what is used up.
fn check_grants(grants: &[GrantStatus]) -> Checked {
    let by_name: BTreeMap<&str, &GrantStatus> =
        grants.iter().map(|g| (g.grant.jti.as_str(), g)).collect();
    holds(by_name.len() == grants.len(), "two grants have one name")?;
    // For each parent, the caps of its open children, what the others have spent, and how many
    // are open. The caps do not tell that: a child may have one of zero.
    let mut children: BTreeMap<&str, (u128, u128, usize)> = BTreeMap::new();
    for child in grants {
        let Some(parent) = child.grant.parent_jti.as_deref() else {
            continue;
        };
        let is_there = by_name.contains_key(parent);
        holds(is_there, "a grant was made from one that is not there")?;
        let (reserved, spent, count) = children.entry(parent).or_default();
        match child.settled {
            true => *spent += u128::from(child.spent_micro_usd),
            false => {
                *reserved += u128::from(child.grant.cost_cap_micro_usd);
                *count += 1;
            }
        }
    }
    for status in grants {
        let jti = &status.grant.jti;
        let spent = u128::from(status.spent_micro_usd);
        let reserved = u128::from(status.reserved_micro_usd);
        let cap = u128::from(status.grant.cost_cap_micro_usd);
        let (open, returned, count) = children.get(jti.as_str()).copied().unwrap_or_default();
        holds(
            spent + reserved <= cap,
            &format!("{jti} has spent {spent} and reserved {reserved}, of {cap}"),
        )?;
        holds(
            reserved == open,
            &format!("{jti} has reserved {reserved}, and its open children may spend {open}"),
        )?;
        holds(
            spent >= returned,
            &format!("{jti} has spent {spent}, and its children alone {returned}"),
        )?;
        holds(
            !status.settled || count == 0,
            &format!("{jti} has ended before {count} of its children"),
        )?;
    }
    Ok(())
}

/// A number below `limit`. There is none below zero, so that gives zero, and takes nothing out
/// of the sequence.
fn draw(random: &mut Random, limit: u64) -> u64 {
    match limit {
        0 => 0,
        _ => random.below(limit),
    }
}

/// What has come of running the same machine twice.
enum Twins {
    /// Both have completed, and are in this state.
    Agree(Sha256Digest),
    Differ,
    /// One of them has ended like this, which leaves nothing to compare.
    Unfinished(Outcome),
}

fn is_good(outcome: &Outcome) -> bool {
    outcome.status == Status::Completed && outcome.exit == 0
}

/// Whether `outcome` can be compared to that of an equal machine which has completed. A crash
/// or another exit code is a difference then. That the time was over, or that nobody knows, may
/// be because of the host.
fn is_comparable(outcome: &Outcome) -> bool {
    matches!(outcome.status, Status::Completed | Status::Crashed)
}

/// Whether running `machine` twice from where it is gives equal machines, also if one of them
/// runs later. Returns the state that both have then. There is none either if one of them did
/// not complete with exit code 0.
pub fn twins_agree<B: HypervisorBackend>(
    host: &mut Vcpu<'_, B>,
    program: &Program,
    checkpoint: &VmCheckpoint,
    input: &[u8],
) -> Result<Option<Sha256Digest>, TrialError> {
    Ok(match compare_twins(host, program, checkpoint, input)? {
        Twins::Agree(state) => Some(state),
        Twins::Differ | Twins::Unfinished(_) => None,
    })
}

fn compare_twins<B: HypervisorBackend>(
    host: &mut Vcpu<'_, B>,
    program: &Program,
    checkpoint: &VmCheckpoint,
    input: &[u8],
) -> Result<Twins, TrialError> {
    let mut states = Vec::new();
    let twins = checkpoint.vm_fork(2)?;
    for (mut twin, ticks) in twins.into_iter().zip([0, trial::ticks_beyond(TIMEOUT)]) {
        twin.advance_counter(ticks);
        program.feed(&mut twin, input)?;
        let outcome = trial::run(host, &mut twin, &program.layout, TIMEOUT);
        let is_usable = match states.is_empty() {
            true => is_good(&outcome),
            false => is_comparable(&outcome),
        };
        if !is_usable {
            return Ok(Twins::Unfinished(outcome));
        }
        states.push((state_digest(&twin)?, outcome));
    }
    Ok(match states[0] == states[1] {
        true => Twins::Agree(states[0].0),
        false => Twins::Differ,
    })
}

/// Apply `steps` random operations, which follow from `seed`, to machines made from
/// `program`. `ledger` must be new. `input` makes inputs for the program from random numbers:
/// what it is given returns one below the limit that it is called with, or 0 if that is 0.
pub fn run<B: HypervisorBackend>(
    host: &mut Vcpu<'_, B>,
    program: &Program,
    ledger: &WagLedger,
    input: impl Fn(&mut dyn FnMut(u64) -> u64) -> Vec<u8>,
    seed: u64,
    steps: usize,
) -> Result<Tally, Violation> {
    const BUDGET: u64 = 1_000_000;
    let mut random = Random(seed);
    let mut tally = Tally::default();
    let root = WagGrant {
        jti: "root".into(),
        parent_jti: None,
        tool_scopes: Default::default(),
        reversibility: Reversibility::Reversible,
        exp_unix: u64::MAX,
        cost_cap_micro_usd: BUDGET,
    };
    ledger.issue_root(root, 0)?;
    let machine = program.checkpoint.vm_fork(1)?.remove(0);
    let mut family = Family {
        program,
        ledger,
        members: Vec::new(),
        executions: BTreeSet::new(),
        budget: BUDGET,
        charged: 0,
        names: 0,
    };
    let state = state_digest(&machine)?;
    family.executions.insert(name(&machine));
    family.members.push(Member {
        earlier: (machine.checkpoint()?, state),
        epoch: machine.epoch(),
        execution: name(&machine),
        jti: "root".into(),
        state,
        machine,
    });

    for step in 0..steps {
        let chosen = random.below(family.members.len() as u64) as usize;
        let mut next_input = || input(&mut |limit| draw(&mut random, limit));
        let (operation, checked) = match step % 8 {
            // Each of them happens, however few steps there are.
            0 | 5 => {
                // A full family gets no further machine.
                tally.forks += u64::from(family.members.len() < MAX_MACHINES);
                let share = random.below(1000);
                ("fork", family.fork(chosen, share)?)
            }
            1 | 4 => {
                let input = next_input();
                let amount = random.below(BUDGET / 20);
                tally.spends += 1;
                ("spend", family.spend(host, chosen, &input, amount)?)
            }
            2 => {
                tally.overspends += 1;
                ("overspend", family.overspend(chosen)?)
            }
            3 => {
                tally.rewinds += 1;
                ("rewind", family.rewind(host, chosen)?)
            }
            6 => {
                tally.replays += 1;
                let input = next_input();
                ("replay", family.replay(host, chosen, &input)?)
            }
            _ => {
                tally.revokes += 1;
                ("revoke", family.revoke(host)?)
            }
        };
        let checked = checked.and_then(|()| family.check());
        checked.map_err(|what| Violation::Broken {
            step,
            operation,
            what,
        })?;
    }
    Ok(tally)
}

fn name(machine: &ChildVm) -> String {
    machine.identity().execution().as_str().into()
}

type Checked = Result<(), String>;

fn holds(condition: bool, what: &str) -> Checked {
    condition.then_some(()).ok_or_else(|| what.into())
}

impl Family<'_> {
    fn fork(&mut self, chosen: usize, share: u64) -> Result<Checked, Violation> {
        if self.members.len() >= MAX_MACHINES {
            self.members[chosen].earlier = {
                let member = &self.members[chosen];
                (member.machine.checkpoint()?, member.state)
            };
            return Ok(Ok(()));
        }
        let parent = &self.members[chosen];
        let available = self.ledger.status(&parent.jti)?.available_micro_usd();
        self.names += 1;
        let grant = WagGrant {
            jti: format!("fork-{}", self.names),
            parent_jti: Some(parent.jti.clone()),
            cost_cap_micro_usd: available / 1000 * share,
            ..self.ledger.status(&parent.jti)?.grant
        };
        self.ledger.allocate_child(grant.clone(), 0)?;
        let checkpoint = parent.machine.checkpoint()?;
        let machine = checkpoint.vm_fork(1)?.remove(0);
        let state = state_digest(&machine)?;
        let checked = holds(state == parent.state, "the copy differs from its original")
            .and_then(|()| {
                holds(
                    machine.epoch() > parent.epoch,
                    "the copy is not in a later epoch",
                )
            })
            .and_then(|()| {
                holds(
                    self.executions.insert(name(&machine)),
                    "the copy has the name of another",
                )
            });
        self.members.push(Member {
            epoch: machine.epoch(),
            execution: name(&machine),
            jti: grant.jti,
            state,
            earlier: (checkpoint, state),
            machine,
        });
        Ok(checked)
    }

    fn spend<B: HypervisorBackend>(
        &mut self,
        host: &mut Vcpu<'_, B>,
        chosen: usize,
        input: &[u8],
        amount: u64,
    ) -> Result<Checked, Violation> {
        let member = &mut self.members[chosen];
        let available = self.ledger.status(&member.jti)?.available_micro_usd();
        match self.ledger.charge(&member.jti, amount, 0) {
            Ok(()) if amount <= available => self.charged += amount,
            Err(WagError::BudgetExceeded { .. }) if amount > available => {}
            Ok(()) => return Ok(Err("more was spent than there was".into())),
            Err(error) => return Err(error.into()),
        }
        self.program.feed(&mut member.machine, input)?;
        let layout = &self.program.layout;
        let outcome = trial::run(host, &mut member.machine, layout, TIMEOUT);
        member.state = state_digest(&member.machine)?;
        Ok(holds(
            outcome.status == Status::Completed,
            "the program did not end",
        ))
    }

    fn overspend(&mut self, chosen: usize) -> Result<Checked, Violation> {
        let jti = &self.members[chosen].jti;
        let available = self.ledger.status(jti)?.available_micro_usd();
        Ok(match self.ledger.charge(jti, available + 1, 0) {
            Err(WagError::BudgetExceeded { .. }) => Ok(()),
            other => Err(format!("spending more than there is has led to {other:?}")),
        })
    }

    fn rewind<B: HypervisorBackend>(
        &mut self,
        host: &mut Vcpu<'_, B>,
        chosen: usize,
    ) -> Result<Checked, Violation> {
        let member = &mut self.members[chosen];
        let spent = self.ledger.status(&member.jti)?.spent_micro_usd;
        let earlier = &member.earlier.0;
        member
            .machine
            .enter(host, |vcpu| vcpu.vm_rewind(earlier))??;
        member.state = state_digest(&member.machine)?;
        let later = member.machine.epoch() > member.epoch;
        member.epoch = member.machine.epoch();
        let spent_now = self.ledger.status(&member.jti)?.spent_micro_usd;
        member.execution = name(&member.machine);
        let is_new = self.executions.insert(member.execution.clone());
        let is_back = member.state == member.earlier.1;
        Ok(holds(is_back, "the machine is not as it was")
            .and_then(|()| holds(later, "the epoch did not grow"))
            .and_then(|()| holds(is_new, "it is still the same execution"))
            .and_then(|()| holds(spent == spent_now, "spending was undone")))
    }

    fn replay<B: HypervisorBackend>(
        &mut self,
        host: &mut Vcpu<'_, B>,
        chosen: usize,
        input: &[u8],
    ) -> Result<Checked, Violation> {
        let member = &mut self.members[chosen];
        let checkpoint = member.machine.checkpoint()?;
        let unfinished = |Outcome { status, exit, .. }| Violation::Unfinished { status, exit };
        let expected = match compare_twins(host, self.program, &checkpoint, input)? {
            Twins::Agree(state) => state,
            Twins::Differ => return Ok(Err("two equal machines did not remain equal".into())),
            Twins::Unfinished(outcome) => return Err(unfinished(outcome)),
        };
        // And the original does what they have done.
        self.program.feed(&mut member.machine, input)?;
        let outcome = trial::run(host, &mut member.machine, &self.program.layout, TIMEOUT);
        if !is_comparable(&outcome) {
            return Err(unfinished(outcome));
        }
        if !is_good(&outcome) {
            return Ok(Err("original replay failed".into()));
        }
        let before = std::mem::replace(&mut member.state, state_digest(&member.machine)?);
        member.earlier = (checkpoint, before);
        Ok(holds(
            member.state == expected,
            "the original has done something else than its copies",
        ))
    }

    /// End the youngest machine that is not the root.
    fn revoke<B: HypervisorBackend>(
        &mut self,
        host: &mut Vcpu<'_, B>,
    ) -> Result<Checked, Violation> {
        // Children come after their parents, so it has none.
        let Some(mut member) = self.members.pop_if(|m| m.jti != "root") else {
            return Ok(Ok(()));
        };
        let receipt = self.ledger.settle(&member.jti)?;
        let again = self.ledger.settle(&member.jti)?;
        let refused = self.ledger.charge(&member.jti, 1, 0);
        member.machine.terminate(Stop::Canceled)?;
        // Any other error says nothing about whether it could run.
        let ran = member.machine.run(host, &mut Nothing, TIMEOUT);
        let ended = matches!(ran, Err(ivm_vmm::Error::Terminated(Stop::Canceled)));
        Ok(holds(again.already_settled, "it was settled twice")
            .and_then(|()| {
                let same = again.refunded_micro_usd == receipt.refunded_micro_usd;
                holds(same, "it was refunded twice")
            })
            .and_then(|()| {
                let is_refused = matches!(refused, Err(WagError::AlreadySettled { .. }));
                holds(is_refused, "a grant was used after its end")
            })
            .and_then(|()| {
                let what = "a machine was not refused as terminated after its end";
                holds(ended, what)
            }))
    }

    fn check(&self) -> Checked {
        let grants = self.ledger.grants().map_err(|e| e.to_string())?;
        holds(
            is_conserved(self.budget, self.charged, &grants),
            "the budget does not add up",
        )?;
        check_grants(&grants)?;
        for member in &self.members {
            let state = state_digest(&member.machine).map_err(|e| e.to_string())?;
            holds(state == member.state, "a machine was changed by another")?;
            let epoch = member.machine.epoch();
            holds(epoch == member.epoch, "an epoch has changed")?;
            let authority = member.machine.identity().authority();
            holds(
                authority == BranchAuthority::Hypothesis,
                "a copy may commit",
            )?;
        }
        let names = self
            .members
            .iter()
            .map(|m| (name(&m.machine), &*m.execution));
        check_executions(names)
    }
}

/// Of machines that are there at the same time, the names that their executions have, and
/// those that they should have.
fn check_executions<'a>(names: impl Iterator<Item = (String, &'a str)>) -> Checked {
    let mut seen = BTreeSet::new();
    for (is, should_be) in names {
        holds(is == should_be, "a machine has become another execution")?;
        holds(seen.insert(is), "two machines are the same execution")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_execution_that_changes_or_is_there_twice_is_noticed() {
        let check = |names: &[(&str, &'static str)]| {
            check_executions(names.iter().map(|&(is, should_be)| (is.into(), should_be)))
        };
        // Control: each is what it was, and nobody else is.
        check(&[("a", "a"), ("b", "b")]).unwrap();
        // One has got the name of the other, or one that nobody knows.
        assert!(check(&[("a", "a"), ("a", "b")]).is_err());
        assert!(check(&[("a", "a"), ("c", "b")]).is_err());
        // It was expected, but there are two of them all the same.
        assert!(check(&[("a", "a"), ("a", "a")]).is_err());
    }

    #[test]
    fn a_budget_that_does_not_add_up_is_noticed() {
        let grant = |jti: &str, cap, spent, reserved, settled| GrantStatus {
            grant: WagGrant {
                jti: jti.into(),
                parent_jti: None,
                tool_scopes: Default::default(),
                reversibility: Reversibility::Reversible,
                exp_unix: 0,
                cost_cap_micro_usd: cap,
            },
            spent_micro_usd: spent,
            reserved_micro_usd: reserved,
            settled,
        };
        let good = [grant("a", 100, 10, 40, false), grant("b", 40, 5, 0, false)];
        assert!(is_conserved(100, 15, &good));
        assert!(!is_conserved(100, 14, &good));
        // The child has ended, but its share did not go back.
        let lost = [grant("a", 100, 10, 40, false), grant("b", 40, 5, 0, true)];
        assert!(!is_conserved(100, 15, &lost));
        let back = [grant("a", 100, 15, 0, false), grant("b", 40, 5, 0, true)];
        assert!(is_conserved(100, 15, &back));
        let made = [grant("a", 100, 10, 0, false), grant("b", 40, 5, 0, false)];
        assert!(!is_conserved(100, 15, &made));
    }

    #[test]
    fn a_grant_that_is_overdrawn_is_noticed_though_the_budget_adds_up() {
        let grant = |jti: &str, parent: Option<&str>, cap, spent, reserved, settled| GrantStatus {
            grant: WagGrant {
                jti: jti.into(),
                parent_jti: parent.map(Into::into),
                tool_scopes: Default::default(),
                reversibility: Reversibility::Reversible,
                exp_unix: 0,
                cost_cap_micro_usd: cap,
            },
            spent_micro_usd: spent,
            reserved_micro_usd: reserved,
            settled,
        };
        let a = |spent, reserved| grant("a", None, 100, spent, reserved, false);
        let b = |cap, spent, settled| grant("b", Some("a"), cap, spent, 0, settled);
        // Controls: a child that is open, one that has ended, and one that has all there is.
        check_grants(&[a(10, 40), b(40, 5, false)]).unwrap();
        check_grants(&[a(15, 0), b(40, 5, true)]).unwrap();
        check_grants(&[a(0, 100), b(100, 0, false)]).unwrap();

        // Nothing is left of the first one, and all of the second, which is all there was.
        let overdrawn = [a(0, 101), b(100, 0, false)];
        assert!(is_conserved(100, 0, &overdrawn));
        let why = check_grants(&overdrawn).unwrap_err();
        assert!(why.contains("a has spent 0 and reserved 101"), "{why}");
        for wrong in [
            // Too much was spent, also if the sum does not fit into 64 bits.
            vec![a(61, 40), b(40, 0, false)],
            vec![a(u64::MAX, 40), b(40, 0, false)],
            // More or less is reserved than the child may spend, or still, after its end.
            vec![a(0, 41), b(40, 0, false)],
            vec![a(0, 39), b(40, 0, false)],
            vec![a(5, 40), b(40, 5, true)],
            // What the child has spent was forgotten.
            vec![a(4, 0), b(40, 5, true)],
            // It goes on without its parent.
            vec![grant("a", None, 100, 0, 40, true), b(40, 0, false)],
            vec![b(40, 0, false)],
            vec![a(0, 0), a(0, 0)],
        ] {
            assert!(check_grants(&wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn a_grant_that_has_ended_before_a_child_without_budget_is_noticed() {
        let grant = |jti: &str, parent: Option<&str>, settled| GrantStatus {
            grant: WagGrant {
                jti: jti.into(),
                parent_jti: parent.map(Into::into),
                tool_scopes: Default::default(),
                reversibility: Reversibility::Reversible,
                exp_unix: 0,
                cost_cap_micro_usd: if parent.is_some() { 0 } else { 100 },
            },
            spent_micro_usd: 0,
            reserved_micro_usd: 0,
            settled,
        };
        let root = |settled| grant("a", None, settled);
        let child = |jti: &str, parent: &str, settled| grant(jti, Some(parent), settled);
        // Controls: children end first, or nobody has ended.
        check_grants(&[root(false), child("b", "a", false)]).unwrap();
        check_grants(&[root(false), child("b", "a", true)]).unwrap();
        check_grants(&[root(true), child("b", "a", true)]).unwrap();

        // No sum shows any of these.
        let why = check_grants(&[root(true), child("b", "a", false)]).unwrap_err();
        assert!(
            why.contains("a has ended before 1 of its children"),
            "{why}"
        );
        let one_of_two = [root(true), child("b", "a", true), child("c", "a", false)];
        assert!(check_grants(&one_of_two).is_err());
        let below = [root(false), child("b", "a", true), child("c", "b", false)];
        let why = check_grants(&below).unwrap_err();
        assert!(why.contains("b has ended before"), "{why}");
    }

    #[test]
    fn only_what_a_machine_has_done_itself_is_a_difference() {
        let ended = |status, exit| Outcome {
            status,
            exit,
            output: Vec::new(),
        };
        for (status, exit, good, comparable) in [
            (Status::Completed, 0, true, true),
            (Status::Completed, 1, false, true),
            (Status::Crashed, 0, false, true),
            // These may be because of the host.
            (Status::Hung, 0, false, false),
            (Status::Unknown, 0, false, false),
        ] {
            let outcome = ended(status, exit);
            let seen = (is_good(&outcome), is_comparable(&outcome));
            assert_eq!(seen, (good, comparable), "{outcome:?}");
        }
    }

    #[test]
    fn there_is_a_number_for_every_limit() {
        let (mut random, mut same) = (Random(7), Random(7));
        assert_eq!(draw(&mut random, 0), 0);
        // Controls: nothing was taken out of the sequence, and limits are kept.
        for limit in [1, 2, 200, u64::MAX] {
            let number = draw(&mut random, limit);
            assert!(number < limit);
            assert_eq!(number, same.below(limit));
        }
    }
}
