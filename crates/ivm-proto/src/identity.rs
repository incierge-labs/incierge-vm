// SPDX-License-Identifier: Apache-2.0
//! Five identities that are easily confused, kept apart.
//!
//! | Identity        | answers                     | changes with                  |
//! |-----------------|-----------------------------|-------------------------------|
//! | [`AgentId`]     | who acts                    | nothing                       |
//! | [`TaskId`]      | what for                    | nothing                       |
//! | [`Epoch`]       | under which goal and rights | goal, retry, recovery         |
//! | [`ExecutionId`] | in which attempt            | every fork, restore or rewind |
//! | [`VmId`]        | in which machine            | every fork                    |
//!
//! Copying a machine copies its memory, including whatever it believes about
//! itself. It does not copy its rights: [`BranchIdentity::fork`] is how the
//! host derives the identity of a copy, and there is no way to turn the result
//! back into a [`BranchAuthority::Root`]. Nor does a checkpoint have rights: what is
//! made of it is only a hypothesis, until the host says that it takes the place of the
//! original with [`BranchIdentity::resume`] of the identity that the host has kept.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::types::{AgentId, ExecutionId, Sha256Digest, TaskId, VmId};

/// The generation of a task. It only ever grows. What was started in an earlier
/// epoch may no longer have effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct Epoch(pub u64);

impl Epoch {
    pub const FIRST: Self = Self(1);

    /// # Panics
    /// After 2^64 epochs, since starting over would revive old rights.
    #[must_use]
    pub fn next(self) -> Self {
        Self(self.0.checked_add(1).expect("epochs do not run out"))
    }
}

impl fmt::Display for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BranchAuthority {
    /// The VM was created for the task. It may ask for a commit.
    Root,
    /// The VM is a copy of another. It may work and submit results, but neither
    /// commit nor act irreversibly.
    Hypothesis,
}

/// One line of computation: which VM, which execution, and what it may do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BranchIdentity {
    vm: VmId,
    execution: ExecutionId,
    authority: BranchAuthority,
    /// Whether the machine was put back to an earlier state. It may then repeat
    /// what it has done already, without knowing.
    rewound: bool,
}

impl BranchIdentity {
    /// The identity of a VM that starts from nothing.
    pub fn root(vm: VmId) -> Self {
        Self {
            vm,
            execution: ExecutionId::mint(),
            authority: BranchAuthority::Root,
            rewound: false,
        }
    }

    /// The identity of a copy of this machine: a VM and an execution of its own,
    /// and only the authority of a hypothesis.
    #[must_use]
    pub fn fork(&self) -> Self {
        Self {
            vm: VmId::mint(),
            execution: ExecutionId::mint(),
            authority: BranchAuthority::Hypothesis,
            rewound: self.rewound,
        }
    }

    /// The identity of this machine after its state was replaced by an earlier
    /// one: the same VM, but another execution.
    #[must_use]
    pub fn rewind(&self) -> Self {
        Self {
            vm: self.vm.clone(),
            execution: ExecutionId::mint(),
            authority: self.authority,
            rewound: true,
        }
    }

    /// The identity of this machine after it was moved, for instance to the disk and
    /// back, and the original has ended: the same VM with the same authority, but another
    /// execution.
    #[must_use]
    pub fn resume(&self) -> Self {
        Self {
            execution: ExecutionId::mint(),
            ..self.clone()
        }
    }

    /// The same without any authority.
    #[must_use]
    pub fn stripped(&self) -> Self {
        Self {
            authority: BranchAuthority::Hypothesis,
            ..self.clone()
        }
    }

    /// Use a name that the host has chosen, and made sure is new, for the VM.
    #[must_use]
    pub fn named(self, vm: VmId) -> Self {
        Self { vm, ..self }
    }

    pub fn vm(&self) -> &VmId {
        &self.vm
    }

    pub fn execution(&self) -> &ExecutionId {
        &self.execution
    }

    pub fn authority(&self) -> BranchAuthority {
        self.authority
    }

    /// Whether this branch may ask for a result to be made final.
    pub fn may_commit(&self) -> bool {
        self.authority == BranchAuthority::Root
    }

    /// Whether irreversible calls may be performed the moment they are made. If
    /// not, they are held until the branch is accepted.
    pub fn may_act_irreversibly(&self) -> bool {
        self.authority == BranchAuthority::Root && !self.rewound
    }
}

/// All five identities of one attempt at a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExecutionIdentity {
    pub agent: AgentId,
    pub task: TaskId,
    pub epoch: Epoch,
    pub branch: BranchIdentity,
}

/// The process at the other end of a Unix socket, as the kernel describes it.
/// Nothing in here is up to that process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
    /// Tells apart processes that have had the same `pid`.
    pub pidversion: u32,
    /// Digest of the kernel's audit token, which covers all of the above.
    pub audit_token_sha256: Sha256Digest,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_get_new_ids_and_lose_authority() {
        let root = BranchIdentity::root(VmId::new("vm").unwrap());
        assert!(root.may_commit() && root.may_act_irreversibly());

        let (a, b) = (root.fork(), root.fork());
        let grandchild = a.fork();
        let all = [&root, &a, &b, &grandchild];
        for (i, x) in all.iter().enumerate() {
            for y in &all[i + 1..] {
                assert_ne!(x.vm(), y.vm());
                assert_ne!(x.execution(), y.execution());
            }
        }
        for copy in [
            &a,
            &b,
            &grandchild,
            &a.rewind(),
            &a.clone().named(root.vm().clone()),
        ] {
            assert_eq!(copy.authority(), BranchAuthority::Hypothesis);
            assert!(!copy.may_commit() && !copy.may_act_irreversibly());
        }
        // The original is unaffected.
        assert!(root.may_commit() && root.may_act_irreversibly());
    }

    #[test]
    fn rewinding_starts_another_execution_that_cannot_repeat_effects() {
        let root = BranchIdentity::root(VmId::mint());
        let rewound = root.rewind();
        assert_eq!(rewound.vm(), root.vm());
        assert_ne!(rewound.execution(), root.execution());
        assert!(rewound.may_commit());
        assert!(!rewound.may_act_irreversibly());
    }

    #[test]
    fn a_machine_that_was_moved_is_another_execution_with_the_same_rights() {
        let root = BranchIdentity::root(VmId::mint());
        for identity in [root.clone(), root.rewind(), root.fork()] {
            let resumed = identity.resume();
            assert_eq!(resumed.vm(), identity.vm());
            assert_ne!(resumed.execution(), identity.execution());
            assert_eq!(resumed.may_commit(), identity.may_commit());
            assert_eq!(
                resumed.may_act_irreversibly(),
                identity.may_act_irreversibly()
            );
            // Neither has a checkpoint of it any rights, nor what is made of that.
            let saved = identity.stripped();
            assert_eq!(saved.execution(), identity.execution());
            assert!(!saved.may_commit() && !saved.resume().may_commit());
        }
    }

    #[test]
    fn epochs_grow() {
        assert!(Epoch::FIRST.next() > Epoch::FIRST);
        assert_eq!(serde_json::to_string(&Epoch(7)).unwrap(), "7");
        assert!(std::panic::catch_unwind(|| Epoch(u64::MAX).next()).is_err());
    }
}
