// SPDX-License-Identifier: Apache-2.0
//! Ordered evidence requirements for workspace handoff.

use serde::{Deserialize, Serialize};

/// Discriminants are part of the signed Class C receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[repr(u8)]
pub enum IsolationTier {
    HostSeatbeltDevOnly = 0,
    LinuxHvVm = 1,
    MacosVzVm = 2,
    ZeroSecretBaremetal = 3,
}

impl IsolationTier {
    pub const fn rank(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }

    #[must_use]
    pub const fn unattended_allowed(&self) -> bool {
        !matches!(self, Self::HostSeatbeltDevOnly)
    }

    pub const fn shared_mount_policy(self) -> SharedMountPolicy {
        SharedMountPolicy::None
    }
}

/// Workspaces cross the boundary as copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SharedMountPolicy {
    None,
}

#[cfg(test)]
mod tests {
    use super::IsolationTier::*;
    use super::{IsolationTier, SharedMountPolicy};

    const TIERS: [IsolationTier; 4] = [
        HostSeatbeltDevOnly,
        LinuxHvVm,
        MacosVzVm,
        ZeroSecretBaremetal,
    ];

    #[test]
    fn receipt_tiers_round_trip_without_a_default() {
        for tier in TIERS {
            let encoded = serde_json::to_vec(&tier).unwrap();
            let recorded: IsolationTier = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(recorded, tier);
        }
        for invalid in ["null", "1", r#""Unknown""#, r#""linuxhvvm""#] {
            assert!(serde_json::from_str::<IsolationTier>(invalid).is_err());
        }
    }

    #[test]
    fn evidence_only_satisfies_its_own_or_lower_requirements() {
        for (i, actual) in TIERS.into_iter().enumerate() {
            assert_eq!(actual.rank() as usize, i);
            assert_eq!(actual.unattended_allowed(), i != 0);
            assert_eq!(actual.shared_mount_policy(), SharedMountPolicy::None);
            for (j, required) in TIERS.into_iter().enumerate() {
                assert_eq!(actual.satisfies(required), i >= j);
                assert_eq!(actual.cmp(&required), i.cmp(&j));
            }
        }
    }
}
