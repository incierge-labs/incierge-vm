// SPDX-License-Identifier: Apache-2.0
//! The faults that are registered before anything is injected: `state/fault_catalog.json`.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use ivm_proto::Sha256Digest;
use serde::{Deserialize, Serialize};

/// The rows of the table in section 5 of the Definition of Done, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    AgentCrashOrLoop,
    VmmCrashOrHostRestart,
    ManagementVmStop,
    LinkLossOrApiLimit,
    DiskOrMemoryExhaustion,
    SnapshotDamagedOrIncompatible,
    VerifierStopped,
    PurposeOrDependencyChange,
    RightsRevokedOrBudgetSpent,
    DuplicateOrLateSubmission,
    LinkLossAfterEffect,
    RestoreAfterStop,
}

impl Family {
    pub const ALL: [Self; 12] = [
        Self::AgentCrashOrLoop,
        Self::VmmCrashOrHostRestart,
        Self::ManagementVmStop,
        Self::LinkLossOrApiLimit,
        Self::DiskOrMemoryExhaustion,
        Self::SnapshotDamagedOrIncompatible,
        Self::VerifierStopped,
        Self::PurposeOrDependencyChange,
        Self::RightsRevokedOrBudgetSpent,
        Self::DuplicateOrLateSubmission,
        Self::LinkLossAfterEffect,
        Self::RestoreAfterStop,
    ];
}

/// Unsafe control actions, section 2.2 of the document on systems engineering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Hazard {
    /// A control that is needed is not given.
    #[serde(rename = "UCA-1")]
    NotGiven,
    /// A dangerous control is given.
    #[serde(rename = "UCA-2")]
    Dangerous,
    /// Too early, too late, or in the wrong order.
    #[serde(rename = "UCA-3")]
    WrongTime,
    /// It goes on for too long, or ends too soon.
    #[serde(rename = "UCA-4")]
    WrongDuration,
}

impl Hazard {
    pub const ALL: [Self; 4] = [
        Self::NotGiven,
        Self::Dangerous,
        Self::WrongTime,
        Self::WrongDuration,
    ];
}

/// How a fault ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The work was completed, correctly and once, and nobody had to help.
    Recovered,
    /// What must not happen was refused before it had any effect.
    Refused,
    /// The result is not known, or somebody has to decide, so nothing is accepted.
    Held,
    /// What has failed is stopped and stays so. Everything else goes on.
    Stopped,
}

impl Outcome {
    pub const ALL: [Self; 4] = [Self::Recovered, Self::Refused, Self::Held, Self::Stopped];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    pub family: Family,
    pub hazard: Hazard,
    /// What goes wrong.
    pub fault_class: String,
    /// When and where.
    pub injection_point: String,
    /// The component that has to cope, as a path in the repository.
    pub target: String,
    pub expected_outcome: Outcome,
    /// What is seen if it does.
    pub expected_observation: String,
    /// From the injection until that is observed.
    pub recovery_deadline_ms: u64,
}

impl Scenario {
    pub fn deadline(&self) -> Duration {
        Duration::from_millis(self.recovery_deadline_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema: String,
    pub scenarios: Vec<Scenario>,
}

pub const SCHEMA: &str = "incierge-vm.fault-catalog.v1";
/// So many different ones there have to be.
pub const MIN_SCENARIOS: usize = 100;
/// Nothing that takes longer counts as recovered.
const MAX_DEADLINE_MS: u64 = 60_000;

impl Catalog {
    /// Read the catalog of the repository, and the digest of its file.
    pub fn load(root: &Path) -> Result<(Self, Sha256Digest), String> {
        let path = root.join("state/fault_catalog.json");
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let catalog = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        Ok((catalog, Sha256Digest::of(&bytes)))
    }

    /// Everything that is wrong with it.
    pub fn defects(&self, root: &Path) -> Vec<String> {
        let mut found = Vec::new();
        if self.schema != SCHEMA {
            found.push(format!("the schema is {}", self.schema));
        }
        if self.scenarios.len() < MIN_SCENARIOS {
            found.push(format!("there are only {}", self.scenarios.len()));
        }
        let (mut ids, mut faults) = (BTreeSet::new(), BTreeSet::new());
        for s in &self.scenarios {
            let id = &s.id;
            if !ids.insert(id) {
                found.push(format!("{id} is there twice"));
            }
            // The same fault at the same place is the same scenario, whatever it is called, and
            // however the path to the file is written.
            let target = root.join(&s.target);
            let target = target.canonicalize().unwrap_or(target);
            if !faults.insert((&s.fault_class, &s.injection_point, target)) {
                found.push(format!("{id} repeats another one"));
            }
            for text in [&s.fault_class, &s.injection_point, &s.expected_observation] {
                if text.trim().is_empty() {
                    found.push(format!("{id} leaves something out"));
                }
            }
            if !is_in_repository(root, &s.target) {
                found.push(format!("{id}: the repository has no {}", s.target));
            }
            if !(1..=MAX_DEADLINE_MS).contains(&s.recovery_deadline_ms) {
                found.push(format!("{id} has no usable deadline"));
            }
        }
        for family in Family::ALL {
            if !self.scenarios.iter().any(|s| s.family == family) {
                found.push(format!("nothing is registered for {family:?}"));
            }
        }
        for hazard in Hazard::ALL {
            if !self.scenarios.iter().any(|s| s.hazard == hazard) {
                found.push(format!("nothing is registered for {hazard:?}"));
            }
        }
        found
    }
}

/// Whether `target` is a relative path to a file that really is below `root`, wherever links
/// and `..` lead.
fn is_in_repository(root: &Path, target: &str) -> bool {
    let (Ok(root), Ok(path)) = (root.canonicalize(), root.join(target).canonicalize()) else {
        return false;
    };
    !Path::new(target).is_absolute() && path.starts_with(root) && path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_files_of_the_repository_and_of_nobody_else() {
        let root = crate::repository();
        let is_target = |target: &str| is_in_repository(&root, target);
        assert!(is_target("crates/ivm-assurance/src/lib.rs"));
        assert!(is_target("crates/ivm-assurance/src/../src/lib.rs"));
        // These files are there, but not in the repository.
        let up = "../".repeat(root.components().count());
        assert!(root.join(format!("{up}etc/hosts")).is_file());
        assert!(!is_target(&format!("{up}etc/hosts")));
        assert!(!is_target("/etc/hosts"));
        // Nor is this a path in the repository, whatever it leads to.
        let absolute = root.join("crates/ivm-assurance/src/lib.rs");
        assert!(!is_target(absolute.to_str().unwrap()));
        for target in ["", "crates", "crates/nothing.rs"] {
            assert!(!is_target(target), "{target}");
        }
    }

    #[test]
    fn another_spelling_of_a_path_is_no_other_target() {
        let of = |id: &str, target: &str| Scenario {
            id: id.into(),
            family: Family::AgentCrashOrLoop,
            hazard: Hazard::NotGiven,
            fault_class: "it stops".into(),
            injection_point: "at once".into(),
            target: target.into(),
            expected_outcome: Outcome::Stopped,
            expected_observation: "it has stopped".into(),
            recovery_deadline_ms: 1,
        };
        let repeats = |target: &str| {
            let catalog = Catalog {
                schema: SCHEMA.into(),
                scenarios: vec![of("a", "crates/ivm-assurance/src/lib.rs"), of("b", target)],
            };
            let defects = catalog.defects(&crate::repository());
            defects.contains(&"b repeats another one".to_owned())
        };
        assert!(repeats("crates/ivm-assurance/src/lib.rs"));
        assert!(repeats("./crates/ivm-assurance/src/lib.rs"));
        assert!(repeats("crates/ivm-assurance/src/../src/lib.rs"));
        // Control: another file is another target.
        assert!(!repeats("crates/ivm-assurance/src/main.rs"));
    }
}
