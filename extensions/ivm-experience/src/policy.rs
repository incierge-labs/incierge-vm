// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use crate::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ActorRole {
    #[default]
    Worker,
    Court,
    Orchestrator,
    HumanArbiter,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    #[serde(default)]
    pub role: ActorRole,
    pub runner_id: String,
    pub model_id: Option<String>,
}

#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum VisibilityPlane {
    #[default]
    WorkerVisible,
    CourtSecret,
}
#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum TrustTier {
    #[default]
    RawInternal,
    AnonymizedStructural,
    PublicShareable,
}

#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ReuseScope {
    #[default]
    Deny,
    SameRunnerOnly,
    SameTaskCrossRunner,
    SameProjectCrossRunner,
    CrossProjectStructural,
    CrossOwnerAnonymized,
    PublicAnonymized,
}
#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ReusePolicy {
    pub scope: ReuseScope,
    pub allowed_runners: Vec<String>,
}

#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum TrainingAllowance {
    #[default]
    Forbidden,
    EvaluationOnly,
    SameFamilyDistillationOnly,
    InternalModelTrainingAllowed,
    OpenWeightsDistillationAllowed,
}
#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TrainingPolicy {
    pub allowance: TrainingAllowance,
    pub requires_structural_anonymization: bool,
    pub license_basis: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct StreamCoordinates {
    pub host_id: String,
    pub host_chip: Option<String>,
    pub host_ram_gib: Option<u32>,
    pub stream_id: String,
    pub epoch_id: u32,
    pub local_seq: u64,
    pub prev_epoch_tail_sha256: Option<String>,
}
impl Default for StreamCoordinates {
    fn default() -> Self {
        Self {
            host_id: "local".into(),
            host_chip: None,
            host_ram_gib: None,
            stream_id: "default".into(),
            epoch_id: 0,
            local_seq: 0,
            prev_epoch_tail_sha256: None,
        }
    }
}
#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum BranchDisposition {
    #[default]
    Active,
    Committed,
    RolledBack,
    UnmeasurableAbort,
}
#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct BranchLineage {
    pub parent_snapshot_id: Option<String>,
    pub branch_id: String,
    pub disposition: BranchDisposition,
}

/// Trusted host-supplied identity. A missing runner or task never matches a restricted scope.
#[derive(Clone, Copy, Debug)]
pub struct Caller<'a> {
    pub owner: &'a str,
    pub lane: &'a str,
    pub runner: Option<&'a str>,
    pub task: Option<&'a str>,
}
impl<'a> Caller<'a> {
    pub fn new(owner: &'a str, lane: &'a str) -> Self {
        Self {
            owner,
            lane,
            runner: None,
            task: None,
        }
    }
    pub fn with_runner(mut self, runner: &'a str) -> Self {
        self.runner = Some(runner);
        self
    }
    pub fn with_task(mut self, task: &'a str) -> Self {
        self.task = Some(task);
        self
    }
    pub(crate) fn check(&self) -> Result<()> {
        if [Some(self.owner), Some(self.lane), self.runner, self.task]
            .into_iter()
            .flatten()
            .any(|s| s.trim().is_empty())
        {
            return Err("empty caller identifier".into());
        }
        Ok(())
    }
    pub(crate) fn permitted(&self, policy: &ReusePolicy, runner: &str, task: &str) -> bool {
        use ReuseScope::*;
        if !policy.allowed_runners.is_empty()
            && !self
                .runner
                .is_some_and(|id| policy.allowed_runners.iter().any(|r| r == id))
        {
            return false;
        }
        match policy.scope {
            Deny => false,
            SameRunnerOnly => !runner.is_empty() && self.runner == Some(runner),
            SameTaskCrossRunner => !task.is_empty() && self.task == Some(task),
            SameProjectCrossRunner
            | CrossProjectStructural
            | CrossOwnerAnonymized
            | PublicAnonymized => true,
        }
    }
    pub(crate) fn visible(&self, f: &Fields) -> bool {
        f.owner_id == self.owner
            && f.project_lane == self.lane
            && f.visibility == VisibilityPlane::WorkerVisible
            && self.permitted(&f.reuse_policy, f.runner(), &f.task)
    }
}

impl Fields {
    pub fn runner(&self) -> &str {
        if self.actor.runner_id.is_empty() {
            &self.execution_telemetry.runner
        } else {
            &self.actor.runner_id
        }
    }
}
