// SPDX-License-Identifier: Apache-2.0
//! The rows that the control plane keeps in the spine.

use std::collections::BTreeSet;

use ivm_proto::{
    ActionableRefusal, AgentId, CapabilityId, EffectClass, Epoch, ExecutionId, ExecutionIdentity,
    ExperienceAtom, NextAction, Reversibility, Sealed, Sha256Digest, SnapshotId, TaskId, Verdict,
    VmId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Names of the streams.
pub mod stream {
    pub const FINALIZED_MS: &str = "task_finalized_ms";
    pub const PRUNING: &str = "flight_pruning";
    pub const FLIGHT: &str = "flight";
    pub const AGENT: &str = "agent";
    pub const TASK: &str = "task";
    pub const SCHEDULE: &str = "schedule";
    pub const VM: &str = "vm";
    pub const SNAPSHOT: &str = "snapshot";
    pub const EXECUTION: &str = "execution";
    pub const EVIDENCE: &str = "evidence";
    pub const CALL: &str = "call";
    pub const OPERATION: &str = "operation";
    pub const SUBMISSION: &str = "submission";
    /// One [`ExperienceRow`](super::ExperienceRow) for each judgment.
    pub const REUSE: &str = "reuse";
    pub const HANDOFF: &str = "handoff";
    pub const EXPERIENCE: &str = "experience";
    /// One [`Receipt`](ivm_proto::Receipt) for each task with an accepted result.
    pub const RECEIPT: &str = "receipt";
    pub const TOKENS: &str = "tokens";
    pub const GRANT: &str = "grant";
    /// One [`Settlement`](super::Settlement) for each grant that could not be closed yet.
    pub const SETTLEMENT: &str = "settlement";
    /// Rows of which there is only one: [`KILL_SWITCH`](super::KILL_SWITCH) and
    /// [`LEDGER_ANCHOR`](super::LEDGER_ANCHOR).
    pub const CONTROL: &str = "control";
}

pub const KILL_SWITCH: &str = "kill_switch";
/// A record that the WAG ledger must still have. It is noted with everything that is recorded
/// as paid for, so that a ledger without that payment is noticed.
pub const LEDGER_ANCHOR: &str = "ledger_anchor";
/// What the last start has found.
pub const LAST_START: &str = "last_start";
pub const LAST_RESTORE: &str = "last_restore";
pub const LAST_UPGRADE: &str = "last_upgrade";

fn default_attempts() -> u32 {
    3
}

/// Limits of a task. The budget is that of its grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Constraints {
    /// Tasks with a higher priority are claimed first.
    #[serde(default)]
    pub priority: i32,
    /// Models that may work on the task, the preferred one first.
    #[serde(default)]
    pub models: Vec<String>,
    /// Tokens that may be used, over all attempts and models.
    #[serde(default)]
    pub token_cap: Option<u64>,
    /// VMs that one attempt may have at the same time.
    #[serde(default)]
    pub max_vms: Option<u32>,
    #[serde(default)]
    pub deadline_unix: Option<u64>,
    /// How often the task may be started before a human has to look at it.
    #[serde(default = "default_attempts")]
    pub max_attempts: u32,
}

impl Default for Constraints {
    fn default() -> Self {
        Self {
            priority: 0,
            models: Vec::new(),
            token_cap: None,
            max_vms: None,
            deadline_unix: None,
            max_attempts: default_attempts(),
        }
    }
}

/// The grant that a task gets. It is taken out of its parent when the task is
/// registered, so that tasks cannot promise the same money twice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaskGrant {
    pub parent_jti: String,
    pub tool_scopes: BTreeSet<String>,
    pub reversibility: Reversibility,
    pub exp_unix: u64,
    pub cost_cap_micro_usd: u64,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    /// Waits for an agent to claim it.
    Queued,
    Running,
    /// Every execution is suspended.
    Waiting,
    /// Something was submitted, and is not accepted yet.
    Verifying,
    /// Goes on only after a human has decided.
    Held,
    Done,
    Canceled,
}

/// Every change of state that there is. Staying in a state is not a change.
pub const TRANSITIONS: &[(TaskState, &[TaskState])] = {
    use TaskState::*;
    &[
        (Queued, &[Running, Held, Canceled]),
        (Running, &[Queued, Waiting, Verifying, Held, Canceled]),
        (Waiting, &[Queued, Running, Verifying, Held, Canceled]),
        (Verifying, &[Queued, Running, Waiting, Held, Done, Canceled]),
        // Done if all that was open were effects of an accepted result.
        (Held, &[Queued, Done, Canceled]),
        (Done, &[]),
        (Canceled, &[]),
    ]
};

impl TaskState {
    pub fn may_become(self, next: Self) -> bool {
        self == next
            || TRANSITIONS
                .iter()
                .any(|(from, to)| *from == self && to.contains(&next))
    }

    pub fn is_final(self) -> bool {
        matches!(self, Self::Done | Self::Canceled)
    }

    /// Whether executions of the task may do anything.
    pub fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::Waiting | Self::Verifying)
    }
}

/// The result that was made final.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Accepted {
    pub execution: ExecutionId,
    pub artifact: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Task {
    /// None is the original API, which never selects experience implicitly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse_mode: Option<ReuseMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<Handoff>,
    pub id: TaskId,
    /// The agent that has registered it.
    pub owner: AgentId,
    /// The agent that works on it.
    pub agent: Option<AgentId>,
    pub objective: String,
    pub constraints: Constraints,
    pub grant_jti: String,
    /// Whether the grant was made for this task, and is closed with it.
    pub owns_grant: bool,
    pub state: TaskState,
    /// Why it is in that state.
    pub reason: String,
    /// While held: what a human can decide between.
    pub options: Vec<NextAction>,
    pub epoch: Epoch,
    /// Attempts that have failed.
    pub failed_attempts: u32,
    /// Position in [`Constraints::models`].
    pub model_index: usize,
    /// Used, and reserved for calls that are under way.
    pub tokens_used: u64,
    pub tokens_reserved: u64,
    pub accepted: Option<Accepted>,
    /// Those that have not ended.
    pub executions: BTreeSet<ExecutionId>,
    /// It was claimed before the last start of the host, and nothing was heard of its agent
    /// since. That one can go on with it, but so can anybody else who claims it.
    #[serde(default)]
    pub unconfirmed: bool,
    pub created_unix: u64,
    pub updated_unix: u64,
}

impl Task {
    pub(super) fn clear_handoff(&mut self) {
        if let Some(handoff) = self.handoff.take() {
            self.reuse_mode = handoff.base_reuse_mode;
        }
    }

    pub(super) fn advance_epoch(&mut self) {
        self.clear_handoff();
        self.epoch = self.epoch.next();
    }

    pub(super) fn pending_handoff(&self, execution: &ExecutionId) -> bool {
        self.state == TaskState::Queued
            && self.handoff.as_ref().is_some_and(|h| {
                h.successor.epoch == self.epoch && h.packet.execution == *execution
            })
    }

    pub fn model(&self) -> Option<&str> {
        let model = self.constraints.models.get(self.model_index);
        model.map(String::as_str)
    }
}

/// The read policy is independent of recording and of commit authority.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ReuseMode {
    #[default]
    CleanRoom,
    Resume,
    Fork,
    ExperienceReuse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReuseOutcome {
    Pending,
    PositiveTransfer,
    Neutral,
    NegativeTransfer,
    Unverified,
}

/// The only part of a verdict exported as experience. Neither arbitrary
/// verifier output nor a path to private evidence belongs in this view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SelectedAtom {
    pub atom_id: Sha256Digest,
    pub why_selected: String,
    pub verdict: Verdict,
    pub artifact: Sha256Digest,
    pub duration_us: u64,
    pub cost_micro_usd: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExcludedAtom {
    pub candidate_id: Sha256Digest,
    pub why_excluded: String,
    pub precondition_drift: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReuseDecisionRecord {
    pub execution: ExecutionId,
    pub task: TaskId,
    pub epoch: Epoch,
    pub mode: ReuseMode,
    pub referenced_atoms: Vec<Sha256Digest>,
    pub selected: Vec<SelectedAtom>,
    pub excluded: Vec<ExcludedAtom>,
    pub precondition_drift_detected: bool,
    pub outcome: ReuseOutcome,
    pub assumptions_digest: Option<Sha256Digest>,
}

/// A signed, single-recipient continuation of the suspended VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandoffPacket {
    pub task: TaskId,
    pub epoch: Epoch,
    pub execution: ExecutionId,
    pub to_agent: AgentId,
    pub summary: String,
    pub completed_steps: Vec<String>,
    pub next_hypothesis: String,
    pub snapshot_or_vm: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Handoff {
    /// Restore the original claim policy when this continuation ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_reuse_mode: Option<ReuseMode>,
    #[serde(flatten)]
    pub packet: HandoffPacket,
    pub from_agent: AgentId,
    pub successor: ExecutionIdentity,
    pub workspace_digest: Sha256Digest,
    pub flight_cursor: u64,
}

/// Register the same kind of task again and again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Schedule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse_mode: Option<ReuseMode>,
    pub id: String,
    pub owner: AgentId,
    pub objective: String,
    pub constraints: Constraints,
    pub grant: TaskGrant,
    /// `None` for just once.
    pub every_secs: Option<u64>,
    /// `None` once there is no next time.
    pub next_unix: Option<u64>,
    pub last_task: Option<TaskId>,
    /// Why the last time failed, if it did.
    pub last_error: Option<String>,
    /// Whether the operator has set it up. Otherwise its tasks take what the owner may
    /// spend when they are due, which can be less than it was at first.
    #[serde(default)]
    pub by_operator: bool,
    /// Tells this one apart from others that have had the same name.
    #[serde(default)]
    pub revision: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    Creating,
    Live,
    Gone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VmRow {
    pub vm: VmId,
    pub task: TaskId,
    pub agent: AgentId,
    pub state: VmState,
    /// Captured at creation or fork. Later snapshots and rollbacks do not move it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_snapshot: Option<SnapshotId>,
    /// The current one, once there is any.
    pub execution: Option<ExecutionId>,
    /// That of the task when the VM was asked for, which says which attempt it belongs to as
    /// long as it has no execution. `None` in rows of versions that did not record it.
    #[serde(default)]
    pub epoch: Option<Epoch>,
}

/// Who may use a snapshot: a VM of this agent that works on this task. There can
/// be several of these for one snapshot, as equal contents can have one name.
/// They last as long as the snapshots, which is until the next start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRow {
    #[serde(default)]
    pub execution: Option<ExecutionId>,
    #[serde(default)]
    pub log_head: Option<Sha256Digest>,
    pub snapshot: SnapshotId,
    pub task: TaskId,
    pub agent: AgentId,
}

impl SnapshotRow {
    /// Ids do not contain slashes.
    pub fn key(&self) -> String {
        format!("{}/{}/{}", self.snapshot, self.task, self.agent)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    Active,
    Suspended,
    Ended,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Execution {
    pub identity: ExecutionIdentity,
    /// First sequence in this VM's tap belonging to this execution.
    /// Pre-migration executions lack a trustworthy boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_start: Option<u64>,
    /// The execution that this one continues or is a copy of.
    pub parent: Option<ExecutionId>,
    pub grant_jti: String,
    pub state: ExecutionState,
    pub reason: String,
    /// While suspended: the operation whose result ends that.
    pub wake_on: Option<String>,
    /// The last call that was completed.
    pub last_seq: u64,
    pub started_unix_ms: u64,
    /// The last thing that was learned from it.
    pub experience: Option<Sha256Digest>,
    /// Operations that its parent had staged when this was split off. They are
    /// part of its history, so they are performed if this is accepted.
    pub inherited: BTreeSet<String>,
    /// Grants that were derived for it. Nobody can use them once it has ended.
    /// They are closed then, or once no effect that it has asked for needs them.
    pub authorized: BTreeSet<String>,
    /// Head of the execution log that this started from, or zero if there was none.
    /// `None` in rows of versions that did not record it.
    #[serde(default)]
    pub before: Option<Sha256Digest>,
    /// What its own commands and calls have cost. Without irreversible effects that it has
    /// asked for with an intent, as these are paid for once its result is accepted.
    #[serde(default)]
    pub spent_micro_usd: u64,
    /// It was dropped with the effects that it has asked for, so nothing that still arrives
    /// for it can be accepted.
    #[serde(default)]
    pub discarded: bool,
    /// Operations that it has given up, but others still have in their history. They are not
    /// part of its own any more.
    #[serde(default)]
    pub canceled: BTreeSet<String>,
    /// Its VM is being put back, after which it is on another execution. If that could not be
    /// recorded, this stays, and nothing that this has asked for or handed in counts.
    #[serde(default)]
    pub rolling_back: bool,
}

impl Execution {
    /// Whether `op` is performed if the result of this is accepted: it has asked for it, or
    /// has it in its history, and has not given it up.
    pub fn has(&self, op: &Operation) -> bool {
        let is_its =
            op.execution == *self.identity.branch.execution() || self.inherited.contains(&op.op_id);
        is_its && !self.canceled.contains(&op.op_id)
    }
}

/// Who may use a grant that was issued outside of the control plane, and what the
/// operator has taken out of it there. The first agent to use one becomes its
/// only holder, and only the operator can change that. So knowing the name of the
/// grant of somebody else is of no use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrantRow {
    pub jti: String,
    pub holders: BTreeSet<AgentId>,
}

/// What the host has seen a command do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Evidence {
    pub vm: VmId,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout_sha256: Sha256Digest,
    pub stderr_sha256: Sha256Digest,
    pub cost_micro_usd: u64,
    /// Head of the execution log of the VM, which goes back to its creation.
    pub tap_head: Sha256Digest,
}

/// A call by number, for repetitions of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Call {
    pub request: Sha256Digest,
    /// The run of the daemon that has started it. Empty if that attempt has come to nothing,
    /// so that the call can be made again.
    pub run: String,
    /// `None` while it is being made.
    pub outcome: Option<Value>,
    /// The output of the capability, which is not in `outcome`.
    pub output: Option<Sha256Digest>,
    /// Instead of `outcome`, if it may have had an effect that nobody can confirm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<ActionableRefusal>,
    /// While it has no outcome: what was charged for it. A repetition is not charged again.
    #[serde(default)]
    pub paid_micro_usd: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    /// Held until its execution is accepted.
    Staged,
    /// Its execution was accepted, so it is to be performed.
    Released,
    /// About to be performed, or being performed at this moment.
    Firing,
    /// Another agent has it.
    Awaiting,
    /// The other agent has sent a result, which nobody has verified.
    ArtifactReceived,
    Performed,
    /// It was certainly not performed, and will not be.
    Failed,
    /// Its execution was not accepted, so it was never performed.
    Discarded,
    /// It may or may not have been performed.
    Unknown,
}

impl OperationState {
    /// Whether a task whose result was accepted has to wait for this. Also if it
    /// failed, as somebody has to decide what that means.
    pub fn is_open(self) -> bool {
        matches!(
            self,
            Self::Released | Self::Firing | Self::Unknown | Self::Failed
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Asked for with an intent.
    Agent,
    /// A tool call that was made inside a VM.
    Guest,
}

/// Something done to the world outside. It is never forgotten.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Operation {
    pub op_id: String,
    pub execution: ExecutionId,
    pub task: TaskId,
    pub epoch: Epoch,
    pub capability: CapabilityId,
    pub origin: Origin,
    pub delegate: bool,
    pub reversibility: EffectClass,
    pub cost_micro_usd: u64,
    /// The grant that it was asked for under. An irreversible effect needs it to
    /// be still valid when it is performed, whenever it was charged.
    pub grant_jti: String,
    /// A grant for only this operation, taken out of that one, if its cost was
    /// not charged when it was asked for.
    pub reserved_jti: Option<String>,
    pub request: Sha256Digest,
    pub state: OperationState,
    /// What the other side calls it.
    pub external_ref: Option<String>,
    /// Digest of the token that a message about it must have.
    pub callback_sha256: Option<Sha256Digest>,
    pub result: Option<Sha256Digest>,
    pub note: String,
    /// How often it was begun. What becomes known of one attempt says nothing about the next.
    #[serde(default)]
    pub attempts: u32,
    /// How often the other side has said something that did not end it.
    #[serde(default)]
    pub messages: u32,
    /// How often it has said nothing but that it should be asked.
    #[serde(default)]
    pub asked: u32,
    /// It has wanted to be asked before it was known what it calls the work.
    #[serde(default)]
    pub poll_wanted: bool,
    /// The other side waits for input, and has said so. Until it goes on, nothing else comes.
    #[serde(default)]
    pub needs_input: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "from", rename_all = "snake_case")]
pub enum Source {
    /// An execution of the task has made it.
    Execution,
    /// Another agent has sent it for this operation. That it says that it is
    /// done is not evidence that it is.
    External { op_id: String },
}

/// What was learned from an execution, signed by the host. Also if it has failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperienceRow {
    pub task: TaskId,
    #[serde(flatten)]
    pub sealed: Sealed<ExperienceAtom>,
}

impl ExperienceRow {
    pub fn key(execution: &ExecutionId, id: &Sha256Digest) -> String {
        format!("{execution}/{id}")
    }
}

/// An artifact that was handed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Submission {
    pub task: TaskId,
    pub epoch: Epoch,
    pub execution: ExecutionId,
    pub artifact: Sha256Digest,
    pub source: Source,
    pub verdict: Verdict,
    pub evidence: String,
    /// The sealed record of the verdict, without which it does not count.
    pub experience: Option<Sha256Digest>,
    /// The execution was dropped after this, and its effects with it. So this can never be
    /// accepted.
    #[serde(default)]
    pub discarded: bool,
}

impl Submission {
    pub fn key(execution: &ExecutionId, artifact: &Sha256Digest) -> String {
        format!("{execution}/{artifact}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenReservation {
    pub task: TaskId,
    pub reserved: u64,
    /// `None` while the call is under way.
    pub used: Option<u64>,
    /// Who has made it, and can settle it whoever works on the task by then.
    #[serde(default)]
    pub by: Option<AgentId>,
}

/// A grant that was to be closed, and is not because the ledger did not permit it. The
/// budget stays reserved until that has been made up for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settlement {
    pub jti: String,
    /// Why it has failed the first time.
    pub error: String,
    pub since_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KillSwitch {
    pub engaged: bool,
    pub reason: String,
    pub by: AgentId,
    pub at_unix: u64,
}

/// A name, and the processes that act under it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentBinding {
    pub agent: AgentId,
    /// Digests of their audit tokens, the latest last.
    pub processes: Vec<Sha256Digest>,
    /// Digest of what another process needs to use the name.
    pub token_sha256: Sha256Digest,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transitions_are_complete_and_final_states_are_final() {
        use TaskState::*;
        let all = [Queued, Running, Waiting, Verifying, Held, Done, Canceled];
        for state in all {
            let rows = TRANSITIONS.iter().filter(|(from, _)| *from == state);
            assert_eq!(rows.count(), 1, "{state:?}");
            assert!(state.may_become(state));
            let leaves = all.iter().any(|&to| to != state && state.may_become(to));
            assert_eq!(leaves, !state.is_final(), "{state:?}");
            // Whatever is not final can be canceled, and only what was submitted
            // or held can be done.
            assert_eq!(state.may_become(Canceled), state != Done);
            let done = matches!(state, Verifying | Held | Done);
            assert_eq!(state.may_become(Done), done, "{state:?}");
        }
    }
}
