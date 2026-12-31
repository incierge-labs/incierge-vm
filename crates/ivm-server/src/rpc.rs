// SPDX-License-Identifier: Apache-2.0
//! JSON-RPC 2.0 wire types. Each message is one line of JSON.
//!
//! Params are passed by name. A request without `id` is a notification: it is
//! executed but not answered. Batches are not supported.
//!
//! [`METHODS`] lists all methods with their types, and [`schema`] has the same
//! for programs, as `ivm --schema` prints it. Any request can have the param
//! `operator_token` besides those listed.
//!
//! Each error has `data` with a `refusal`, which is an [`ActionableRefusal`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use ivm_lifecycle::spec::JobSpec;
use ivm_proto::intent::{
    ArtifactPayload, AuthorizePayload, CancelPayload, ObservePayload, SuspendPayload,
};
use ivm_proto::{
    ActionableRefusal, AgentId, BackendError, DiffEntry, Epoch, ExecReceipt, ExecRequest,
    ExecutionId, ExecutionIdentity, IntentFrame, IntentOp, IntentOutcome, PeerIdentity,
    RefusalCode, SettlementReceipt, Sha256Digest, SnapshotId, TapEvent, TaskId, VmId, VmSpec,
    WagError,
};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::adapter::HostConfig;
use crate::engine::model::{
    Constraints, Execution, GrantRow, Handoff, HandoffPacket, KillSwitch, ReuseDecisionRecord,
    ReuseMode, Schedule, TRANSITIONS, Task, VmRow,
};
use crate::engine::{RegisterTask, ResolveEffect, ResolveTask, Status, VmError, refusal_of};
use crate::jobs::JobView;
use crate::spine::Unmeasurable;
use crate::spine::backup::Manifest;
use crate::spine::hot::Changes;
use crate::upgrade::UpgradeReport;

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;
pub const VM_NOT_FOUND: i64 = -32001;
pub const SNAPSHOT_NOT_FOUND: i64 = -32002;
pub const VM_EXISTS: i64 = -32003;
/// `data.wag` holds the [`WagError`].
pub const WAG_ERROR: i64 = -32010;
/// The control plane does not permit it. See `data.refusal`.
pub const REFUSED: i64 = -32020;

/// Result of `vm.create` and `vm.fork`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VmCreated {
    pub vm: VmId,
    /// The VM's initial state, as a base for `vm.diff` and `vm.rollback`. It is
    /// taken right after creation, so do not use the VM before this arrives.
    pub snapshot: SnapshotId,
    /// Who works on what, under which rights, in which attempt and which VM.
    pub identity: ExecutionIdentity,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagementParams {
    pub spec: VmSpec,
    #[serde(default)]
    pub destinations: ivm_proto::backend::Destinations,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ControlParams {
    pub vm: VmId,
    pub control: ivm_proto::backend::DeviceControl,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateParams {
    #[serde(flatten)]
    pub spec: VmSpec,
    /// The claimed task that the VM is for. Without it, the VM is a task of its
    /// own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskId>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ForkParams {
    pub parent: VmId,
    /// Optional immutable checkpoint, otherwise fork from the live state.
    #[serde(default)]
    pub snapshot: Option<SnapshotId>,
    /// Made up if missing.
    #[serde(default)]
    pub child: Option<VmId>,
    pub grant_jti: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportWorkspaceParams {
    pub vm: VmId,
    pub dest: PathBuf,
    #[serde(default)]
    pub base: Option<SnapshotId>,
    #[serde(default)]
    pub require: Vec<String>,
    #[serde(default)]
    pub unreviewed: bool,
    /// JSON receipt and binary reviewer keys, read on the client.
    #[serde(default)]
    pub class_c: Option<(Vec<u8>, Vec<u8>)>,
}

impl ExportWorkspaceParams {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.unreviewed && self.class_c.is_some() {
            return Err("--unreviewed and --class-c are mutually exclusive");
        }
        for path in &self.require {
            if path.contains(['\\', '\0', ':'])
                || path.split('/').any(|p| matches!(p, "" | "." | ".."))
            {
                return Err("--require expects a clean relative file path");
            }
        }
        if !self.dest.is_absolute() || self.dest.file_name().is_none() {
            return Err("expected an absolute destination with a directory name");
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportedFile {
    pub bytes: u64,
    pub sha256: Sha256Digest,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExportReport {
    Ok {
        accepted: bool,
        quarantine_reviewed: bool,
        transport_verified: bool,
        file_count: usize,
        tree_sha256: Sha256Digest,
        files: BTreeMap<String, ExportedFile>,
    },
    MissingRequiredFiles {
        accepted: bool,
        transport_verified: bool,
        missing_required: Vec<String>,
    },
    QuarantineRejected {
        accepted: bool,
        transport_verified: bool,
        class: String,
    },
}

/// The grant scope that edits take unless the request names another.
fn default_edit_tool() -> String {
    "edit".into()
}

fn default_true() -> bool {
    true
}

fn default_context_lines() -> usize {
    4
}

/// Replaces a text that the file contains exactly once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchHunk {
    pub old: String,
    pub new: String,
}

/// Replaces whole lines, counted from 1. The last one is included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LineRangeEdit {
    pub start_line: usize,
    pub end_line: usize,
    /// Gets the line endings of the lines that it replaces, also at its end. If it is empty,
    /// the lines are removed.
    pub replacement: String,
}

/// Takes either `hunks` or `line_range`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchLinesParams {
    pub vm: VmId,
    pub grant_jti: String,
    #[serde(default = "default_edit_tool")]
    pub tool: String,
    #[serde(default)]
    pub cost_micro_usd: u64,
    /// Of an existing file, relative to the workspace.
    pub path: String,
    /// Each applies to what those before it have led to.
    #[serde(default)]
    pub hunks: Vec<PatchHunk>,
    #[serde(default)]
    pub line_range: Option<LineRangeEdit>,
    #[serde(default = "default_true")]
    pub syntax_check: bool,
    /// Leave the file as it was if it could not be parsed any more.
    #[serde(default = "default_true")]
    pub rollback_on_syntax_error: bool,
    /// Lines to show before and after each change. At most 32.
    #[serde(default = "default_context_lines")]
    pub context_lines: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PatchLinesReceipt {
    pub vm: VmId,
    pub path: String,
    /// Whether the file is changed now.
    pub applied: bool,
    /// Whether it was put back because of a syntax error.
    pub rolled_back: bool,
    pub before_sha256: Sha256Digest,
    /// Of the file as it is now.
    pub after_sha256: Sha256Digest,
    pub lines_before: usize,
    pub lines_after: usize,
    /// False if nothing here can check a file of this kind, or the program that could is
    /// missing, see `syntax_diagnostics`.
    pub syntax_checked: bool,
    pub syntax_ok: Option<bool>,
    pub syntax_diagnostics: String,
    /// The lines around the changes, with their numbers, of the file as it is now.
    pub numbered_excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteChunkParams {
    pub vm: VmId,
    pub grant_jti: String,
    #[serde(default = "default_edit_tool")]
    pub tool: String,
    /// Charged once, with the last chunk. With those before it, this only checks that the
    /// grant could pay for it.
    #[serde(default)]
    pub cost_micro_usd: u64,
    /// Relative to the workspace. The file and the directories above it are created if missing.
    pub path: String,
    /// Counted from 0. Chunks have to arrive in order, and 0 always starts anew.
    pub chunk_index: u32,
    /// At most 256.
    pub total_chunks: u32,
    /// At most 4 MiB in all chunks together.
    pub content: String,
    #[serde(default = "default_true")]
    pub syntax_check: bool,
    /// Leave the file as it was, or missing, if it could not be parsed.
    #[serde(default = "default_true")]
    pub rollback_on_syntax_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WriteChunkReceipt {
    pub vm: VmId,
    pub path: String,
    /// Whether this was the last chunk. Until then, the workspace is not touched.
    pub finalized: bool,
    pub applied: bool,
    /// Whether the file was put back, or removed again, because of a syntax error.
    pub rolled_back: bool,
    pub next_chunk_index: Option<u32>,
    /// In all chunks so far.
    pub received_bytes: usize,
    /// Of the file before the last chunk. `None` if there was none.
    pub before_sha256: Option<Sha256Digest>,
    /// Of the file as it is after the last chunk. `None` if there is none.
    pub after_sha256: Option<Sha256Digest>,
    pub lines_after: usize,
    pub syntax_checked: bool,
    pub syntax_ok: Option<bool>,
    pub syntax_diagnostics: String,
    /// Where the changes begin and end. After a syntax error, the lines around it instead, as
    /// they were sent.
    pub numbered_excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TapReadParams {
    pub vm: VmId,
    /// First sequence number to return.
    #[serde(default)]
    pub from_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiffParams {
    pub vm: VmId,
    pub base: SnapshotId,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RollbackParams {
    pub vm: VmId,
    pub to: SnapshotId,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VmParams {
    pub vm: VmId,
}

/// Result of `vm.status`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VmStatus {
    pub vm: VmRow,
    pub execution: Option<Execution>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SettleParams {
    pub jti: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssignParams {
    pub jti: String,
    /// All that may use it from now on, instead of whoever could before.
    pub holders: BTreeSet<AgentId>,
}

/// Result of methods that have none.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Empty {}

/// Params of methods that take none.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterParams {
    pub agent: AgentId,
    /// What the first registration of the name has returned.
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Registered {
    pub agent: AgentId,
    /// Lets further processes act as this agent. Keep it secret.
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WhoAmI {
    pub peer: PeerIdentity,
    pub agent: AgentId,
    pub operator: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaskParams {
    pub task: TaskId,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClaimParams {
    #[serde(default)]
    pub task: Option<TaskId>,
    #[serde(default)]
    pub reuse_mode: Option<ReuseMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TaskView {
    #[serde(flatten)]
    pub task: Task,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reuse: Vec<ReuseDecisionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateTaskParams {
    pub task: TaskId,
    #[serde(default)]
    pub objective: Option<String>,
    #[serde(default)]
    pub constraints: Option<Constraints>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelTaskParams {
    pub task: TaskId,
    pub reason: String,
}

/// For requests of whoever works on a task.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttemptParams {
    pub task: TaskId,
    pub epoch: Epoch,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveTaskParams {
    pub task: TaskId,
    pub decision: ResolveTask,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReserveParams {
    pub task: TaskId,
    pub epoch: Epoch,
    pub tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Reserved {
    pub reservation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SettleTokensParams {
    pub reservation: String,
    pub used: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScheduleParams {
    pub id: String,
    /// What to register each time.
    pub task: RegisterTask,
    pub first_unix: u64,
    /// Just once if missing.
    #[serde(default)]
    pub every_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScheduleId {
    pub id: String,
}

/// A message in a protocol that the host has an adapter for.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdapterParams {
    pub protocol: String,
    pub message: Value,
    /// On whose behalf. Not needed for news about delegated work.
    #[serde(default)]
    pub frame: Option<FrameParams>,
    /// What the transport has authenticated the message with, if it is news.
    #[serde(default)]
    pub token: Option<String>,
}

/// See [`IntentFrame`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FrameParams {
    pub epoch_id: Epoch,
    pub execution_id: ExecutionId,
    pub call_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AdapterReply {
    /// In the protocol of the message. `None` if it needs no answer.
    pub reply: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WaitParams {
    /// What was seen already.
    pub after_seq: u64,
    /// Return without changes after this time. At most a minute.
    pub timeout_ms: u64,
    /// Transactions to return.
    #[serde(default = "WaitParams::default_limit")]
    pub limit: u32,
}

impl WaitParams {
    fn default_limit() -> u32 {
        100
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReasonParams {
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobParams {
    pub job: TaskId,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResumeJobParams {
    pub job: TaskId,
    pub epoch: Epoch,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignalParams {
    /// What jobs name in `wait_for`.
    pub event: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommitParams {
    pub task: TaskId,
    pub result: ArtifactPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveEffectParams {
    pub op_id: String,
    pub decision: ResolveEffect,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupParams {
    /// Must not exist.
    pub dest: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpgradeParams {
    pub binary: PathBuf,
    /// Of the file, as the operator expects it.
    pub sha256: ivm_proto::Sha256Digest,
    /// VMs do not survive a restart. Without this, there must not be any.
    #[serde(default)]
    pub interrupt_vms: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlightParams {
    pub task: Option<TaskId>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlobParams {
    pub sha256: ivm_proto::Sha256Digest,
}

type SchemaFn = fn(&mut SchemaGenerator) -> Schema;

pub struct Method {
    pub name: &'static str,
    pub about: &'static str,
    /// Whether it takes the operator token.
    pub operator: bool,
    params: SchemaFn,
    result: SchemaFn,
}

const fn method<P: JsonSchema, R: JsonSchema>(name: &'static str, about: &'static str) -> Method {
    Method {
        name,
        about,
        operator: false,
        params: SchemaGenerator::subschema_for::<P>,
        result: SchemaGenerator::subschema_for::<R>,
    }
}

const fn operator<P: JsonSchema, R: JsonSchema>(name: &'static str, about: &'static str) -> Method {
    Method {
        operator: true,
        ..method::<P, R>(name, about)
    }
}

/// Every method that there is.
pub const METHODS: &[Method] = &[
    method::<VmParams, SnapshotId>("vm.snapshot", "Capture a workspace and machine checkpoint."),
    method::<FlightParams, Vec<crate::cas::FlightRecord>>(
        "flight.list",
        "Read permitted flight records, optionally for one task.",
    ),
    method::<BlobParams, Vec<u8>>(
        "cas.get",
        "Read the verified bytes of a permitted flight blob.",
    ),
    method::<NoParams, crate::cas::Status>(
        "cas.status",
        "Measure storage, retention and cold replay.",
    ),
    operator::<NoParams, crate::cas::Collection>(
        "cas.gc",
        "Sign a pruning record for expired flight data and reclaim unpinned objects.",
    ),
    operator::<ManagementParams, VmCreated>(
        "vm.create_management",
        "Provision a host-owned management VM (operator only).",
    ),
    operator::<ControlParams, Option<Vec<u8>>>(
        "vm.control_device",
        "Operate a console, IPC mailbox or device plug (operator only).",
    ),
    method::<CreateParams, VmCreated>("vm.create", "Create a VM."),
    method::<ForkParams, VmCreated>("vm.fork", "Copy a VM. The copy cannot commit."),
    method::<ExecRequest, ExecReceipt>("vm.exec", "Run a command."),
    method::<PatchLinesParams, PatchLinesReceipt>(
        "vm.patch_lines",
        "Edit a file of the workspace, and check its syntax at once.",
    ),
    method::<WriteChunkParams, WriteChunkReceipt>(
        "vm.write_chunk",
        "Write a file of the workspace in one or more parts, and check its syntax at once.",
    ),
    method::<TapReadParams, Vec<TapEvent>>("vm.tap_read", "Read what the host has seen a VM do."),
    method::<DiffParams, Vec<DiffEntry>>("vm.diff", "Compare a VM with a snapshot."),
    method::<ExportWorkspaceParams, ExportReport>(
        "vm.export_workspace",
        "Review and atomically export a live VM's regular files to a host directory.",
    ),
    method::<RollbackParams, Empty>("vm.rollback", "Put a VM back to a snapshot."),
    method::<VmParams, Empty>("vm.destroy", "Destroy a VM."),
    method::<VmParams, VmStatus>("vm.status", "Read an own VM, and its execution."),
    method::<SettleParams, SettlementReceipt>("wag.settle", "Close a grant, and return the rest."),
    operator::<AssignParams, GrantRow>("wag.assign", "Say which agents may use a root grant."),
    method::<RegisterParams, Registered>("agent.register", "Give the calling process a name."),
    method::<NoParams, WhoAmI>("agent.whoami", "Who the kernel says the caller is."),
    method::<RegisterTask, Task>("task.register", "Register a goal, and reserve its budget."),
    method::<TaskParams, TaskView>("task.get", "Read a task and its execution decisions."),
    method::<HandoffPacket, Handoff>(
        "task.handoff",
        "Fence the current epoch and reserve its checkpoint for one successor.",
    ),
    method::<FlightParams, Vec<ReuseDecisionRecord>>(
        "reuse.list",
        "Read selection, drift and transfer outcomes.",
    ),
    method::<NoParams, Vec<Task>>("task.list", "Read all own tasks."),
    method::<ClaimParams, Option<Task>>("task.claim", "Get the most important task that waits."),
    method::<UpdateTaskParams, Task>("task.update", "Change a goal, which starts a new epoch."),
    method::<CancelTaskParams, Task>("task.cancel", "Give up a task."),
    method::<AttemptParams, Task>("task.fail", "Report that an attempt has failed."),
    method::<AttemptParams, Task>("task.switch_model", "Go on with the next permitted model."),
    operator::<ResolveTaskParams, Task>("task.resolve", "Decide about a task that is held."),
    method::<ReserveParams, Reserved>("tokens.reserve", "Set tokens aside for a model call."),
    method::<SettleTokensParams, Task>("tokens.settle", "Say how many tokens a call has used."),
    method::<ScheduleParams, Schedule>("schedule.put", "Register a task again and again."),
    method::<NoParams, Vec<Schedule>>("schedule.list", "Read all own schedules."),
    method::<ScheduleId, Empty>("schedule.delete", "Delete a schedule."),
    method::<IntentFrame, IntentOutcome>("intent.call", "Do one of the 12 operations."),
    method::<AdapterParams, AdapterReply>("adapter.message", "Handle a message of a protocol."),
    method::<WaitParams, Changes>("event.wait", "Wait for changes of what is one's own."),
    method::<ReasonParams, KillSwitch>("kill.engage", "Stop all VMs and effects."),
    operator::<ReasonParams, KillSwitch>("kill.release", "Permit VMs and effects again."),
    operator::<CommitParams, IntentOutcome>("gate.commit", "Commit a result whose VM is gone."),
    operator::<ResolveEffectParams, ivm_proto::EffectReport>(
        "effect.resolve",
        "Say what has become of an effect that the host cannot find out about.",
    ),
    operator::<JobSpec, JobView>("job.submit", "Have the host run a job by itself."),
    operator::<JobParams, JobView>("job.get", "Read a job."),
    operator::<JobParams, JobView>("job.release", "Try a job again that is held."),
    operator::<ResumeJobParams, JobView>(
        "job.resume",
        "Wake one suspended job in the specified epoch.",
    ),
    operator::<SignalParams, Empty>("job.signal", "Say that an event has arrived."),
    operator::<NoParams, Value>("job.status", "The lifecycle manager from a distance."),
    method::<NoParams, Status>("status", "The control plane from a distance."),
    operator::<NoParams, crate::spine::EpochReceipt>(
        "spine.rollover_epoch",
        "Seal the current epoch and fence outstanding writers.",
    ),
    operator::<NoParams, crate::spine::RestoreDrillReceipt>(
        "spine.restore_drill",
        "Back up and verify a full restore in isolation.",
    ),
    operator::<BackupParams, Manifest>("admin.backup", "Copy the state, and verify the copy."),
    operator::<NoParams, ivm_proto::LedgerHead>(
        "admin.reload",
        "Verify and reload state without stopping live VMs.",
    ),
    operator::<UpgradeParams, UpgradeReport>("admin.upgrade", "Replace the running daemon."),
    method::<NoParams, Value>("rpc.schema", "What this is a part of."),
];

/// All that a program needs to know to use this, as JSON Schema.
pub fn schema() -> Value {
    let mut generator = SchemaGenerator::default();
    let methods: Vec<Value> = METHODS
        .iter()
        .map(|m| {
            json!({
                "name": m.name,
                "description": m.about,
                "operator_token": if m.operator { "required" } else { "optional" },
                "params": (m.params)(&mut generator),
                "result": (m.result)(&mut generator),
            })
        })
        .collect();
    let mut payloads = Map::new();
    for op in IntentOp::ALL {
        let payload: Value = match op {
            IntentOp::Discover | IntentOp::Resume | IntentOp::Reconcile => {
                json!({"description": "ignored"})
            }
            IntentOp::Invoke | IntentOp::Delegate => {
                json!({"description": "as `input_schema` of the capability says"})
            }
            IntentOp::Submit => json!({"description": "the artifact"}),
            IntentOp::Authorize => json!(generator.subschema_for::<AuthorizePayload>()),
            IntentOp::Observe => json!(generator.subschema_for::<ObservePayload>()),
            IntentOp::Suspend => json!(generator.subschema_for::<SuspendPayload>()),
            IntentOp::Cancel => json!(generator.subschema_for::<CancelPayload>()),
            IntentOp::Verify | IntentOp::Commit => {
                json!(generator.subschema_for::<ArtifactPayload>())
            }
        };
        payloads.insert(op.name().into(), payload);
    }
    let error_data = generator.subschema_for::<ErrorData>();
    let config = generator.subschema_for::<HostConfig>();
    let transitions: Map<String, Value> = TRANSITIONS
        .iter()
        .map(|(from, to)| (json!(from).as_str().unwrap_or_default().into(), json!(to)))
        .collect();
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "incierge-vm.rpc.v1",
        "version": env!("CARGO_PKG_VERSION"),
        "transport": "JSON-RPC 2.0, one message per line, on a Unix socket",
        "methods": methods,
        "cli": {
            "env-check": "[--json] [STATE_DIR]",
            "export-data": "LEDGER DEST [--scrub-verify] [--require-complete] [--redaction-input PATH]...",
            "purge-data": "LEDGER --confirm [--state-dir PATH | --allow-missing-runtime]",
            "uninstall": "PREFIX LEDGER [--dry-run | --confirm] [--purge-data]",
            "upgrade": "SOCKET LEDGER BINARY"
        },
        "intent_payloads": payloads,
        "task_transitions": transitions,
        "error_data": error_data,
        "config": config,
        "$defs": generator.take_definitions(true),
    })
}

/// The `data` of an error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorData {
    pub refusal: ActionableRefusal,
    /// If it was the ledger that said no.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wag: Option<WagError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, thiserror::Error)]
#[error("{message} (code {code})")]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    /// For what is wrong with the request itself, or with the host.
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        let refusal_code = match code {
            INTERNAL_ERROR => RefusalCode::Internal,
            _ => RefusalCode::InvalidRequest,
        };
        let message = message.into();
        let refusal = ActionableRefusal::new(refusal_code, message.clone());
        Self::with(code, message, refusal, None)
    }

    fn with(code: i64, message: String, refusal: ActionableRefusal, wag: Option<WagError>) -> Self {
        Self {
            code,
            message,
            data: serde_json::to_value(ErrorData { refusal, wag }).ok(),
        }
    }

    fn details(&self) -> Option<ErrorData> {
        serde_json::from_value(self.data.clone()?).ok()
    }

    /// The WAG denial this error carries, if it is one.
    pub fn wag(&self) -> Option<WagError> {
        self.details()?.wag
    }

    /// Why it was refused, and what to do.
    pub fn refusal(&self) -> Option<ActionableRefusal> {
        Some(self.details()?.refusal)
    }

    /// Add to the refusal what only the control plane knows.
    pub(crate) fn explained(
        self,
        explain: impl FnOnce(ActionableRefusal) -> ActionableRefusal,
    ) -> Self {
        match self.details() {
            Some(ErrorData { refusal, wag }) => {
                Self::with(self.code, self.message, explain(refusal), wag)
            }
            None => self,
        }
    }
}

impl From<BackendError> for RpcError {
    fn from(e: BackendError) -> Self {
        let code = match &e {
            BackendError::VmNotFound(_) => VM_NOT_FOUND,
            BackendError::SnapshotNotFound(_) => SNAPSHOT_NOT_FOUND,
            BackendError::VmExists(_) => VM_EXISTS,
            BackendError::InvalidRequest(_) => INVALID_PARAMS,
            BackendError::Wag(_) => WAG_ERROR,
            BackendError::Uncommitted(_)
            | BackendError::Halted
            | BackendError::ResourceExhausted(_) => REFUSED,
            _ => INTERNAL_ERROR,
        };
        let refusal = refusal_of(&e);
        let message = e.to_string();
        let wag = match e {
            BackendError::Wag(wag) => Some(wag),
            _ => None,
        };
        Self::with(code, message, refusal, wag)
    }
}

impl From<WagError> for RpcError {
    fn from(e: WagError) -> Self {
        BackendError::from(e).into()
    }
}

impl From<ActionableRefusal> for RpcError {
    fn from(refusal: ActionableRefusal) -> Self {
        let code = match refusal.refusal_code {
            RefusalCode::InvalidRequest => INVALID_PARAMS,
            RefusalCode::Internal => INTERNAL_ERROR,
            _ => REFUSED,
        };
        Self::with(code, refusal.to_string(), refusal, None)
    }
}

impl From<Unmeasurable> for RpcError {
    fn from(e: Unmeasurable) -> Self {
        ActionableRefusal::from(e).into()
    }
}

impl From<VmError> for RpcError {
    fn from(e: VmError) -> Self {
        match e {
            VmError::Backend(e) => e.into(),
            VmError::Refused(refusal) => refusal.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_describes_every_method_and_all_references_resolve() {
        let schema = schema();
        let names: BTreeSet<_> = METHODS.iter().map(|m| m.name).collect();
        assert_eq!(names.len(), METHODS.len());
        assert_eq!(schema["methods"].as_array().unwrap().len(), METHODS.len());
        assert_eq!(schema["intent_payloads"].as_object().unwrap().len(), 12);

        let mut references = 0;
        let mut pending = vec![&schema];
        while let Some(value) = pending.pop() {
            if let Some(reference) = value.get("$ref").and_then(Value::as_str) {
                let pointer = reference.strip_prefix('#').unwrap();
                assert!(schema.pointer(pointer).is_some(), "{reference}");
                references += 1;
            }
            match value {
                Value::Array(items) => pending.extend(items),
                Value::Object(fields) => pending.extend(fields.values()),
                _ => {}
            }
        }
        assert!(references > 50, "{references}");
        let refusal = &schema["$defs"]["ActionableRefusal"]["properties"];
        for field in [
            "refusal_code",
            "current_epoch",
            "remaining_budget_micro_usd",
            "failed_invariant",
            "allowed_next_actions",
        ] {
            assert!(refusal[field].is_object(), "{field}");
        }
    }

    #[test]
    fn methods_for_the_operator_say_that_they_need_the_token() {
        for method in METHODS {
            if method.about.contains("operator only") {
                assert!(method.operator, "{}", method.name);
            }
        }
        for name in ["vm.create_management", "vm.control_device"] {
            assert!(METHODS.iter().any(|m| m.name == name && m.operator));
        }
        assert!(METHODS.iter().any(|m| m.name == "vm.create" && !m.operator));
    }
}
