// SPDX-License-Identifier: Apache-2.0
//! The state of the lifecycle manager, and the events that change it.
//!
//! [`State::apply`] is the only way to change it, both when something happens and
//! when the log is read again. It refuses what is not legal, so a log with an illegal
//! event is not one that this program has written.

use std::collections::{BTreeMap, BTreeSet};

use ivm_proto::{BranchIdentity, Epoch, ExecutionId, LedgerHead, Sha256Digest, TaskId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::reuse::{Costs, Decision, Rerun, ReusePolicy};
use crate::routing::{Model, Record};
use crate::rules::{Adaptive, Expiry, Knob, Range, Rules};
use crate::spec::{Argv, JobSpec};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Waits for resources.
    Queued,
    Running,
    /// On the disk, until its event arrives and there are resources.
    Suspended,
    /// The result is decided, and may have been published already.
    Committing,
    Done,
    /// It needs somebody to look at it.
    Held,
    /// Another host has it.
    Exported,
}

impl Phase {
    /// Whether it does not go on by itself.
    pub fn is_final(self) -> bool {
        matches!(self, Self::Done | Self::Held | Self::Exported)
    }
}

/// How a job gets from one phase to another.
pub const TRANSITIONS: &[(Phase, Phase)] = &[
    (Phase::Queued, Phase::Running),
    (Phase::Queued, Phase::Held),
    (Phase::Running, Phase::Queued),
    (Phase::Running, Phase::Suspended),
    (Phase::Running, Phase::Committing),
    (Phase::Running, Phase::Held),
    (Phase::Suspended, Phase::Running),
    (Phase::Suspended, Phase::Held),
    (Phase::Suspended, Phase::Exported),
    (Phase::Committing, Phase::Done),
    (Phase::Committing, Phase::Held),
    (Phase::Held, Phase::Queued),
    // It comes back.
    (Phase::Exported, Phase::Suspended),
];

/// Who may work on a job now, and until when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tenure {
    /// Of the root machine.
    pub root: BranchIdentity,
    pub branches: Vec<BranchIdentity>,
    pub expires_unix_ms: u64,
}

/// What somebody who works on a job has to show for everything that has an effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub job: TaskId,
    pub epoch: Epoch,
    pub execution: ExecutionId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fenced {
    #[error("epoch {0} has passed")]
    Epoch(Epoch),
    #[error("the execution has ended")]
    Execution,
    #[error("the lease has expired")]
    Expired,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counters {
    pub state_reuses: u64,
    pub state_partial: u64,
    pub state_full: u64,
    pub computations: u64,
    pub computations_reused: u64,
    pub canaries: u64,
    pub invalid_reuses: u64,
    /// What reuse has saved, less what it has cost, in microseconds.
    pub net_saved_us: i64,
    /// Branches that did what had failed before under the same premises.
    pub repeated_failures: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub spec: JobSpec,
    /// Order of submission.
    pub seq: u64,
    pub phase: Phase,
    pub epoch: Epoch,
    /// Epochs that have failed since somebody last looked at it.
    pub failures: u32,
    pub tenure: Option<Tenure>,
    /// Executions of earlier tenures of this epoch, which must not get their rights back. A
    /// state from before this was noted has none, and has to be encoded as it was, since the
    /// log is compared with that.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retired: BTreeSet<ExecutionId>,
    /// Where to continue from if the machine is gone.
    pub image: Option<String>,
    /// What it waited for has happened.
    pub is_woken: bool,
    /// Grants by epoch, and what was spent of those that are settled.
    pub grants: BTreeMap<Epoch, Option<u64>>,
    /// The grants that have paid for those that are not settled, as far as it was noted. Jobs
    /// from before that have none, and have to be encoded as they were, since the log is
    /// compared with that.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub payers: BTreeMap<Epoch, String>,
    /// Spent on other hosts.
    pub spent_elsewhere: u64,
    pub model: Option<String>,
    /// Of another family than `model`, to judge what that has done.
    pub verifier: Option<String>,
    pub result: Option<Sha256Digest>,
    /// Why it is in this phase.
    pub reason: String,
}

impl Job {
    /// What is left for the next epoch.
    pub fn budget_left(&self) -> u64 {
        let spent = self.grants.values().flatten();
        let spent = spent.fold(self.spent_elsewhere, |sum, s| sum.saturating_add(*s));
        self.spec.cost_cap_micro_usd.saturating_sub(spent)
    }

    /// The cap of the grant for `epoch`: what was left when all before it were settled.
    pub(crate) fn cap_of(&self, epoch: Epoch) -> u64 {
        let spent = self.grants.range(..epoch).filter_map(|(_, spent)| *spent);
        let spent = spent.fold(self.spent_elsewhere, u64::saturating_add);
        self.spec.cost_cap_micro_usd.saturating_sub(spent)
    }
}

/// A machine with its files, on the disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Image {
    /// Of the checkpoint, see [`ivm_vmm::CheckpointFile::id`].
    pub ram: Sha256Digest,
    pub tree: Sha256Digest,
    pub heap_bytes: u64,
    /// What it takes on the disk.
    pub bytes: u64,
    pub kernel: Sha256Digest,
}

impl Image {
    /// Whether a job that has reserved RAM for machines with a heap of `heap_bytes`
    /// can have this one run, on a host whose kernel is `kernel`. If not, why.
    pub fn check_runs(&self, kernel: Sha256Digest, heap_bytes: u64) -> Result<(), String> {
        if self.kernel != kernel {
            // The old kernel is in its RAM, and would go on running.
            return Err(format!(
                "it is of kernel {}, and this host has {kernel}",
                self.kernel
            ));
        }
        if self.heap_bytes > heap_bytes {
            return Err(format!(
                "its heap has {} bytes, and the job has declared {heap_bytes}",
                self.heap_bytes
            ));
        }
        Ok(())
    }

    /// The same for a job that goes on from it. What is saved of such a job has to be
    /// what the job says, so less than that will not do either.
    pub fn check_continues(&self, kernel: Sha256Digest, heap_bytes: u64) -> Result<(), String> {
        self.check_runs(kernel, heap_bytes)?;
        if self.heap_bytes != heap_bytes {
            return Err(format!(
                "its heap has only {} bytes, and the job has declared {heap_bytes}",
                self.heap_bytes
            ));
        }
        Ok(())
    }
}

/// The state after some steps of a setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prefix {
    pub image: String,
    pub steps: usize,
    pub rerun: Rerun,
    pub used_unix_ms: u64,
    pub uses: u64,
}

/// The result of a computation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Memo {
    /// All files that it depends on, or that it has found to be missing.
    pub reads: BTreeMap<String, Option<Sha256Digest>>,
    /// Files that it has written, in the store of artifacts, or removed.
    pub writes: BTreeMap<String, Option<Sha256Digest>>,
    pub output: Sha256Digest,
    pub rerun: Rerun,
    pub used_unix_ms: u64,
    pub uses: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// It has passed, and is the result.
    Accepted,
    /// It has passed, and another was faster.
    Passed,
    Failed,
    /// It did not get far enough to say.
    Undecided,
}

/// One attempt at something, for whoever tries next, whatever model that is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub job: TaskId,
    pub epoch: Epoch,
    /// The node that the job itself started from.
    pub parent: Option<String>,
    pub model: Option<String>,
    pub subject: Option<String>,
    pub premises: BTreeMap<String, String>,
    pub steps: Vec<Argv>,
    /// Those that it has failed. Older records have all that the job had.
    pub check: Vec<Argv>,
    pub verdict: Verdict,
    pub why: String,
    /// Where it has branched off. `None` if only the record was kept.
    pub image: Option<String>,
    /// Digest of the checkpoint, which stays when the image is gone.
    pub checkpoint: Option<Sha256Digest>,
    pub at_unix_ms: u64,
    /// The file that `check` was about. Records from before it was noted have none, and
    /// have to be encoded as they were, since the log is compared with that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
}

/// How often a check has found something, and how long it takes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRecord {
    pub runs: u64,
    pub failures: u64,
    pub total_us: u64,
}

impl CheckRecord {
    pub(crate) fn merge(&mut self, other: &Self) {
        self.runs = self.runs.saturating_add(other.runs);
        self.failures = self.failures.saturating_add(other.failures);
        self.total_us = self.total_us.saturating_add(other.total_us);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReuseKind {
    Prefix,
    Memo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub host: String,
    /// What was learned is learned for this kernel.
    pub kernel: Sha256Digest,
    pub next_seq: u64,
    pub jobs: BTreeMap<TaskId, Job>,
    /// Events that have arrived.
    pub signals: BTreeSet<String>,
    pub images: BTreeMap<String, Image>,
    pub prefixes: BTreeMap<Sha256Digest, Prefix>,
    /// By kernel and command.
    pub memos: BTreeMap<Sha256Digest, Vec<Memo>>,
    pub nodes: BTreeMap<String, Node>,
    pub checks: BTreeMap<Sha256Digest, CheckRecord>,
    pub models: BTreeMap<String, Record>,
    pub rules: Rules,
    pub costs: BTreeMap<ReuseKind, Costs>,
    pub counters: Counters,
    /// Bundles that were imported, by the digest of their manifest.
    pub imported: BTreeSet<Sha256Digest>,
    /// What the grant ledger contained for certain. One that has less was put back, and
    /// what was spent since would be available again. A state from before this was noted has
    /// none, and has to be encoded as it was, since the log is compared with that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger: Option<LedgerHead>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// The first of every segment of the log.
    State(Box<State>),
    /// The grant ledger has got this far.
    LedgerSeen(LedgerHead),
    /// The kernel is another one than before.
    Kernel(Sha256Digest),
    Submitted(Box<JobSpec>),
    /// A job gets a machine, and the resources for all it is going to do.
    Started {
        job: TaskId,
        epoch: Epoch,
        root: BranchIdentity,
        expires_unix_ms: u64,
        model: Option<String>,
        verifier: Option<String>,
    },
    Renewed {
        job: TaskId,
        epoch: Epoch,
        expires_unix_ms: u64,
    },
    /// `branches` may work on the job as well.
    Branched {
        job: TaskId,
        epoch: Epoch,
        branches: Vec<BranchIdentity>,
    },
    /// What a branch tries out, as long as the epoch lasts.
    Experiment {
        execution: ExecutionId,
        rules: BTreeMap<Knob, Range>,
    },
    Suspended {
        job: TaskId,
        epoch: Epoch,
        name: String,
        image: Image,
        /// RAM that the worker has used before, and that is free now.
        reclaimed_bytes: u64,
    },
    Signal(String),
    Resume {
        job: TaskId,
        epoch: Epoch,
    },
    /// An epoch has ended without a result. The next one continues from the last
    /// image, or from the start.
    Failed {
        job: TaskId,
        epoch: Epoch,
        reason: String,
    },
    Held {
        job: TaskId,
        reason: String,
    },
    /// Somebody has looked at it, and wants it to be tried again.
    Released(TaskId),
    /// Who pays for the grant of an epoch. This is noted before the grant is allocated, so it
    /// may not be in the ledger yet, or never get there.
    Granted {
        job: TaskId,
        epoch: Epoch,
        /// The grant that pays for it.
        payer: String,
    },
    /// A grant was settled.
    Settled {
        job: TaskId,
        epoch: Epoch,
        spent: u64,
    },
    /// The artifact is stored, and is going to be published.
    Accepted {
        job: TaskId,
        epoch: Epoch,
        execution: ExecutionId,
        artifact: Sha256Digest,
    },
    Committed {
        job: TaskId,
        epoch: Epoch,
    },
    Exported {
        job: TaskId,
        epoch: Epoch,
        to: String,
    },
    /// The other host has it, so this one needs no copy any more.
    Departed(TaskId),
    Imported {
        manifest: Sha256Digest,
        job: Box<Job>,
        name: String,
        image: Image,
        signaled: bool,
    },
    /// Quota of a model that was reserved for a job was used, or was not.
    ModelDone {
        model: Model,
        reserved: u64,
        used: u64,
        success: Option<bool>,
        at_unix_ms: u64,
    },
    PrefixStored {
        key: Sha256Digest,
        prefix: Prefix,
        image: Image,
    },
    PrefixDropped(Sha256Digest),
    MemoStored {
        key: Sha256Digest,
        memo: Memo,
    },
    /// All results that are known for a command.
    MemoDropped(Sha256Digest),
    /// What was decided about something that could have been reused.
    Reused {
        kind: ReuseKind,
        /// What was used, and which one if several have the key.
        used: Option<(Sha256Digest, usize)>,
        decision: Decision,
        measured: Option<Costs>,
        saved_us: i64,
        at_unix_ms: u64,
    },
    /// What recording something for reuse has cost.
    Costed {
        kind: ReuseKind,
        measured: Costs,
    },
    Canary {
        kind: ReuseKind,
        agrees: bool,
    },
    Nodes {
        nodes: BTreeMap<String, Node>,
        images: BTreeMap<String, Image>,
        repeated: u64,
    },
    /// Keep the record only.
    NodeCooled(String),
    Checked(BTreeMap<Sha256Digest, CheckRecord>),
    Configured(BTreeMap<Knob, Range>),
    Adapted {
        knob: Knob,
        rule: Adaptive,
    },
    Observed {
        knob: Knob,
        premise: Sha256Digest,
        saved_us: i64,
    },
    Expired {
        knob: Knob,
        why: Expiry,
    },
}

/// Why an event does not fit the state.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Illegal(pub String);

fn illegal<T>(why: impl Into<String>) -> Result<T, Illegal> {
    Err(Illegal(why.into()))
}

impl State {
    pub fn new(host: String, kernel: Sha256Digest) -> Self {
        Self {
            host,
            kernel,
            next_seq: 0,
            jobs: BTreeMap::new(),
            signals: BTreeSet::new(),
            images: BTreeMap::new(),
            prefixes: BTreeMap::new(),
            memos: BTreeMap::new(),
            nodes: BTreeMap::new(),
            checks: BTreeMap::new(),
            models: BTreeMap::new(),
            rules: Rules::default(),
            costs: BTreeMap::new(),
            counters: Counters::default(),
            imported: BTreeSet::new(),
            ledger: None,
        }
    }

    pub fn job(&self, id: &TaskId) -> Result<&Job, Illegal> {
        self.jobs
            .get(id)
            .ok_or_else(|| Illegal(format!("there is no job {id}")))
    }

    /// Check that whoever has `claim` may still work on the job. This is what every
    /// effect of a machine has to pass.
    pub fn check(&self, claim: &Claim, now_unix_ms: u64) -> Result<(), Fenced> {
        let job = self.jobs.get(&claim.job).ok_or(Fenced::Execution)?;
        if job.epoch != claim.epoch {
            return Err(Fenced::Epoch(claim.epoch));
        }
        let tenure = job.tenure.as_ref().ok_or(Fenced::Execution)?;
        let mut executions = tenure.branches.iter().chain([&tenure.root]);
        if job.phase != Phase::Running || !executions.any(|b| *b.execution() == claim.execution) {
            return Err(Fenced::Execution);
        }
        if now_unix_ms >= tenure.expires_unix_ms {
            return Err(Fenced::Expired);
        }
        Ok(())
    }

    /// Why a job cannot start from the image that it would, if it is known already.
    pub fn misfit(&self, job: &Job, kernel: Sha256Digest) -> Option<String> {
        let (what, image) = match (&job.image, &job.spec.from) {
            (Some(name), _) => (format!("image {name}"), Some(name)),
            (None, Some(node)) => {
                let image = self.nodes.get(node).and_then(|n| n.image.as_ref());
                (format!("the machine of node {node}"), image)
            }
            (None, None) => return None,
        };
        let image = self.images.get(image?)?;
        let fits = image.check_continues(kernel, job.spec.heap_bytes);
        fits.err().map(|why| format!("{what} does not fit: {why}"))
    }

    /// Whether other jobs may learn from a node. Those of a clean room are only a record of
    /// what it has done.
    pub(crate) fn is_shared(&self, node: &Node) -> bool {
        let job = self.jobs.get(&node.job);
        job.is_none_or(|job| job.spec.reuse != ReusePolicy::NoReuse)
    }

    /// Images that something refers to.
    pub fn used_images(&self) -> BTreeSet<&str> {
        let jobs = self.jobs.values().filter_map(|j| j.image.as_deref());
        let prefixes = self.prefixes.values().map(|p| p.image.as_str());
        let nodes = self.nodes.values().filter_map(|n| n.image.as_deref());
        jobs.chain(prefixes).chain(nodes).collect()
    }

    /// The same for files in the store of artifacts.
    pub fn used_artifacts(&self) -> BTreeSet<Sha256Digest> {
        let memos = self.memos.values().flatten();
        let written = memos.flat_map(|m| m.writes.values().flatten().chain([&m.output]));
        let committing = self.jobs.values().filter(|j| j.phase == Phase::Committing);
        let results = committing.filter_map(|j| j.result.as_ref());
        written.chain(results).copied().collect()
    }

    /// Where a result that was looked up before is now, for [`Event::Reused`]. `None` if it
    /// was dropped, or replaced by one that differs, since then.
    pub(crate) fn memo_entry(
        &self,
        key: &Sha256Digest,
        memo: &Memo,
    ) -> Option<(Sha256Digest, usize)> {
        let is_it =
            |m: &Memo| m.reads == memo.reads && m.writes == memo.writes && m.output == memo.output;
        let entry = self.memos.get(key)?.iter().position(is_it)?;
        Some((*key, entry))
    }

    /// The same for a setup. Each image has a name of its own, so that tells whether it is
    /// still the one that was looked up.
    pub(crate) fn prefix_entry(
        &self,
        key: &Sha256Digest,
        prefix: &Prefix,
    ) -> Option<(Sha256Digest, usize)> {
        let known = self.prefixes.get(key)?;
        (known.image == prefix.image).then_some((*key, 0))
    }

    /// A failed restore or canary only invalidates the image it examined.
    pub(crate) fn drop_prefix_if_current(
        &self,
        key: Sha256Digest,
        prefix: &Prefix,
    ) -> Option<Event> {
        self.prefix_entry(&key, prefix)
            .map(|_| Event::PrefixDropped(key))
    }

    /// A recomputation may fill an empty slot or refresh the image it looked up.
    pub(crate) fn can_store_prefix(&self, key: &Sha256Digest, previous: Option<&Prefix>) -> bool {
        !self.prefixes.contains_key(key)
            || previous.is_some_and(|old| self.prefix_entry(key, old).is_some())
    }

    /// Checks whose order nothing depends on, the ones first that find the most in
    /// the least time.
    pub fn fail_fast(&self, checks: &[Argv]) -> Vec<Argv> {
        let mut checks = checks.to_vec();
        checks.sort_by_key(|argv| {
            let record = self.checks.get(&argv_digest(argv)).copied();
            let record = record.unwrap_or_default();
            // What was never run counts as if it had failed every other time.
            let failures = u128::from(record.failures) * 2 + 1;
            // The time of `runs * 2 + 2` runs, in a form that fits whatever the counters are.
            let twice = u128::from(record.total_us.max(1)) * 2;
            let mean = twice + twice.checked_div(record.runs.into()).unwrap_or(0);
            std::cmp::Reverse(failures * 1_000_000_000 / mean.max(1))
        });
        checks
    }

    /// The order for a job with this policy. A clean room does not go by what others have
    /// measured, so its checks stay as they were declared.
    pub(crate) fn check_order(&self, reuse: ReusePolicy, checks: &[Argv]) -> Vec<Argv> {
        match reuse {
            ReusePolicy::NoReuse => checks.to_vec(),
            ReusePolicy::CostGated => self.fail_fast(checks),
        }
    }

    fn enter(&mut self, id: &TaskId, epoch: Option<Epoch>, to: Phase) -> Result<&mut Job, Illegal> {
        let job = self
            .jobs
            .get_mut(id)
            .ok_or_else(|| Illegal(format!("there is no job {id}")))?;
        if epoch.is_some_and(|epoch| epoch != job.epoch) {
            return illegal(format!("job {id} is in epoch {}", job.epoch));
        }
        if !TRANSITIONS.contains(&(job.phase, to)) {
            return illegal(format!("job {id} is {:?}, and cannot be {to:?}", job.phase));
        }
        job.phase = to;
        let tenure = job.tenure.take();
        for branch in tenure.iter().flat_map(|t| &t.branches) {
            self.rules.end_experiments(branch.execution());
        }
        Ok(job)
    }

    fn add_image(&mut self, name: &str, image: &Image) -> Result<(), Illegal> {
        match self.images.insert(name.into(), image.clone()) {
            Some(old) if old != *image => illegal(format!("there are two images {name}")),
            _ => Ok(()),
        }
    }

    fn take_seq(&mut self) -> Result<u64, Illegal> {
        let seq = self.next_seq;
        self.next_seq = seq
            .checked_add(1)
            .ok_or_else(|| Illegal("job sequence exhausted".into()))?;
        Ok(seq)
    }

    /// If this fails, the state may have changed in part, so apply it to a copy
    /// unless that ends the program.
    fn change(&mut self, event: &Event) -> Result<(), Illegal> {
        match event {
            Event::State(state) => *self = (**state).clone(),
            Event::Kernel(kernel) => self.kernel = *kernel,
            Event::LedgerSeen(head) => {
                if self.ledger.is_some_and(|known| known.seq > head.seq) {
                    return illegal("the ledger does not get shorter");
                }
                let is_same = |known: LedgerHead| known.seq != head.seq || known.hash == head.hash;
                if !self.ledger.is_none_or(is_same) {
                    return illegal("the ledger had another record there");
                }
                self.ledger = Some(*head);
            }
            Event::Submitted(spec) => {
                // What else a new job has to fulfill is not asked of those in an older log.
                spec.check_legal().map_err(Illegal)?;
                // Files are named after jobs, and may not differ in case only.
                let id = spec.id.as_str();
                let taken = |k: &TaskId| k.as_str().eq_ignore_ascii_case(id);
                if self.jobs.keys().any(taken) {
                    return illegal(format!("there is a job {id}"));
                }
                let job = Job {
                    spec: (**spec).clone(),
                    seq: self.take_seq()?,
                    phase: Phase::Queued,
                    epoch: Epoch::FIRST,
                    failures: 0,
                    tenure: None,
                    retired: BTreeSet::new(),
                    image: None,
                    is_woken: false,
                    grants: BTreeMap::new(),
                    payers: BTreeMap::new(),
                    spent_elsewhere: 0,
                    model: None,
                    verifier: None,
                    result: None,
                    reason: "submitted".into(),
                };
                self.jobs.insert(spec.id.clone(), job);
            }
            Event::Started {
                job,
                epoch,
                root,
                expires_unix_ms,
                model,
                verifier,
            } => {
                // What it was before it was suspended may still act somewhere, and must not
                // get its rights back.
                let mut retired = BTreeSet::new();
                if let Some(job) = self.jobs.get(job) {
                    retired.clone_from(&job.retired);
                    let ended = job.tenure.iter();
                    let ended = ended.flat_map(|t| t.branches.iter().chain([&t.root]));
                    retired.extend(ended.map(|b| b.execution().clone()));
                }
                if retired.contains(root.execution()) {
                    return illegal("a job goes on as another execution");
                }
                let job = self.enter(job, Some(*epoch), Phase::Running)?;
                if job.image.is_some() && !job.is_woken {
                    return illegal("the job still waits for its event");
                }
                if !root.may_commit() {
                    return illegal("a hypothesis cannot be the root of a job");
                }
                job.grants.entry(*epoch).or_insert(None);
                job.retired = retired;
                job.tenure = Some(Tenure {
                    root: root.clone(),
                    branches: Vec::new(),
                    expires_unix_ms: *expires_unix_ms,
                });
                job.model = model.clone();
                job.verifier = verifier.clone();
                job.reason = "started".into();
                if let Some(model) = model {
                    let tokens = job.spec.tokens;
                    self.models
                        .entry(model.clone())
                        .or_default()
                        .reserve(tokens);
                }
            }
            Event::Renewed {
                job,
                epoch,
                expires_unix_ms,
            } => {
                let tenure = self.tenure(job, *epoch)?;
                tenure.expires_unix_ms = *expires_unix_ms;
            }
            Event::Branched {
                job,
                epoch,
                branches,
            } => {
                if branches.iter().any(BranchIdentity::may_commit) {
                    return illegal("a branch must not have the authority of the root");
                }
                self.tenure(job, *epoch)?;
                let retired = &self.job(job)?.retired;
                if branches.iter().any(|b| retired.contains(b.execution())) {
                    return illegal("a branch goes on as an execution that has ended");
                }
                self.tenure(job, *epoch)?.branches.extend(branches.clone());
            }
            Event::Experiment { execution, rules } => {
                for (knob, range) in rules {
                    self.rules.experiment(execution.clone(), *knob, *range);
                }
            }
            Event::Suspended {
                job,
                epoch,
                name,
                image,
                ..
            } => {
                // Exported -> Suspended is for an import, which begins another epoch.
                let tenure = self.tenure(job, *epoch)?.clone();
                self.add_image(name, image)?;
                let signals = std::mem::take(&mut self.signals);
                let entered = self.enter(job, Some(*epoch), Phase::Suspended).map(|job| {
                    job.image = Some(name.clone());
                    // Its machine is only moved, and remains who it is.
                    job.tenure = Some(tenure);
                    job.is_woken = match &job.spec.wait_for {
                        Some(event) => signals.contains(event),
                        None => true,
                    };
                    job.reason = "waits for its event".into();
                });
                self.signals = signals;
                entered?;
            }
            Event::Resume { job, epoch } => {
                let Some(job) = self.jobs.get_mut(job) else {
                    return illegal("unknown job");
                };
                if job.phase != Phase::Suspended || job.epoch != *epoch || job.is_woken {
                    return illegal("no matching suspended execution");
                }
                job.is_woken = true;
                job.reason = "resumed on demand".into();
            }
            Event::Signal(name) => {
                self.signals.insert(name.clone());
                for job in self.jobs.values_mut() {
                    if job.phase == Phase::Suspended && job.spec.wait_for.as_ref() == Some(name) {
                        job.is_woken = true;
                        job.reason = format!("woken by {name}");
                    }
                }
            }
            Event::Failed { job, epoch, reason } => {
                // Held -> Queued and Exported -> Suspended are for a release and an import.
                self.tenure(job, *epoch)?;
                let has_image = self.job(job)?.image.is_some();
                let next = if has_image {
                    Phase::Suspended
                } else {
                    Phase::Queued
                };
                let job = self.enter(job, Some(*epoch), next)?;
                job.epoch = job.epoch.next();
                job.retired.clear();
                job.failures = job.failures.saturating_add(1);
                job.is_woken = has_image;
                job.reason.clone_from(reason);
            }
            Event::Held { job, reason } => {
                let job = self.enter(job, None, Phase::Held)?;
                job.image = None;
                job.reason.clone_from(reason);
            }
            Event::Released(job) => {
                // Running -> Queued is for a recorded failure. An operator
                // release must never revoke a live tenure or reset its retries.
                if self.jobs.get(job).map(|j| j.phase) != Some(Phase::Held) {
                    return illegal(format!("job {job} is not held"));
                }
                let job = self.enter(job, None, Phase::Queued)?;
                job.epoch = job.epoch.next();
                job.retired.clear();
                job.failures = 0;
                job.is_woken = false;
                job.result = None;
                job.reason = "released".into();
            }
            Event::Granted { job, epoch, payer } => {
                let found = self.jobs.get_mut(job);
                match found.filter(|j| j.grants.get(epoch) == Some(&None)) {
                    Some(job) => job.payers.insert(*epoch, payer.clone()),
                    None => return illegal(format!("job {job} has no open grant")),
                };
            }
            Event::Settled { job, epoch, spent } => {
                // Include money spent on other hosts and any later grants already
                // settled out of order. Reject before changing the grant or payer.
                if *spent > self.job(job)?.budget_left() {
                    return illegal(format!("job {job} exceeds its grant in epoch {epoch}"));
                }
                let entry = self.jobs.get_mut(job).and_then(|j| {
                    // A suspended job goes on with the grant that it has.
                    let is_active = matches!(
                        j.phase,
                        Phase::Running | Phase::Committing | Phase::Suspended
                    );
                    let is_current = is_active && j.epoch == *epoch;
                    j.grants.get_mut(epoch).filter(|_| !is_current)
                });
                match entry {
                    Some(entry @ None) => *entry = Some(*spent),
                    _ => return illegal(format!("job {job} has no grant to settle")),
                }
                if let Some(job) = self.jobs.get_mut(job) {
                    job.payers.remove(epoch);
                }
            }
            Event::Accepted {
                job,
                epoch,
                execution,
                artifact,
            } => {
                let root = self.tenure(job, *epoch)?.root.clone();
                if root.execution() != execution {
                    return illegal("only the root of a job can commit");
                }
                let job = self.enter(job, Some(*epoch), Phase::Committing)?;
                job.result = Some(*artifact);
                job.reason = "accepted".into();
            }
            Event::Committed { job, epoch } => {
                let job = self.enter(job, Some(*epoch), Phase::Done)?;
                job.image = None;
                job.reason = "committed".into();
            }
            Event::Exported { job, epoch, to } => {
                let job = self.enter(job, Some(*epoch), Phase::Exported)?;
                job.reason = format!("exported to {to}");
            }
            Event::Departed(id) => match self.jobs.get_mut(id) {
                Some(job) if job.phase == Phase::Exported => job.image = None,
                _ => return illegal(format!("job {id} was not exported")),
            },
            Event::Imported {
                manifest,
                job: incoming,
                name,
                image,
                signaled,
            } => {
                if !self.imported.insert(*manifest) {
                    return illegal("it was imported before");
                }
                if incoming.phase != Phase::Suspended || incoming.image.as_ref() != Some(name) {
                    return illegal("only a suspended job can be imported");
                }
                // They are in the ledger of the other host. Nobody could settle them here, and
                // the job would wait for that forever.
                if !incoming.grants.is_empty() || !incoming.payers.is_empty() {
                    return illegal("a job cannot bring grants of another host along");
                }
                if self.jobs.keys().any(|id| {
                    *id != incoming.spec.id
                        && id.as_str().eq_ignore_ascii_case(incoming.spec.id.as_str())
                }) {
                    return illegal("a job already uses this filename");
                }
                if let Some(ours) = self.jobs.get(&incoming.spec.id)
                    && (ours.phase != Phase::Exported || ours.epoch >= incoming.epoch)
                {
                    return illegal(format!("this host has job {} already", incoming.spec.id));
                }
                self.add_image(name, image)?;
                let mut job = (**incoming).clone();
                job.seq = self.take_seq()?;
                // It may have arrived at either host, and will not do so again.
                let event = job.spec.wait_for.as_ref();
                job.is_woken |= *signaled || event.is_some_and(|e| self.signals.contains(e));
                self.jobs.insert(job.spec.id.clone(), job);
            }
            Event::ModelDone {
                model,
                reserved,
                used,
                success,
                at_unix_ms,
            } => {
                let record = self.models.entry(model.name.clone()).or_default();
                record.settle(model, *reserved, *used, *at_unix_ms);
                match success {
                    Some(true) => record.successes = record.successes.saturating_add(1),
                    Some(false) => record.failures = record.failures.saturating_add(1),
                    None => {}
                }
            }
            Event::PrefixStored { key, prefix, image } => {
                self.add_image(&prefix.image, image)?;
                self.prefixes.insert(*key, prefix.clone());
            }
            Event::PrefixDropped(key) => {
                self.prefixes.remove(key);
            }
            Event::MemoStored { key, memo } => {
                let memos = self.memos.entry(*key).or_default();
                memos.retain(|m| m.reads != memo.reads);
                memos.push(memo.clone());
            }
            Event::MemoDropped(key) => {
                self.memos.remove(key);
            }
            Event::Reused {
                kind,
                used,
                decision,
                measured,
                saved_us,
                at_unix_ms,
            } => self.reused(*kind, *used, *decision, *measured, *saved_us, *at_unix_ms),
            Event::Costed { kind, measured } => {
                self.costs.entry(*kind).or_default().observe(*measured);
                // Once, and whether it is ever used or not. What a reuse has saved is
                // therefore noted without a share of this.
                let spent = i64::try_from(measured.record_us).unwrap_or(i64::MAX);
                let saved = &mut self.counters.net_saved_us;
                *saved = saved.saturating_sub(spent);
            }
            Event::Canary { agrees, .. } => {
                let counters = &mut self.counters;
                counters.canaries = counters.canaries.saturating_add(1);
                if !agrees {
                    counters.invalid_reuses = counters.invalid_reuses.saturating_add(1);
                }
            }
            Event::Nodes {
                nodes,
                images,
                repeated,
            } => {
                let total = self
                    .counters
                    .repeated_failures
                    .checked_add(*repeated)
                    .ok_or_else(|| Illegal("repeated failure count overflow".into()))?;
                for (name, image) in images {
                    self.add_image(name, image)?;
                }
                self.nodes.extend(nodes.clone());
                self.counters.repeated_failures = total;
            }
            Event::NodeCooled(id) => match self.nodes.get_mut(id) {
                Some(node) => node.image = None,
                None => return illegal(format!("there is no node {id}")),
            },
            Event::Checked(records) => {
                for (key, new) in records {
                    self.checks.entry(*key).or_default().merge(new);
                }
            }
            Event::Configured(rules) => {
                let bad = |knob| Illegal(format!("an invariant does not permit this {knob:?}"));
                self.rules.configure(rules.clone()).map_err(bad)?;
            }
            Event::Adapted { knob, rule } => self.rules.adapt(*knob, rule.clone()),
            Event::Observed {
                knob,
                premise,
                saved_us,
            } => {
                self.rules.observe(*knob, *premise, *saved_us);
            }
            Event::Expired { knob, .. } => {
                self.rules.expire(*knob);
            }
        }
        // An image that nothing refers to any more is as good as gone.
        let used: BTreeSet<String> = self.used_images().into_iter().map(Into::into).collect();
        self.images.retain(|name, _| used.contains(name));
        Ok(())
    }

    fn tenure(&mut self, id: &TaskId, epoch: Epoch) -> Result<&mut Tenure, Illegal> {
        let job = self.jobs.get_mut(id);
        let job = job.filter(|j| j.phase == Phase::Running && j.epoch == epoch);
        job.and_then(|j| j.tenure.as_mut())
            .ok_or_else(|| Illegal(format!("job {id} does not run in epoch {epoch}")))
    }

    fn reused(
        &mut self,
        kind: ReuseKind,
        used: Option<(Sha256Digest, usize)>,
        decision: Decision,
        measured: Option<Costs>,
        saved_us: i64,
        now: u64,
    ) {
        let counters = &mut self.counters;
        let count = match (kind, decision) {
            (ReuseKind::Prefix, Decision::Reuse) => &mut counters.state_reuses,
            (ReuseKind::Prefix, Decision::PartialRecompute) => &mut counters.state_partial,
            (ReuseKind::Prefix, Decision::FullRecompute) => &mut counters.state_full,
            (ReuseKind::Memo, decision) => {
                if decision == Decision::Reuse {
                    counters.computations_reused = counters.computations_reused.saturating_add(1);
                }
                &mut counters.computations
            }
        };
        *count = count.saturating_add(1);
        counters.net_saved_us = counters.net_saved_us.saturating_add(saved_us);
        if let Some(measured) = measured {
            self.costs.entry(kind).or_default().observe(measured);
        }
        let Some((key, entry)) = used else { return };
        match kind {
            ReuseKind::Prefix => {
                if let Some(prefix) = self.prefixes.get_mut(&key) {
                    prefix.used_unix_ms = now;
                    prefix.uses = prefix.uses.saturating_add(1);
                }
            }
            ReuseKind::Memo => {
                let memos = self.memos.get_mut(&key);
                if let Some(memo) = memos.and_then(|m| m.get_mut(entry)) {
                    memo.used_unix_ms = now;
                    memo.uses = memo.uses.saturating_add(1);
                }
            }
        }
    }

    /// Apply an event that [`Self::apply`] has accepted in the same state before.
    pub(crate) fn replay(&mut self, event: &Event) -> Result<(), Illegal> {
        self.change(event)
    }

    /// Apply an event, or change nothing.
    pub fn apply(&mut self, event: &Event) -> Result<(), Illegal> {
        // Only these can fail after they have changed something, and are rare.
        let is_careful = matches!(
            event,
            Event::Suspended { .. }
                | Event::Imported { .. }
                | Event::PrefixStored { .. }
                | Event::Nodes { .. }
                | Event::Started { .. }
        );
        if !is_careful {
            return self.change(event);
        }
        let mut next = self.clone();
        next.change(event)?;
        *self = next;
        Ok(())
    }
}

pub fn argv_digest(argv: &[String]) -> Sha256Digest {
    let text = serde_json::to_vec(argv).expect("strings can be encoded");
    Sha256Digest::of(&text)
}

#[cfg(test)]
mod tests {
    use ivm_proto::VmId;

    use super::*;
    use crate::spec::Verify;

    fn id(name: &str) -> TaskId {
        TaskId::new(name).unwrap()
    }

    fn spec(name: &str) -> JobSpec {
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: String::new(),
        };
        let mut spec = JobSpec::new(id(name), "out", verify);
        spec.wait_for = Some("go".into());
        spec.cost_cap_micro_usd = 100;
        spec
    }

    fn state() -> State {
        let mut state = State::new("host".into(), Sha256Digest::ZERO);
        let submitted = Event::Submitted(Box::new(spec("a")));
        state.apply(&submitted).unwrap();
        state
    }

    fn started(epoch: u64, root: &BranchIdentity) -> Event {
        Event::Started {
            job: id("a"),
            epoch: Epoch(epoch),
            root: root.clone(),
            expires_unix_ms: 1000,
            model: None,
            verifier: None,
        }
    }

    fn suspended(epoch: u64) -> Event {
        Event::Suspended {
            job: id("a"),
            epoch: Epoch(epoch),
            name: "i".into(),
            image: Image {
                ram: Sha256Digest::ZERO,
                tree: Sha256Digest::ZERO,
                heap_bytes: 0,
                bytes: 0,
                kernel: Sha256Digest::ZERO,
            },
            reclaimed_bytes: 0,
        }
    }

    fn failed(epoch: u64) -> Event {
        Event::Failed {
            job: id("a"),
            epoch: Epoch(epoch),
            reason: "crash".into(),
        }
    }

    fn claim(epoch: u64, by: &BranchIdentity) -> Claim {
        Claim {
            job: id("a"),
            epoch: Epoch(epoch),
            execution: by.execution().clone(),
        }
    }

    #[test]
    fn claims_end_with_the_epoch_the_execution_and_the_lease() {
        let mut state = state();
        let root = BranchIdentity::root(VmId::mint());
        assert_eq!(state.check(&claim(1, &root), 0), Err(Fenced::Execution));
        state.apply(&started(1, &root)).unwrap();
        assert_eq!(state.check(&claim(1, &root), 999), Ok(()));
        assert_eq!(state.check(&claim(1, &root), 1000), Err(Fenced::Expired));
        let branch = root.fork();
        assert_eq!(state.check(&claim(1, &branch), 0), Err(Fenced::Execution));
        let branched = |branches| Event::Branched {
            job: id("a"),
            epoch: Epoch(1),
            branches,
        };
        assert!(state.apply(&branched(vec![root.clone()])).is_err());
        state.apply(&branched(vec![branch.clone()])).unwrap();
        assert_eq!(state.check(&claim(1, &branch), 0), Ok(()));

        state.apply(&failed(1)).unwrap();
        let old = Err(Fenced::Epoch(Epoch(1)));
        assert_eq!(state.check(&claim(1, &root), 0), old);
        let second = root.rewind();
        state.apply(&started(2, &second)).unwrap();
        assert_eq!(state.check(&claim(1, &root), 0), old);
        assert_eq!(state.check(&claim(2, &second), 0), Ok(()));
        // Knowing the epoch is not enough.
        assert_eq!(state.check(&claim(2, &root), 0), Err(Fenced::Execution));
    }

    #[test]
    fn an_execution_that_was_suspended_does_not_get_its_claim_back() {
        let mut state = state();
        let root = BranchIdentity::root(VmId::mint());
        state.apply(&started(1, &root)).unwrap();
        state.apply(&suspended(1)).unwrap();
        state.apply(&Event::Signal("go".into())).unwrap();
        let before = state.clone();
        assert!(state.apply(&started(1, &root)).is_err());
        assert_eq!(state, before);
        // Control: the same machine goes on as another execution.
        let second = root.rewind();
        state.apply(&started(1, &second)).unwrap();
        assert_eq!(state.check(&claim(1, &root), 0), Err(Fenced::Execution));
        assert_eq!(state.check(&claim(1, &second), 0), Ok(()));
    }

    #[test]
    fn a_branch_from_before_a_suspension_does_not_get_its_claim_back() {
        let mut state = state();
        let root = BranchIdentity::root(VmId::mint());
        let branch = root.fork();
        let branched = |epoch, branch: &BranchIdentity| Event::Branched {
            job: id("a"),
            epoch: Epoch(epoch),
            branches: vec![branch.clone()],
        };
        state.apply(&started(1, &root)).unwrap();
        // As in a log from before this was noted.
        let text = serde_json::to_string(&state).unwrap();
        assert!(!text.contains("retired"));
        assert_eq!(serde_json::from_str::<State>(&text).unwrap(), state);
        state.apply(&branched(1, &branch)).unwrap();
        state.apply(&suspended(1)).unwrap();
        state.apply(&Event::Signal("go".into())).unwrap();
        let second = root.rewind();
        state.apply(&started(1, &second)).unwrap();
        // It is remembered over a new segment of the log, and further suspensions.
        for is_later in [false, true] {
            if is_later {
                state.apply(&suspended(1)).unwrap();
                state.apply(&started(1, &second.rewind())).unwrap();
            }
            let text = serde_json::to_string(&state).unwrap();
            state = serde_json::from_str(&text).unwrap();
            let before = state.clone();
            for old in [&branch, &root.stripped()] {
                assert!(state.apply(&branched(1, old)).is_err());
                assert_eq!(state, before);
                assert_eq!(state.check(&claim(1, old), 0), Err(Fenced::Execution));
            }
        }
        // Nor is the first root one again.
        let mut again = state.clone();
        again.apply(&suspended(1)).unwrap();
        assert!(again.apply(&started(1, &root)).is_err());
        // Control: a new branch may work.
        let new = second.fork();
        state.apply(&branched(1, &new)).unwrap();
        assert_eq!(state.check(&claim(1, &new), 0), Ok(()));
        // With the epoch, all claims of it are over anyway.
        state.apply(&failed(1)).unwrap();
        assert!(state.jobs[&id("a")].retired.is_empty());
    }

    #[test]
    fn only_the_current_root_can_get_a_result_accepted() {
        let mut state = state();
        let root = BranchIdentity::root(VmId::mint());
        let accepted = |epoch, by: &BranchIdentity| Event::Accepted {
            job: id("a"),
            epoch: Epoch(epoch),
            execution: by.execution().clone(),
            artifact: Sha256Digest::ZERO,
        };
        state.apply(&started(1, &root)).unwrap();
        state.apply(&failed(1)).unwrap();
        let second = root.rewind();
        state.apply(&started(2, &second)).unwrap();
        let before = state.clone();
        for bad in [
            accepted(1, &root),
            accepted(2, &root),
            accepted(2, &second.fork()),
            failed(1),
            suspended(1),
            started(2, &second),
        ] {
            assert!(state.apply(&bad).is_err(), "{bad:?}");
            assert_eq!(state, before);
        }
        state.apply(&accepted(2, &second)).unwrap();
        let committed = Event::Committed {
            job: id("a"),
            epoch: Epoch(2),
        };
        state.apply(&committed).unwrap();
        assert!(state.apply(&committed).is_err(), "there is one result");
    }

    #[test]
    fn events_wake_jobs_whether_they_come_before_or_after() {
        for early in [true, false] {
            let mut state = state();
            let root = BranchIdentity::root(VmId::mint());
            let go = Event::Signal("go".into());
            state.apply(&started(1, &root)).unwrap();
            if early {
                state.apply(&go).unwrap();
            }
            state.apply(&suspended(1)).unwrap();
            if !early {
                let early = state.apply(&started(1, &root.rewind()));
                assert!(early.is_err(), "not yet");
                state.apply(&Event::Signal("other".into())).unwrap();
                assert!(!state.jobs[&id("a")].is_woken);
                state.apply(&go).unwrap();
            }
            state.apply(&started(1, &root.rewind())).unwrap();
            // From here on it always continues from the image.
            state.apply(&failed(1)).unwrap();
            let job = &state.jobs[&id("a")];
            assert_eq!((job.phase, job.is_woken), (Phase::Suspended, true));
            assert!(state.images.contains_key("i"));
            let held = Event::Held {
                job: id("a"),
                reason: "x".into(),
            };
            state.apply(&held).unwrap();
            assert!(state.images.is_empty(), "nothing needs it any more");
        }
    }

    #[test]
    fn events_wake_jobs_that_are_imported_whichever_host_they_have_reached() {
        for (here, there) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut source = state();
            let root = BranchIdentity::root(VmId::mint());
            source.apply(&started(1, &root)).unwrap();
            source.apply(&suspended(1)).unwrap();
            let mut job = source.jobs[&id("a")].clone();
            (job.epoch, job.tenure) = (Epoch(2), None);
            job.grants.clear();
            let mut target = State::new("other".into(), Sha256Digest::ZERO);
            target.apply(&Event::Signal("unrelated".into())).unwrap();
            if here {
                target.apply(&Event::Signal("go".into())).unwrap();
            }
            let imported = Event::Imported {
                manifest: Sha256Digest::ZERO,
                job: Box::new(job),
                name: "i".into(),
                image: source.images["i"].clone(),
                signaled: there,
            };
            target.apply(&imported).unwrap();
            assert_eq!(target.jobs[&id("a")].is_woken, here || there);
            let started = target.apply(&started(2, &root.rewind()));
            assert_eq!(started.is_ok(), here || there);
        }
    }

    #[test]
    fn a_job_that_brings_grants_along_is_not_imported() {
        let mut source = state();
        let root = BranchIdentity::root(VmId::mint());
        source.apply(&started(1, &root)).unwrap();
        source.apply(&suspended(1)).unwrap();
        let mut clean = source.jobs[&id("a")].clone();
        (clean.epoch, clean.tenure, clean.is_woken) = (Epoch(2), None, true);
        clean.grants.clear();
        let mut open = clean.clone();
        open.grants.insert(Epoch(1), None);
        let mut settled = clean.clone();
        settled.grants.insert(Epoch(1), Some(1));
        let mut paid = clean.clone();
        paid.payers.insert(Epoch(1), "fleet".into());
        let mut target = State::new("other".into(), Sha256Digest::ZERO);
        let before = target.clone();
        let imported = |job: Job| Event::Imported {
            manifest: Sha256Digest::ZERO,
            job: Box::new(job),
            name: "i".into(),
            image: source.images["i"].clone(),
            signaled: false,
        };
        for job in [open, settled, paid] {
            assert!(target.apply(&imported(job)).is_err());
            assert_eq!(target, before);
        }
        // Control: without them, it is, and can go on.
        target.apply(&imported(clean)).unwrap();
        target.apply(&started(2, &root.rewind())).unwrap();
    }

    #[test]
    fn a_reuse_counts_for_the_entry_that_was_used_wherever_it_is_by_then() {
        let key = Sha256Digest::ZERO;
        let memo = |file: &str, output: &[u8]| Memo {
            reads: [(file.to_string(), None)].into(),
            writes: BTreeMap::new(),
            output: Sha256Digest::of(output),
            rerun: Rerun::default(),
            used_unix_ms: 1,
            uses: 0,
        };
        let stored = |memo: &Memo| Event::MemoStored {
            key,
            memo: memo.clone(),
        };
        let (a, b) = (memo("a", b"1"), memo("b", b"1"));
        for (again, expected) in [
            // The same result once more, and another one.
            (memo("a", b"1"), Some((key, 1))),
            (memo("a", b"2"), None),
        ] {
            let mut state = state();
            for memo in [&a, &b] {
                state.apply(&stored(memo)).unwrap();
            }
            // Control: nobody has changed anything.
            assert_eq!(state.memo_entry(&key, &a), Some((key, 0)));
            state.apply(&stored(&again)).unwrap();
            let used = state.memo_entry(&key, &a);
            assert_eq!(used, expected);
            let reused = Event::Reused {
                kind: ReuseKind::Memo,
                used,
                decision: Decision::Reuse,
                measured: None,
                saved_us: 0,
                at_unix_ms: 9,
            };
            state.apply(&reused).unwrap();
            assert_eq!(state.counters.computations_reused, 1);
            let memos = &state.memos[&key];
            assert_eq!(memos[0], b, "it was not used");
            let uses = u64::from(expected.is_some());
            assert_eq!(memos[1].uses, uses);
            state.apply(&Event::MemoDropped(key)).unwrap();
            assert_eq!(state.memo_entry(&key, &a), None);
        }
    }

    fn prefix_stored(key: Sha256Digest, name: &str, uses: u64) -> (Prefix, Event) {
        let prefix = Prefix {
            image: name.into(),
            steps: 1,
            rerun: Rerun::default(),
            used_unix_ms: 1,
            uses,
        };
        let image = Image {
            ram: Sha256Digest::of(name.as_bytes()),
            tree: Sha256Digest::ZERO,
            heap_bytes: 0,
            bytes: 0,
            kernel: Sha256Digest::ZERO,
        };
        let stored = Event::PrefixStored {
            key,
            prefix: prefix.clone(),
            image,
        };
        (prefix, stored)
    }

    fn reused(kind: ReuseKind, used: Option<(Sha256Digest, usize)>, saved_us: i64) -> Event {
        Event::Reused {
            kind,
            used,
            decision: Decision::Reuse,
            measured: None,
            saved_us,
            at_unix_ms: 9,
        }
    }

    #[test]
    fn a_setup_that_was_replaced_meanwhile_does_not_count_as_used() {
        let key = Sha256Digest::ZERO;
        let mut state = state();
        let (x, stored) = prefix_stored(key, "x", 0);
        state.apply(&stored).unwrap();
        // Control: nobody has replaced it.
        let used = state.prefix_entry(&key, &x);
        assert_eq!(used, Some((key, 0)));
        state.apply(&reused(ReuseKind::Prefix, used, 0)).unwrap();
        let known = &state.prefixes[&key];
        assert_eq!((known.uses, known.used_unix_ms), (1, 9));
        // That it was used does not make it another one.
        assert_eq!(state.prefix_entry(&key, &x), Some((key, 0)));

        let (y, stored) = prefix_stored(key, "y", 0);
        state.apply(&stored).unwrap();
        let used = state.prefix_entry(&key, &x);
        assert_eq!(used, None);
        state.apply(&reused(ReuseKind::Prefix, used, 0)).unwrap();
        assert_eq!(state.prefixes[&key], y);
        assert_eq!(state.counters.state_reuses, 2);
        state.apply(&Event::PrefixDropped(key)).unwrap();
        assert_eq!(state.prefix_entry(&key, &y), None);
    }

    #[test]
    fn a_failed_setup_does_not_evict_its_replacement() {
        let key = Sha256Digest::ZERO;
        let mut state = state();
        let (x, stored) = prefix_stored(key, "x", 0);
        state.apply(&stored).unwrap();
        assert!(state.can_store_prefix(&key, Some(&x)));
        let (y, replacement) = prefix_stored(key, "y", 0);
        state.apply(&replacement).unwrap();
        assert!(!state.images.contains_key(&x.image));
        assert_eq!(state.drop_prefix_if_current(key, &x), None);
        assert!(!state.can_store_prefix(&key, Some(&x)));
        assert!(!state.can_store_prefix(&key, None));
        assert_eq!(state.prefixes[&key], y);
        assert!(state.images.contains_key(&y.image));

        let drop = state.drop_prefix_if_current(key, &y).unwrap();
        state.apply(&drop).unwrap();
        assert!(!state.prefixes.contains_key(&key));
        assert!(!state.images.contains_key(&y.image));
        assert!(state.can_store_prefix(&key, Some(&y)));
    }

    #[test]
    fn repeated_failures_reject_overflow_without_publishing_nodes_or_images() {
        let mut state = State::new("host".into(), Sha256Digest::ZERO);
        let empty = |repeated| Event::Nodes {
            nodes: BTreeMap::new(),
            images: BTreeMap::new(),
            repeated,
        };
        state.apply(&empty(u64::MAX)).unwrap();
        assert_eq!(state.counters.repeated_failures, u64::MAX);
        let before = state.clone();
        assert!(matches!(state.apply(&empty(1)), Err(Illegal(_))));
        assert_eq!(state, before);

        let Event::Suspended { name, image, .. } = suspended(1) else {
            unreachable!()
        };
        let node = Node {
            job: id("a"),
            epoch: Epoch::FIRST,
            parent: None,
            model: None,
            subject: None,
            premises: BTreeMap::new(),
            steps: Vec::new(),
            check: Vec::new(),
            verdict: Verdict::Failed,
            why: "failed check".into(),
            image: Some(name.clone()),
            checkpoint: Some(image.ram),
            at_unix_ms: 1,
            artifact: Some("out".into()),
        };
        let batch = |repeated| Event::Nodes {
            nodes: [("attempt".into(), node.clone())].into(),
            images: [(name.clone(), image.clone())].into(),
            repeated,
        };
        assert!(state.apply(&batch(1)).is_err());
        assert_eq!(state, before);
        assert!(state.replay(&batch(1)).is_err());
        assert_eq!(state, before);
        state.apply(&batch(0)).unwrap();
        assert_eq!(state.nodes["attempt"], node);
        assert_eq!(state.images[&name], image);
        assert_eq!(state.counters.repeated_failures, u64::MAX);
    }

    #[test]
    fn job_sequences_do_not_wrap_or_repeat() {
        let mut state = state();
        state.next_seq = u64::MAX - 1;
        state.apply(&Event::Submitted(Box::new(spec("b")))).unwrap();
        assert_eq!(state.jobs[&id("b")].seq, u64::MAX - 1);
        let before = state.clone();
        assert!(state.apply(&Event::Submitted(Box::new(spec("c")))).is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn reuse_and_model_counts_stop_at_their_upper_bound() {
        let mut state = state();
        let near = u64::MAX - 1;
        state.counters = Counters {
            state_reuses: near,
            state_partial: near,
            state_full: near,
            computations: near,
            computations_reused: near,
            canaries: near,
            invalid_reuses: near,
            ..Counters::default()
        };
        let record = state.models.entry("m".into()).or_default();
        record.successes = near;
        record.failures = near;
        for _ in 0..2 {
            for success in [true, false] {
                state
                    .apply(&Event::ModelDone {
                        model: Model::unknown("m".into()),
                        reserved: 0,
                        used: 0,
                        success: Some(success),
                        at_unix_ms: 1,
                    })
                    .unwrap();
            }
            for decision in [
                Decision::Reuse,
                Decision::PartialRecompute,
                Decision::FullRecompute,
            ] {
                state
                    .apply(&Event::Reused {
                        kind: ReuseKind::Prefix,
                        used: None,
                        decision,
                        measured: None,
                        saved_us: 0,
                        at_unix_ms: 1,
                    })
                    .unwrap();
            }
            state.apply(&reused(ReuseKind::Memo, None, 0)).unwrap();
            state
                .apply(&Event::Canary {
                    kind: ReuseKind::Memo,
                    agrees: false,
                })
                .unwrap();
        }
        let record = &state.models["m"];
        let counts = &state.counters;
        for count in [
            record.successes,
            record.failures,
            counts.state_reuses,
            counts.state_partial,
            counts.state_full,
            counts.computations,
            counts.computations_reused,
            counts.canaries,
            counts.invalid_reuses,
        ] {
            assert_eq!(count, u64::MAX);
        }
    }

    #[test]
    fn uses_are_counted_up_to_the_largest_number_there_is() {
        let key = Sha256Digest::ZERO;
        let mut state = state();
        state.apply(&prefix_stored(key, "x", u64::MAX).1).unwrap();
        let memo = Memo {
            reads: BTreeMap::new(),
            writes: BTreeMap::new(),
            output: Sha256Digest::ZERO,
            rerun: Rerun::default(),
            used_unix_ms: 1,
            uses: u64::MAX,
        };
        state.apply(&Event::MemoStored { key, memo }).unwrap();
        for kind in [ReuseKind::Prefix, ReuseKind::Memo] {
            state.apply(&reused(kind, Some((key, 0)), 0)).unwrap();
        }
        let (prefix, memo) = (&state.prefixes[&key], &state.memos[&key][0]);
        assert_eq!((prefix.uses, prefix.used_unix_ms), (u64::MAX, 9));
        assert_eq!((memo.uses, memo.used_unix_ms), (u64::MAX, 9));
    }

    #[test]
    fn what_recording_has_cost_is_deducted_once_whether_it_is_used_or_not() {
        for kind in [ReuseKind::Prefix, ReuseKind::Memo] {
            let mut state = state();
            let measured = Costs {
                // What is expected of a reuse was not spent.
                restore_us: 7,
                record_us: 40,
                ..Costs::default()
            };
            state.apply(&Event::Costed { kind, measured }).unwrap();
            assert_eq!(state.counters.net_saved_us, -40);
            for expected in [60, 160] {
                state.apply(&reused(kind, None, 100)).unwrap();
                assert_eq!(state.counters.net_saved_us, expected);
            }
        }
    }

    #[test]
    fn images_run_only_with_their_kernel_and_within_what_was_declared() {
        let (kernel, other) = (Sha256Digest::of(b"a"), Sha256Digest::of(b"b"));
        let image = Image {
            ram: Sha256Digest::ZERO,
            tree: Sha256Digest::ZERO,
            heap_bytes: 100,
            bytes: 0,
            kernel,
        };
        // Runs, continues.
        for (kernel, heap, runs, continues) in [
            (kernel, 100, true, true),
            (kernel, 200, true, false),
            (kernel, 0, false, false),
            (other, 100, false, false),
        ] {
            assert_eq!(image.check_runs(kernel, heap).is_ok(), runs);
            assert_eq!(image.check_continues(kernel, heap).is_ok(), continues);
        }
    }

    #[test]
    fn what_was_spent_stays_spent_over_all_epochs() {
        let mut state = state();
        let root = BranchIdentity::root(VmId::mint());
        let settled = |spent| Event::Settled {
            job: id("a"),
            epoch: Epoch(1),
            spent,
        };
        state.apply(&started(1, &root)).unwrap();
        assert!(state.apply(&settled(30)).is_err(), "it is in use");
        state.apply(&failed(1)).unwrap();
        state.apply(&settled(30)).unwrap();
        assert!(state.apply(&settled(30)).is_err(), "only once");
        assert_eq!(state.jobs[&id("a")].budget_left(), 70);
    }

    #[test]
    fn settlement_cannot_exceed_the_remaining_cap_of_an_epoch() {
        let mut state = state();
        for (epoch, cap, charge) in [(1, 100, 30), (2, 70, 70)] {
            let root = BranchIdentity::root(VmId::mint());
            state.apply(&started(epoch, &root)).unwrap();
            let granted = Event::Granted {
                job: id("a"),
                epoch: Epoch(epoch),
                payer: "fleet".into(),
            };
            state.apply(&granted).unwrap();
            state.apply(&failed(epoch)).unwrap();
            let settle = |spent| Event::Settled {
                job: id("a"),
                epoch: Epoch(epoch),
                spent,
            };
            let before = state.clone();
            assert!(state.apply(&settle(cap + 1)).is_err());
            assert_eq!(state, before);
            state.apply(&settle(charge)).unwrap();
            let job = &state.jobs[&id("a")];
            assert_eq!(job.grants[&Epoch(epoch)], Some(charge));
            assert_eq!(job.budget_left(), cap - charge);
            assert!(job.payers.is_empty());
        }
    }

    #[test]
    fn the_grant_of_a_suspended_job_stays_open_until_its_epoch_is_over() {
        let mut state = state();
        let root = BranchIdentity::root(VmId::mint());
        let settled = Event::Settled {
            job: id("a"),
            epoch: Epoch(1),
            spent: 30,
        };
        state.apply(&started(1, &root)).unwrap();
        state.apply(&suspended(1)).unwrap();
        let before = state.clone();
        assert!(state.apply(&settled).is_err(), "it goes on with that");
        assert_eq!(state, before);
        state.apply(&Event::Signal("go".into())).unwrap();
        assert!(state.apply(&settled).is_err());
        state.apply(&started(1, &root.rewind())).unwrap();
        assert_eq!(state.jobs[&id("a")].grants[&Epoch(1)], None);
        // Control: suspended as well, but in the next epoch.
        state.apply(&failed(1)).unwrap();
        assert_eq!(state.jobs[&id("a")].phase, Phase::Suspended);
        state.apply(&settled).unwrap();
        assert_eq!(state.jobs[&id("a")].budget_left(), 70);
    }

    #[test]
    fn who_pays_is_noted_for_open_grants_only() {
        let mut state = state();
        let root = BranchIdentity::root(VmId::mint());
        let granted = Event::Granted {
            job: id("a"),
            epoch: Epoch(1),
            payer: "fleet".into(),
        };
        assert!(state.apply(&granted).is_err(), "there is no grant yet");
        state.apply(&started(1, &root)).unwrap();
        // As it was encoded before there was any such record.
        assert!(!serde_json::to_string(&state).unwrap().contains("payers"));
        state.apply(&granted).unwrap();
        assert_eq!(state.jobs[&id("a")].payers[&Epoch(1)], "fleet");
        state.apply(&failed(1)).unwrap();
        let settled = Event::Settled {
            job: id("a"),
            epoch: Epoch(1),
            spent: 30,
        };
        state.apply(&settled).unwrap();
        let job = &state.jobs[&id("a")];
        assert!(job.payers.is_empty());
        assert_eq!((job.cap_of(Epoch(1)), job.cap_of(Epoch(2))), (100, 70));
        assert!(state.apply(&granted).is_err(), "it is settled");
    }

    #[test]
    fn release_cannot_reset_a_running_attempt() {
        let mut state = state();
        let release = Event::Released(id("a"));
        assert!(state.apply(&release).is_err());
        let root = BranchIdentity::root(VmId::mint());
        state.apply(&started(1, &root)).unwrap();
        let running = state.jobs[&id("a")].clone();
        assert!(state.apply(&release).is_err());
        assert_eq!(state.jobs[&id("a")], running);
        state
            .apply(&Event::Held {
                job: id("a"),
                reason: "review".into(),
            })
            .unwrap();
        state.apply(&release).unwrap();
        assert_eq!(state.jobs[&id("a")].phase, Phase::Queued);
        assert_eq!(state.jobs[&id("a")].epoch, Epoch(2));
        assert!(state.apply(&release).is_err());
    }

    #[test]
    fn only_an_attempt_that_runs_can_fail() {
        let root = BranchIdentity::root(VmId::mint());
        let mut running = state();
        running.apply(&started(1, &root)).unwrap();
        let mut held = state();
        let reason = "review".to_string();
        let job = id("a");
        held.apply(&Event::Held { job, reason }).unwrap();
        let mut exported = running.clone();
        exported.apply(&suspended(1)).unwrap();
        let (job, epoch, to) = (id("a"), Epoch(1), "b".to_string());
        exported.apply(&Event::Exported { job, epoch, to }).unwrap();
        for mut state in [held, exported] {
            let before = state.clone();
            assert!(state.apply(&failed(1)).is_err());
            assert_eq!(state, before);
        }
        running.apply(&failed(1)).unwrap();
        assert_eq!(running.jobs[&id("a")].phase, Phase::Queued);
    }

    #[test]
    fn every_transition_that_is_not_listed_is_refused() {
        const ALL: [Phase; 7] = [
            Phase::Queued,
            Phase::Running,
            Phase::Suspended,
            Phase::Committing,
            Phase::Done,
            Phase::Held,
            Phase::Exported,
        ];
        let mut state = state();
        for from in ALL {
            for to in ALL {
                state.jobs.get_mut(&id("a")).unwrap().phase = from;
                let entered = state.enter(&id("a"), None, to).is_ok();
                assert_eq!(
                    entered,
                    TRANSITIONS.contains(&(from, to)),
                    "{from:?} {to:?}"
                );
            }
        }
        assert!(TRANSITIONS.iter().all(|(from, _)| *from != Phase::Done));
    }

    #[test]
    fn the_checks_that_find_the_most_in_the_least_time_go_first() {
        let mut state = state();
        let check = |name: &str| vec![name.to_string()];
        let record = |failures, total_us| CheckRecord {
            runs: 10,
            failures,
            total_us,
        };
        let records = [
            (argv_digest(&check("slow")), record(9, 1_000_000)),
            (argv_digest(&check("useless")), record(0, 1_000)),
            (argv_digest(&check("good")), record(5, 1_000)),
        ];
        state.apply(&Event::Checked(records.into())).unwrap();
        let checks = ["slow", "useless", "good"].map(check);
        let order = ["good", "useless", "slow"].map(check);
        assert_eq!(state.fail_fast(&checks), order);
        assert_eq!(state.check_order(ReusePolicy::CostGated, &checks), order);
        // A clean room does not go by it.
        assert_eq!(state.check_order(ReusePolicy::NoReuse, &checks), checks);
    }

    #[test]
    fn checks_have_an_order_whatever_was_counted() {
        let check = |name: &str| vec![name.to_string()];
        let half = u64::MAX / 2;
        for (runs, failures, total_us) in [
            (half, 0, 1),
            (u64::MAX, 0, u64::MAX),
            (u64::MAX, u64::MAX, u64::MAX),
            (1, u64::MAX, 1),
            (0, 0, u64::MAX),
        ] {
            let mut state = state();
            let record = CheckRecord {
                runs,
                failures,
                total_us,
            };
            let checked = Event::Checked([(argv_digest(&check("a")), record)].into());
            state.apply(&checked).unwrap();
            // More of them than can be counted is no error either.
            state.apply(&checked).unwrap();
            let order = state.fail_fast(&["a", "b"].map(check));
            assert_eq!(order.len(), 2);
        }
        // Control: one that never fails, and takes long, goes after one that nobody knows.
        let mut state = state();
        let record = CheckRecord {
            runs: half,
            failures: 0,
            total_us: u64::MAX,
        };
        let checked = Event::Checked([(argv_digest(&check("a")), record)].into());
        state.apply(&checked).unwrap();
        let order = state.fail_fast(&["a", "b"].map(check));
        assert_eq!(order, ["b", "a"].map(check));
    }

    #[test]
    fn nobody_learns_from_a_clean_room() {
        for (reuse, expected) in [
            (ReusePolicy::NoReuse, false),
            (ReusePolicy::CostGated, true),
        ] {
            let mut state = state();
            state.jobs.get_mut(&id("a")).unwrap().spec.reuse = reuse;
            let node = Node {
                job: id("a"),
                epoch: Epoch(1),
                parent: None,
                model: None,
                subject: Some("bug".into()),
                premises: BTreeMap::new(),
                steps: Vec::new(),
                check: Vec::new(),
                verdict: Verdict::Failed,
                why: String::new(),
                image: None,
                checkpoint: None,
                at_unix_ms: 0,
                artifact: None,
            };
            assert_eq!(state.is_shared(&node), expected);
        }
    }

    #[test]
    fn what_the_ledger_had_is_not_forgotten() {
        let mut state = state();
        // As it was encoded before there was any such record.
        assert!(!serde_json::to_string(&state).unwrap().contains("ledger"));
        let seen = |seq| {
            let hash = Sha256Digest::ZERO;
            Event::LedgerSeen(LedgerHead { seq, hash })
        };
        state.apply(&seen(5)).unwrap();
        assert!(state.apply(&seen(4)).is_err());
        state.apply(&seen(6)).unwrap();
        assert_eq!(state.ledger.unwrap().seq, 6);
        // The same once more is no contradiction, and another record at its place is.
        state.apply(&seen(6)).unwrap();
        let before = state.clone();
        let hash = Sha256Digest::of(b"other");
        let other = Event::LedgerSeen(LedgerHead { seq: 6, hash });
        assert!(state.apply(&other).is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn only_a_job_that_runs_can_be_suspended() {
        let root = BranchIdentity::root(VmId::mint());
        let mut state = state();
        assert!(state.apply(&suspended(1)).is_err());
        state.apply(&started(1, &root)).unwrap();
        state.apply(&suspended(1)).unwrap();
        assert!(state.apply(&suspended(1)).is_err());
        let (job, epoch, to) = (id("a"), Epoch(1), "b".to_string());
        state.apply(&Event::Exported { job, epoch, to }).unwrap();
        // Another host has it, and it must not come back without an import.
        let before = state.clone();
        assert!(state.apply(&suspended(1)).is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn jobs_in_an_older_log_are_not_judged_by_later_rules() {
        let mut old = spec("b");
        old.verify.argv = vec!["cat".into(), "other".into()];
        assert!(old.check_valid().is_err());
        state().apply(&Event::Submitted(Box::new(old))).unwrap();
        // Control: this was never permitted.
        let mut bad = spec("b");
        bad.artifact = "../out".into();
        let submitted = Event::Submitted(Box::new(bad));
        assert!(state().apply(&submitted).is_err());
    }
}
