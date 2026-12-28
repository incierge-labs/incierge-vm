// SPDX-License-Identifier: Apache-2.0
//! The manager of all jobs on this host.
//!
//! One thread decides what starts next. Each job that runs has a thread, which drives
//! its machines, see [`drive`](crate::drive). A job that waits for an event has none.
//!
//! All that has to survive is in the [`Journal`], and everything is written there
//! before it takes effect elsewhere. [`Fleet::open`] is therefore the same after a
//! crash as after an orderly end: it compares the log with the processes, files,
//! grants and results that there are, and makes them agree.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ivm_driver::tree;
use ivm_proto::{
    BackendError, BranchIdentity, Epoch, GroupStats, LedgerHead, Sha256Digest, TaskId, VmId,
    WagError, WagGrant, WagLedger, random_hex,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::admission::{
    Admission, Limits, Resources, Terrain, admit, free_ram, waits_for_free_ram,
};
use crate::journal::{self, Journal, Unmeasurable};
use crate::model::{Claim, Counters, Event, Fenced, Illegal, Job, Phase, State};
use crate::pool::{PoolStats, WarmPool};
use crate::retention::Retention;
use crate::routing::{Model, Route, route};
use crate::rules::{Expiry, Knob, Range};
use crate::spec::JobSpec;
use crate::store::{Blobs, Receipt, Sink, SinkError, claim_dir, private_dir, write_new};
use crate::sys::{self, ProcessId};
use crate::worker::{DEVICES, Launcher, OVERHEAD_BYTES, WorkerError, check_heap, kill_orphans};

/// The scope that a grant needs for commands.
pub const SCOPE: &str = "exec";
/// How often others may go before a job that does not fit yet.
const MAX_PASSED_OVER: u32 = 8;
/// How long until the scheduler looks at the host again if nothing happens.
const TICK: Duration = Duration::from_millis(100);
const GC_INTERVAL: Duration = Duration::from_secs(30);
/// How long until a settlement that has failed is tried again.
const SETTLE_INTERVAL: Duration = Duration::from_secs(1);
/// When the log is worth starting over with only the state, in bytes.
const MAX_SEGMENT: u64 = 8 << 20;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Unmeasurable(#[from] Unmeasurable),
    #[error("refused: {0}")]
    Refused(String),
    #[error(transparent)]
    Fenced(#[from] Fenced),
    #[error(transparent)]
    Wag(#[from] WagError),
    #[error(transparent)]
    Worker(#[from] WorkerError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("another manager uses the directory")]
    Locked,
    #[error("the manager is stopping")]
    Stopping,
    /// Trying again would not change it.
    #[error("{0}")]
    Final(String),
    /// Trying again might help.
    #[error("{0}")]
    Transient(String),
}

impl From<Illegal> for Error {
    fn from(e: Illegal) -> Self {
        Self::Refused(e.0)
    }
}

impl From<BackendError> for Error {
    fn from(e: BackendError) -> Self {
        match e {
            BackendError::Io(e) => Self::Io(e),
            BackendError::Wag(e) => Self::Wag(e),
            other => Self::Transient(other.to_string()),
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A ledger that cannot be trusted concerns all jobs, unlike what else it may refuse.
fn measured(e: Error) -> Error {
    match e {
        Error::Wag(WagError::Unmeasurable { detail }) => Unmeasurable(detail).into(),
        e => e,
    }
}

/// Compare a fresh observation made under the state lock with the journal anchor.
pub(crate) fn ledger_seen(state: &State, head: LedgerHead) -> Result<Option<Event>> {
    match state.ledger {
        Some(known) if known.seq > head.seq => {
            let why = format!("the grant ledger lost record {}", known.seq);
            Err(Unmeasurable(why).into())
        }
        Some(known) if known.seq == head.seq && known.hash != head.hash => {
            let why = format!("record {} of the grant ledger was replaced", head.seq);
            Err(Unmeasurable(why).into())
        }
        Some(known) if known == head => Ok(None),
        _ => Ok(Some(Event::LedgerSeen(head))),
    }
}

/// The grant for one epoch of a job, which `parent` pays for.
fn child_grant(parent: &WagGrant, jti: String, cap: u64) -> WagGrant {
    WagGrant {
        jti,
        parent_jti: Some(parent.jti.clone()),
        tool_scopes: [SCOPE.to_string()].into(),
        reversibility: ivm_proto::Reversibility::Reversible,
        exp_unix: parent.exp_unix,
        cost_cap_micro_usd: cap,
    }
}

/// Fails if two models have the same name. What a model has used is noted by its name, and
/// jobs only know that, so nobody could tell which family or quota is meant.
fn check_models(models: &[Model]) -> Result<()> {
    let mut names = BTreeSet::new();
    match models.iter().find(|m| !names.insert(&m.name)) {
        Some(model) => Err(Error::Refused(format!(
            "there are two models {:?}",
            model.name
        ))),
        None => Ok(()),
    }
}

/// What a manager needs. `root` has to be on an APFS volume, and is created if
/// missing.
#[derive(Clone)]
pub struct Config {
    pub root: PathBuf,
    pub ledger: WagLedger,
    /// The grant that pays for all jobs. It needs [`SCOPE`].
    pub grant_jti: String,
    /// The ELF file of `ivm-guest-kernel`.
    pub kernel: Vec<u8>,
    /// See [`Launcher::command`].
    pub worker: Vec<PathBuf>,
    pub limits: Limits,
    /// Each needs a name of its own.
    pub models: Vec<Model>,
    /// Those of the operator.
    pub rules: BTreeMap<Knob, Range>,
    /// The heap of the machines that are booted in advance.
    pub pool_heap: u64,
    /// How long a job may go without a sign of life. Commands may take half of it.
    pub lease_ms: u64,
    pub retention: Retention,
}

/// The part of the [`Config`] that an operator writes to a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The grant that pays for all jobs. It needs the scope `exec`, and nobody else
    /// can use it.
    pub grant_jti: String,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub models: Vec<Model>,
    #[serde(default)]
    pub rules: BTreeMap<Knob, Range>,
    /// The heap of the machines that are booted in advance, in bytes.
    #[serde(default)]
    pub pool_heap: u64,
    /// How long a job may go without a sign of life. Commands may take half of it.
    #[serde(default)]
    pub lease_ms: Option<u64>,
}

impl Settings {
    pub fn config(
        self,
        root: impl Into<PathBuf>,
        ledger: WagLedger,
        kernel: Vec<u8>,
        worker: Vec<PathBuf>,
    ) -> Config {
        let config = Config::new(root, ledger, self.grant_jti, kernel, worker);
        Config {
            limits: self.limits,
            models: self.models,
            rules: self.rules,
            pool_heap: self.pool_heap,
            lease_ms: self.lease_ms.unwrap_or(config.lease_ms),
            ..config
        }
    }
}

impl Config {
    pub(crate) fn command_limit_ms(&self) -> u64 {
        self.lease_ms / 2
    }

    pub fn new(
        root: impl Into<PathBuf>,
        ledger: WagLedger,
        grant_jti: impl Into<String>,
        kernel: Vec<u8>,
        worker: Vec<PathBuf>,
    ) -> Self {
        Self {
            root: root.into(),
            ledger,
            grant_jti: grant_jti.into(),
            kernel,
            worker,
            limits: Limits::default(),
            models: Vec::new(),
            rules: BTreeMap::new(),
            pool_heap: 0,
            lease_ms: 120_000,
            retention: Retention::default(),
        }
    }
}

/// What a job that runs holds.
#[derive(Debug, Default)]
pub(crate) struct Holding {
    // Between dispatch and durable allocation in the grant ledger.
    pending_micro_usd: u64,
    /// [`Shared::start`] is not over, and may still allocate a grant.
    is_starting: bool,
    resources: Resources,
    /// Branches that may run at the same time.
    pub fanout: usize,
    pub workers: Vec<ProcessId>,
}

/// Gives back what is reserved for a job once its thread is done with it, also if that
/// panics: nobody else would, and it would be missing for all other jobs.
struct Reserved<'a> {
    shared: &'a Shared,
    key: (TaskId, Epoch),
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        self.shared.lock().holdings.remove(&self.key);
        self.shared.changed.notify_all();
    }
}

/// An authorized debit still awaiting a journal entry. All confirmations run
/// under the state lock, including callers whose debits shared one flush.
#[must_use]
struct PendingCharge<'a> {
    jti: &'a str,
    micro_usd: u64,
    before: LedgerHead,
    spending: Arc<AtomicU64>,
}

/// What the scheduler does next.
enum Next {
    Start(TaskId, Epoch),
    /// It can never start, at least not in this epoch.
    Hold(TaskId, Epoch, String),
    Wait,
}

pub(crate) struct Core {
    /// Where decisions are made. It is ahead of the disk by `pending`, so nothing
    /// outside may depend on it before that is written: see [`Shared::change`].
    pub state: State,
    /// What a crash would leave at least.
    pub durable: State,
    /// Transitions between the two, in the order of the log.
    pending: VecDeque<Vec<Event>>,
    /// How many transitions `state` has seen, and how many `durable`.
    decided: u64,
    written: u64,
    /// By job and epoch, since one that was fenced may take a while to end.
    pub holdings: BTreeMap<(TaskId, Epoch), Holding>,
    /// Overlapping charges to one grant share a lower bound on its spend. A
    /// batch that loses one debit must not pay for two branches with the other.
    charging: BTreeMap<String, Weak<AtomicU64>>,
    passed_over: BTreeMap<TaskId, u32>,
    /// A job could start if there was more free RAM, so idle machines have to go.
    is_short_of_ram: bool,
    /// Jobs with grants that could not be settled yet.
    unsettled: BTreeSet<TaskId>,
    /// Files that are in use, or about to be, but not in the state.
    pub pinned_images: BTreeMap<String, u32>,
    pub pinned_blobs: BTreeMap<Sha256Digest, u32>,
    pub workspaces: BTreeSet<PathBuf>,
    next_workspace: u64,
    stopping: bool,
    fatal: Option<Unmeasurable>,
    pub last_fork: Option<ForkReport>,
}

impl Core {
    fn new(state: State) -> Self {
        Self {
            durable: state.clone(),
            state,
            pending: VecDeque::new(),
            decided: 0,
            written: 0,
            holdings: BTreeMap::new(),
            charging: BTreeMap::new(),
            passed_over: BTreeMap::new(),
            is_short_of_ram: false,
            unsettled: BTreeSet::new(),
            pinned_images: BTreeMap::new(),
            pinned_blobs: BTreeMap::new(),
            workspaces: BTreeSet::new(),
            next_workspace: 0,
            stopping: false,
            fatal: None,
            last_fork: None,
        }
    }

    /// What jobs have reserved, and how much of that RAM they use already.
    fn promised(&self) -> (Resources, u64) {
        let reserved = self.holdings.values().map(|h| h.resources);
        // This misses RAM that only guests have used, and what it misses is counted
        // twice: as promised, and as not available. That is on the safe side.
        let resident = self.holdings.values().map(|h| {
            let used = h.workers.iter().filter_map(|w| sys::footprint(w.pid).ok());
            used.sum::<u64>().min(h.resources.ram_bytes)
        });
        let resident = resident.sum();
        (reserved.fold(Resources::default(), |a, b| a + b), resident)
    }

    /// The first `count` transitions are on the disk.
    fn advance(&mut self, count: u64) -> Result<(), Unmeasurable> {
        while self.written < count {
            let events = self.pending.pop_front().unwrap_or_default();
            for event in &events {
                let bad = |e: Illegal| Unmeasurable(format!("the log is not legal: {e}"));
                self.durable.replay(event).map_err(bad)?;
            }
            self.written += 1;
        }
        Ok(())
    }

    /// Fails if it is not known any more what is on the disk.
    pub fn check_measurable(&self) -> Result<()> {
        match &self.fatal {
            Some(fatal) => Err(fatal.clone().into()),
            None => Ok(()),
        }
    }

    /// Whether an image is needed, now or after a crash, whatever part of `pending`
    /// that leaves. What is only used in between is pinned by whoever has added it,
    /// until that is durable.
    pub fn needs_image(&self, name: &str) -> bool {
        self.state.images.contains_key(name)
            || self.durable.images.contains_key(name)
            || self.pinned_images.contains_key(name)
    }

    /// The same for artifacts.
    pub fn needed_artifacts(&self) -> BTreeSet<Sha256Digest> {
        let mut needed = self.state.used_artifacts();
        needed.extend(self.durable.used_artifacts());
        needed.extend(self.pinned_blobs.keys());
        needed
    }
}

/// How much the branches of the last fork had of their own before they ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ForkReport {
    pub branches: usize,
    pub private_bytes: u64,
}

/// What a crash would have left at one moment.
pub(crate) struct Moment {
    pub state: State,
    /// How many transitions that has seen.
    written: u64,
}

pub(crate) struct Shared {
    pub config: Config,
    pub kernel: Sha256Digest,
    pub journal: Journal,
    pub grant_deadline_ms: u64,
    core: Mutex<Core>,
    changed: Condvar,
    pub pool: WarmPool,
    pub blobs: Blobs,
    pub sink: Sink,
    _lock: File,
}

/// What [`Fleet::open`] has found and put right.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reconciled {
    /// Bytes of a record that was cut off.
    pub torn_bytes: u64,
    /// Workers of the previous manager that still ran.
    pub orphans_killed: u32,
    /// Suspended jobs that are as they were.
    pub adopted: u32,
    /// Jobs that ran, and continue from their last image.
    pub recovered: u32,
    /// Jobs that ran, and start again.
    pub requeued: u32,
    /// Commits that were under way, and are complete now.
    pub commits_finished: u32,
    pub held: u32,
    pub grants_settled: u32,
    /// Files and directories that belonged to nobody.
    pub files_removed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub host: String,
    pub jobs: BTreeMap<Phase, u32>,
    /// For jobs. The pool only takes up what they leave.
    pub reserved: Resources,
    pub workers: u32,
    pub pool: PoolStats,
    pub counters: Counters,
    pub journal: GroupStats,
    pub ledger: GroupStats,
    pub warm_images: usize,
    pub last_fork: Option<ForkReport>,
    /// Why the manager has stopped, if it has.
    pub fatal: Option<String>,
}

pub fn now_unix_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| d.as_millis() as u64)
}

pub(crate) fn now_unix() -> u64 {
    now_unix_ms() / 1000
}

impl Shared {
    pub fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        self.config.root.join(name)
    }

    /// Serialize each transition under the state lock. Independent transitions
    /// may share a flush, but each has a single crash recovery boundary.
    ///
    /// When this returns, everything that `decide` has seen is on the disk, also if
    /// it has decided that there is nothing to do. So the caller may act on it.
    pub fn change<T>(&self, decide: impl FnOnce(&State) -> Result<(Vec<Event>, T)>) -> Result<T> {
        let mut core = self.lock();
        core.check_measurable()?;
        if core.stopping {
            return Err(Error::Stopping);
        }
        let (events, outcome) = decide(&core.state)?;
        let Some((first, rest)) = events.split_first() else {
            self.wait_until_written(core)?;
            return Ok(outcome);
        };
        if rest.is_empty() {
            core.state.apply(first)?;
        } else {
            let mut next = core.state.clone();
            for event in &events {
                next.apply(event)?;
            }
            core.state = next;
        }
        // With the lock, so `pending` is in the order of the log.
        let ticket = match self.journal.enqueue_transaction(first, rest) {
            Ok(ticket) => ticket,
            Err(e) => {
                // The state is ahead by something that the log will never have. Nobody may
                // decide anything after that, so this ends before the lock is given up.
                core.fatal.get_or_insert(e.clone());
                self.stop(core);
                return Err(e.into());
            }
        };
        core.decided += 1;
        core.pending.push_back(events);
        let count = core.decided;
        drop(core);
        let written = self.journal.wait(ticket);
        // All before it are on the disk as well then.
        if let Err(e) = written.and_then(|()| self.lock().advance(count)) {
            self.fail(e.clone());
            return Err(e.into());
        }
        self.changed.notify_all();
        Ok(outcome)
    }

    /// Wait for whoever has decided something so far to get it to the disk.
    fn wait_until_written(&self, mut core: MutexGuard<'_, Core>) -> Result<()> {
        let count = core.decided;
        while core.written < count {
            core.check_measurable()?;
            let woken = self.changed.wait_timeout(core, TICK);
            core = woken.unwrap_or_else(PoisonError::into_inner).0;
        }
        Ok(())
    }

    pub fn record(&self, event: Event) -> Result<()> {
        self.change(|_| Ok((vec![event], ())))
    }

    /// Stop everything, because nobody knows any more what the state is.
    pub fn fail(&self, why: Unmeasurable) {
        let mut core = self.lock();
        core.fatal.get_or_insert(why);
        self.stop(core);
    }

    fn stop(&self, mut core: MutexGuard<'_, Core>) {
        core.stopping = true;
        for holding in core.holdings.values() {
            for worker in &holding.workers {
                worker.kill();
            }
        }
        drop(core);
        self.changed.notify_all();
        self.pool.close();
    }

    pub fn is_stopping(&self) -> bool {
        self.lock().stopping
    }

    pub fn fence(&self, claim: &Claim) -> Result<()> {
        let core = self.lock();
        if core.stopping {
            return Err(Error::Stopping);
        }
        let now = now_unix_ms();
        // Whatever has ended the epoch counts from when it was decided, and a renewal only
        // once a crash cannot undo it.
        core.state.check(claim, now)?;
        Ok(core.durable.check(claim, now)?)
    }

    /// Check a job that is new to this host. It may get any of the models here if it names
    /// none, so it has to fit with all of them.
    pub fn check_valid(&self, spec: &JobSpec) -> Result<()> {
        let mut widest = spec.clone();
        if widest.models.is_empty() {
            let models = &self.config.models;
            widest.models = models.iter().map(|m| m.name.clone()).collect();
        }
        widest.check_valid().map_err(Error::Refused)
    }

    /// Reopening can shorten the lease. Keep the original spec for future hosts,
    /// but use the current limit for every worker and verifier request.
    fn command_timeout_ms(&self, spec: &JobSpec) -> Result<u64, String> {
        match spec.step_timeout_ms.min(self.config.command_limit_ms()) {
            0 => Err("a command needs a positive timeout".into()),
            timeout => Ok(timeout),
        }
    }

    fn misfit(&self, state: &State, job: &Job) -> Option<String> {
        self.command_timeout_ms(&job.spec)
            .err()
            .or_else(|| state.misfit(job, self.kernel))
    }

    pub(crate) fn charge_step(&self, jti: &str, spec: &JobSpec) -> Result<u64> {
        let timeout_ms = self.command_timeout_ms(spec).map_err(Error::Refused)?;
        self.charge(jti, spec.step_cost_micro_usd)?;
        Ok(timeout_ms)
    }

    pub fn grant_jti(&self, host: &str, job: &TaskId, epoch: Epoch) -> String {
        format!("fleet-{host}-{job}-{epoch}")
    }

    /// A directory for the files of a machine, which does not exist yet.
    pub fn new_workspace(&self) -> PathBuf {
        let mut core = self.lock();
        let path = self.dir("work").join(core.next_workspace.to_string());
        core.next_workspace += 1;
        core.workspaces.insert(path.clone());
        path
    }

    /// Settle the grants of epochs that are over.
    pub fn settle(&self, id: &TaskId) -> Result<u32> {
        // The sink and the ledger are told about it, so it has to be on the disk.
        let (host, phase, open) = self.change(|state| {
            let job = state.job(id)?;
            let is_active = |epoch: Epoch| {
                let holds = matches!(
                    job.phase,
                    Phase::Running | Phase::Committing | Phase::Suspended
                );
                holds && epoch == job.epoch
            };
            let open = job.grants.iter().filter(|(_, spent)| spent.is_none());
            let open = open.map(|(e, _)| *e).filter(|e| !is_active(*e));
            let open = open.map(|e| (e, job.cap_of(e), job.payers.get(&e).cloned()));
            let open: Vec<_> = open.collect();
            Ok((vec![], (state.host.clone(), job.phase, open)))
        })?;
        if open.is_empty() {
            return Ok(0);
        }
        let mut count = 0;
        for (epoch, cap, payer) in open {
            if phase != Phase::Done {
                self.sink.fence(id, epoch.next())?;
            }
            let jti = self.grant_jti(&host, id, epoch);
            // Before looking for the grant: what is not there when the start is over never
            // will be.
            let is_starting = {
                let core = self.lock();
                let holding = core.holdings.get(&(id.clone(), epoch));
                holding.is_some_and(|h| h.is_starting)
            };
            let grants = self
                .config
                .ledger
                .grants()
                .map_err(|e| measured(e.into()))?;
            let find = |jti: &str| grants.iter().find(|g| g.grant.jti == jti);
            // The operator may have chosen another grant to pay since.
            let parent = find(payer.as_deref().unwrap_or(&self.config.grant_jti));
            let wanted = parent.map(|p| child_grant(&p.grant, jti.clone(), cap));
            self.check_ledger()?;
            let spent = match find(&jti) {
                Some(found) if Some(&found.grant) == wanted.as_ref() => {
                    // One that was put back has the grant, but not all that was spent of it.
                    // Nothing is added to that, nor taken from it if it was put back just now.
                    let receipt = self
                        .config
                        .ledger
                        .settle(&jti)
                        .map_err(|e| measured(e.into()))?;
                    receipt.spent_micro_usd
                }
                // It only has the name that the grant of this job would have. The job was not
                // started with it, and closing it is up to whoever has made it. If a manager
                // from before `Granted` was noted has spent any of it, that still counts. But
                // if it is noted that another one was to pay, the job never had this one.
                Some(found) => {
                    eprintln!("ivm-lifecycle: the grant {jti} is not of job {id}, and is left");
                    let is_foreign =
                        payer.is_some() && found.grant.parent_jti.as_ref() != payer.as_ref();
                    match is_foreign {
                        true => 0,
                        false => found.spent_micro_usd.min(cap),
                    }
                }
                // It may still be allocated. The thread of the job settles it after that.
                None if is_starting => continue,
                // A crash was between the log and the ledger.
                None => 0,
            };
            let is_new = self.change(|state| {
                // Two threads can get here at the end of an epoch.
                let is_open = state.job(id)?.grants.get(&epoch) == Some(&None);
                let job = id.clone();
                let settled = is_open.then_some(Event::Settled { job, epoch, spent });
                let seen = self.ledger_event(state)?.filter(|_| is_open);
                Ok((settled.into_iter().chain(seen).collect(), is_open))
            })?;
            count += u32::from(is_new);
        }
        Ok(count)
    }

    /// [`Self::settle`], but note it if that has to be tried again, since the next epoch
    /// waits for it. Fails only if everything has to stop.
    fn settle_or_retry(&self, id: &TaskId) -> Result<()> {
        match self.settle(id).map_err(measured) {
            Ok(_) => Ok(()),
            Err(e @ (Error::Unmeasurable(_) | Error::Stopping)) => Err(e),
            Err(e) => {
                eprintln!("ivm-lifecycle: job {id} is not settled yet: {e}");
                self.lock().unsettled.insert(id.clone());
                Ok(())
            }
        }
    }

    /// Fails if the grant ledger has lost something that it had before. What was spent
    /// would be available again.
    fn check_ledger(&self) -> Result<()> {
        let Some(seen) = self.lock().state.ledger else {
            return Ok(());
        };
        self.verify_anchor(&seen)
    }

    fn verify_anchor(&self, anchor: &LedgerHead) -> Result<()> {
        self.config
            .ledger
            .verify_extends(anchor)
            .map_err(|e| measured(e.into()))
    }

    /// Sample the head inside the decision so a concurrent journal update cannot
    /// make it stale. A longer chain must still contain the recorded prefix.
    fn checked_head(&self, state: &State) -> Result<(LedgerHead, Option<Event>)> {
        let head = self.config.ledger.head().map_err(|e| measured(e.into()))?;
        let seen = ledger_seen(state, head)?;
        if let Some(known) = state.ledger
            && seen.is_some()
        {
            self.verify_anchor(&known)?;
        }
        Ok((head, seen))
    }

    pub(crate) fn ledger_event(&self, state: &State) -> Result<Option<Event>> {
        Ok(self.checked_head(state)?.1)
    }

    /// Charge the grant `jti` for a command. When this returns, the log says that the ledger
    /// has the charge, so one without it is noticed, however soon a crash comes. The command
    /// may only start after that.
    pub fn charge(&self, jti: &str, micro_usd: u64) -> Result<()> {
        let pending = self.debit(jti, micro_usd)?;
        self.confirm_charge(pending)
    }

    fn debit<'a>(&self, jti: &'a str, micro_usd: u64) -> Result<PendingCharge<'a>> {
        let ledger = &self.config.ledger;
        let action = ivm_proto::Reversibility::Reversible;
        let (before, spending) = {
            let mut core = self.lock();
            core.check_measurable()?;
            if core.stopping {
                return Err(Error::Stopping);
            }
            // After the last caller has returned, the next one takes a fresh
            // baseline, including any spend outside this manager.
            core.charging.retain(|_, total| total.strong_count() > 0);
            let spending = match core.charging.get(jti).and_then(Weak::upgrade) {
                Some(total) => total,
                None => {
                    let grant = ledger.status(jti).map_err(|e| measured(e.into()))?;
                    let total = Arc::new(AtomicU64::new(grant.spent_micro_usd));
                    core.charging.insert(jti.into(), Arc::downgrade(&total));
                    total
                }
            };
            (self.checked_head(&core.state)?.0, spending)
        };
        // Keep the ledger's group commit available to concurrent branches. The
        // ledger releases its file lock between calls, so check both boundaries.
        ledger
            .authorize(jti, SCOPE, action, micro_usd, now_unix())
            .map_err(|e| measured(e.into()))?;
        Ok(PendingCharge {
            jti,
            micro_usd,
            before,
            spending,
        })
    }

    fn confirm_charge(&self, pending: PendingCharge<'_>) -> Result<()> {
        let PendingCharge {
            jti,
            micro_usd,
            before,
            spending,
        } = pending;
        let charged = self.change(|state| {
            let (head, seen) = self.checked_head(state)?;
            if head.seq <= before.seq {
                return Err(Unmeasurable("the command charge is missing".into()).into());
            }
            if state.ledger != Some(before) {
                self.verify_anchor(&before)?;
            }
            let required = spending
                .load(Ordering::Relaxed)
                .checked_add(micro_usd)
                .ok_or_else(|| Unmeasurable("command charges overflowed the grant".into()))?;
            let grant = self
                .config
                .ledger
                .status(jti)
                .map_err(|e| measured(e.into()))?;
            if grant.spent_micro_usd < required {
                return Err(Unmeasurable(format!("the grant {jti} lost a command charge")).into());
            }
            spending.store(required, Ordering::Relaxed);
            // Another branch may already have journaled this whole batch.
            Ok((seen.into_iter().collect(), head))
        })?;
        // The journal flush may have waited while the ledger was replaced.
        self.verify_anchor(&charged)
    }

    /// Check that a grant that exists already is the one that is wanted, and open.
    fn check_grant(&self, wanted: &WagGrant) -> Result<()> {
        let found = self.config.ledger.status(&wanted.jti);
        let found = found.map_err(|e| measured(e.into()))?;
        let why = if found.settled {
            "is settled already"
        } else if found.grant != *wanted {
            "is not what this job would get now"
        } else {
            return Ok(());
        };
        Err(Error::Final(format!("the grant {} {why}", wanted.jti)))
    }

    /// End a job that cannot start. That was decided some time ago: if anything has happened
    /// to the job since, it is left alone.
    fn hold(&self, id: &TaskId, epoch: Epoch, reason: String) -> Result<()> {
        self.change(|state| {
            let job = state.job(id)?;
            let waits = matches!(job.phase, Phase::Queued | Phase::Suspended);
            let held = Event::Held {
                job: id.clone(),
                reason,
            };
            let held = (waits && job.epoch == epoch).then_some(held);
            Ok((held.into_iter().collect(), ()))
        })
    }

    /// Have as many workers ready as the rules say, as far as the jobs leave room for them.
    /// More are only started in RAM that is free, and none is kept if a job waits for that.
    /// Jobs go first: when this returns, there are no more than that. An idle worker needs
    /// no CPU.
    fn fit_pool(&self) -> Result<()> {
        let terrain = Terrain::measure()?;
        let limits = &self.config.limits;
        let (rule, (reserved, resident), is_short) = {
            let core = self.lock();
            let rule = core.state.rules.resolve(Knob::WarmPool, None).value;
            (rule, core.promised(), core.is_short_of_ram)
        };
        let one = self.pool.heap().saturating_add(OVERHEAD_BYTES);
        let most = limits.most_ram(terrain.total_ram_bytes);
        let room = most.saturating_sub(reserved.ram_bytes) / one;
        // Those that are there use some already, which is not free any more.
        let more = free_ram(&terrain, limits, reserved, resident) / one;
        let room = match is_short {
            true => 0,
            false => room.min(more.saturating_add(self.pool.held() as u64)),
        };
        self.pool.set_target(room.min(rule.into()) as usize);
        Ok(())
    }

    /// Publish the result that a job has been accepted with, or did before a crash.
    pub fn commit(&self, id: &TaskId) -> Result<()> {
        let (epoch, artifact) = {
            let core = self.lock();
            let job = core.state.job(id)?;
            let artifact = job.result.filter(|_| job.phase == Phase::Committing);
            let none = || Error::Refused(format!("job {id} has nothing to commit"));
            (job.epoch, artifact.ok_or_else(none)?)
        };
        let is_it = |r: &Receipt| r.epoch == epoch && r.artifact == artifact;
        let mut published: Result<(), SinkError> = match self.sink.receipt(id) {
            // It was published before a crash, and that is final.
            Ok(Some(receipt)) if is_it(&receipt) => self.sink.sync().map_err(Into::into),
            Ok(_) => match self.blobs.get(&artifact) {
                Ok(bytes) => self.sink.publish(id, epoch, &bytes).map(drop),
                Err(e) => Err(e.into()),
            },
            Err(e) => Err(e.into()),
        };
        // Others can see it already, so it is the result, and no later epoch can have
        // another. If nobody knows whether it would survive a crash, the job stays as it is
        // until the next manager has looked. The same if nobody knows whether it is there.
        if published.is_err() {
            let receipt = self.sink.receipt(id).map_err(|e| {
                Unmeasurable(format!("the result of {id} may be there already: {e}"))
            })?;
            if receipt.is_some_and(|r| is_it(&r)) {
                self.sink.sync().map_err(|e| {
                    Unmeasurable(format!("the result of {id} may not be on the disk: {e}"))
                })?;
                published = Ok(());
            }
        }
        let job = id.clone();
        match published {
            Ok(()) => self.change(|state| {
                let done = self.model_done(state.job(id)?, Some(true));
                let committed = Event::Committed { job, epoch };
                Ok((done.into_iter().chain([committed]).collect(), ()))
            }),
            Err(e) => {
                let reason = format!("the result could not be published: {e}");
                self.change(|state| {
                    let done = self.model_done(state.job(id)?, Some(false));
                    Ok((
                        done.into_iter()
                            .chain([Event::Held { job, reason }])
                            .collect(),
                        (),
                    ))
                })
            }
        }
    }

    /// End an epoch that has not led to a result.
    pub fn give_up(&self, claim: &Claim, error: &Error) -> Result<()> {
        let is_final = matches!(error, Error::Final(_) | Error::Refused(_) | Error::Wag(_));
        let reason = error.to_string();
        self.change(|state| {
            let job = state.job(&claim.job)?;
            // Somebody else has decided already what happens to it.
            if job.epoch != claim.epoch || job.phase != Phase::Running {
                return Ok((vec![], ()));
            }
            Ok((self.end_epoch(state, job, is_final, reason)?, ()))
        })?;
        Ok(())
    }

    /// The model of a job is free again. How much it has used is only known to
    /// whoever has asked it, so this assumes all that was reserved.
    pub fn model_done(&self, job: &Job, success: Option<bool>) -> Option<Event> {
        let name = job.model.clone()?;
        let model = self.config.models.iter().find(|m| m.name == name);
        // The operator may have removed it since, and may put it back.
        let model = model.cloned().unwrap_or_else(|| Model::unknown(name));
        Some(Event::ModelDone {
            model,
            reserved: job.spec.tokens,
            used: job.spec.tokens,
            success,
            at_unix_ms: now_unix_ms(),
        })
    }

    /// What happens to a job that runs and whose epoch has ended without a result. This also
    /// notes how far the ledger has got, so that one from before the epoch was paid for is
    /// noticed, even if a crash comes before the settlement.
    fn end_epoch(
        &self,
        state: &State,
        job: &Job,
        is_final: bool,
        reason: String,
    ) -> Result<Vec<Event>> {
        let id = job.spec.id.clone();
        let seen = self.ledger_event(state)?;
        let mut events: Vec<_> = self
            .model_done(job, is_final.then_some(false))
            .into_iter()
            .chain(seen)
            .collect();
        if is_final {
            events.push(Event::Held { job: id, reason });
            return Ok(events);
        }
        events.push(Event::Failed {
            job: id.clone(),
            epoch: job.epoch,
            reason: reason.clone(),
        });
        // The number may be from another host.
        if job.failures.saturating_add(1) >= job.spec.max_attempts {
            let reason = format!("it has failed too often, last because: {reason}");
            events.push(Event::Held { job: id, reason });
        }
        Ok(events)
    }

    /// The most resources that a job can need at the same time.
    fn needs(spec: &JobSpec, fanout: usize) -> Resources {
        let one = Resources {
            ram_bytes: spec.heap_bytes + OVERHEAD_BYTES,
            vcpus: 1,
        };
        let at_once = fanout.max(1) as u32;
        // A branch can have a second machine for a computation. The first is paused
        // then, but keeps its RAM. The root is paused while there are others.
        let per_branch = if spec.has_pure_steps() { 2 } else { 1 };
        Resources {
            ram_bytes: one.times(1 + at_once * per_branch).ram_bytes,
            vcpus: at_once,
        }
    }

    /// Choose the job that starts next, and reserve what it needs.
    fn next(&self) -> Result<Next> {
        let terrain = Terrain::measure()?;
        let now = now_unix_ms();
        // Sample pending first. A concurrent allocation may be counted twice
        // for one scheduler tick, but cannot fall between the two snapshots.
        let pending = self
            .lock()
            .holdings
            .values()
            .fold(0u64, |sum, h| sum.saturating_add(h.pending_micro_usd));
        // The status of the grant that pays for all.
        let account = self.config.ledger.status(&self.config.grant_jti)?;
        let mut core = self.lock();
        let core = &mut *core;
        let (reserved, resident) = core.promised();
        // An event may never arrive. Expired reservations still have to be
        // settled and their suspended machines released.
        if let Err(e) = account.check_usable(now / 1000)
            && let Some(job) = core
                .state
                .jobs
                .values()
                .find(|j| matches!(j.phase, Phase::Queued | Phase::Suspended))
        {
            let id = job.spec.id.clone();
            return Ok(Next::Hold(id, job.epoch, e.to_string()));
        }
        let mut ready: Vec<&Job> = core.state.jobs.values().filter(|j| is_ready(j)).collect();
        // Jobs that have been passed over rise, so that none waits forever. Those
        // that have been started already go first among equals: they hold a budget.
        let passed = |j: &Job| core.passed_over.get(&j.spec.id).copied().unwrap_or(0);
        ready.sort_by_key(|j| {
            let rank = u32::from(j.spec.priority) + passed(j);
            (std::cmp::Reverse(rank), j.phase == Phase::Queued, j.seq)
        });
        let mut waiting = Vec::new();
        core.is_short_of_ram = false;
        for job in ready {
            let id = &job.spec.id;
            let hold = |reason| Ok(Next::Hold(id.clone(), job.epoch, reason));
            // Settlement fixes the remaining cap for the next attempt.
            if job
                .grants
                .iter()
                .any(|(epoch, spent)| *epoch != job.epoch && spent.is_none())
            {
                continue;
            }
            // Check persisted work against this host before reserving resources.
            if let Some(why) = self.misfit(&core.state, job) {
                return hold(why);
            }
            // Suspended jobs still have their budget, unless their epoch has failed.
            if !job.grants.contains_key(&job.epoch) {
                let needed = job.budget_left();
                let total = account.grant.cost_cap_micro_usd - account.spent_micro_usd;
                if account.settled || needed > total {
                    return hold(format!("it needs {needed} micro-USD, and {total} are left"));
                }
                if needed > account.available_micro_usd().saturating_sub(pending) {
                    waiting.push(id.clone());
                    continue;
                }
            }
            let rule = core.state.rules.resolve(Knob::Fanout, None).value as usize;
            let mut fanout = rule.min(job.spec.branches.len()).max(1);
            let decision = loop {
                let needs = Self::needs(&job.spec, fanout);
                let decision = admit(&terrain, &self.config.limits, reserved, resident, needs);
                // Better one branch after the other than not at all.
                match decision {
                    Admission::Never(_) if fanout > 1 => fanout /= 2,
                    decision => break decision,
                }
            };
            match decision {
                Admission::Never(why) => return hold(why),
                Admission::Wait(_) => {
                    waiting.push(id.clone());
                    let needs = Self::needs(&job.spec, fanout);
                    if waits_for_free_ram(&terrain, &self.config.limits, reserved, needs) {
                        core.is_short_of_ram = true;
                    }
                    // Enough others have been let through: keep what gets free.
                    if passed(job) >= MAX_PASSED_OVER {
                        break;
                    }
                    continue;
                }
                Admission::Admit => {}
            }
            let (models, records) = (&self.config.models, &core.state.models);
            let choose = |not| {
                let wanted = &job.spec.models;
                route(models, records, wanted, not, job.spec.tokens, now)
            };
            if !models.is_empty() {
                match choose(None) {
                    Route::To(_) => {}
                    Route::Wait => {
                        waiting.push(id.clone());
                        continue;
                    }
                    Route::Never => return hold("no model is suitable".into()),
                }
            } else if !job.spec.models.is_empty() {
                return hold("no model is configured".into());
            }
            let key = (id.clone(), job.epoch);
            // The thread of the job has not ended yet.
            if core.holdings.contains_key(&key) {
                continue;
            }
            core.passed_over.remove(id);
            for id in waiting {
                *core.passed_over.entry(id).or_default() += 1;
            }
            let holding = Holding {
                pending_micro_usd: if job.grants.contains_key(&job.epoch) {
                    0
                } else {
                    job.budget_left()
                },
                is_starting: true,
                resources: Self::needs(&job.spec, fanout),
                fanout,
                workers: Vec::new(),
            };
            core.holdings.insert(key.clone(), holding);
            return Ok(Next::Start(key.0, key.1));
        }
        Ok(Next::Wait)
    }

    pub(crate) fn moment(&self) -> Moment {
        let core = self.lock();
        Moment {
            state: core.durable.clone(),
            written: core.written,
        }
    }

    /// Whether there is nothing left to do: each job has ended or, if the orders have, none can
    /// go on without an event, see [`Self::needs_events`].
    ///
    /// That takes the ledger as well, which is read later than `moment` was. A job that has
    /// started in between has reserved its budget there, and would look as if it was short of
    /// what it has itself. So this only holds if nothing was decided since, and no thread has
    /// a job, both before and after the ledger is read: a start is decided before anything is
    /// allocated for it, and threads may still have to settle what they have spent.
    pub(crate) fn is_over(&self, moment: &Moment, orders_ended: bool) -> Result<bool> {
        let is_unchanged = || -> Result<bool> {
            let core = self.lock();
            core.check_measurable()?;
            // What was decided, but not written, is not in the state of that moment either.
            Ok(core.holdings.is_empty()
                && core.unsettled.is_empty()
                && core.decided == moment.written)
        };
        if !is_unchanged()? {
            return Ok(false);
        }
        let is_over = match orders_ended {
            true => self.needs_events(&moment.state)?,
            // A retry leaves the queue while the scheduler is settling it.
            false => moment
                .state
                .jobs
                .values()
                .all(|job| job.phase.is_final() && job.grants.values().all(Option::is_some)),
        };
        Ok(is_over && is_unchanged()?)
    }

    /// Whether no job can go on unless an event arrives, given that none runs: each has ended,
    /// or waits for its event, or for budget that only those have which do. The latter can be
    /// one that is suspended, if it was woken and its epoch has failed since. `state` has to
    /// be from before this is called, and nothing may have started since: see [`Self::is_over`].
    fn needs_events(&self, state: &State) -> Result<bool> {
        let waits = |job: &Job| job.phase == Phase::Suspended && !job.is_woken;
        let mut unpaid = Vec::new();
        let mut suspended = false;
        for job in state.jobs.values() {
            match job.phase {
                Phase::Queued => unpaid.push(job),
                Phase::Suspended if job.is_woken && !job.grants.contains_key(&job.epoch) => {
                    unpaid.push(job);
                }
                Phase::Suspended if !job.is_woken => suspended = true,
                phase if phase.is_final() => {}
                _ => return Ok(false),
            }
        }
        // Even the last terminal job must return its unused budget.
        let is_unsettled = state.jobs.values().any(|job| {
            let mut open = job.grants.iter().filter(|(_, spent)| spent.is_none());
            open.any(|(epoch, _)| !(waits(job) && *epoch == job.epoch))
        });
        if is_unsettled {
            return Ok(false);
        }
        // Even an unwoken job needs the scheduler when its grant expires.
        if unpaid.is_empty() && !suspended {
            return Ok(true);
        }
        let account = self.config.ledger.status(&self.config.grant_jti)?;
        // The scheduler holds those that can never start.
        if account.check_usable(now_unix()).is_err() {
            return Ok(false);
        }
        let total = account.grant.cost_cap_micro_usd - account.spent_micro_usd;
        let available = account.available_micro_usd();
        Ok(unpaid.into_iter().all(|job| {
            let needed = job.budget_left();
            let is_short = available < needed && needed <= total;
            is_short && self.misfit(state, job).is_none()
        }))
    }

    /// Make it official that a job runs, and pay for it.
    fn start(&self, id: &TaskId, epoch: Epoch) -> Result<BranchIdentity> {
        let now = now_unix_ms();
        let (host, root, cap, is_allocated) = self.change(|state| {
            let job = state.job(id)?;
            if job.epoch != epoch {
                return Err(Fenced::Epoch(epoch).into());
            }
            let root = match (&job.image, &job.tenure) {
                // Keep the VM and reservation, revoke the old execution.
                (Some(_), Some(tenure)) => tenure.root.rewind(),
                // Or it goes on from a point that it has been at before.
                (Some(_), None) => new_root().rewind(),
                (None, _) => new_root(),
            };
            let (models, records) = (&self.config.models, &state.models);
            let to = |route| match route {
                Route::To(name) => Some(name),
                _ => None,
            };
            let wanted = &job.spec.models;
            let model = to(route(models, records, wanted, None, job.spec.tokens, now));
            // Another dispatch may have reserved the last tokens since next().
            // Re-check inside the same critical section as Started.
            if !models.is_empty() && model.is_none() {
                return Err(Error::Transient(
                    "model quota changed during admission".into(),
                ));
            }
            let family = models.iter().find(|m| Some(&m.name) == model.as_ref());
            let family = family.map(|m| m.family.as_str());
            // It may be any that is of another family.
            let verifier = family.and_then(|f| to(route(models, records, &[], Some(f), 0, now)));
            let started = Event::Started {
                job: id.clone(),
                epoch,
                root: root.clone(),
                expires_unix_ms: now
                    .saturating_add(self.config.lease_ms)
                    .min(self.grant_deadline_ms),
                model,
                verifier,
            };
            // It was allocated before the job was suspended.
            let is_allocated = job.grants.contains_key(&epoch);
            // Who pays is known before there is anything to settle, whenever a crash comes.
            let granted = (!is_allocated).then(|| Event::Granted {
                job: id.clone(),
                epoch,
                payer: self.config.grant_jti.clone(),
            });
            let events = [started].into_iter().chain(granted).collect();
            let host = state.host.clone();
            Ok((events, (host, root, job.budget_left(), is_allocated)))
        })?;
        if epoch > Epoch::FIRST {
            self.sink.fence(id, epoch)?;
        }
        // A grant can be as it was, and what was spent of it be gone.
        self.check_ledger()?;
        let parent = self.config.ledger.status(&self.config.grant_jti)?.grant;
        let grant = child_grant(&parent, self.grant_jti(&host, id, epoch), cap);
        // One that is gone is not replaced: nobody knows what was spent of it.
        let allocated = match is_allocated {
            true => self.check_grant(&grant),
            false => match self.config.ledger.allocate_child(grant.clone(), now_unix()) {
                Err(WagError::DuplicateGrant { .. }) => self.check_grant(&grant),
                Err(e @ WagError::BudgetExceeded { .. }) => Err(Error::Transient(e.to_string())),
                allocated => allocated.map_err(Into::into),
            },
        };
        allocated?;
        if let Some(h) = self.lock().holdings.get_mut(&(id.clone(), epoch)) {
            h.pending_micro_usd = 0;
        }
        // Before anything is spent, so that a ledger without the grant is noticed.
        // And whose it is, if it is from before that was noted at the start.
        self.change(|state| {
            let job = state.job(id)?;
            let is_open = job.grants.get(&epoch) == Some(&None);
            let is_news = is_open && job.payers.get(&epoch) != Some(&parent.jti);
            let granted = is_news.then(|| Event::Granted {
                job: id.clone(),
                epoch,
                payer: parent.jti.clone(),
            });
            let seen = self.ledger_event(state)?;
            Ok((granted.into_iter().chain(seen).collect(), ()))
        })?;
        Ok(root)
    }

    /// Run a job until it is done, held or suspended, or its epoch is over.
    fn run(&self, id: &TaskId, epoch: Epoch) {
        let _reserved = Reserved {
            shared: self,
            key: (id.clone(), epoch),
        };
        let started = self.start(id, epoch);
        if let Some(holding) = self.lock().holdings.get_mut(&(id.clone(), epoch)) {
            holding.is_starting = false;
        }
        let result = started.and_then(|root| {
            let claim = Claim {
                job: id.clone(),
                epoch,
                execution: root.execution().clone(),
            };
            let result = self.drive(&claim, &root);
            match &result {
                Ok(()) => {}
                Err(Error::Unmeasurable(_) | Error::Stopping) => return result,
                // It was not on time. If it is the epoch, that was decided already.
                Err(error) => self.give_up(&claim, error)?,
            }
            Ok(())
        });
        let result = result.or_else(|error| match error {
            Error::Unmeasurable(_) | Error::Stopping | Error::Fenced(_) => Err(error),
            // It has not even started.
            error => self.change(|state| {
                let job = state.job(id)?;
                let is_it = job.epoch == epoch && job.phase == Phase::Running;
                let events = if is_it {
                    let is_final = matches!(error, Error::Final(_) | Error::Wag(_));
                    self.end_epoch(state, job, is_final, error.to_string())?
                } else {
                    vec![]
                };
                Ok((events, ()))
            }),
        });
        let settled = match result {
            Err(e @ (Error::Unmeasurable(_) | Error::Stopping)) => Err(e),
            // Also if somebody else has ended the epoch: they may have left the grant to
            // this thread, see `settle`.
            Ok(()) | Err(_) => self.settle_or_retry(id),
        };
        if let Err(Error::Unmeasurable(why)) = settled {
            self.fail(why);
        }
    }

    /// End the epochs of jobs that have not renewed their lease, whatever they do.
    fn reap(&self) -> Result<()> {
        let now = now_unix_ms();
        let expired: Vec<_> = {
            let core = self.lock();
            let jobs = core.state.jobs.values().filter(|j| {
                let tenure = j.tenure.as_ref();
                j.phase == Phase::Running && tenure.is_some_and(|t| t.expires_unix_ms <= now)
            });
            jobs.map(|j| (j.spec.id.clone(), j.epoch)).collect()
        };
        for (id, epoch) in expired {
            let ended = self.change(|state| {
                let job = state.job(&id)?;
                let expired = job.tenure.as_ref().map(|t| t.expires_unix_ms <= now);
                // It may have been renewed in the last moment.
                if job.epoch != epoch || job.phase != Phase::Running || expired != Some(true) {
                    return Ok((vec![], false));
                }
                let reason = Fenced::Expired.to_string();
                Ok((self.end_epoch(state, job, false, reason)?, true))
            })?;
            if !ended {
                continue;
            }
            // It cannot have effects any more, but still takes up resources.
            if let Some(holding) = self.lock().holdings.get(&(id.clone(), epoch)) {
                for worker in &holding.workers {
                    worker.kill();
                }
            }
            self.settle_or_retry(&id)?;
        }
        Ok(())
    }

    /// Wait until something changes, but not for long.
    fn wait_a_moment(&self, timeout: Duration) {
        let core = self.lock();
        if !core.stopping {
            drop(self.changed.wait_timeout(core, timeout));
        }
    }

    /// A thread for a job, which gives back what is reserved for it at the end.
    fn spawn(self: Arc<Self>, id: TaskId, epoch: Epoch) -> io::Result<JoinHandle<()>> {
        let name = format!("ivm-job-{id}");
        let thread = thread::Builder::new().name(name);
        thread.spawn(move || self.run(&id, epoch))
    }

    /// Have `spawn` start the thread of a job whose resources are reserved. If there is none
    /// in the end, they are given back here.
    fn launch(
        self: &Arc<Self>,
        id: TaskId,
        epoch: Epoch,
        spawn: impl FnOnce(Arc<Self>, TaskId, Epoch) -> io::Result<JoinHandle<()>>,
    ) -> Result<JoinHandle<()>> {
        let key = (id.clone(), epoch);
        // The pool gives back what is part of that before the job uses any.
        let launched = self
            .fit_pool()
            .and_then(|()| Ok(spawn(Arc::clone(self), id, epoch)?));
        if launched.is_err() {
            drop(Reserved { shared: self, key });
        }
        launched
    }

    fn schedule(self: &Arc<Self>) -> Result<()> {
        let mut threads: Vec<JoinHandle<()>> = Vec::new();
        let mut last_gc = Instant::now();
        let mut last_settled = Instant::now();
        let result = loop {
            if self.is_stopping() {
                break Ok(());
            }
            if let Err(e) = self.reap() {
                break Err(e);
            }
            if last_settled.elapsed() >= SETTLE_INTERVAL {
                last_settled = Instant::now();
                let unsettled = std::mem::take(&mut self.lock().unsettled);
                let mut settled = unsettled.iter().map(|id| self.settle_or_retry(id));
                if let Err(e) = settled.try_for_each(|settled| settled) {
                    break Err(e);
                }
            }
            if let Err(e) = self.fit_pool() {
                break Err(e);
            }
            if last_gc.elapsed() >= GC_INTERVAL {
                last_gc = Instant::now();
                if let Err(e) = self.collect_garbage(now_unix_ms()) {
                    break Err(e);
                }
            }
            threads.retain(|t| !t.is_finished());
            match self.next() {
                Ok(Next::Start(id, epoch)) => match self.launch(id, epoch, Self::spawn) {
                    Ok(thread) => threads.push(thread),
                    Err(e) => break Err(e),
                },
                Ok(Next::Wait) => self.wait_a_moment(TICK),
                Ok(Next::Hold(id, epoch, reason)) => {
                    let held = self.hold(&id, epoch, reason);
                    if let Err(e) = held.and_then(|()| self.settle_or_retry(&id)) {
                        break Err(e);
                    }
                }
                Err(e) => break Err(e),
            }
        };
        if let Err(e) = &result
            && !matches!(e, Error::Stopping)
        {
            self.fail(Unmeasurable(e.to_string()));
        }
        for thread in threads {
            let _ = thread.join();
        }
        result
    }
}

fn new_root() -> BranchIdentity {
    BranchIdentity::root(VmId::mint())
}

fn is_ready(job: &Job) -> bool {
    match job.phase {
        Phase::Queued => true,
        Phase::Suspended => job.is_woken,
        _ => false,
    }
}

/// The manager. Dropping it stops all machines, and jobs continue when the directory
/// is opened again.
pub struct Fleet {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
    reconciled: Reconciled,
}

impl Shared {
    /// Take over a directory, and make what is there agree with the log. Nothing runs
    /// yet.
    fn open(config: Config) -> Result<(Arc<Self>, Reconciled)> {
        if config.command_limit_ms() == 0 {
            return Err(Error::Refused(
                "the lease must allow a command of at least 1 ms".into(),
            ));
        }
        // No worker of the pool would ever start.
        check_heap(config.pool_heap).map_err(|e| Error::Refused(format!("the pool: {e}")))?;
        check_models(&config.models)?;
        let root = &config.root;
        private_dir(root)?;
        let lock = claim_dir(root)?.ok_or(Error::Locked)?;
        for dir in ["workers", "work", "images", "taps"] {
            private_dir(&root.join(dir))?;
        }
        // Before anything else: they may still write to files.
        let mut report = Reconciled {
            orphans_killed: kill_orphans(&root.join("workers"))?,
            ..Reconciled::default()
        };
        // They could not clean up after themselves.
        match fs::remove_dir_all(root.join(DEVICES)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let kernel = Sha256Digest::of(&config.kernel);
        let kernel_path = root.join(format!("kernel-{kernel}"));
        if fs::read(&kernel_path).ok().as_ref() != Some(&config.kernel) {
            let staged = root.join("kernel-next");
            let _ = fs::remove_file(&staged);
            write_new(&staged, &config.kernel)?;
            fs::rename(&staged, &kernel_path)?;
        }
        for entry in fs::read_dir(root)? {
            let path = entry?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            // Machines bring theirs along in their RAM.
            if name.starts_with("kernel-") && path != kernel_path {
                fs::remove_file(&path)?;
            }
        }

        let host_file = root.join("host-id");
        if host_file.try_exists()? && !root.join("journal").try_exists()? {
            return Err(Unmeasurable("the host journal is missing".into()).into());
        }
        let opened = Journal::open::<Event>(&root.join("journal"))?;
        report.torn_bytes = opened.torn;
        let mut journal = opened.journal;
        let illegal = |e: Illegal| Unmeasurable(format!("the log is not legal: {e}"));
        let mut events = opened.events.into_iter();
        let state = match events.next() {
            Some(Event::State(state)) => {
                let mut state = *state;
                for event in events {
                    // It would undo what was acknowledged since the first one.
                    if matches!(event, Event::State(_)) {
                        let why = "a state is not at the start of its segment";
                        return Err(illegal(Illegal(why.into())).into());
                    }
                    state.apply(&event).map_err(illegal)?;
                }
                state
            }
            Some(_) => return Err(illegal(Illegal("it starts without a state".into())).into()),
            None => {
                // Nothing may be here that a log should know about.
                if host_file.try_exists()?
                    || root.join("results").try_exists()?
                    || fs::read_dir(root.join("images"))?.next().is_some()
                {
                    let why = "the log of an existing host is empty";
                    return Err(Unmeasurable(why.into()).into());
                }
                let state = State::new(random_hex(), kernel);
                let first = Event::State(Box::new(state.clone()));
                journal.wait(journal.enqueue(&first)?)?;
                state
            }
        };
        if host_file.try_exists()? {
            if fs::read(&host_file)? != state.host.as_bytes() {
                return Err(Unmeasurable("journal belongs to another host".into()).into());
            }
        } else {
            let staged = root.join("host-id-next");
            if staged.try_exists()? {
                fs::remove_file(&staged)?;
            }
            write_new(&staged, state.host.as_bytes())?;
            fs::rename(&staged, &host_file)?;
            journal::sync_dir(root)?;
        }
        if journal.len() > MAX_SEGMENT {
            journal.rotate(&Event::State(Box::new(state.clone())))?;
        }
        // Fails if it does not have the scope, or is not readable.
        let account = config.ledger.status(&config.grant_jti)?;
        account
            .grant
            .check_permits(SCOPE, ivm_proto::Reversibility::Reversible)?;

        let launcher = Launcher {
            command: config.worker.clone(),
            kernel: kernel_path,
            registry: root.join("workers"),
        };
        let shared = Arc::new(Shared {
            kernel,
            journal,
            grant_deadline_ms: account.grant.exp_unix.saturating_mul(1000),
            pool: WarmPool::new(launcher, config.pool_heap),
            blobs: Blobs::open(root.join("artifacts"))?,
            sink: Sink::open(root.join("results"))?,
            core: Mutex::new(Core::new(state)),
            changed: Condvar::new(),
            _lock: lock,
            config,
        });
        // Before anything is spent, or settled for less than it was.
        shared.check_ledger()?;
        shared.reconcile(&mut report)?;
        Ok((shared, report))
    }
}

impl Fleet {
    /// Take over a directory, make what is there agree with the log, and go on with
    /// all jobs.
    pub fn open(config: Config) -> Result<Self> {
        let (shared, reconciled) = Shared::open(config)?;
        shared.fit_pool()?;
        // If one of the threads cannot be started, dropping this ends the others.
        let mut fleet = Self {
            shared,
            threads: Vec::new(),
            reconciled,
        };
        let scheduler = Arc::clone(&fleet.shared);
        let thread = thread::Builder::new()
            .name("ivm-scheduler".into())
            .spawn(move || drop(scheduler.schedule()))?;
        fleet.threads.push(thread);
        let replenisher = Arc::clone(&fleet.shared);
        let thread = thread::Builder::new()
            .name("ivm-warm-pool".into())
            .spawn(move || {
                while let Err(e) = replenisher.pool.replenish() {
                    if replenisher.is_stopping() {
                        break;
                    }
                    // Jobs try to start workers themselves, and report it.
                    eprintln!("ivm-lifecycle: a worker did not start: {e}");
                    thread::sleep(Duration::from_secs(1));
                }
            })?;
        fleet.threads.push(thread);
        Ok(fleet)
    }

    /// What opening it has found.
    pub fn reconciled(&self) -> &Reconciled {
        &self.reconciled
    }

    pub(crate) fn shared(&self) -> &Shared {
        &self.shared
    }

    /// Add a job. It is on the disk when this returns.
    pub fn submit(&self, spec: JobSpec) -> Result<()> {
        let most = self.shared.config.command_limit_ms();
        if spec.step_timeout_ms > most {
            return Err(Error::Refused(format!("commands can take {most} ms")));
        }
        self.shared.check_valid(&spec)?;
        self.shared.record(Event::Submitted(Box::new(spec)))
    }

    /// An event has arrived that jobs wait for, or will.
    pub fn signal(&self, name: &str) -> Result<()> {
        self.shared.change(|state| {
            let is_new = !state.signals.contains(name);
            let event = is_new.then(|| Event::Signal(name.into()));
            Ok((event.into_iter().collect(), ()))
        })
    }

    /// Wake exactly one suspended job without broadcasting its event.
    pub fn resume(&self, job: &TaskId, epoch: Epoch) -> Result<()> {
        self.shared.record(Event::Resume {
            job: job.clone(),
            epoch,
        })
    }

    /// Try a job again that is held. Any other is left alone: one that runs again already
    /// must not lose its work because somebody has asked twice.
    pub fn release(&self, job: &TaskId) -> Result<()> {
        self.shared.change(|state| {
            let phase = state.jobs.get(job).map(|job| job.phase);
            if let Some(phase) = phase.filter(|phase| *phase != Phase::Held) {
                return Err(Error::Refused(format!(
                    "job {job} is {phase:?}, and not held"
                )));
            }
            Ok((vec![Event::Released(job.clone())], ()))
        })
    }

    /// Replace the rules of the operator.
    pub fn configure(&self, rules: BTreeMap<Knob, Range>) -> Result<()> {
        self.shared.record(Event::Configured(rules))
    }

    /// Like all that is reported to others, this is only what a crash cannot undo.
    pub fn job(&self, id: &TaskId) -> Option<Job> {
        self.shared.lock().durable.jobs.get(id).cloned()
    }

    /// A copy of everything.
    pub fn state(&self) -> State {
        self.shared.lock().durable.clone()
    }

    /// Whether somebody with `claim` may still work on its job.
    pub fn check(&self, claim: &Claim) -> Result<()> {
        self.shared.fence(claim)
    }

    /// Where the result of a job is, once it is done.
    pub fn result_path(&self, job: &TaskId) -> PathBuf {
        self.shared.sink.path(job)
    }

    pub fn root(&self) -> &Path {
        &self.shared.config.root
    }

    /// Wait until `done` says so about the state, or until the time is over, or the
    /// manager has stopped. Returns the last answer. `done` may use the manager as well.
    pub fn wait(&self, timeout: Duration, done: impl Fn(&State) -> bool) -> bool {
        // There is none if it is later than any time that there is.
        let deadline = Instant::now().checked_add(timeout);
        let mut core = self.shared.lock();
        let (mut seen, mut state) = (core.written, core.durable.clone());
        loop {
            // It is somebody else's, and may take long, or need the lock itself.
            drop(core);
            if done(&state) {
                return true;
            }
            core = self.shared.lock();
            let left = deadline.map_or(Duration::MAX, |deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            if left.is_zero() {
                return false;
            }
            if core.written == seen {
                if core.stopping {
                    return false;
                }
                // `done` may depend on more than the state.
                let woken = self.shared.changed.wait_timeout(core, left.min(TICK));
                core = woken.unwrap_or_else(PoisonError::into_inner).0;
            }
            if core.written != seen {
                (seen, state) = (core.written, core.durable.clone());
            }
        }
    }

    /// Wait until as many machines are ready as should be, or until they have failed to start
    /// too often. [`Self::status`] tells how many there are.
    pub fn wait_for_pool(&self) {
        self.shared.pool.wait_until_full();
    }

    /// Workers of a job, for tests and operators.
    pub fn workers(&self, id: &TaskId) -> Vec<ProcessId> {
        let core = self.shared.lock();
        let holdings = core.holdings.iter().filter(|((job, _), _)| job == id);
        holdings.flat_map(|(_, h)| h.workers.clone()).collect()
    }

    pub fn status(&self) -> Status {
        let core = self.shared.lock();
        let mut jobs = BTreeMap::new();
        for job in core.durable.jobs.values() {
            *jobs.entry(job.phase).or_default() += 1;
        }
        let reserved = core.holdings.values().map(|h| h.resources);
        let suspended = core.durable.jobs.values().filter_map(|j| j.image.as_ref());
        Status {
            host: core.durable.host.clone(),
            jobs,
            reserved: reserved.fold(Resources::default(), |a, b| a + b),
            workers: core.holdings.values().map(|h| h.workers.len() as u32).sum(),
            pool: self.shared.pool.stats(),
            counters: core.durable.counters.clone(),
            journal: self.shared.journal.stats(),
            ledger: self.shared.config.ledger.group_stats(),
            warm_images: core.durable.images.len() - suspended.collect::<BTreeSet<_>>().len(),
            last_fork: core.last_fork,
            fatal: core.fatal.as_ref().map(ToString::to_string),
        }
    }

    /// All events since the beginning, verified. This is for audits.
    pub fn history(&self) -> Result<Vec<Event>> {
        Ok(journal::history(&self.shared.dir("journal"))?)
    }

    /// Remove what has expired, what takes up too much, and what nobody needs.
    /// Returns how many files and directories were removed.
    pub fn collect_garbage(&self) -> Result<u64> {
        self.shared.collect_garbage(now_unix_ms())
    }
}

impl Drop for Fleet {
    fn drop(&mut self) {
        self.shared.stop(self.shared.lock());
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Shared {
    /// Nothing runs yet.
    fn reconcile(&self, report: &mut Reconciled) -> Result<()> {
        self.sink.clean()?;
        let known = self.lock().state.kernel;
        if known != self.kernel {
            self.record(Event::Kernel(self.kernel))?;
        }
        // What was learned does not apply to another kernel.
        let expired: Vec<_> = {
            let core = self.lock();
            let knobs = crate::rules::INVARIANTS.iter().map(|(knob, ..)| *knob);
            let rules = knobs.filter_map(|k| Some((k, core.state.rules.adaptive(k)?)));
            let rules = rules.filter(|(_, rule)| rule.premise != self.kernel);
            rules.map(|(knob, _)| knob).collect()
        };
        for knob in expired {
            let why = Expiry::PremiseChanged;
            self.record(Event::Expired { knob, why })?;
        }
        self.record(Event::Configured(self.config.rules.clone()))?;

        let jobs: Vec<TaskId> = self.lock().state.jobs.keys().cloned().collect();
        for id in &jobs {
            let phase = self.change(|state| {
                let job = state.job(id)?;
                let events = if job.phase == Phase::Running {
                    self.end_epoch(state, job, false, "the manager has ended".into())?
                } else {
                    vec![]
                };
                Ok((events, job.phase))
            })?;
            if phase == Phase::Committing {
                self.commit(id)?;
            }
            let (now, epoch) = {
                let core = self.lock();
                let job = core.state.job(id)?;
                (job.phase, job.epoch)
            };
            match (phase, now) {
                (Phase::Running, Phase::Suspended) => report.recovered += 1,
                (Phase::Running, Phase::Queued) => report.requeued += 1,
                (Phase::Suspended, Phase::Suspended) => report.adopted += 1,
                (Phase::Committing, Phase::Done) => report.commits_finished += 1,
                (before, Phase::Held) if before != Phase::Held => report.held += 1,
                _ => {}
            }
            if now == Phase::Done {
                let expected = self.lock().state.job(id)?.result;
                let receipt = self
                    .sink
                    .receipt(id)
                    .map_err(|e| Unmeasurable(e.to_string()))?;
                if !receipt.is_some_and(|r| {
                    r.job == *id && r.epoch == epoch && Some(r.artifact) == expected
                }) {
                    return Err(Unmeasurable(format!("inconsistent receipt for {id}")).into());
                }
            }
            if matches!(now, Phase::Exported | Phase::Held) {
                self.sink.fence(id, epoch.next())?;
            } else if epoch > Epoch::FIRST {
                self.sink.fence(id, epoch)?;
            }
            report.grants_settled += self.settle(id)?;
        }
        // Whatever the machines have left in their workspaces is of no use.
        for entry in fs::read_dir(self.dir("work"))? {
            tree::remove(&entry?.path())?;
            report.files_removed += 1;
        }
        report.files_removed += self.collect_garbage(now_unix_ms())?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use ivm_driver::clone_tree;

    use super::*;
    use crate::model::{Image, Prefix};
    use crate::reuse::Rerun;
    use crate::spec::Verify;

    fn id() -> TaskId {
        TaskId::new("a").unwrap()
    }

    /// A manager that starts nothing, so there are no workers.
    pub(crate) fn config(dir: &Path) -> Config {
        let path = dir.join("wag.jsonl");
        let ledger = match path.exists() {
            true => WagLedger::open(path).unwrap(),
            false => {
                let ledger = WagLedger::create(path).unwrap();
                let grant = WagGrant {
                    jti: "fleet".into(),
                    parent_jti: None,
                    tool_scopes: [SCOPE.to_string()].into(),
                    reversibility: ivm_proto::Reversibility::Reversible,
                    exp_unix: 4_000_000_000,
                    cost_cap_micro_usd: 1000,
                };
                ledger.issue_root(grant, 0).unwrap();
                ledger
            }
        };
        Config::new(
            dir.join("fleet"),
            ledger,
            "fleet",
            b"kernel".to_vec(),
            vec![],
        )
    }

    /// The same for those who need a [`Fleet`].
    pub(crate) fn idle(config: Config) -> Fleet {
        let (shared, reconciled) = Shared::open(config).unwrap();
        Fleet {
            shared,
            threads: Vec::new(),
            reconciled,
        }
    }

    fn open(dir: &Path) -> (Arc<Shared>, Reconciled) {
        Shared::open(config(dir)).unwrap()
    }

    fn image(shared: &Shared, name: &str) -> Image {
        private_dir(&shared.dir("images").join(name)).unwrap();
        Image {
            ram: Sha256Digest::ZERO,
            tree: Sha256Digest::ZERO,
            heap_bytes: 0,
            bytes: 0,
            kernel: shared.kernel,
        }
    }

    /// Bring the job to where its result is published, but the log does not say so.
    fn publish(shared: &Shared) -> Sha256Digest {
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let mut spec = JobSpec::new(id(), "out", verify);
        spec.wait_for = Some("go".into());
        let (job, epoch, root) = (id(), Epoch::FIRST, new_root());
        let resumed = root.rewind();
        let started = |root: &BranchIdentity| Event::Started {
            job: id(),
            epoch,
            root: root.clone(),
            expires_unix_ms: u64::MAX,
            model: None,
            verifier: None,
        };
        let suspended = Event::Suspended {
            job: job.clone(),
            epoch,
            name: "img-a".into(),
            image: image(shared, "img-a"),
            reclaimed_bytes: 0,
        };
        let artifact = shared.blobs.put(b"x").unwrap();
        let accepted = Event::Accepted {
            job,
            epoch,
            execution: resumed.execution().clone(),
            artifact,
        };
        for event in [
            Event::Submitted(Box::new(spec)),
            started(&root),
            suspended,
            Event::Signal("go".into()),
            started(&resumed),
            accepted,
        ] {
            shared.record(event).unwrap();
        }
        assert!(shared.sink.publish(&id(), epoch, b"x").unwrap());
        artifact
    }

    fn until(what: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !what() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// What a manager finds that starts from the files as they are now.
    fn after_a_crash(dir: &Path) -> (tempfile::TempDir, Arc<Shared>, Reconciled) {
        let copy = tempfile::tempdir_in(dir.parent().unwrap()).unwrap();
        clone_tree(&dir.join("fleet"), &copy.path().join("fleet")).unwrap();
        fs::copy(dir.join("wag.jsonl"), copy.path().join("wag.jsonl")).unwrap();
        let (shared, report) = open(copy.path());
        (copy, shared, report)
    }

    #[test]
    fn nothing_is_removed_or_reported_before_the_log_is_on_the_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let artifact = publish(&shared);
        let kept = || {
            let image = shared.dir("images").join("img-a").exists();
            (image, shared.blobs.get(&artifact).is_ok())
        };
        shared.collect_garbage(now_unix_ms()).unwrap();
        assert_eq!(kept(), (true, true));

        thread::scope(|scope| {
            let stalled = shared.journal.stall();
            let commit = scope.spawn(|| shared.commit(&id()));
            // Decided, but not written.
            until(|| shared.lock().state.jobs[&id()].phase == Phase::Done);
            let removed = shared.sweep();
            let after = kept();
            let reported = shared.lock().durable.jobs[&id()].phase;
            // Nor does anybody act on it who has nothing to add.
            let seen = scope.spawn(|| shared.change(|_| Ok((vec![], ()))));
            thread::sleep(Duration::from_millis(100));
            let waits = !seen.is_finished();
            let crashed = after_a_crash(tmp.path());
            drop(stalled);
            commit.join().unwrap().unwrap();
            seen.join().unwrap().unwrap();

            assert_eq!((removed.unwrap(), after), (0, (true, true)));
            assert_eq!(reported, Phase::Committing);
            assert!(waits);
            let (_copy, shared, report) = crashed;
            assert_eq!((report.commits_finished, report.held), (1, 0));
            assert_eq!(shared.lock().durable.jobs[&id()].phase, Phase::Done);
        });
        // Now it is, and they go.
        assert_eq!(shared.lock().durable.jobs[&id()].phase, Phase::Done);
        assert_eq!(shared.sweep().unwrap(), 2);
        assert_eq!(kept(), (false, false));
        let core = shared.lock();
        assert_eq!(core.state, core.durable);
        assert!(core.pending.is_empty());
    }

    #[test]
    fn a_result_that_was_published_is_final_whatever_else_is_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let artifact = publish(&shared);
        fs::remove_file(shared.dir("artifacts").join(artifact.to_string())).unwrap();
        drop(shared);
        let (shared, report) = open(tmp.path());
        assert_eq!((report.commits_finished, report.held), (1, 0));
        drop(shared);
        // Without a result, there is nothing that could become one.
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let artifact = publish(&shared);
        fs::remove_file(shared.dir("artifacts").join(artifact.to_string())).unwrap();
        fs::remove_dir_all(shared.dir("results").join("final").join("a")).unwrap();
        drop(shared);
        let (_, report) = open(tmp.path());
        assert_eq!((report.commits_finished, report.held), (0, 1));
    }

    #[test]
    fn a_result_that_can_be_seen_is_never_held_whatever_fails_after_that() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let artifact = publish(&shared);
        let results = shared.dir("results").join("final");
        let permit = |mode| fs::set_permissions(&results, fs::Permissions::from_mode(mode));
        let phase = || shared.lock().state.jobs[&id()].phase;
        fs::remove_dir_all(results.join("a")).unwrap();
        // A result can be put there, but the directory cannot be opened to be synced.
        permit(0o300).unwrap();
        let first = shared.commit(&id());
        let after = phase();
        // Nor if it was there before.
        let second = shared.commit(&id());
        permit(0o700).unwrap();
        for failed in [first, second] {
            assert!(matches!(failed, Err(Error::Unmeasurable(_))));
        }
        assert_eq!(after, Phase::Committing);
        let receipt = shared.sink.receipt(&id()).unwrap().unwrap();
        assert_eq!((receipt.epoch, receipt.artifact), (Epoch::FIRST, artifact));
        drop(shared);
        let (shared, report) = open(tmp.path());
        assert_eq!((report.commits_finished, report.held), (1, 0));
        drop(shared);

        // Control: one that nobody can see is held.
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        publish(&shared);
        let results = shared.dir("results").join("final");
        let permit = |mode| fs::set_permissions(&results, fs::Permissions::from_mode(mode));
        fs::remove_dir_all(results.join("a")).unwrap();
        permit(0o500).unwrap();
        let held = shared.commit(&id());
        permit(0o700).unwrap();
        held.unwrap();
        assert_eq!(shared.lock().state.jobs[&id()].phase, Phase::Held);
    }

    #[test]
    fn a_job_is_not_held_while_nobody_knows_whether_its_result_is_there() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let artifact = publish(&shared);
        let receipt = shared.dir("results").join("final").join("a/receipt");
        let permit = |mode| fs::set_permissions(&receipt, fs::Permissions::from_mode(mode));
        permit(0o000).unwrap();
        let committed = shared.commit(&id());
        permit(0o600).unwrap();
        assert!(matches!(committed, Err(Error::Unmeasurable(_))));
        assert_eq!(shared.lock().state.jobs[&id()].phase, Phase::Committing);
        drop(shared);
        // Control: once it can be read, it is the result.
        let (shared, report) = open(tmp.path());
        assert_eq!((report.commits_finished, report.held), (1, 0));
        let receipt = shared.sink.receipt(&id()).unwrap().unwrap();
        assert_eq!(receipt.artifact, artifact);
    }

    #[test]
    fn a_job_whose_result_has_lost_its_receipt_is_not_held() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        publish(&shared);
        let result = shared.sink.path(&id());
        fs::remove_file(result.with_file_name("receipt")).unwrap();
        let committed = shared.commit(&id());
        assert!(matches!(committed, Err(Error::Unmeasurable(_))));
        assert_eq!(shared.lock().state.jobs[&id()].phase, Phase::Committing);
        drop(shared);
        // Nor by the next manager, which could release it to another epoch.
        let opened = Shared::open(config(tmp.path()));
        assert!(matches!(opened, Err(Error::Unmeasurable(_))));
        assert_eq!(fs::read(result).unwrap(), b"x");
    }

    #[test]
    fn what_a_model_has_used_is_not_forgotten_while_it_is_not_configured() {
        let tmp = tempfile::tempdir().unwrap();
        let model = Model {
            name: "m".into(),
            family: "f".into(),
            tokens_per_window: 100,
            window_ms: 3_600_000,
        };
        let open_with = |models: &[Model]| {
            let mut config = config(tmp.path());
            config.models = models.to_vec();
            Shared::open(config).unwrap().0
        };
        let available = |shared: &Shared, now| {
            let core = shared.lock();
            core.state.models["m"].available(&model, now)
        };
        let shared = open_with(std::slice::from_ref(&model));
        let done = Event::ModelDone {
            model: model.clone(),
            reserved: 0,
            used: 60,
            success: None,
            at_unix_ms: now_unix_ms(),
        };
        shared.record(done).unwrap();
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let mut spec = JobSpec::new(id(), "out", verify);
        spec.tokens = 40;
        spec.cost_cap_micro_usd = 100;
        shared.record(Event::Submitted(Box::new(spec))).unwrap();
        shared.start(&id(), Epoch::FIRST).unwrap();
        assert_eq!(available(&shared, now_unix_ms()), 0);
        drop(shared);

        // The job is ended by a manager that does not know the model.
        drop(open_with(&[]));
        let shared = open_with(std::slice::from_ref(&model));
        assert_eq!(shared.lock().state.jobs[&id()].epoch, Epoch(2));
        assert_eq!(available(&shared, now_unix_ms()), 0);
        // Control: with the next window, all of it is there again.
        let later = now_unix_ms() + model.window_ms;
        assert_eq!(available(&shared, later), 100);
    }

    #[test]
    fn models_with_the_same_name_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let model = |name: &str, family: &str| Model {
            name: name.into(),
            family: family.into(),
            tokens_per_window: 100,
            window_ms: 1000,
        };
        let mut config = config(tmp.path());
        config.models = vec![model("m", "a"), model("m", "b")];
        let refused = Shared::open(config.clone()).map(drop);
        assert!(matches!(refused, Err(Error::Refused(why)) if why.contains("\"m\"")));
        // Control: the family may be the same.
        config.models = vec![model("m", "a"), model("n", "a")];
        Shared::open(config).unwrap();
    }

    #[test]
    fn what_is_not_known_to_be_written_is_neither_removed_nor_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let key = Sha256Digest::ZERO;
        let prefix = Prefix {
            image: "img-p".into(),
            steps: 1,
            rerun: Rerun::default(),
            used_unix_ms: now_unix_ms(),
            uses: 0,
        };
        let image = image(&shared, "img-p");
        let stored = Event::PrefixStored { key, prefix, image };
        shared.record(stored).unwrap();
        shared.journal.break_output();
        let dropped = shared.record(Event::PrefixDropped(key));
        assert!(matches!(dropped, Err(Error::Unmeasurable(_))));
        assert!(matches!(shared.sweep(), Err(Error::Unmeasurable(_))));
        assert!(shared.dir("images").join("img-p").exists());
        assert!(shared.lock().durable.prefixes.contains_key(&key));
        assert!(!shared.lock().state.prefixes.contains_key(&key));
    }

    #[test]
    fn nothing_is_decided_after_something_that_cannot_be_written() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        // Control: what can be written is.
        shared.record(Event::Signal("before".into())).unwrap();
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let mut spec = JobSpec::new(id(), "out", verify);
        spec.source = Some(OsString::from_vec(vec![b'/', 0xff]).into());
        let submitted = shared.record(Event::Submitted(Box::new(spec)));
        assert!(matches!(submitted, Err(Error::Unmeasurable(_))));
        let later = shared.record(Event::Signal("after".into()));
        assert!(matches!(later, Err(Error::Unmeasurable(_))));
        {
            let core = shared.lock();
            assert!(core.stopping && core.pending.is_empty());
            assert_eq!(core.decided, core.written);
            assert!(!core.durable.jobs.contains_key(&id()));
        }
        drop(shared);
        let (shared, _) = open(tmp.path());
        let core = shared.lock();
        assert!(!core.state.jobs.contains_key(&id()));
        assert!(core.state.signals.contains("before"));
        assert!(!core.state.signals.contains("after"));
    }

    #[test]
    fn what_a_job_has_reserved_is_free_again_even_if_its_thread_panics() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let key = (id(), Epoch::FIRST);
        let other = (id(), Epoch(2));
        for key in [&key, &other] {
            let holding = Holding::default();
            shared.lock().holdings.insert(key.clone(), holding);
        }
        thread::scope(|scope| {
            let job = scope.spawn(|| {
                let _reserved = Reserved {
                    shared: &shared,
                    key: key.clone(),
                };
                panic!("as if there was a bug");
            });
            assert!(job.join().is_err());
        });
        let core = shared.lock();
        assert!(!core.holdings.contains_key(&key));
        assert!(core.holdings.contains_key(&other));
    }

    #[test]
    fn what_was_reserved_for_a_job_whose_thread_does_not_start_is_free_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let key = (id(), Epoch::FIRST);
        let reserve = || {
            let holding = Holding::default();
            shared.lock().holdings.insert(key.clone(), holding);
        };
        let is_reserved = || shared.lock().holdings.contains_key(&key);
        reserve();
        let failed = shared.launch(id(), Epoch::FIRST, |_, _, _| {
            Err(io::ErrorKind::WouldBlock.into())
        });
        assert!(matches!(failed, Err(Error::Io(_))));
        assert!(!is_reserved());
        // Control: with a thread, that is up to the thread.
        reserve();
        let started = shared.launch(id(), Epoch::FIRST, |_, _, _| {
            thread::Builder::new().spawn(|| {})
        });
        started.unwrap().join().unwrap();
        assert!(is_reserved());
    }

    fn submit(shared: &Shared) {
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let mut spec = JobSpec::new(id(), "out", verify);
        spec.cost_cap_micro_usd = 100;
        spec.wait_for = Some("go".into());
        shared.record(Event::Submitted(Box::new(spec))).unwrap();
    }

    fn fail_first(shared: &Shared) {
        let failed = Event::Failed {
            job: id(),
            epoch: Epoch::FIRST,
            reason: "crash".into(),
        };
        shared.record(failed).unwrap();
    }

    /// What the first epoch has spent, once that is settled.
    fn spent(shared: &Shared) -> Option<u64> {
        shared.lock().state.jobs[&id()].grants[&Epoch::FIRST]
    }

    /// Start the job, spend 60 of its 100, and suspend it. It is woken at once.
    fn suspend_after_spending(shared: &Shared) {
        shared.start(&id(), Epoch::FIRST).unwrap();
        let ledger = &shared.config.ledger;
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        ledger.charge(&jti, 60, now_unix()).unwrap();
        let suspended = Event::Suspended {
            job: id(),
            epoch: Epoch::FIRST,
            name: "img-a".into(),
            image: image(shared, "img-a"),
            reclaimed_bytes: 0,
        };
        shared.record(suspended).unwrap();
        shared.record(Event::Signal("go".into())).unwrap();
    }

    #[test]
    fn queued_and_resumed_steps_use_the_current_half_lease_before_charging() {
        for resumed in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let fleet = idle(config(tmp.path()));
            let verify = Verify {
                argv: vec!["cat".into(), "out".into()],
                output: "x".into(),
            };
            let mut spec = JobSpec::new(id(), "out", verify);
            spec.wait_for = Some("go".into());
            spec.cost_cap_micro_usd = 100;
            spec.step_cost_micro_usd = 10;
            spec.step_timeout_ms = 30_000;
            fleet.submit(spec.clone()).unwrap();
            if resumed {
                suspend_after_spending(fleet.shared());
            }
            drop(fleet);

            let mut shorter = config(tmp.path());
            shorter.lease_ms = if resumed { 40_001 } else { 40_000 };
            let fleet = idle(shorter);
            let shared = fleet.shared();
            let saved = fleet.job(&id()).unwrap();
            assert_eq!(saved.spec, spec);
            assert!(is_ready(&saved));
            let mut new = spec.clone();
            new.id = TaskId::new("new").unwrap();
            assert!(matches!(fleet.submit(new), Err(Error::Refused(_))));
            assert_eq!(shared.misfit(&fleet.state(), &saved), None);
            let mut invalid = saved.clone();
            invalid.spec.step_timeout_ms = 0;
            assert!(shared.misfit(&fleet.state(), &invalid).is_some());
            shared.start(&id(), Epoch::FIRST).unwrap();
            let jti = shared.grant_jti(&fleet.host(), &id(), Epoch::FIRST);
            let spent = || shared.config.ledger.status(&jti).unwrap().spent_micro_usd;
            let before = spent();
            assert_eq!(shared.charge_step(&jti, &saved.spec).unwrap(), 20_000);
            spec.step_timeout_ms = 500;
            assert_eq!(shared.charge_step(&jti, &spec).unwrap(), 500);
            assert!(matches!(
                shared.charge_step(&jti, &invalid.spec),
                Err(Error::Refused(_))
            ));
            assert_eq!(spent(), before + 20);
            assert_eq!(fleet.job(&id()).unwrap().spec.step_timeout_ms, 30_000);
        }
    }

    #[test]
    fn leases_with_no_command_time_are_refused_before_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = config(tmp.path());
        for lease in [0, 1] {
            config.lease_ms = lease;
            assert!(matches!(
                Shared::open(config.clone()),
                Err(Error::Refused(_))
            ));
            assert!(!config.root.exists());
        }
        config.lease_ms = 2;
        Shared::open(config).unwrap();
    }

    #[test]
    fn a_ledger_that_was_put_back_does_not_give_a_budget_twice() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("wag.jsonl");
        let (shared, _) = open(tmp.path());
        submit(&shared);
        let before = fs::read(&path).unwrap();
        suspend_after_spending(&shared);
        let after = fs::read(&path).unwrap();

        // While the manager runs. The grant is not made again.
        fs::write(&path, &before).unwrap();
        let started = shared.start(&id(), Epoch::FIRST);
        assert!(matches!(started, Err(Error::Unmeasurable(_))));
        assert_eq!(shared.config.ledger.grants().unwrap().len(), 1);
        drop(shared);
        // When it starts again.
        let opened = Shared::open(config(tmp.path()));
        assert!(matches!(opened, Err(Error::Unmeasurable(_))));

        // Control: with all that was spent, it goes on.
        fs::write(&path, &after).unwrap();
        let (shared, _) = open(tmp.path());
        shared.settle(&id()).unwrap();
        assert_eq!(spent(&shared), Some(60));
        assert_eq!(shared.lock().state.jobs[&id()].budget_left(), 40);
    }

    #[test]
    fn a_ledger_that_has_the_grant_but_not_what_was_spent_is_noticed() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("wag.jsonl");
        let (shared, _) = open(tmp.path());
        submit(&shared);
        shared.start(&id(), Epoch::FIRST).unwrap();
        let before = fs::read(&path).unwrap();
        let ledger = &shared.config.ledger;
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        ledger.charge(&jti, 60, now_unix()).unwrap();
        let after = fs::read(&path).unwrap();
        let suspended = Event::Suspended {
            job: id(),
            epoch: Epoch::FIRST,
            name: "img-a".into(),
            image: image(&shared, "img-a"),
            reclaimed_bytes: 0,
        };
        shared.record(suspended).unwrap();
        let head = ledger.head().unwrap();
        shared.record(Event::LedgerSeen(head)).unwrap();
        shared.record(Event::Signal("go".into())).unwrap();

        fs::write(&path, &before).unwrap();
        assert!(!ledger.status(&jti).unwrap().settled, "the grant is there");
        let started = shared.start(&id(), Epoch::FIRST);
        assert!(matches!(started, Err(Error::Unmeasurable(_))));
        drop(shared);
        // Control: with all that was spent, it goes on.
        fs::write(&path, &after).unwrap();
        let (shared, _) = open(tmp.path());
        // The attempt that was refused has ended, and with it the epoch.
        assert_eq!(spent(&shared), Some(60));
        shared.start(&id(), Epoch(2)).unwrap();
    }

    #[test]
    fn nothing_is_settled_with_a_ledger_that_was_put_back() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("wag.jsonl");
        let (shared, _) = open(tmp.path());
        submit(&shared);
        shared.start(&id(), Epoch::FIRST).unwrap();
        // The grant is there, and nothing was spent of it.
        let before = fs::read(&path).unwrap();
        let ledger = &shared.config.ledger;
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        ledger.charge(&jti, 60, now_unix()).unwrap();
        let after = fs::read(&path).unwrap();
        let suspended = Event::Suspended {
            job: id(),
            epoch: Epoch::FIRST,
            name: "img-a".into(),
            image: image(&shared, "img-a"),
            reclaimed_bytes: 0,
        };
        shared.record(suspended).unwrap();
        let head = ledger.head().unwrap();
        shared.record(Event::LedgerSeen(head)).unwrap();
        let exported = Event::Exported {
            job: id(),
            epoch: Epoch::FIRST,
            to: "b".into(),
        };
        shared.record(exported).unwrap();

        fs::write(&path, &before).unwrap();
        assert!(matches!(shared.settle(&id()), Err(Error::Unmeasurable(_))));
        assert_eq!(spent(&shared), None);
        assert_eq!(fs::read(&path).unwrap(), before, "nothing is added to it");
        // Another record at the place of the last one that was seen is noticed as well.
        ledger.charge(&jti, 1, now_unix()).unwrap();
        let other = ledger.head().unwrap();
        assert_eq!(other.seq, head.seq);
        assert!(matches!(shared.settle(&id()), Err(Error::Unmeasurable(_))));
        let seen = |head| ledger_seen(&shared.lock().state, head);
        assert!(matches!(seen(other), Err(Error::Unmeasurable(_))));
        assert!(seen(head).unwrap().is_none());

        // Control: with all that was spent.
        fs::write(&path, &after).unwrap();
        assert_eq!(shared.settle(&id()).unwrap(), 1);
        assert_eq!(spent(&shared), Some(60));
    }

    #[test]
    fn a_ledger_from_before_a_failed_attempt_was_paid_for_is_noticed() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("wag.jsonl");
        let (shared, _) = open(tmp.path());
        submit(&shared);
        let root = shared.start(&id(), Epoch::FIRST).unwrap();
        let before = fs::read(&path).unwrap();
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        let ledger = &shared.config.ledger;
        ledger.charge(&jti, 60, now_unix()).unwrap();
        let after = fs::read(&path).unwrap();
        let claim = Claim {
            job: id(),
            epoch: Epoch::FIRST,
            execution: root.execution().clone(),
        };
        let error = Error::Transient("crash".into());
        shared.give_up(&claim, &error).unwrap();
        assert_eq!(spent(&shared), None, "the settlement comes later");
        drop(shared);

        fs::write(&path, &before).unwrap();
        let opened = Shared::open(config(tmp.path()));
        assert!(matches!(opened, Err(Error::Unmeasurable(_))));
        // Control: with all that was spent.
        fs::write(&path, &after).unwrap();
        let (shared, _) = open(tmp.path());
        assert_eq!(spent(&shared), Some(60));
    }

    #[test]
    fn a_live_epoch_cannot_spend_again_from_a_shorter_or_divergent_ledger() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        let root = shared.start(&id(), Epoch::FIRST).unwrap();
        let ledger = &shared.config.ledger;
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        let (allocated, initial) = ledger.export().unwrap();
        shared.charge(&jti, 50).unwrap();
        let (half, _) = ledger.export().unwrap();
        shared.charge(&jti, 50).unwrap();
        let (full, anchor) = ledger.export().unwrap();
        assert_eq!(shared.lock().durable.ledger, Some(anchor));
        assert_eq!(ledger.status(&jti).unwrap().spent_micro_usd, 100);
        assert!(matches!(
            ledger_seen(&shared.lock().state, initial),
            Err(Error::Unmeasurable(_))
        ));
        let refuse = || {
            let before = fs::read(ledger.path()).unwrap();
            assert!(matches!(
                shared.charge(&jti, 50),
                Err(Error::Unmeasurable(_))
            ));
            assert_eq!(fs::read(ledger.path()).unwrap(), before);
            let core = shared.lock();
            assert_eq!(core.state.ledger, Some(anchor));
            assert_eq!(core.durable.ledger, Some(anchor));
            assert_eq!(core.durable.jobs[&id()].phase, Phase::Running);
        };
        for prefix in [&allocated, &half] {
            fs::write(ledger.path(), prefix).unwrap();
            refuse();
        }
        // A replacement can have just as many records, or more, and still omit a debit.
        ledger.charge(&jti, 0, now_unix()).unwrap();
        assert_eq!(ledger.head().unwrap().seq, anchor.seq);
        refuse();
        ledger.charge(&jti, 0, now_unix()).unwrap();
        assert!(ledger.head().unwrap().seq > anchor.seq);
        refuse();
        // Ending the epoch must not adopt the longer replacement either.
        let claim = Claim {
            job: id(),
            epoch: Epoch::FIRST,
            execution: root.execution().clone(),
        };
        let ended = shared.give_up(&claim, &Error::Transient("interrupted".into()));
        assert!(matches!(ended, Err(Error::Unmeasurable(_))));
        assert_eq!(shared.lock().state.ledger, Some(anchor));

        fs::write(ledger.path(), full).unwrap();
        // A real extension by another writer is allowed, with the original cap intact.
        ledger.charge("fleet", 1, now_unix()).unwrap();
        shared.charge(&jti, 0).unwrap();
        assert!(matches!(
            shared.charge(&jti, 1),
            Err(Error::Wag(WagError::BudgetExceeded { .. }))
        ));
        shared
            .give_up(&claim, &Error::Transient("interrupted".into()))
            .unwrap();
        assert_eq!(shared.settle(&id()).unwrap(), 1);
        assert_eq!(spent(&shared), Some(100));
    }

    #[test]
    fn overlapping_commands_cannot_share_a_single_surviving_debit() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        shared.start(&id(), Epoch::FIRST).unwrap();
        let ledger = &shared.config.ledger;
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        let (before, _) = ledger.export().unwrap();
        let first = shared.debit(&jti, 50).unwrap();
        // Neither caller has journaled its observation yet. Both see a valid
        // extension of the allocation, but it can only pay for one command.
        fs::write(ledger.path(), before).unwrap();
        let second = shared.debit(&jti, 50).unwrap();
        shared.confirm_charge(first).unwrap();
        assert!(matches!(
            shared.confirm_charge(second),
            Err(Error::Unmeasurable(_))
        ));
        assert_eq!(ledger.status(&jti).unwrap().spent_micro_usd, 50);
        shared.charge(&jti, 50).unwrap();
        assert_eq!(ledger.status(&jti).unwrap().spent_micro_usd, 100);
    }

    #[test]
    fn a_debit_lost_while_the_journal_flushes_does_not_authorize_work() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        shared.start(&id(), Epoch::FIRST).unwrap();
        let ledger = &shared.config.ledger;
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        let (before, original) = ledger.export().unwrap();
        thread::scope(|scope| {
            let stalled = shared.journal.stall();
            let debit = scope.spawn(|| shared.charge(&jti, 50));
            until(|| shared.lock().state.ledger != Some(original));
            let (after, charged) = ledger.export().unwrap();
            assert_eq!(shared.lock().durable.ledger, Some(original));
            fs::write(ledger.path(), before).unwrap();
            drop(stalled);
            assert!(matches!(debit.join().unwrap(), Err(Error::Unmeasurable(_))));
            assert_eq!(shared.lock().durable.ledger, Some(charged));
            fs::write(ledger.path(), after).unwrap();
        });
        shared.charge(&jti, 50).unwrap();
        assert_eq!(ledger.status(&jti).unwrap().spent_micro_usd, 100);
    }

    #[test]
    fn parallel_charges_preserve_the_anchor_and_the_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        shared.start(&id(), Epoch::FIRST).unwrap();
        let ledger = &shared.config.ledger;
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        let start = std::sync::Barrier::new(12);
        let accepted = thread::scope(|scope| {
            let calls: Vec<_> = (0..12)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        shared.charge(&jti, 10)
                    })
                })
                .collect();
            calls
                .into_iter()
                .map(|call| match call.join().unwrap() {
                    Ok(()) => 1,
                    Err(Error::Wag(WagError::BudgetExceeded { .. })) => 0,
                    Err(e) => panic!("unexpected charge failure: {e}"),
                })
                .sum::<usize>()
        });
        assert_eq!(accepted, 10);
        assert_eq!(ledger.status(&jti).unwrap().spent_micro_usd, 100);
        assert_eq!(shared.lock().durable.ledger, Some(ledger.head().unwrap()));
    }

    #[test]
    fn what_a_running_job_was_charged_is_known_before_the_command_starts() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("wag.jsonl");
        let (shared, _) = open(tmp.path());
        submit(&shared);
        shared.start(&id(), Epoch::FIRST).unwrap();
        let before = fs::read(&path).unwrap();
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        shared.charge(&jti, 60).unwrap();
        let after = fs::read(&path).unwrap();
        let head = shared.config.ledger.head().unwrap();
        assert_eq!(shared.lock().durable.ledger, Some(head));
        // One that is refused is not noted.
        let refused = shared.charge(&jti, 41);
        assert!(matches!(
            refused,
            Err(Error::Wag(WagError::BudgetExceeded { .. }))
        ));
        assert_eq!(shared.lock().durable.ledger, Some(head));
        // The crash comes while the job still runs.
        assert_eq!(shared.lock().durable.jobs[&id()].phase, Phase::Running);
        drop(shared);

        fs::write(&path, &before).unwrap();
        let opened = Shared::open(config(tmp.path()));
        assert!(matches!(opened, Err(Error::Unmeasurable(_))));
        // Control: with all that was spent.
        fs::write(&path, &after).unwrap();
        let (shared, _) = open(tmp.path());
        assert_eq!(spent(&shared), Some(60));
        assert_eq!(shared.lock().state.jobs[&id()].budget_left(), 40);
    }

    #[test]
    fn a_claim_does_not_hold_by_a_renewal_that_a_crash_could_undo() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        let root = new_root();
        let expires_unix_ms = now_unix_ms() + 200;
        let started = Event::Started {
            job: id(),
            epoch: Epoch::FIRST,
            root: root.clone(),
            expires_unix_ms,
            model: None,
            verifier: None,
        };
        shared.record(started).unwrap();
        let claim = Claim {
            job: id(),
            epoch: Epoch::FIRST,
            execution: root.execution().clone(),
        };
        let renewed = Event::Renewed {
            job: id(),
            epoch: Epoch::FIRST,
            expires_unix_ms: u64::MAX,
        };
        thread::scope(|scope| {
            let stalled = shared.journal.stall();
            let renews = scope.spawn(|| shared.record(renewed));
            // Decided, but not written, and what is written is over.
            until(|| shared.lock().state.check(&claim, u64::MAX - 1).is_ok());
            until(|| now_unix_ms() >= expires_unix_ms);
            let early = shared.fence(&claim);
            drop(stalled);
            renews.join().unwrap().unwrap();
            assert!(matches!(early, Err(Error::Fenced(Fenced::Expired))));
        });
        // Control: now it is on the disk.
        shared.fence(&claim).unwrap();
    }

    #[test]
    fn failures_are_counted_up_to_the_largest_number_there_is() {
        for (failures, expected) in [(u32::MAX, Phase::Held), (0, Phase::Queued)] {
            let tmp = tempfile::tempdir().unwrap();
            let (shared, _) = open(tmp.path());
            submit(&shared);
            let root = shared.start(&id(), Epoch::FIRST).unwrap();
            {
                // As if it had come from another host like that.
                let mut core = shared.lock();
                let core = &mut *core;
                for state in [&mut core.state, &mut core.durable] {
                    state.jobs.get_mut(&id()).unwrap().failures = failures;
                }
            }
            let claim = Claim {
                job: id(),
                epoch: Epoch::FIRST,
                execution: root.execution().clone(),
            };
            let error = Error::Transient("crash".into());
            shared.give_up(&claim, &error).unwrap();
            let core = shared.lock();
            let job = &core.durable.jobs[&id()];
            assert_eq!(job.phase, expected);
            assert_eq!(job.failures, failures.saturating_add(1));
        }
    }

    #[test]
    fn a_grant_of_somebody_else_is_not_settled_for_a_job_that_was_refused_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        let ledger = &shared.config.ledger;
        let mut other = ledger.status("fleet").unwrap().grant;
        other.jti = "other".into();
        ledger.issue_root(other.clone(), 0).unwrap();
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        let foreign = child_grant(&other, jti.clone(), 100);
        ledger.allocate_child(foreign, now_unix()).unwrap();
        shared.run(&id(), Epoch::FIRST);
        assert_eq!(shared.lock().state.jobs[&id()].phase, Phase::Held);
        assert!(!ledger.status(&jti).unwrap().settled);
        assert_eq!(ledger.status("other").unwrap().reserved_micro_usd, 100);
        // The job has had nothing of it, and can be tried again.
        assert_eq!(spent(&shared), Some(0));
        assert!(shared.lock().unsettled.is_empty());
    }

    #[test]
    fn what_somebody_else_has_spent_counts_only_if_nobody_noted_who_pays() {
        for is_noted in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let (shared, _) = open(tmp.path());
            submit(&shared);
            let ledger = &shared.config.ledger;
            let mut other = ledger.status("fleet").unwrap().grant;
            other.jti = "other".into();
            ledger.issue_root(other.clone(), 0).unwrap();
            let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
            let foreign = child_grant(&other, jti.clone(), 100);
            ledger.allocate_child(foreign, now_unix()).unwrap();
            ledger.charge(&jti, 60, now_unix()).unwrap();
            if is_noted {
                shared.run(&id(), Epoch::FIRST);
                assert_eq!(shared.lock().state.jobs[&id()].phase, Phase::Held);
            } else {
                // Control: from an older log, which does not say whose the grant was.
                let started = Event::Started {
                    job: id(),
                    epoch: Epoch::FIRST,
                    root: new_root(),
                    expires_unix_ms: u64::MAX,
                    model: None,
                    verifier: None,
                };
                shared.record(started).unwrap();
                fail_first(&shared);
                assert_eq!(shared.settle(&id()).unwrap(), 1);
            }
            let (expected, left) = if is_noted { (0, 100) } else { (60, 40) };
            assert_eq!(spent(&shared), Some(expected));
            assert_eq!(shared.lock().state.jobs[&id()].budget_left(), left);
            assert!(!ledger.status(&jti).unwrap().settled);
        }
    }

    #[test]
    fn a_grant_is_settled_also_if_another_one_pays_by_then() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        suspend_after_spending(&shared);
        let ledger = &shared.config.ledger;
        let mut other = ledger.status("fleet").unwrap().grant;
        other.jti = "other".into();
        ledger.issue_root(other, 0).unwrap();
        drop(shared);
        let mut config = config(tmp.path());
        config.grant_jti = "other".into();
        let (shared, _) = Shared::open(config).unwrap();
        shared.hold(&id(), Epoch::FIRST, "x".into()).unwrap();
        assert_eq!(shared.settle(&id()).unwrap(), 1);
        assert_eq!(spent(&shared), Some(60));
        let fleet = shared.config.ledger.status("fleet").unwrap();
        assert_eq!((fleet.reserved_micro_usd, fleet.spent_micro_usd), (0, 60));
    }

    #[test]
    fn a_grant_is_settled_if_a_crash_came_right_after_it_and_another_one_pays_by_then() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        let ledger = &shared.config.ledger;
        let mut other = ledger.status("fleet").unwrap().grant;
        other.jti = "other".into();
        ledger.issue_root(other, 0).unwrap();
        // It gets as far as the log, and not to the ledger.
        let path = tmp.path().join("wag.jsonl");
        let permit = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode));
        permit(0o000).unwrap();
        assert!(shared.start(&id(), Epoch::FIRST).is_err());
        permit(0o600).unwrap();
        let payer = shared.lock().durable.jobs[&id()].payers[&Epoch::FIRST].clone();
        assert_eq!(payer, "fleet", "it is known before there is a grant");
        // Now it does, and nothing after that.
        let jti = shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST);
        let parent = ledger.status("fleet").unwrap().grant;
        let grant = child_grant(&parent, jti.clone(), 100);
        ledger.allocate_child(grant, now_unix()).unwrap();
        drop(shared);

        let mut config = config(tmp.path());
        config.grant_jti = "other".into();
        let (shared, report) = Shared::open(config).unwrap();
        assert_eq!((report.requeued, report.grants_settled), (1, 1));
        let ledger = &shared.config.ledger;
        assert!(ledger.status(&jti).unwrap().settled);
        assert_eq!(ledger.status("fleet").unwrap().reserved_micro_usd, 0);
        // The next epoch is paid for by the other one.
        shared.start(&id(), Epoch(2)).unwrap();
        assert_eq!(ledger.status("other").unwrap().reserved_micro_usd, 100);
    }

    #[test]
    fn a_log_with_a_second_state_in_a_segment_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let empty = State::new(shared.lock().state.host.clone(), shared.kernel);
        submit(&shared);
        drop(shared);
        let log = tmp.path().join("fleet/journal/000001.jsonl");
        let good = fs::read(&log).unwrap();
        let marker = log.with_file_name("last");
        let before = fs::read(&marker).unwrap();
        let opened = Journal::open::<Event>(&tmp.path().join("fleet/journal")).unwrap();
        let journal = opened.journal;
        let again = Event::State(Box::new(empty));
        journal.wait(journal.enqueue(&again).unwrap()).unwrap();
        drop(journal);
        let opened = Shared::open(config(tmp.path()));
        assert!(matches!(opened, Err(Error::Unmeasurable(_))));
        // Control: without it, the job is there.
        fs::write(&log, good).unwrap();
        fs::write(marker, before).unwrap();
        let (shared, _) = open(tmp.path());
        assert!(shared.lock().state.jobs.contains_key(&id()));
    }

    #[test]
    fn a_woken_job_without_a_grant_waits_for_budget_like_a_new_one() {
        // Of 1000, 60 are spent, and the job needs the 40 that it has left. The other one
        // reserves all, or leaves too little, or enough.
        for (cap, expected) in [(940, true), (901, true), (900, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let (shared, _) = open(tmp.path());
            submit(&shared);
            suspend_after_spending(&shared);
            shared.start(&id(), Epoch::FIRST).unwrap();
            fail_first(&shared);
            let needs = || {
                let state = shared.lock().durable.clone();
                shared.needs_events(&state).unwrap()
            };
            assert!(!needs(), "what is settled gives budget back");
            shared.settle(&id()).unwrap();
            {
                let core = shared.lock();
                let job = &core.state.jobs[&id()];
                assert_eq!((job.phase, job.is_woken), (Phase::Suspended, true));
            }
            assert!(!needs(), "it can start");

            let other = TaskId::new("b").unwrap();
            let mut spec = shared.lock().state.jobs[&id()].spec.clone();
            spec.id = other.clone();
            spec.wait_for = Some("later".into());
            spec.cost_cap_micro_usd = cap;
            shared.record(Event::Submitted(Box::new(spec))).unwrap();
            shared.start(&other, Epoch::FIRST).unwrap();
            let suspended = Event::Suspended {
                job: other,
                epoch: Epoch::FIRST,
                name: "img-b".into(),
                image: image(&shared, "img-b"),
                reclaimed_bytes: 0,
            };
            shared.record(suspended).unwrap();
            assert_eq!(needs(), expected, "{cap}");
        }
    }

    #[test]
    fn a_suspended_job_needs_settlement_when_its_grant_expires() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = config(tmp.path());
        let mut grant = config.ledger.status("fleet").unwrap().grant;
        grant.jti = "short".into();
        let expires = now_unix() + 3;
        grant.exp_unix = expires;
        config.ledger.issue_root(grant, 0).unwrap();
        config.grant_jti = "short".into();
        let (shared, _) = Shared::open(config).unwrap();
        submit(&shared);
        shared.start(&id(), Epoch::FIRST).unwrap();
        let name = "img-a";
        let path = shared.dir("images").join(name);
        shared
            .record(Event::Suspended {
                job: id(),
                epoch: Epoch::FIRST,
                name: name.into(),
                image: image(&shared, name),
                reclaimed_bytes: 0,
            })
            .unwrap();
        let reserved = || {
            shared
                .config
                .ledger
                .status("short")
                .unwrap()
                .reserved_micro_usd
        };
        let suspended = shared.moment();
        assert_eq!(reserved(), 100);
        assert!(shared.is_over(&suspended, true).unwrap());
        assert!(matches!(shared.next().unwrap(), Next::Wait));
        until(|| now_unix() >= expires);
        assert!(!shared.is_over(&suspended, true).unwrap());
        assert!(path.exists());
        let Next::Hold(job, epoch, reason) = shared.next().unwrap() else {
            panic!("the scheduler must hold the expired job");
        };
        assert!(reason.contains("expired"));
        shared.hold(&job, epoch, reason).unwrap();
        let held = shared.moment();
        assert_eq!(held.state.jobs[&id()].phase, Phase::Held);
        assert!(held.state.jobs[&id()].image.is_none());
        assert!(!held.state.images.contains_key(name));
        assert!(!shared.is_over(&held, true).unwrap());
        assert_eq!(shared.settle(&job).unwrap(), 1);
        assert_eq!(reserved(), 0);
        let settled = shared.moment();
        assert_eq!(settled.state.jobs[&id()].grants[&epoch], Some(0));
        assert!(shared.is_over(&settled, true).unwrap());
        shared.collect_garbage(now_unix_ms()).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn jobs_that_need_the_budget_of_a_suspended_one_need_its_event() {
        // The first has reserved 100 of 1000.
        for (cap, expected) in [(1000, true), (901, true), (900, false), (1001, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let (shared, _) = open(tmp.path());
            submit(&shared);
            shared.start(&id(), Epoch::FIRST).unwrap();
            let needs = || {
                let state = shared.lock().durable.clone();
                shared.needs_events(&state).unwrap()
            };
            assert!(!needs(), "it runs");
            let suspended = Event::Suspended {
                job: id(),
                epoch: Epoch::FIRST,
                name: "img-a".into(),
                image: image(&shared, "img-a"),
                reclaimed_bytes: 0,
            };
            shared.record(suspended).unwrap();
            assert!(needs());
            let mut spec = shared.lock().state.jobs[&id()].spec.clone();
            spec.id = TaskId::new("b").unwrap();
            spec.cost_cap_micro_usd = cap;
            shared.record(Event::Submitted(Box::new(spec))).unwrap();
            assert_eq!(needs(), expected, "{cap}");
            shared.record(Event::Signal("go".into())).unwrap();
            assert!(!needs(), "the first goes on");
        }
    }

    #[test]
    fn a_job_that_has_started_since_is_not_taken_for_one_that_waits_for_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        // It needs all that there is.
        let mut spec = JobSpec::new(id(), "out", verify);
        spec.cost_cap_micro_usd = 1000;
        spec.wait_for = Some("go".into());
        shared.record(Event::Submitted(Box::new(spec))).unwrap();
        let queued = shared.moment();
        assert!(!shared.is_over(&queued, true).unwrap(), "it can start");

        // The scheduler starts it right after somebody has looked.
        let key = (id(), Epoch::FIRST);
        let hold = || {
            shared
                .lock()
                .holdings
                .insert(key.clone(), Holding::default())
        };
        let let_go = || shared.lock().holdings.remove(&key);
        hold();
        assert!(!shared.is_over(&queued, true).unwrap(), "it is about to");
        shared.start(&id(), Epoch::FIRST).unwrap();
        // By the ledger of now and the state of then, it waits for its own budget.
        assert!(shared.needs_events(&queued.state).unwrap());
        assert!(!shared.is_over(&queued, true).unwrap());
        assert!(!shared.is_over(&shared.moment(), true).unwrap(), "it runs");
        // Neither does it matter whether its thread is still there.
        let_go();
        assert!(!shared.is_over(&queued, true).unwrap());

        let suspended = Event::Suspended {
            job: id(),
            epoch: Epoch::FIRST,
            name: "img-a".into(),
            image: image(&shared, "img-a"),
            reclaimed_bytes: 0,
        };
        shared.record(suspended).unwrap();
        let suspended = shared.moment();
        hold();
        assert!(
            !shared.is_over(&suspended, true).unwrap(),
            "a thread has it"
        );
        let_go();
        // Something was decided that is not on the disk yet.
        shared.lock().decided += 1;
        assert!(!shared.is_over(&shared.moment(), true).unwrap());
        shared.lock().decided -= 1;
        // Control: now it does wait, but only for an event that no order can bring any more.
        assert!(shared.is_over(&suspended, true).unwrap());
        assert!(!shared.is_over(&suspended, false).unwrap());

        // Once it has ended, there is nothing to wait for in any case.
        shared.hold(&id(), Epoch::FIRST, "x".into()).unwrap();
        assert!(!shared.is_over(&suspended, false).unwrap(), "it was before");
        assert!(!shared.is_over(&shared.moment(), false).unwrap());
        assert_eq!(shared.settle(&id()).unwrap(), 1);
        let ended = shared.moment();
        assert!(shared.is_over(&ended, false).unwrap());
        // Nobody says so if it is not known any more what is on the disk.
        shared.fail(Unmeasurable("the disk is gone".into()));
        assert!(shared.is_over(&ended, false).is_err());
    }

    #[test]
    fn a_pool_of_machines_that_cannot_be_is_refused() {
        for (heap, is_possible) in [(1, false), (u64::MAX, false), (0, true), (64 << 20, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let mut config = config(tmp.path());
            config.pool_heap = heap;
            let root = config.root.clone();
            match Shared::open(config) {
                Ok(_) => assert!(is_possible, "{heap}"),
                Err(e) => assert!(!is_possible && matches!(e, Error::Refused(_)), "{e}"),
            }
            assert_eq!(root.exists(), is_possible);
        }
    }

    #[test]
    fn a_job_goes_on_only_with_the_grant_that_it_would_get() {
        for is_same in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let (shared, _) = open(tmp.path());
            submit(&shared);
            suspend_after_spending(&shared);
            let ledger = &shared.config.ledger;
            let mut other = ledger.status("fleet").unwrap().grant;
            other.jti = "other".into();
            ledger.issue_root(other, 0).unwrap();
            drop(shared);
            let mut config = config(tmp.path());
            if !is_same {
                config.grant_jti = "other".into();
            }
            let (shared, _) = Shared::open(config).unwrap();
            let started = shared.start(&id(), Epoch::FIRST);
            match is_same {
                true => drop(started.unwrap()),
                false => assert!(matches!(started, Err(Error::Final(_)))),
            }
        }
    }

    #[test]
    fn a_grant_that_may_still_be_allocated_is_not_settled_for_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        let key = (id(), Epoch::FIRST);
        let starting = Holding {
            is_starting: true,
            ..Holding::default()
        };
        shared.lock().holdings.insert(key.clone(), starting);
        // It has got as far as the log when its lease is over.
        let started = Event::Started {
            job: id(),
            epoch: Epoch::FIRST,
            root: new_root(),
            expires_unix_ms: 0,
            model: None,
            verifier: None,
        };
        shared.record(started).unwrap();
        fail_first(&shared);
        assert_eq!(shared.settle(&id()).unwrap(), 0);
        assert_eq!(spent(&shared), None);

        let grant = WagGrant {
            jti: shared.grant_jti(&shared.lock().state.host, &id(), Epoch::FIRST),
            parent_jti: Some("fleet".into()),
            cost_cap_micro_usd: 100,
            ..shared.config.ledger.status("fleet").unwrap().grant
        };
        let ledger = &shared.config.ledger;
        ledger.allocate_child(grant, now_unix()).unwrap();
        shared.lock().holdings.get_mut(&key).unwrap().is_starting = false;
        assert_eq!(shared.settle(&id()).unwrap(), 1);
        assert_eq!(spent(&shared), Some(0));
        assert_eq!(ledger.status("fleet").unwrap().reserved_micro_usd, 0);
    }

    #[test]
    fn a_settlement_that_fails_is_tried_again() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        shared.start(&id(), Epoch::FIRST).unwrap();
        fail_first(&shared);
        let fences = shared.dir("results").join("fences");
        let permit = |mode| fs::set_permissions(&fences, fs::Permissions::from_mode(mode));
        permit(0o500).unwrap();
        shared.settle_or_retry(&id()).unwrap();
        let noted = std::mem::take(&mut shared.lock().unsettled);
        permit(0o700).unwrap();
        assert_eq!((noted, spent(&shared)), ([id()].into(), None));
        shared.settle_or_retry(&id()).unwrap();
        assert!(shared.lock().unsettled.is_empty());
        assert_eq!(spent(&shared), Some(0));
    }

    #[test]
    fn a_terminal_job_keeps_the_scheduler_until_settlement_is_durable() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        shared.start(&id(), Epoch::FIRST).unwrap();
        shared
            .record(Event::Held {
                job: id(),
                reason: "stopped".into(),
            })
            .unwrap();
        let fences = shared.dir("results").join("fences");
        let saved = tmp.path().join("saved-fences");
        fs::rename(&fences, &saved).unwrap();
        shared.settle_or_retry(&id()).unwrap();
        let held = shared.moment();
        let reserved = || {
            shared
                .config
                .ledger
                .status("fleet")
                .unwrap()
                .reserved_micro_usd
        };
        assert_eq!(reserved(), 100);
        for ended in [false, true] {
            assert!(!shared.is_over(&held, ended).unwrap());
        }
        let retry = std::mem::take(&mut shared.lock().unsettled);
        assert_eq!(retry, [id()].into());
        for ended in [false, true] {
            assert!(!shared.is_over(&held, ended).unwrap());
        }
        fs::rename(saved, fences).unwrap();
        shared.settle_or_retry(&id()).unwrap();
        assert_eq!(reserved(), 0);
        assert_eq!(spent(&shared), Some(0));
        for ended in [false, true] {
            assert!(!shared.is_over(&held, ended).unwrap());
            assert!(shared.is_over(&shared.moment(), ended).unwrap());
        }
    }

    #[test]
    fn a_job_that_has_changed_since_is_not_held() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        suspend_after_spending(&shared);
        let phase = || shared.lock().state.jobs[&id()].phase;
        // It was decided about another epoch.
        shared.hold(&id(), Epoch(2), "x".into()).unwrap();
        assert_eq!(phase(), Phase::Suspended);
        let exported = Event::Exported {
            job: id(),
            epoch: Epoch::FIRST,
            to: "b".into(),
        };
        shared.record(exported).unwrap();
        shared.hold(&id(), Epoch::FIRST, "x".into()).unwrap();
        assert_eq!(phase(), Phase::Exported);

        // Control: one that still waits.
        let tmp = tempfile::tempdir().unwrap();
        let (shared, _) = open(tmp.path());
        submit(&shared);
        shared.hold(&id(), Epoch::FIRST, "x".into()).unwrap();
        assert_eq!(shared.lock().state.jobs[&id()].phase, Phase::Held);
    }

    #[test]
    fn the_pool_takes_up_only_what_jobs_leave() {
        let heap = 64 << 20;
        let one = heap + OVERHEAD_BYTES;
        for (limit, reserved, expected) in [
            (heap, 0, 0),
            (one, 0, 1),
            (4 * one, 0, 2),
            (4 * one, 3 * one, 1),
            (4 * one, 4 * one, 0),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let mut config = config(tmp.path());
            config.pool_heap = heap;
            config.limits.ram_bytes = Some(limit);
            config.limits.headroom_bytes = 0;
            config.rules = [(Knob::WarmPool, Range::exactly(2))].into();
            let (shared, _) = Shared::open(config).unwrap();
            let holding = Holding {
                resources: Resources {
                    ram_bytes: reserved,
                    vcpus: 1,
                },
                ..Holding::default()
            };
            let key = (id(), Epoch::FIRST);
            shared.lock().holdings.insert(key, holding);
            shared.fit_pool().unwrap();
            assert_eq!(shared.pool.stats().target, expected);
            // Nor does it keep what a job could start with.
            shared.lock().is_short_of_ram = true;
            shared.fit_pool().unwrap();
            assert_eq!(shared.pool.stats().target, 0);
        }
    }

    #[test]
    fn whoever_waits_can_ask_the_manager_meanwhile() {
        let tmp = tempfile::tempdir().unwrap();
        let (shared, reconciled) = open(tmp.path());
        let fleet = Fleet {
            shared,
            threads: Vec::new(),
            reconciled,
        };
        let second = Duration::from_secs(1);
        assert!(fleet.wait(second, |_| fleet.status().workers == 0));
        // No time is too long.
        assert!(fleet.wait(Duration::MAX, |_| true));
        // What happens meanwhile is seen.
        thread::scope(|scope| {
            let waits = scope.spawn(|| fleet.wait(10 * second, |s| s.jobs.contains_key(&id())));
            submit(&fleet.shared);
            assert!(waits.join().unwrap());
        });
        let start = Instant::now();
        assert!(!fleet.wait(second / 10, |_| fleet.status().workers > 0));
        assert!(start.elapsed() < 5 * second);
    }
}
