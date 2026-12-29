// SPDX-License-Identifier: Apache-2.0
//! The state of the supervisor, and everything that changes it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ivm_attest::Attestor;
use ivm_devices::bus::Refusable;
use ivm_devices::gate::journal::Journal;
use ivm_devices::gate::{GateError, Purpose};
use ivm_devices::wag::MAX_TOOL_NAME;
use ivm_devices::{BlobStore, DoneGate, VmRole};
use ivm_proto::{
    ActionableRefusal, Epoch, ExecutionIdentity, ExperienceAtom, GrantStatus, LedgerHead,
    MediaType, Receipt, RefusalCode, Reversibility, Sealed, Sealer, Sha256Digest, TaskId, Verdict,
    WagError, WagGrant, WagLedger,
};

use crate::canon::{Attempt, Canon, Operation, Outcome, Record, operation_id};
use crate::channel::deadline;
use crate::control::{Situation, TaskView};
use crate::domain::{Domain, Killer, Launcher, Prepared, Substrate};
use crate::ports::{check_time, refuse};
use crate::service::{CallError, ExternalService, Lookup};
use crate::snapshot::{Return, Snapshot};
use crate::task::{
    Claims, HoldReason, MAX_OBJECTIVE, MAX_STRATEGIES, Mission, Phase, Status, TaskSpec,
};
use crate::work::{Job, Report, Start};

const ROOT_GRANT: &str = "root";
const NEVER: u64 = 4_000_000_000;
/// How many orders for a task are refused in a row before it is left to a human.
const MAX_REFUSED: u32 = 8;
/// How many management machines in a row may end without having got an answer.
pub(crate) const MAX_BARREN: u32 = 5;

#[derive(Debug, thiserror::Error)]
pub enum SupervisorError {
    #[error(transparent)]
    Gate(#[from] GateError),
    #[error(transparent)]
    Ledger(#[from] WagError),
    #[error(transparent)]
    Refused(#[from] ActionableRefusal),
    #[error(transparent)]
    File(#[from] io::Error),
    /// Nothing can be concluded from what is on the disk, so nothing may go on.
    #[error("unmeasurable: {0}")]
    Unmeasurable(String),
}

type Result<T, E = SupervisorError> = std::result::Result<T, E>;

#[derive(Debug, Clone)]
pub struct Limits {
    /// For all that one worker does.
    pub worker: Duration,
    /// For all that it takes to judge one candidate, with the start of the machine.
    pub verifier: Duration,
    /// How long the management machine may say nothing, while it is its turn.
    pub silence: Duration,
    /// How long one that was replaced is left to find out for itself.
    pub grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            worker: Duration::from_secs(20),
            verifier: Duration::from_secs(20),
            silence: Duration::from_secs(5),
            grace: Duration::from_millis(500),
        }
    }
}

#[derive(Clone)]
pub struct Config {
    /// The directory of the supervisor. No domain can read or write it.
    pub root: PathBuf,
    /// `ivm-domain`, signed so that it may use the hypervisor.
    pub program: PathBuf,
    /// The guest kernel.
    pub kernel: Vec<u8>,
    /// What workers run on, if that is not a machine of `ivm-domain` with this kernel.
    pub workers: Option<Substrate>,
    pub services: Vec<Arc<dyn ExternalService>>,
    /// For all tasks together, in micro-USD.
    pub budget: u64,
    pub limits: Limits,
}

/// A process with a machine, as the supervisor sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainInfo {
    pub role: VmRole,
    pub pid: u32,
    /// For workers and verifiers.
    pub task: Option<String>,
    /// Whether its machine has booted. The process can be killed before that, too.
    pub is_ready: bool,
}

/// All processes with machines, whatever they are doing. They have a lock of their own,
/// which is never held while anything is written or waited for, so that the kill switch
/// does not have to wait either. The books may be locked before it, but not after it.
#[derive(Default)]
pub(crate) struct Domains {
    last: u64,
    all: BTreeMap<u64, (DomainInfo, Killer)>,
    /// How often the kill switch was pulled. Whoever began before that does not go on, even
    /// if it was released since. This changes only while the books are locked, too, so it
    /// stays the same for whoever has locked those.
    kills: u64,
}

impl Domains {
    pub(crate) fn killers(&self, which: impl Fn(&DomainInfo) -> bool) -> Vec<Killer> {
        let chosen = self.all.values().filter(|(info, _)| which(info));
        chosen.map(|(_, killer)| killer.clone()).collect()
    }

    /// Whether the kill switch was not pulled since there were `kills`.
    fn check_kills(&self, kills: u64) -> Refusable<()> {
        match self.kills == kills {
            true => Ok(()),
            false => refuse(
                RefusalCode::KillSwitchEngaged,
                "everything was stopped before it began",
            ),
        }
    }
}

pub(crate) enum Order {
    Launch { strategy: u32, cost_cap: u64 },
    Judge(Sha256Digest),
    Commit(Sha256Digest),
    Hold(HoldReason),
    Reconcile,
}

pub(crate) struct Task {
    pub(crate) spec: TaskSpec,
    pub(crate) gate: DoneGate,
    /// The name of its grant, which those of its epochs and workers begin with.
    grant: String,
    /// Held while something is done outside, and while the epoch changes.
    effects: Arc<Mutex<()>>,
    /// By the numbers of their runs.
    running: BTreeSet<u64>,
    /// In this epoch. Each has a grant in the ledger, so this survives a restart.
    attempts: u32,
    judgments: BTreeMap<Sha256Digest, u32>,
    is_reconciled: bool,
    is_parked: bool,
    pub(crate) park_at: Option<String>,
    refused: u32,
    snapshots: Vec<Snapshot>,
    reports: Vec<Report>,
}

pub(crate) struct Books {
    pub(crate) canon: Canon,
    pub(crate) tasks: BTreeMap<String, Task>,
    next_run: u64,
    /// The task that was shown to the controller last.
    shown: String,
    /// Executions of workers that may still have a process.
    alive: BTreeSet<String>,
    pub(crate) management: Management,
}

/// What has become of the management machines.
#[derive(Debug, Default, Clone)]
pub(crate) struct Management {
    /// Whether there should be one that is replaced when it ends.
    pub(crate) is_wanted: bool,
    pub(crate) replaced: u64,
    pub(crate) barren: u32,
    /// Orders of machines that are not in charge any more.
    pub(crate) superseded_orders: u64,
    /// Why there is none any more, although there should be.
    pub(crate) failure: Option<String>,
    /// What those that have ended have printed, by number.
    pub(crate) outputs: BTreeMap<u64, String>,
}

pub(crate) struct Core {
    pub(crate) config: Config,
    pub(crate) launcher: Launcher,
    pub(crate) dir: PathBuf,
    pub(crate) ledger: WagLedger,
    pub(crate) store: BlobStore,
    pub(crate) sealer: Arc<dyn Sealer>,
    pub(crate) kernel: Sha256Digest,
    /// Its epoch is the number of the management machine that is in charge.
    pub(crate) management: DoneGate,
    /// Before anything on the disk says so.
    killed: AtomicBool,
    pub(crate) closing: AtomicBool,
    domains: Mutex<Domains>,
    pub(crate) books: Mutex<Books>,
    pub(crate) changed: Condvar,
}

/// See the [crate].
///
/// Dropping it kills all domains. What was committed, spent and noted is on the disk at
/// any time, so there is nothing else to do at the end.
pub struct Supervisor(pub(crate) Arc<Core>);

pub(crate) fn now_unix() -> u64 {
    // With a clock before 1970, every grant counts as expired.
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(u64::MAX, |t| t.as_secs())
}

fn epoch_grant(grant: &str, epoch: Epoch) -> String {
    format!("{grant}/{epoch}")
}

/// The grant for an `epoch` of the task whose own grant is `task`, if there is one. Fails if
/// another grant has its name: that does not make it one of the task.
fn find_epoch<'a>(
    grants: &'a [GrantStatus],
    task: &str,
    epoch: Epoch,
) -> Result<Option<&'a GrantStatus>> {
    let jti = epoch_grant(task, epoch);
    let found = grants.iter().find(|g| g.grant.jti == jti);
    if found.is_some_and(|g| g.grant.parent_jti.as_deref() != Some(task)) {
        return Err(unmeasurable(format!(
            "grant {jti} was not made from {task}"
        )));
    }
    Ok(found)
}

/// Whether the epoch after `epoch` can have a grant. If there is one already, it cannot: no
/// name is used twice.
fn check_next(grants: &[GrantStatus], task: &str, epoch: Epoch) -> Result<()> {
    let next = epoch.next();
    match find_epoch(grants, task, next)? {
        None => Ok(()),
        Some(_) => {
            let jti = epoch_grant(task, next);
            Err(unmeasurable(format!(
                "grant {jti} was made before its epoch"
            )))
        }
    }
}

/// The grant for worker `number` of an epoch, which are counted from 1. `epoch` is the name of
/// the grant of that. No other grant is ever made for a worker.
fn worker_grant(spec: &TaskSpec, epoch: &str, number: u32, cost_cap: u64) -> WagGrant {
    WagGrant {
        jti: format!("{epoch}/{number}"),
        parent_jti: Some(epoch.into()),
        tool_scopes: spec.tools.clone(),
        reversibility: Reversibility::Irreversible,
        exp_unix: NEVER,
        cost_cap_micro_usd: cost_cap,
    }
}

/// How many workers were granted something in an epoch, whose own grant is `epoch`.
///
/// Others can make grants from that, too, and these are no attempts. Those of workers are
/// numbered without a gap, and are what [`worker_grant`] makes of what an attempt may cost.
fn count_attempts(grants: &[GrantStatus], spec: &TaskSpec, epoch: &str) -> u32 {
    let is_there = |number: &u32| {
        let wanted = worker_grant(spec, epoch, *number, 0);
        let found = grants.iter().find(|g| g.grant.jti == wanted.jti);
        found.is_some_and(|g| {
            let cost_cap = g.grant.cost_cap_micro_usd;
            let wanted = WagGrant {
                cost_cap_micro_usd: cost_cap,
                ..wanted
            };
            cost_cap <= spec.attempt_cost && g.grant == wanted
        })
    };
    (1..).take_while(is_there).count() as u32
}

/// The grant that a task is submitted with, which is the only one that is ever made for a
/// submission.
fn task_grant(spec: &TaskSpec, jti: &str) -> WagGrant {
    WagGrant {
        jti: jti.into(),
        parent_jti: Some(ROOT_GRANT.into()),
        tool_scopes: spec.tools.clone(),
        reversibility: Reversibility::Irreversible,
        exp_unix: NEVER,
        cost_cap_micro_usd: spec.budget,
    }
}

/// End a submission that has not got to the first epoch of its task, if there is one with the
/// grant `jti`, and give back what is left of that.
///
/// Whose a grant is follows from the canon, which says that there was going to be one, and
/// from what it is. Somebody else may have taken the name before the submission could: then
/// the grant is not the one that it would have made, and is left alone, like every other one
/// that the canon says nothing about.
fn withdraw(ledger: &WagLedger, canon: &mut Canon, jti: &str) -> Result<()> {
    let Some(spec) = canon.state().unfinished.get(jti) else {
        return Ok(());
    };
    let expected = task_grant(spec, jti);
    if ledger.grants()?.iter().any(|g| g.grant == expected) {
        abandon(ledger, jti)?;
    }
    Ok(canon.write(Record::Withdrawn { jti: jti.into() })?)
}

/// Give back what is left of a grant for a task that has never got to its first epoch. If it
/// is the root, or was made from anything else, no task ever had it, and there is nothing to
/// give back.
fn abandon(ledger: &WagLedger, grant: &str) -> Result<()> {
    let grants = ledger.grants()?;
    let is_it = |g: &&GrantStatus| {
        g.grant.jti == grant && g.grant.parent_jti.as_deref() == Some(ROOT_GRANT)
    };
    let Some(found) = grants.iter().find(is_it) else {
        return Ok(());
    };
    revoke(ledger, grant, None)?;
    if !found.settled {
        ledger.settle(grant)?;
    }
    Ok(())
}

/// Reasons are for people. Those of others may be of any length.
fn shortened(why: &str) -> String {
    why.chars().take(1000).collect()
}

/// Where the ledger ends now, which is to be noted in the place of what was `noted` last.
/// Fails if that is not in it any more: a longer ledger may still be another one, in which
/// something is missing that was spent, and once its end is noted, nobody would find out.
///
/// The file is read once for both, so it cannot be replaced in between.
fn later_head(ledger: &WagLedger, noted: Option<LedgerHead>) -> Result<LedgerHead, WagError> {
    let (records, head) = ledger.export()?;
    let Some(noted) = noted else {
        return Ok(head);
    };
    let mut lines = records.split(|&b| b == b'\n');
    let line = usize::try_from(noted.seq).ok().and_then(|n| lines.nth(n));
    // Each line has the number and the hash of its record, besides the rest of it.
    let found = line.and_then(|line| serde_json::from_slice::<LedgerHead>(line).ok());
    match found == Some(noted) {
        true => Ok(head),
        false => Err(WagError::Unmeasurable {
            detail: format!(
                "the ledger no longer contains record {}, which it had before",
                noted.seq
            ),
        }),
    }
}

/// Note what has become of a call, and what was spent until now.
fn write_operation(
    canon: &mut Canon,
    ledger: &WagLedger,
    id: Sha256Digest,
    operation: Operation,
) -> Result<()> {
    let ledger = later_head(ledger, canon.state().ledger)?;
    Ok(canon.write(Record::Operation {
        id,
        operation,
        ledger,
    })?)
}

fn unmeasurable(why: impl std::fmt::Display) -> SupervisorError {
    SupervisorError::Unmeasurable(why.to_string())
}

/// Close all grants made from that of a task, but not itself, and not those for `except`.
/// What was spent stays spent.
///
/// Which those are is what the ledger says about their parents. A name can be like that of a
/// task without being of it.
fn revoke(ledger: &WagLedger, task: &str, except: Option<Epoch>) -> Result<()> {
    let kept = except.map(|epoch| epoch_grant(task, epoch));
    let grants = ledger.grants()?;
    let mut children: BTreeMap<&str, Vec<&GrantStatus>> = BTreeMap::new();
    for grant in &grants {
        if let Some(parent) = &grant.grant.parent_jti {
            children.entry(parent).or_default().push(grant);
        }
    }
    let mut of_task = children.remove(task).unwrap_or_default();
    let mut next = 0;
    while let Some(parent) = of_task.get(next) {
        let made = children.remove(parent.grant.jti.as_str());
        of_task.extend(made.unwrap_or_default());
        next += 1;
    }
    // Each comes after the one that it was made from, which can only be closed after it.
    for grant in of_task.into_iter().rev() {
        if !grant.settled && Some(&grant.grant.jti) != kept.as_ref() {
            ledger.settle(&grant.grant.jti)?;
        }
    }
    Ok(())
}

/// Tasks name files, too.
fn check_name(name: &str) -> Result<()> {
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    if name.is_empty() || name.len() > 64 || !name.bytes().all(is_plain) {
        let why = "the name of a task has up to 64 letters, digits, - and _";
        return Err(ActionableRefusal::new(RefusalCode::InvalidRequest, why).into());
    }
    Ok(())
}

/// Each worker gets all services as its tools, for which their names have to be different,
/// and no longer than a machine can say.
fn check_services(services: &[Arc<dyn ExternalService>]) -> Result<()> {
    let mut names = BTreeSet::new();
    for service in services {
        let name = service.name();
        let why = if name.len() as u64 > MAX_TOOL_NAME {
            format!("the name of a service has up to {MAX_TOOL_NAME} bytes")
        } else if !names.insert(name) {
            format!("there are two services with the name {name}")
        } else {
            continue;
        };
        return Err(ActionableRefusal::new(RefusalCode::InvalidRequest, why).into());
    }
    Ok(())
}

impl Supervisor {
    /// Start from nothing, in `config.root`, which must not exist.
    pub fn create(config: Config) -> Result<Self> {
        check_services(&config.services)?;
        fs::create_dir(&config.root)?;
        let config = Self::prepare(config)?;
        let dir = config.root.join("canon");
        fs::create_dir(&dir)?;
        fs::create_dir(dir.join("gates"))?;
        fs::create_dir(dir.join("snapshots"))?;
        let (attestor, bundle) = Attestor::create().map_err(unmeasurable)?;
        fs::write(dir.join("signing.sealed"), bundle)?;
        let sealer: Arc<dyn Sealer> = Arc::new(attestor);
        let ledger = WagLedger::create(dir.join("wag.jsonl"))?;
        let scopes = config.services.iter().map(|s| s.name().to_owned());
        let root = WagGrant {
            jti: ROOT_GRANT.into(),
            parent_jti: None,
            tool_scopes: scopes.collect(),
            reversibility: Reversibility::Irreversible,
            exp_unix: NEVER,
            cost_cap_micro_usd: config.budget,
        };
        ledger.issue_root(root, now_unix())?;
        let store = BlobStore::open(dir.join("objects"))?;
        let text = |text: &str| store.put(text.as_bytes(), MediaType::text());
        let purpose = Purpose {
            task: TaskId::new("management").expect("it is well-formed"),
            objective: text("decide what is to be done next")?,
            constraints: text("only the host does it")?,
        };
        let path = dir.join("management.log");
        let management = DoneGate::create(&path, sealer.clone(), store.clone(), purpose)?;
        let mut canon = Canon::create(&dir.join("canon.log"), sealer.clone())?;
        canon.write(Record::Ledger(ledger.head()?))?;
        let tasks = BTreeMap::new();
        Self::new(config, sealer, ledger, store, management, canon, tasks)
    }

    /// Go on where an earlier supervisor has stopped, or has crashed. `anchor` is what
    /// [`Self::anchor`] has returned last; [`Self::watermark`] is what there is if nobody
    /// has noted that.
    ///
    /// Fails if anything on the disk is not what it was, or older than it should be. Calls
    /// of services that were about to be made count as [unknown](Outcome::Unknown): the
    /// services are asked about them, and what they cannot tell holds the task. What was
    /// granted to workers that are gone is returned, and so is what was granted to a task that
    /// has not begun. Grants that others have made with [`Self::ledger`] stay as they are.
    pub fn open(mut config: Config, anchor: LedgerHead) -> Result<Self> {
        check_services(&config.services)?;
        config.root = config.root.canonicalize()?;
        let dir = config.root.join("canon");
        let bundle = fs::read(dir.join("signing.sealed"))?;
        let sealer: Arc<dyn Sealer> = Arc::new(Attestor::open(&bundle).map_err(unmeasurable)?);
        let mut canon = Canon::open(&dir.join("canon.log"), sealer.clone(), anchor)?;
        let ledger = WagLedger::open(dir.join("wag.jsonl"))?;
        // It may be longer, if the supervisor has crashed before it could note that.
        let noted = canon.state().ledger;
        ledger.verify_extends(&noted.ok_or_else(|| unmeasurable("no ledger was noted"))?)?;
        let store = BlobStore::open(dir.join("objects"))?;
        let open = |path: PathBuf, noted: Option<LedgerHead>| -> Result<DoneGate> {
            let end = Journal::watermark(&path)?;
            let gate = DoneGate::open(&path, sealer.clone(), store.clone(), Some(end))?;
            match noted.is_none_or(|head| gate.extends(&head)) {
                true => Ok(gate),
                false => Err(unmeasurable(format!("{} was put back", path.display()))),
            }
        };
        let management = open(dir.join("management.log"), canon.state().management)?;

        let crashed: Vec<_> = canon.state().operations.iter().collect();
        let crashed: Vec<_> = crashed
            .into_iter()
            .filter(|(_, o)| o.outcome == Outcome::Firing)
            .map(|(&id, o)| (id, o.clone()))
            .collect();
        for (id, mut operation) in crashed {
            operation.outcome = Outcome::Unknown("the supervisor has crashed meanwhile".into());
            write_operation(&mut canon, &ledger, id, operation)?;
        }
        let mut tasks = BTreeMap::new();
        for (name, book) in canon.state().tasks.clone() {
            let path = dir.join("gates").join(&name);
            // It has crashed between noting a task and noting its first epoch, whose grant may
            // be there already. That is seen to below.
            if book.gate.is_none() {
                continue;
            }
            let gate = open(path, book.gate)?;
            let mut task = Task::new(book.spec, gate, book.grant);
            (task.is_parked, task.park_at) = (book.is_parked, book.park_at);
            let snapshots = dir.join("snapshots");
            let recorded = |saved| Snapshot::recorded(&name, saved, &snapshots, &store);
            task.snapshots = book.snapshots.iter().map(recorded).collect();
            tasks.insert(name, task);
        }
        // Grants of tasks are noted before they are made. One that is not is of somebody else,
        // who may still need it: only what a submission has left behind is given back.
        let unfinished: Vec<_> = canon.state().unfinished.keys().cloned().collect();
        for jti in unfinished {
            withdraw(&ledger, &mut canon, &jti)?;
        }
        // Only now, when all of it is locked and is what it was.
        let config = Self::prepare(config)?;
        let supervisor = Self::new(config, sealer, ledger, store, management, canon, tasks)?;
        supervisor.0.recover()?;
        let names: Vec<_> = supervisor.0.books().tasks.keys().cloned().collect();
        for name in names {
            supervisor.0.release_known(&name)?;
            supervisor.0.hold_unknown(&name)?;
        }
        Ok(supervisor)
    }

    fn prepare(mut config: Config) -> Result<Config> {
        config.root = config.root.canonicalize()?;
        let domains = config.root.join("domains");
        // Nobody uses what is left of the last ones: domains end with their supervisor.
        let _ = fs::remove_dir_all(&domains);
        fs::create_dir(&domains)?;
        let kernel = config.root.join("kernel.elf");
        fs::write(&kernel, &config.kernel)?;
        Ok(config)
    }

    fn new(
        config: Config,
        sealer: Arc<dyn Sealer>,
        ledger: WagLedger,
        store: BlobStore,
        management: DoneGate,
        canon: Canon,
        tasks: BTreeMap<String, Task>,
    ) -> Result<Self> {
        let launcher = Launcher {
            program: config.program.canonicalize()?,
            root: config.root.clone(),
            kernel: config.root.join("kernel.elf"),
            workers: config.workers.clone(),
        };
        let killed = canon.state().killed.is_some();
        Ok(Self(Arc::new(Core {
            launcher,
            dir: config.root.join("canon"),
            kernel: Sha256Digest::of(&config.kernel),
            ledger,
            store,
            sealer,
            management,
            killed: AtomicBool::new(killed),
            closing: AtomicBool::new(false),
            domains: Mutex::default(),
            books: Mutex::new(Books {
                canon,
                tasks,
                next_run: 0,
                shown: String::new(),
                alive: BTreeSet::new(),
                management: Management::default(),
            }),
            changed: Condvar::new(),
            config,
        })))
    }

    /// Where the canonical journal ends, which changes for as long as anything runs. Keep it
    /// where nobody can put it back together with the files.
    pub fn anchor(&self) -> LedgerHead {
        self.0.books().canon.head()
    }

    /// The anchor that is next to the journal in `root`.
    pub fn watermark(root: &std::path::Path) -> Result<LedgerHead> {
        Ok(Journal::watermark(&root.join("canon").join("canon.log"))?)
    }

    /// Start with a task. With `park_at`, its workers are not run any further once they
    /// have saved themselves under that label.
    pub fn submit(&self, spec: TaskSpec, mission: &Mission, park_at: Option<&str>) -> Result<()> {
        check_name(&spec.name)?;
        if spec.strategies > MAX_STRATEGIES {
            // The controller could not be told that one of the others has failed.
            let why = format!("a task has up to {MAX_STRATEGIES} strategies");
            return Err(ActionableRefusal::new(RefusalCode::InvalidRequest, why).into());
        }
        let core = &self.0;
        let purpose = core.purpose(&spec.name, mission)?;
        let mut books = core.books();
        core.check_running()?;
        // Names of files may be the same whatever the case.
        let is_same = |name: &String| name.eq_ignore_ascii_case(&spec.name);
        if books.tasks.keys().any(is_same) {
            let why = "there is a task of this name";
            return Err(ActionableRefusal::new(RefusalCode::AlreadyExists, why).into());
        }
        // An earlier submission may have ended before it was complete. No grant is used twice.
        let grants = core.ledger.grants()?;
        // Neither is one whose epochs would have the names of others.
        let is_free = |jti: &String| {
            let is_taken = |name: &str| {
                let rest = name.strip_prefix(jti.as_str());
                rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            };
            !grants.iter().any(|g| is_taken(&g.grant.jti))
        };
        let others = (2u64..).map(|n| format!("{}~{n}", spec.name));
        let mut jtis = std::iter::once(spec.name.clone()).chain(others);
        let jti = jtis
            .find(is_free)
            .expect("there are more names than grants");
        // The canon first: whatever happens from here on, it is known whose the grant is.
        let noted = spec.clone();
        books.canon.write(match jti == spec.name {
            true => Record::Task(noted),
            false => Record::Submission {
                spec: noted,
                jti: jti.clone(),
            },
        })?;
        let submitted = core.begin_task(&mut books.canon, spec, jti.clone(), purpose, park_at);
        let task = submitted.inspect_err(|_| {
            // If this fails, it is done after the next start.
            let _ = withdraw(&core.ledger, &mut books.canon, &jti);
            let _ = core.note_ledger_in(&mut books.canon);
        })?;
        books.tasks.insert(task.spec.name.clone(), task);
        drop(books);
        core.changed.notify_all();
        Ok(())
    }

    /// Go on in a new epoch. Everybody who works on the task is stopped, and has no rights
    /// any more. If it `is_parked`, nobody starts until [`Self::unpark`].
    ///
    /// This can fail when the Done Gate is in the new epoch already, for instance because that
    /// cannot be noted. The last one is over all the same, with everybody who worked in it, and
    /// nobody starts in the new one before it is noted. If the gate could not note it, the
    /// rights of the last one are gone all the same: whoever starts next begins another epoch.
    pub fn advance_epoch(&self, task: &str, is_parked: bool) -> Result<Epoch> {
        self.0
            .change_epoch(task, is_parked, |gate| gate.advance_epoch())
    }

    /// Like [`Self::advance_epoch`], with another purpose. What was made for the last one
    /// does not count for this one, but is not forgotten.
    pub fn change_purpose(&self, task: &str, mission: &Mission, is_parked: bool) -> Result<Epoch> {
        let purpose = self.0.purpose(task, mission)?;
        self.0
            .change_epoch(task, is_parked, |gate| gate.change_purpose(purpose))
    }

    /// Let the controller go on with a task that is parked, and do not park it again.
    pub fn unpark(&self, task: &str) -> Result<()> {
        let mut books = self.0.books();
        books.task(task)?;
        books.park(task, false, None)?;
        drop(books);
        self.0.changed.notify_all();
        Ok(())
    }

    /// Go on with a worker that was saved, as an attempt of the current epoch, with a new
    /// grant.
    ///
    /// It gets new rights, so this is refused unless what it was going to do is still
    /// wanted: the purpose must be the one that it was started for, the task neither done
    /// nor held, everything known that has happened for it outside, and nobody may work on
    /// it, least of all the machine that was saved.
    ///
    /// If the checkpoint turns out to be damaged or gone, the worker goes on from the latest
    /// one before it that is intact, see [`Report::from`] and [`Report::refused`]. If there
    /// is none, the attempt has failed.
    ///
    /// The task is not parked any more then. If that cannot be noted, or there is no grant for
    /// the worker, it stays parked where it was, also after a restart, and nobody goes on.
    pub fn resume(&self, snapshot: &Snapshot) -> Result<()> {
        let core = &self.0;
        let mut books = core.books();
        core.check_running()?;
        let is_alive = books.alive.contains(snapshot.identity.execution().as_str());
        let task = books.task(&snapshot.task)?;
        let state = task.gate.state();
        state.check_running()?;
        let snapshot = &task.issued(snapshot)?;
        if state.purpose_version != snapshot.purpose_version {
            let why = "it was saved while it worked for a purpose that was replaced";
            return Err(ActionableRefusal::new(RefusalCode::StaleEpoch, why)
                .at(state.epoch)
                .into());
        }
        if state.accepted.is_some() {
            let why = "the task is done";
            return Err(ActionableRefusal::new(RefusalCode::AlreadyCommitted, why).into());
        }
        let is_idle = task.running.is_empty() && !is_alive;
        let cost_cap = task.spec.attempt_cost;
        if !is_idle {
            let why = "the original or somebody else works on it";
            return Err(ActionableRefusal::new(RefusalCode::WrongState, why).into());
        }
        books.check_not_held(&snapshot.task)?;
        let start = Start::Saved(Box::new(snapshot.clone()), snapshot.identity.resume());
        core.launch(&mut books, &snapshot.task, start, cost_cap)?;
        Ok(())
    }

    /// Put a worker back to an earlier state and let it do what it wants. It gets nothing
    /// that it does not have: its grant is the one it had then, and it does not count as an
    /// attempt. Returns how it went. If the checkpoint is damaged, an earlier one is used, as
    /// in [`Self::resume`].
    pub fn restore(&self, snapshot: &Snapshot, how: Return) -> Result<Report> {
        let core = &self.0;
        let (epoch, identity, snapshot, kills) = {
            let mut books = core.books();
            core.check_running()?;
            core.finish_epoch(&mut books, &snapshot.task)?;
            let task = books.task(&snapshot.task)?;
            let (current, snapshot) = (task.gate.state().epoch, task.issued(snapshot)?);
            let (epoch, identity) = match how {
                Return::Rewound => (current, snapshot.identity.rewind()),
                Return::Unnoticed => (snapshot.epoch, snapshot.identity.resume()),
            };
            // Once it is settled, it stays so, and nobody can do anything with it.
            if how == Return::Unnoticed && !core.ledger.status(&snapshot.grant)?.settled {
                let why = "the original may still work with its grant";
                return Err(ActionableRefusal::new(RefusalCode::WrongState, why).into());
            }
            (epoch, identity, snapshot, core.kills())
        };
        let snapshot = &snapshot;
        let job = Job {
            task: snapshot.task.clone(),
            epoch,
            grant: snapshot.grant.clone(),
            purpose_version: snapshot.purpose_version,
            start: Start::Saved(Box::new(snapshot.clone()), identity),
            may_park: false,
            kills,
        };
        let report = core.clone().work(job);
        core.hold_unknown(&snapshot.task)?;
        core.note_gate(&snapshot.task);
        Ok(report)
    }

    /// The operator has found out what has become of a call whose outcome was unknown:
    /// `Some` output if it was performed. The task goes on once this was the last one that
    /// it was held for.
    pub fn resolve(&self, operation: &Sha256Digest, output: Option<Vec<u8>>) -> Result<()> {
        let core = &self.0;
        let find = |books: &Books| {
            let known = books.canon.state().operations.get(operation).cloned();
            let why = "there is no such call, or it is known what has become of it";
            known
                .filter(|o| o.outcome.is_open())
                .ok_or_else(|| ActionableRefusal::new(RefusalCode::NotFound, why))
        };
        let name = find(&core.books())?.task;
        // Not while the call is still being made, or a service is asked about it.
        let turn = core.effects_of(&name)?;
        let _turn = turn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut books = core.books();
        let mut known = find(&books)?;
        known.outcome = match output {
            Some(output) => Outcome::performed(output),
            None => Outcome::NotPerformed("the operator says so".into()),
        };
        write_operation(&mut books.canon, &core.ledger, *operation, known)?;
        let is_held = books.hold(&name) == Some(HoldReason::OutcomeUnknown);
        if is_held && core.unknown(&books, &name)? == 0 {
            books.canon.write(Record::Released { task: name })?;
        }
        drop(books);
        core.changed.notify_all();
        Ok(())
    }

    /// Stop everything, now. No machine can prevent or undo this, and it still holds after
    /// a restart. Only [`Self::release`] ends it.
    pub fn kill(&self, reason: &str) -> Result<()> {
        let core = &self.0;
        // A longer one could not be noted, and nobody would know of this after a restart.
        let reason = shortened(reason);
        // First what does not take any time, and cannot fail. Once the list is locked, all
        // that have a process are in it, and nobody else gets one any more.
        core.killed.store(true, SeqCst);
        let killers = core.domains().killers(|_| true);
        killers.iter().for_each(Killer::kill);
        let mut books = core.books();
        // A release may have come in between, and somebody may have started since. From here
        // on, there is none before this is complete. Threads that have not started their
        // machine yet may take longer to notice than it takes to release this. They are not
        // in the list, but began with an earlier number, and get no machine any more.
        core.killed.store(true, SeqCst);
        let killers = {
            let mut domains = core.domains();
            domains.kills += 1;
            domains.killers(|_| true)
        };
        killers.iter().for_each(Killer::kill);
        books.management.is_wanted = false;
        books.canon.write(Record::Killed(Some(reason.clone())))?;
        core.management.stop(&reason)?;
        for task in books.tasks.values() {
            task.gate.stop(&reason)?;
        }
        drop(books);
        core.changed.notify_all();
        Ok(())
    }

    /// End what [`Self::kill`] has begun. The management machine has to be started again.
    pub fn release(&self) -> Result<()> {
        let core = &self.0;
        let mut books = core.books();
        core.management.release()?;
        for task in books.tasks.values() {
            task.gate.release()?;
        }
        books.canon.write(Record::Killed(None))?;
        core.killed.store(false, SeqCst);
        drop(books);
        core.changed.notify_all();
        Ok(())
    }

    pub fn is_killed(&self) -> bool {
        self.0.killed.load(SeqCst)
    }

    pub fn status(&self, task: &str) -> Result<Status> {
        self.0.books().status(task)
    }

    /// Wait until `is_done` holds, for at most `timeout`. Returns the last status.
    ///
    /// Nothing is locked while `is_done` runs, so it can ask for more than the status.
    pub fn wait(
        &self,
        task: &str,
        timeout: Duration,
        is_done: impl Fn(&Status) -> bool,
    ) -> Result<Status> {
        let end = deadline(timeout);
        // Something may change while `is_done` looks at what was, and nobody waits then.
        const AT_MOST: Duration = Duration::from_millis(10);
        loop {
            let status = self.0.books().status(task)?;
            if is_done(&status) {
                return Ok(status);
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(status);
            }
            let books = self.0.books();
            drop(self.0.changed.wait_timeout(books, left.min(AT_MOST)));
        }
    }

    /// How the workers of a task went, in the order in which they have ended.
    pub fn reports(&self, task: &str) -> Result<Vec<Report>> {
        Ok(self.0.books().task(task)?.reports.clone())
    }

    /// Everything that was learned about a task, with failures.
    pub fn experiences(&self, task: &str) -> Result<Vec<Sealed<ExperienceAtom>>> {
        Ok(self.0.books().task(task)?.gate.experiences())
    }

    pub fn receipts(&self, task: &str) -> Result<Vec<Sealed<Receipt>>> {
        Ok(self.0.books().task(task)?.gate.receipts())
    }

    /// All calls of services for a task, by the name of the operation.
    pub fn operations(&self, task: &str) -> Vec<(Sha256Digest, Operation)> {
        let books = self.0.books();
        let all = books.canon.state().operations.iter();
        all.filter(|(_, o)| o.task == task)
            .map(|(&id, o)| (id, o.clone()))
            .collect()
    }

    /// What was granted, reserved and spent.
    ///
    /// Whoever makes a grant with this has to settle it, too. It is not that of a task, even if
    /// it has the name of one, so the supervisor neither uses nor settles it, not even after a
    /// restart. That does not hold for one that is made from a grant of a task: it ends with
    /// the epoch. It does not count as an attempt, but must not have the name that a worker's
    /// would have, which is that of the grant of the epoch, a slash and a number.
    pub fn ledger(&self) -> &WagLedger {
        &self.0.ledger
    }

    /// All machines that run now.
    pub fn domains(&self) -> Vec<DomainInfo> {
        let domains = self.0.domains();
        domains.all.values().map(|(info, _)| info.clone()).collect()
    }

    /// The number of the management machine that is in charge, and how many were replaced
    /// because they had crashed or hung.
    pub fn instance(&self) -> (u64, u64) {
        let books = self.0.books();
        (books.canon.state().instance, books.management.replaced)
    }

    /// How many orders of machines that were not in charge any more were refused.
    pub fn superseded_orders(&self) -> u64 {
        self.0.books().management.superseded_orders
    }

    /// What a management machine that has ended has printed.
    pub fn management_output(&self, instance: u64) -> Option<String> {
        let books = self.0.books();
        books.management.outputs.get(&instance).cloned()
    }

    /// Why nobody is in charge, if the supervisor has given up on that.
    pub fn management_failure(&self) -> Option<String> {
        self.0.books().management.failure.clone()
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.0.closing.store(true, SeqCst);
        // Like the kill switch.
        let killers = self.0.domains().killers(|_| true);
        killers.iter().for_each(Killer::kill);
        self.0.changed.notify_all();
        // Files are locked until the last thread is gone.
        let end = Instant::now() + Duration::from_secs(10);
        while Arc::strong_count(&self.0) > 1 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Task {
    fn new(spec: TaskSpec, gate: DoneGate, grant: String) -> Self {
        Self {
            spec,
            gate,
            grant,
            effects: Arc::default(),
            running: BTreeSet::new(),
            attempts: 0,
            judgments: BTreeMap::new(),
            is_reconciled: false,
            is_parked: false,
            park_at: None,
            refused: 0,
            snapshots: Vec::new(),
            reports: Vec::new(),
        }
    }

    /// Its gate is in another epoch. Nothing that is known about the last one counts for it.
    fn forget_epoch(&mut self) {
        self.running.clear();
        self.attempts = 0;
        self.judgments.clear();
        self.is_reconciled = false;
        self.refused = 0;
    }

    /// The snapshot as this supervisor has made it for this task. One of another supervisor
    /// has other rights and another objective, whatever the names of its tasks are.
    fn issued(&self, snapshot: &Snapshot) -> Refusable<Snapshot> {
        let is_it = |s: &&Snapshot| {
            s.path.file_name() == snapshot.path.file_name()
                && (s.id, s.epoch, s.purpose_version)
                    == (snapshot.id, snapshot.epoch, snapshot.purpose_version)
                && (&s.label, &s.grant, &s.identity)
                    == (&snapshot.label, &snapshot.grant, &snapshot.identity)
        };
        let known = self.snapshots.iter().find(is_it).cloned();
        let why = "no worker of this task was saved like this";
        known.ok_or_else(|| ActionableRefusal::new(RefusalCode::IdentityMismatch, why))
    }
}

impl Books {
    /// Note whether a task is parked, and then have it so.
    fn park(&mut self, name: &str, is_parked: bool, park_at: Option<String>) -> Result<()> {
        self.note_parking(name, is_parked, &park_at)?;
        let task = self.task(name)?;
        (task.is_parked, task.park_at) = (is_parked, park_at);
        Ok(())
    }

    /// Only the canon knows then. The caller has to have it so.
    fn note_parking(
        &mut self,
        name: &str,
        is_parked: bool,
        park_at: &Option<String>,
    ) -> Result<(), GateError> {
        let noted = &self.canon.state().tasks[name];
        let is_noted = (noted.is_parked, &noted.park_at) == (is_parked, park_at);
        // What has come of a worker that was about to go on has to be noted in any case.
        if is_noted && noted.resuming.is_none() {
            return Ok(());
        }
        #[cfg(test)]
        if NO_PARKING.get() || NO_COMPLETION.get() {
            return Err(GateError::Unreadable("nothing can be written".into()));
        }
        self.canon.write(Record::Parking {
            task: name.into(),
            is_parked,
            park_at: park_at.clone(),
        })
    }

    /// Note that a worker of a parked task is about to go on with `grant`. As long as
    /// [`Self::note_parking`] has not said what has come of that, the task stays parked.
    fn note_resuming(&mut self, name: &str, grant: &str) -> Result<(), GateError> {
        #[cfg(test)]
        if NO_PARKING.get() {
            return Err(GateError::Unreadable("nothing can be written".into()));
        }
        self.canon.write(Record::Resuming {
            task: name.into(),
            grant: grant.into(),
        })
    }

    /// Note that a candidate is about to be judged, so that nobody forgets how often that
    /// was tried.
    fn count_judgment(&mut self, name: &str, ticket: Sha256Digest) -> Refusable<()> {
        self.task(name)?;
        self.canon.write(Record::Judging {
            task: name.into(),
            ticket,
        })?;
        *self.task(name)?.judgments.entry(ticket).or_default() += 1;
        Ok(())
    }

    pub(crate) fn task(&mut self, name: &str) -> Refusable<&mut Task> {
        let missing = || ActionableRefusal::new(RefusalCode::NotFound, "there is no such task");
        self.tasks.get_mut(name).ok_or_else(missing)
    }

    fn hold(&self, name: &str) -> Option<HoldReason> {
        let task = &self.tasks[name];
        let epoch = task.gate.state().epoch;
        let (held, reason) = self.canon.state().tasks.get(name)?.hold?;
        (held == epoch).then_some(reason)
    }

    /// Nobody gets new rights for a task that is held, whoever asks for them.
    fn check_not_held(&self, name: &str) -> Refusable<()> {
        match self.hold(name) {
            None => Ok(()),
            Some(HoldReason::OutcomeUnknown) => refuse(
                RefusalCode::OutcomeUnknown,
                "it is held: nobody knows what has happened outside",
            ),
            Some(_) => refuse(RefusalCode::WrongState, "it is held"),
        }
    }

    fn status(&self, name: &str) -> Result<Status> {
        let missing = || ActionableRefusal::new(RefusalCode::NotFound, "there is no such task");
        let task = self.tasks.get(name).ok_or_else(missing)?;
        let state = task.gate.state();
        let phase = match (state.accepted, self.hold(name)) {
            (Some(artifact), _) => Phase::Accepted(artifact),
            (None, Some(reason)) => Phase::Held(reason),
            _ if task.is_parked && task.running.is_empty() => Phase::Parked,
            _ => Phase::Open,
        };
        Ok(Status {
            epoch: state.epoch,
            phase,
            running: task.running.len(),
            attempts: task.attempts,
            snapshots: task.snapshots.clone(),
        })
    }

    /// The next task about which there is something to decide, after the one shown last.
    fn to_decide(&self) -> Option<String> {
        let is_open = |(name, task): &(&String, &Task)| {
            let state = task.gate.state();
            state.accepted.is_none()
                && state.stopped.is_none()
                && !task.is_parked
                && task.running.is_empty()
                && self.hold(name).is_none()
        };
        let later = (
            std::ops::Bound::Excluded(self.shown.clone()),
            std::ops::Bound::Unbounded,
        );
        let mut order = self.tasks.range(later).chain(self.tasks.iter());
        order.find(is_open).map(|(name, _)| name.clone())
    }

    /// Calls of the current epoch, or that its purpose needs, of which nobody knows whether
    /// they have happened; and whether all that it needs have.
    fn effects(&self, name: &str, mission: &Mission) -> (u32, bool) {
        let epoch = self.tasks[name].gate.state().epoch;
        let operations = &self.canon.state().operations;
        let needed = mission.effects.iter();
        let needed: BTreeSet<_> = needed
            .map(|(tool, payload)| operation_id(name, tool, payload))
            .collect();
        let is_open = |(id, o): &(&Sha256Digest, &Operation)| {
            o.outcome.is_open() && (needed.contains(id) || (o.task == name && o.epoch == epoch))
        };
        let open = operations.iter().filter(is_open).count();
        let is_done = |id| {
            let operation = operations.get(id);
            operation.is_some_and(|o| o.outcome.output().is_some())
        };
        (open as u32, needed.iter().all(is_done))
    }
}

#[cfg(test)]
thread_local! {
    /// Whether the host has no threads left for what this one wants to start.
    static NO_THREADS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether nothing can be noted about what this one parks or does not park any more.
    static NO_PARKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The same, but it can still be noted that a worker is about to go on.
    static NO_COMPLETION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether no epoch can be noted.
    static NO_EPOCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Until when the next mission that this one wants to know takes to be read.
    static READ_UNTIL: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// Have a thread do `work` with what it is given. If it is never given anything, it ends.
///
/// The host may have no threads left. This is to be found out first, before anything is
/// granted or noted. A [`Run`] is only given to a thread that is there: one that is dropped
/// together with a thread that never was would wait for the books, which are locked by
/// whoever wanted to start it.
pub(crate) fn background<T: Send + 'static>(
    work: impl FnOnce(T) + Send + 'static,
) -> Refusable<mpsc::Sender<T>> {
    #[cfg(test)]
    if NO_THREADS.get() {
        return refuse(RefusalCode::ResourceLimit, "the host has no thread for it");
    }
    let (give, given) = mpsc::channel();
    let wait = move || {
        if let Ok(given) = given.recv() {
            work(given);
        }
    };
    match std::thread::Builder::new().spawn(wait) {
        Ok(_) => Ok(give),
        Err(error) => refuse(
            RefusalCode::ResourceLimit,
            format!("the host has no thread for it: {error}"),
        ),
    }
}

/// Gives back what is left of the grant of a worker when it is dropped, which also happens
/// if the thread of the worker panics.
struct Settling {
    core: Arc<Core>,
    grant: String,
}

impl Drop for Settling {
    fn drop(&mut self) {
        // If that fails, it stays reserved, and is not spent.
        let _ = self.core.ledger.settle(&self.grant);
        // If this fails, the next record about money says so.
        let _ = self.core.note_ledger();
    }
}

/// Counts as something that runs for a task until it is dropped.
pub(crate) struct Run {
    core: Arc<Core>,
    task: String,
    number: u64,
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Ok(task) = self.core.books().task(&self.task) {
            task.running.remove(&self.number);
        }
        self.core.changed.notify_all();
    }
}

/// Counts as an execution that may still have a process until it is dropped.
pub(crate) struct Alive {
    core: Arc<Core>,
    execution: String,
}

impl Drop for Alive {
    fn drop(&mut self) {
        self.core.books().alive.remove(&self.execution);
        self.core.changed.notify_all();
    }
}

/// Is in the list of domains until it is dropped, which has to be after the domain.
pub(crate) struct Listed {
    core: Arc<Core>,
    number: u64,
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.core.domains().all.remove(&self.number);
        self.core.changed.notify_all();
    }
}

impl Core {
    pub(crate) fn books(&self) -> MutexGuard<'_, Books> {
        // Records are written before anything that they are about changes.
        self.books.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn check_running(&self) -> Refusable<()> {
        match self.killed.load(SeqCst) || self.closing.load(SeqCst) {
            true => refuse(RefusalCode::KillSwitchEngaged, "everything was stopped"),
            false => Ok(()),
        }
    }

    pub(crate) fn domains(&self) -> MutexGuard<'_, Domains> {
        self.domains.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How often the kill switch was pulled. Whoever is about to begin something notes this
    /// while the books are locked in which that is permitted.
    pub(crate) fn kills(&self) -> u64 {
        self.domains().kills
    }

    /// Whether nobody has stopped what began when there were `kills`, even if that was
    /// released again.
    pub(crate) fn check_since(&self, kills: u64) -> Refusable<()> {
        self.check_running()?;
        self.domains().check_kills(kills)
    }

    /// Start a domain, and wait for its machine.
    ///
    /// It is in the list from the moment that it has a process, long before anything of its
    /// guest runs. If the kill switch was pulled since there were `kills`, there is no
    /// process, even if it was released again; if it is pulled later, it finds this one,
    /// whether the machine boots, hangs or works.
    pub(crate) fn start(
        self: &Arc<Self>,
        role: VmRole,
        task: Option<&str>,
        kills: u64,
    ) -> io::Result<(Listed, Domain)> {
        // It has as much time as any domain has to start.
        self.start_by(role, task, kills, deadline(Duration::MAX))
    }

    /// Like [`Self::start`], for a machine that has to be there by `end`. If that is over
    /// before it has a process, it gets none.
    pub(crate) fn start_by(
        self: &Arc<Self>,
        role: VmRole,
        task: Option<&str>,
        kills: u64,
        end: Instant,
    ) -> io::Result<(Listed, Domain)> {
        let prepared = Prepared::new(&self.launcher, role)?;
        let (listed, mut domain) = {
            let mut domains = self.domains();
            self.check_running().map_err(io::Error::other)?;
            domains.check_kills(kills).map_err(io::Error::other)?;
            let domain = prepared.spawn_by(end)?;
            domains.last += 1;
            let number = domains.last;
            let info = DomainInfo {
                role,
                pid: domain.killer().pid(),
                task: task.map(Into::into),
                is_ready: false,
            };
            let entry = (info, domain.killer().clone());
            domains.all.insert(number, entry);
            let core = self.clone();
            (Listed { core, number }, domain)
        };
        self.changed.notify_all();
        domain.boot_by(end)?;
        if let Some((info, _)) = self.domains().all.get_mut(&listed.number) {
            info.is_ready = true;
        }
        self.changed.notify_all();
        Ok((listed, domain))
    }

    pub(crate) fn alive(self: &Arc<Self>, execution: &str) -> Alive {
        self.books().alive.insert(execution.into());
        Alive {
            core: self.clone(),
            execution: execution.into(),
        }
    }

    /// Note how far the ledger is, if that is not known yet, so that it cannot be put back
    /// unnoticed, not even within an epoch. Whatever changes it is followed by this, or by
    /// another record that says the same. Fails if it is not the one that was noted before.
    pub(crate) fn note_ledger(&self) -> Refusable<()> {
        self.note_ledger_in(&mut self.books().canon)
    }

    /// While the books are locked, so that heads are noted in their order.
    fn note_ledger_in(&self, canon: &mut Canon) -> Refusable<()> {
        let head = later_head(&self.ledger, canon.state().ledger);
        let head = head.map_err(|e| ActionableRefusal::from(&e))?;
        if canon.state().ledger != Some(head) {
            canon.write(Record::Ledger(head))?;
        }
        Ok(())
    }

    pub(crate) fn purpose_version(&self, task: &str) -> Refusable<u64> {
        Ok(self.books().task(task)?.gate.state().purpose_version)
    }

    fn purpose(&self, task: &str, mission: &Mission) -> Result<Purpose> {
        let objective = mission.encode();
        if objective.len() > MAX_OBJECTIVE {
            let why = "the objective is too long";
            return Err(ActionableRefusal::new(RefusalCode::InvalidRequest, why).into());
        }
        let constraints = b"tools only by grant; irreversible effects once";
        Ok(Purpose {
            task: TaskId::new(task).map_err(unmeasurable)?,
            objective: self.store.put(&objective, MediaType::octets())?,
            constraints: self.store.put(constraints, MediaType::text())?,
        })
    }

    pub(crate) fn mission(&self, purpose: &Purpose) -> Refusable<Mission> {
        #[cfg(test)]
        if let Some(until) = READ_UNTIL.take() {
            while Instant::now() < until {
                std::thread::sleep(until.saturating_duration_since(Instant::now()));
            }
        }
        let read = self.store.get(&purpose.objective);
        let bytes = read.map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        Ok(Mission::decode(&bytes)?)
    }

    /// Everything that a task needs, once the canon knows about it and its grant.
    fn begin_task(
        &self,
        canon: &mut Canon,
        spec: TaskSpec,
        jti: String,
        purpose: Purpose,
        park_at: Option<&str>,
    ) -> Result<Task> {
        let name = spec.name.clone();
        if let Some(label) = park_at {
            canon.write(Record::Parking {
                task: name.clone(),
                is_parked: false,
                park_at: Some(label.into()),
            })?;
        }
        let made = self
            .ledger
            .allocate_child(task_grant(&spec, &jti), now_unix());
        if let Err(WagError::DuplicateGrant { .. }) = &made {
            // Somebody else has taken the name since it was chosen, so there is nothing of this
            // submission to give back, whatever that grant is like.
            canon.write(Record::Withdrawn { jti: jti.clone() })?;
        }
        made?;
        let path = self.dir.join("gates").join(&name);
        // Of a submission that was not complete: there is no task of this name.
        for left in [path.clone(), path.with_extension("head")] {
            match fs::remove_file(left) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        let gate = DoneGate::create(&path, self.sealer.clone(), self.store.clone(), purpose)?;
        let mut task = Task::new(spec, gate, jti);
        task.park_at = park_at.map(Into::into);
        self.begin_epoch(canon, &mut task)?;
        Ok(task)
    }

    /// Give the task a grant for the epoch that its gate is in, and note that epoch.
    ///
    /// The grant may be there already, if that is as far as it got before a crash. Then it has
    /// to be the very one that would be made now, with all that the task has left.
    fn begin_epoch(&self, canon: &mut Canon, task: &mut Task) -> Result<()> {
        let epoch = task.gate.state().epoch;
        let name = &task.spec.name;
        let grants = self.ledger.grants()?;
        let earlier = find_epoch(&grants, &task.grant, epoch)?;
        let left = self.ledger.status(&task.grant)?.available_micro_usd();
        let has = earlier.map_or(0, |g| g.grant.cost_cap_micro_usd);
        let grant = WagGrant {
            jti: epoch_grant(&task.grant, epoch),
            parent_jti: Some(task.grant.clone()),
            tool_scopes: task.spec.tools.clone(),
            reversibility: Reversibility::Irreversible,
            exp_unix: NEVER,
            cost_cap_micro_usd: left.saturating_add(has),
        };
        match earlier {
            None => self.ledger.allocate_child(grant, now_unix())?,
            Some(earlier) if !earlier.settled && earlier.grant == grant => {}
            Some(_) => {
                let why = format!("grant {} is not what its epoch needs", grant.jti);
                return Err(unmeasurable(why));
            }
        }
        #[cfg(test)]
        if NO_EPOCH.get() {
            return Err(GateError::Unreadable("nothing can be written".into()).into());
        }
        let ledger = later_head(&self.ledger, canon.state().ledger)?;
        canon.write(Record::Epoch {
            task: name.clone(),
            epoch,
            gate: task.gate.head(),
            ledger,
        })?;
        Ok(())
    }

    /// If the epoch that a task is in could not begin when the last one ended, because it had
    /// no grant or could not be noted, have it begin now. Whoever starts anything in it, or
    /// commits what was made in it, does this first: what the canon says about an epoch is
    /// forgotten once the next one is noted, so nothing may be noted about one that is not.
    ///
    /// The last one may also have lost its rights without the gate having got any further. Then
    /// nobody can do anything in it, and the next one begins, as after a restart. Only a task
    /// that is held stays as it is: to begin another epoch would end that.
    fn finish_epoch(&self, books: &mut Books, name: &str) -> Refusable<()> {
        let epoch = books.task(name)?.gate.state().epoch;
        let is_held = books.hold(name).is_some();
        let Books { canon, tasks, .. } = books;
        let is_noted = canon.state().tasks[name].epoch == epoch;
        let task = tasks.get_mut(name).expect("it was there");
        let begins = match is_noted {
            true if is_held => return Ok(()),
            true => self.leave_revoked(task),
            false if is_held => Ok(true),
            // It may have lost its rights before it was noted. Then the next one begins.
            false => self.leave_revoked(task).map(|_| true),
        };
        let begun = begins.and_then(|begins| match begins {
            true => self.begin_epoch(canon, task),
            false => Ok(()),
        });
        begun.map_err(|e| {
            ActionableRefusal::unmeasurable(format!("the epoch cannot begin: {e}")).at(epoch)
        })
    }

    /// If the rights of the epoch that a task is in are gone, have its gate be in the next one.
    /// Returns whether that was so.
    fn leave_revoked(&self, task: &mut Task) -> Result<bool> {
        let epoch = task.gate.state().epoch;
        let grants = self.ledger.grants()?;
        if !find_epoch(&grants, &task.grant, epoch)?.is_some_and(|g| g.settled) {
            return Ok(false);
        }
        check_next(&grants, &task.grant, epoch)?;
        // The rest of them, if it was not all that was revoked.
        revoke(&self.ledger, &task.grant, None)?;
        task.gate.advance_epoch()?;
        task.forget_epoch();
        Ok(true)
    }

    fn change_epoch(
        self: &Arc<Self>,
        name: &str,
        is_parked: bool,
        change: impl FnOnce(&DoneGate) -> Result<Epoch, GateError>,
    ) -> Result<Epoch> {
        // Whatever is being done outside is done under the old epoch, and noted as such.
        let turn = self.effects_of(name)?;
        let _turn = turn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut books = self.books();
        self.check_running()?;
        let killers = self.domains().killers(|d| d.task.as_deref() == Some(name));
        let task = books.task(name)?;
        let park_at = task.park_at.clone();
        // If the next epoch could not have a grant, this one goes on. One that is there
        // already would be closed with the others, and no name is used twice.
        let epoch = task.gate.state().epoch;
        check_next(&self.ledger.grants()?, &task.grant, epoch)?;
        // Whatever becomes of the rest, nobody starts who should not.
        if is_parked {
            books.park(name, true, park_at.clone())?;
        }
        let Books { canon, tasks, .. } = &mut *books;
        let task = tasks.get_mut(name).expect("it was there");
        // First the rights, then the epoch: at no time are there old rights in a new one.
        revoke(&self.ledger, &task.grant, None)?;
        let changed = change(&task.gate);
        // From here on, nothing returns before the domains have ended: nobody in them has any
        // rights. Neither does anything that is known about the last epoch count for the one
        // that the gate is in, whether that can begin now or only later, see `finish_epoch`.
        let mut begun = Ok(());
        if changed.is_ok() {
            task.forget_epoch();
            begun = self.begin_epoch(canon, task);
            if begun.is_ok() {
                begun = books.park(name, is_parked, park_at);
            }
        }
        drop(books);
        killers.iter().for_each(Killer::kill);
        // The purpose may still need a call of which nobody knows.
        let held = match changed.is_ok() {
            true => self.hold_unknown_in_turn(name).map(drop),
            false => Ok(()),
        };
        self.changed.notify_all();
        let epoch = changed?;
        begun?;
        held?;
        Ok(epoch)
    }

    /// After a restart: bring to an end what was interrupted.
    fn recover(&self) -> Result<()> {
        let mut books = self.books();
        let Books { canon, tasks, .. } = &mut *books;
        for (name, task) in tasks {
            let (mut epoch, noted) = (task.gate.state().epoch, canon.state().tasks[name].epoch);
            if epoch < noted {
                let why = format!("the epoch of {name} is {epoch}, and was {noted}");
                return Err(unmeasurable(why));
            }
            let grants = self.ledger.grants()?;
            // It has crashed when the rights of this epoch were gone already, but the next
            // one had not begun yet. Nobody can do anything in this one any more. As in
            // `finish_epoch`, a task that is held stays as it is: another epoch would end that.
            let is_over = find_epoch(&grants, &task.grant, epoch)?.is_some_and(|g| g.settled);
            let hold = canon.state().tasks[name].hold;
            let is_held = hold.is_some_and(|(held, _)| held == epoch);
            if is_over && !is_held {
                check_next(&grants, &task.grant, epoch)?;
                epoch = task.gate.advance_epoch()?;
            }
            let jti = epoch_grant(&task.grant, epoch);
            task.attempts = count_attempts(&grants, &task.spec, &jti);
            // It has crashed while the epoch changed, or not.
            revoke(&self.ledger, &task.grant, Some(epoch))?;
            // One that is over cannot begin any more, so if it is held, there is nothing to note.
            if epoch > noted && !(is_over && is_held) {
                self.begin_epoch(canon, task)?;
            }
            // It has crashed while a worker was about to go on. That one has no grant any more,
            // if it ever had one, and the task is still parked where it was.
            let book = &canon.state().tasks[name];
            if book.resuming.is_some() {
                let (is_parked, park_at) = (book.is_parked, book.park_at.clone());
                canon.write(Record::Parking {
                    task: name.clone(),
                    is_parked,
                    park_at,
                })?;
            }
            task.judgments = canon.state().tasks[name].judgments.clone();
            let is_stopped = task.gate.state().stopped.is_some();
            match &canon.state().killed {
                Some(why) if !is_stopped => task.gate.stop(why)?,
                None if is_stopped => task.gate.release()?,
                _ => {}
            }
            // It may have crashed before it could note what its gate has last. From here on,
            // others see that, so it must not be put back to before it.
            let gate = task.gate.head();
            if canon.state().tasks[name].gate != Some(gate) {
                canon.write(Record::Gate {
                    task: name.clone(),
                    gate,
                })?;
            }
        }
        let is_stopped = self.management.state().stopped.is_some();
        match &canon.state().killed {
            Some(why) if !is_stopped => self.management.stop(why)?,
            None if is_stopped => self.management.release()?,
            _ => {}
        }
        self.note_ledger_in(canon)?;
        Ok(())
    }

    // Effects.

    pub(crate) fn effects_of(&self, task: &str) -> Refusable<Arc<Mutex<()>>> {
        Ok(self.books().task(task)?.effects.clone())
    }

    /// Whether `epoch` is the current one of the task, and nobody has stopped it.
    pub(crate) fn check_current(&self, task: &str, epoch: Epoch) -> Refusable<()> {
        self.check_current_in(&mut self.books(), task, epoch)
    }

    fn check_current_in(&self, books: &mut Books, task: &str, epoch: Epoch) -> Refusable<()> {
        self.check_running()?;
        let state = books.task(task)?.gate.state();
        state.check_running()?;
        state.check_epoch(epoch)
    }

    pub(crate) fn outcome(&self, id: &Sha256Digest) -> Option<Outcome> {
        let books = self.books();
        let operation = books.canon.state().operations.get(id)?;
        Some(operation.outcome.clone())
    }

    /// Call a service. The caller has the turn, and has charged for it. That it is about to
    /// happen is on the disk before it does. Nothing happens for a worker that began before
    /// the kill switch was pulled, see [`Self::check_since`], or whose time is over at `end`.
    pub(crate) fn perform(
        &self,
        service: &dyn ExternalService,
        (task, epoch, grant): (&str, Epoch, &str),
        kills: u64,
        end: Instant,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, String> {
        let id = operation_id(task, service.name(), payload);
        let mut operation = Operation {
            task: task.into(),
            epoch,
            tool: service.name().into(),
            payload: Sha256Digest::of(payload),
            grant: grant.into(),
            outcome: Outcome::Firing,
        };
        let note = |books: &mut Books, operation: &Operation| {
            let canon = &mut books.canon;
            write_operation(canon, &self.ledger, id, operation.clone()).map_err(|e| e.to_string())
        };
        {
            // Whoever pulls the kill switch either prevents this record, or comes after it.
            let mut books = self.books();
            self.check_since(kills).map_err(|e| e.to_string())?;
            check_time(end).map_err(|e| e.to_string())?;
            note(&mut books, &operation)?;
        }
        // To note it takes time, too.
        if let Err(late) = check_time(end) {
            operation.outcome = Outcome::NotPerformed(late.to_string());
            note(&mut self.books(), &operation)?;
            return Err(late.to_string());
        }
        let result = service.perform(&id.to_string(), payload);
        operation.outcome = match &result {
            Ok(output) => Outcome::performed(output.clone()),
            Err(CallError::Refused(why)) => Outcome::NotPerformed(shortened(why)),
            Err(CallError::Unknown(why)) => Outcome::Unknown(shortened(why)),
        };
        // If this fails, the record says that it was about to happen, and nobody knows.
        note(&mut self.books(), &operation)?;
        result.map_err(|e| e.to_string())
    }

    // Orders.

    /// The bus has checked this already. But that was before the books were locked.
    pub(crate) fn check_instance(&self, books: &Books, instance: u64) -> Refusable<()> {
        let current = books.canon.state().instance;
        if instance != current {
            let why = format!("management machine {instance} was replaced by {current}");
            return Err(ActionableRefusal::new(RefusalCode::StaleEpoch, why).at(Epoch(current)));
        }
        Ok(())
    }

    /// Say what there is to decide, or that there is nothing for the next `wait_ms`.
    ///
    /// A task whose mission cannot be read is held, and the others go on. If nothing can be
    /// said for another reason, that does not count as an answer, so the supervisor gives up
    /// at some point if no management machine ever gets one.
    ///
    /// For a machine that was started when there were `kills`, everything is stopped once the
    /// kill switch was pulled after that, even if it was released since.
    pub(crate) fn next(&self, instance: u64, kills: u64, wait_ms: u32) -> Refusable<Vec<u8>> {
        let end = Instant::now() + Duration::from_millis(u64::from(wait_ms).min(1000));
        let mut books = self.books();
        loop {
            self.check_instance(&books, instance)?;
            let situation = |task| Situation {
                instance,
                is_killed: self.check_since(kills).is_err(),
                task,
            };
            if self.check_since(kills).is_err() {
                books.management.barren = 0;
                return Ok(situation(None).encode());
            }
            if let Some(name) = books.to_decide() {
                books.shown.clone_from(&name);
                let state = books.tasks[&name].gate.state();
                let Ok(mission) = self.mission(&state.purpose) else {
                    // Nobody knows what it needs done outside, so nobody knows whether that
                    // has happened either.
                    self.hold(&mut books, &name, state.epoch, HoldReason::OutcomeUnknown)?;
                    self.changed.notify_all();
                    continue;
                };
                self.finish_epoch(&mut books, &name)?;
                let view = self.view(&books, &name, &mission)?;
                books.management.barren = 0;
                return Ok(situation(Some(view)).encode());
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                books.management.barren = 0;
                return Ok(situation(None).encode());
            }
            let waited = self.changed.wait_timeout(books, left);
            books = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    fn view(&self, books: &Books, name: &str, mission: &Mission) -> Refusable<TaskView> {
        let task = &books.tasks[name];
        let state = task.gate.state();
        let (unknown, is_done) = books.effects(name, mission);
        // Failures that were established for the purpose that they claim to be about. An
        // artifact that was made for another one says nothing about its strategy.
        let (mut failed, mut failed_before) = (0u64, 0u64);
        for atom in task.gate.experiences() {
            let experience = atom.value.experience();
            let digest = experience.decision.assumptions_digest;
            // Only the digest is sealed, so other contents say nothing.
            let claims = fs::read(self.store.path(&digest)).ok();
            let claims = claims.filter(|c| Sha256Digest::of(c) == digest);
            let claims = claims.and_then(|c| Claims::decode(&c).ok());
            let Some(claims) = claims.filter(|c| c.purpose == experience.purpose_id) else {
                continue;
            };
            if atom.value.verdict() != Verdict::Fail || claims.strategy >= MAX_STRATEGIES {
                continue;
            }
            match claims.purpose == state.purpose.id() {
                true => failed |= 1 << claims.strategy,
                false => failed_before |= 1 << claims.strategy,
            }
        }
        // A verified one without its effects cannot be accepted, but another attempt can
        // still add them.
        let mut candidates = task.gate.candidates();
        candidates.retain(|(_, _, verdict)| match verdict {
            Verdict::Fail => false,
            Verdict::Pass => is_done || unknown > 0,
            Verdict::Unmeasurable | Verdict::NotRun => true,
        });
        let judgments = |ticket: &Sha256Digest| task.judgments.get(ticket).copied().unwrap_or(0);
        // One that can be accepted, or else the one that was judged least.
        candidates.sort_by_key(|(ticket, _, verdict)| {
            (*verdict != Verdict::Pass, judgments(ticket), *ticket)
        });
        let candidate = candidates.first();
        let grant = self.ledger.status(&epoch_grant(&task.grant, state.epoch));
        let budget = grant.map_err(|e| ActionableRefusal::from(&e))?;
        Ok(TaskView {
            name: name.into(),
            epoch: state.epoch,
            is_stopped: state.stopped.is_some(),
            is_accepted: state.accepted.is_some(),
            is_held: books.hold(name).is_some(),
            is_running: !task.running.is_empty(),
            is_reconciled: task.is_reconciled,
            attempts_left: task.spec.attempts.saturating_sub(task.attempts),
            strategies: task.spec.strategies,
            failed,
            failed_before,
            budget: budget.available_micro_usd(),
            attempt_cost: task.spec.attempt_cost,
            unknown,
            candidate: candidate.map(|(ticket, _, verdict)| (*ticket, *verdict, judgments(ticket))),
        })
    }

    /// Carry out an order, if it is one of the machine in charge, for the current epoch, and
    /// permitted. The kill switch must not have been pulled since there were `kills`, which
    /// is when that machine was started. It leaves the instance as it is, so after a release
    /// only this tells an order from before it.
    ///
    /// All of that is checked while the books are locked, and they stay locked until what
    /// was ordered is in them. An instance is replaced under the same lock, so an order is
    /// either carried out before that, or refused.
    pub(crate) fn obey(
        self: &Arc<Self>,
        instance: u64,
        kills: u64,
        name: &str,
        epoch: Epoch,
        order: Order,
    ) -> Refusable<Vec<u8>> {
        let result = self.carry_out(instance, kills, name, epoch, order);
        // An order for another epoch says nothing about how this one goes, whichever of the
        // two has come first. Neither does one that came after the kill switch.
        use RefusalCode::{KillSwitchEngaged, StaleEpoch};
        let is_obsolete = matches!(&result,
            Err(e) if matches!(e.refusal_code, StaleEpoch | KillSwitchEngaged));
        let mut books = self.books();
        if books.canon.state().instance == instance
            && self.check_since(kills).is_ok()
            && let Ok(task) = books.task(name)
            && task.gate.state().epoch == epoch
            && !is_obsolete
        {
            task.refused = match &result {
                Ok(_) => 0,
                Err(_) => task.refused + 1,
            };
            let is_open = task.gate.state().accepted.is_none();
            if task.refused >= MAX_REFUSED && is_open {
                task.refused = 0;
                // The reason that there is already says more.
                if books.hold(name).is_none() {
                    let _ = self.hold(&mut books, name, epoch, HoldReason::Unmanageable);
                }
            }
        }
        drop(books);
        self.changed.notify_all();
        result
    }

    fn carry_out(
        self: &Arc<Self>,
        instance: u64,
        kills: u64,
        name: &str,
        epoch: Epoch,
        order: Order,
    ) -> Refusable<Vec<u8>> {
        // These two do something outside or for good, so nobody else may in the meantime.
        let turn = match order {
            Order::Commit(_) | Order::Reconcile => Some(self.effects_of(name)?),
            _ => None,
        };
        let _turn = turn
            .as_ref()
            .map(|turn| turn.lock().unwrap_or_else(PoisonError::into_inner));
        let mut books = self.books();
        self.check_instance(&books, instance)?;
        self.check_since(kills)?;
        let task = books.task(name)?;
        let state = task.gate.state();
        state.check_running()?;
        state.check_epoch(epoch)?;
        if state.accepted.is_some() {
            return refuse(RefusalCode::AlreadyCommitted, "the task is done");
        }
        let is_idle = task.running.is_empty() && !task.is_parked;
        let strategies = task.spec.strategies;
        if !is_idle {
            return refuse(
                RefusalCode::WrongState,
                "somebody works on it, or it is parked",
            );
        }
        books.check_not_held(name)?;
        match order {
            Order::Launch { strategy, cost_cap } => {
                if strategy >= strategies {
                    return refuse(RefusalCode::InvalidRequest, "there is no such strategy");
                }
                // If the epoch was over already, the order is not for the one that begins now.
                self.finish_epoch(&mut books, name)?;
                books.task(name)?.gate.state().check_epoch(epoch)?;
                self.launch(&mut books, name, Start::Fresh { strategy }, cost_cap)?;
                Ok(Vec::new())
            }
            Order::Judge(ticket) => {
                let task = books.task(name)?;
                if !task.gate.candidates().iter().any(|(t, _, _)| *t == ticket) {
                    return refuse(RefusalCode::NotFound, "there is no such candidate");
                }
                let gate = task.gate.clone();
                let thread = background(move |run: Run| {
                    let core = run.core.clone();
                    core.judge(&run.task, &gate, &ticket, kills);
                    core.note_gate(&run.task);
                })?;
                books.count_judgment(name, ticket)?;
                // It waits for this, so it is there to take it.
                let _ = thread.send(self.run(&mut books, name));
                Ok(Vec::new())
            }
            Order::Commit(ticket) => {
                let receipt = self.commit_in(&mut books, name, epoch, None, &ticket)?;
                Ok(receipt.0.to_vec())
            }
            Order::Hold(reason) => {
                self.hold(&mut books, name, epoch, reason)?;
                Ok(Vec::new())
            }
            Order::Reconcile => {
                drop(books);
                let counts = self.reconcile_in_turn(name, |books| {
                    self.check_instance(books, instance)?;
                    self.check_since(kills)?;
                    self.check_current_in(books, name, epoch)
                })?;
                Ok(counts.iter().flat_map(|n| n.to_le_bytes()).collect())
            }
        }
    }

    fn run(self: &Arc<Self>, books: &mut Books, task: &str) -> Run {
        books.next_run += 1;
        let number = books.next_run;
        if let Ok(task) = books.task(task) {
            task.running.insert(number);
        }
        Run {
            core: self.clone(),
            task: task.into(),
            number,
        }
    }

    /// Start a worker with a grant of its own, which is a part of that of the epoch.
    ///
    /// This is the only way to a new grant, for orders and for the operator, so whatever
    /// forbids one is checked here.
    ///
    /// A task whose worker goes on from where it was saved is not parked any more. That this is
    /// about to happen is noted before there is a grant: each of those counts as an attempt for
    /// good, and there is none if nothing can be noted. That it has happened is noted only once
    /// the grant is there. Whatever fails or crashes in between, the canon says all the time
    /// that the task is parked, and where.
    fn launch(
        self: &Arc<Self>,
        books: &mut Books,
        name: &str,
        start: Start,
        cost_cap: u64,
    ) -> Refusable<()> {
        books.task(name)?;
        books.check_not_held(name)?;
        // By the canon, and not by what anybody says about it or has done about it.
        if self.unknown(books, name)? > 0 {
            let why = "nobody knows whether everything outside has happened";
            return refuse(RefusalCode::OutcomeUnknown, why);
        }
        self.finish_epoch(books, name)?;
        let task = books.task(name)?;
        let state = task.gate.state();
        let epoch = state.epoch;
        let purpose_version = match &start {
            Start::Fresh { .. } => state.purpose_version,
            Start::Saved(snapshot, _) => snapshot.purpose_version,
        };
        if task.attempts >= task.spec.attempts {
            return refuse(RefusalCode::ResourceLimit, "there are no attempts left");
        }
        if cost_cap > task.spec.attempt_cost {
            return refuse(
                RefusalCode::BudgetExceeded,
                "an attempt may not cost that much",
            );
        }
        let thread = background(|(job, run): (Job, Run)| {
            let core = run.core.clone();
            let kills = job.kills;
            let settling = Settling {
                core: core.clone(),
                grant: job.grant.clone(),
            };
            let report = core.clone().work(job);
            drop(settling);
            if let Ok(task) = core.books().task(&run.task) {
                task.reports.push(report);
            }
            // It still counts as running, so nobody can order anything in between. If this
            // fails, nothing is started either: the canon says that something is unknown.
            if core.hold_unknown(&run.task).unwrap_or(true) {
                core.learn(&run.task, kills);
            }
            core.note_gate(&run.task);
        })?;
        let parent = epoch_grant(&task.grant, epoch);
        let grant = worker_grant(&task.spec, &parent, task.attempts + 1, cost_cap);
        let jti = grant.jti.clone();
        let was_saved = matches!(start, Start::Saved(..));
        let (was_parked, park_at) = (task.is_parked, task.park_at.clone());
        let unparks = was_saved && (was_parked || park_at.is_some());
        if unparks {
            books.note_resuming(name, &jti)?;
        }
        let allocated = self.ledger.allocate_child(grant, now_unix());
        let mut granted = allocated.map_err(|e| ActionableRefusal::from(&e));
        if granted.is_ok() {
            books.task(name)?.attempts += 1;
            granted = self.note_ledger_in(&mut books.canon);
            if granted.is_ok() && unparks {
                let noted = books.note_parking(name, false, &None);
                granted = noted.map_err(ActionableRefusal::from);
            }
            if granted.is_err() {
                let _ = self.ledger.settle(&jti);
                // If this fails, the next record about money says so.
                let _ = self.note_ledger_in(&mut books.canon);
            }
        }
        if let Err(error) = granted {
            if unparks {
                // It is still noted that it is parked, so it does not matter if this fails: it
                // is done after the next start then, or when the task is parked the next time.
                let _ = books.note_parking(name, was_parked, &park_at);
            }
            return Err(error);
        }
        let task = books.task(name)?;
        if was_saved {
            (task.is_parked, task.park_at) = (false, None);
        }
        // The next worker may cause what nobody has asked the services about yet.
        task.is_reconciled = false;
        let job = Job {
            task: name.into(),
            epoch,
            grant: jti,
            purpose_version,
            start,
            may_park: true,
            kills: self.kills(),
        };
        // It waits for this, so it is there to take it.
        let _ = thread.send((job, self.run(books, name)));
        Ok(())
    }

    /// The state that the same worker was in when it was saved the last time before
    /// `snapshot`, for the case that this one is damaged.
    ///
    /// Whoever gets that one instead must not get anything with it that was not asked for.
    /// So it has to be of the same machine, with the same rights and for the same purpose.
    /// If the machine `is_new`, which means that it gets a new grant, its original must have
    /// ended, as [`Supervisor::resume`] demands. Otherwise it keeps the grant that it had,
    /// so the earlier state has to be of the same grant and epoch.
    pub(crate) fn earlier(&self, snapshot: &Snapshot, is_new: bool) -> Refusable<Option<Snapshot>> {
        let mut books = self.books();
        let alive = books.alive.clone();
        let all = &books.task(&snapshot.task)?.snapshots;
        let Some(end) = all.iter().position(|s| s.path == snapshot.path) else {
            return Ok(None);
        };
        let (is, was) = (&snapshot.identity, &all[..end]);
        let fits = |s: &&Snapshot| {
            s.identity.vm() == is.vm()
                && s.identity.may_commit() == is.may_commit()
                && s.identity.may_act_irreversibly() == is.may_act_irreversibly()
                && s.purpose_version == snapshot.purpose_version
                && match is_new {
                    true => !alive.contains(s.identity.execution().as_str()),
                    false => (&s.grant, s.epoch) == (&snapshot.grant, snapshot.epoch),
                }
        };
        Ok(was.iter().rfind(fits).cloned())
    }

    /// A worker was saved. Returns whether it is not to go on. Fails if it should be parked,
    /// but there is nothing that it could go on from later.
    ///
    /// It is parked only before `park_by`, if at all. That is decided once the books are
    /// locked, for which it may have had to wait. Nothing is noted for a worker that began
    /// before the kill switch was pulled, see [`Self::check_since`], and this fails.
    pub(crate) fn saved(
        &self,
        snapshot: Snapshot,
        park_by: Option<Instant>,
        kills: u64,
    ) -> io::Result<bool> {
        // Whoever pulls the kill switch either prevents this record, or comes after it.
        let mut books = self.books();
        if let Err(stopped) = self.check_since(kills) {
            let _ = fs::remove_file(&snapshot.path);
            return Err(io::Error::other(stopped));
        }
        let may_park = park_by.is_some_and(|end| Instant::now() < end);
        let Ok(task) = books.task(&snapshot.task) else {
            return Ok(true);
        };
        let parks = may_park && task.park_at.as_ref() == Some(&snapshot.label);
        // If the epoch has changed meanwhile, this is not about what goes on now.
        let is_parked = parks && task.gate.state().epoch == snapshot.epoch;
        let noted = books.canon.write(Record::Saved {
            task: snapshot.task.clone(),
            snapshot: Box::new(snapshot.record()),
            is_parked,
        });
        // One that nobody would know after a restart is none.
        if let Err(error) = noted {
            let _ = fs::remove_file(&snapshot.path);
            return match parks {
                true => Err(io::Error::other(format!("it cannot be parked: {error}"))),
                false => Ok(false),
            };
        }
        if let Ok(task) = books.task(&snapshot.task) {
            task.is_parked |= is_parked;
            task.snapshots.push(snapshot);
        }
        Ok(parks)
    }

    fn hold(
        &self,
        books: &mut Books,
        name: &str,
        epoch: Epoch,
        reason: HoldReason,
    ) -> Refusable<()> {
        books.canon.write(Record::Hold {
            task: name.into(),
            epoch,
            reason,
        })?;
        Ok(())
    }

    /// Note how far the gate of a task is, so that it cannot be put back unnoticed.
    fn note_gate(&self, name: &str) {
        self.note_gate_in(&mut self.books(), name);
    }

    fn note_gate_in(&self, books: &mut Books, name: &str) {
        if let Ok(task) = books.task(name) {
            let gate = task.gate.head();
            if books.canon.state().tasks[name].gate == Some(gate) {
                return;
            }
            // It is noted again later. Until then, only this record is missing.
            let _ = books.canon.write(Record::Gate {
                task: name.into(),
                gate,
            });
        }
    }

    /// Make a candidate final. Besides what the Done Gate demands, all that the purpose
    /// needs done outside has to have happened, for certain. Nothing is committed for a worker
    /// that began before the kill switch was pulled, see [`Self::check_since`], or whose time is
    /// over at `end`. It may have had to wait for all that is locked here, and for what has to
    /// be read before the gate is asked, so that is found out after both.
    pub(crate) fn commit(
        &self,
        name: &str,
        epoch: Epoch,
        kills: u64,
        end: Instant,
        ticket: &Sha256Digest,
    ) -> Refusable<Sha256Digest> {
        let turn = self.effects_of(name)?;
        let _turn = turn.lock().unwrap_or_else(PoisonError::into_inner);
        // Whoever pulls the kill switch either prevents the receipt, or comes after it.
        let mut books = self.books();
        self.check_since(kills)?;
        check_time(end)?;
        self.commit_in(&mut books, name, epoch, Some(end), ticket)
    }

    /// The books are locked from the first check until the receipt is written. With `end`, the
    /// gate is not asked for one after that.
    fn commit_in(
        &self,
        books: &mut Books,
        name: &str,
        epoch: Epoch,
        end: Option<Instant>,
        ticket: &Sha256Digest,
    ) -> Refusable<Sha256Digest> {
        self.check_current_in(books, name, epoch)?;
        let gate = books.task(name)?.gate.clone();
        // Whoever asks: a worker that was put back may be of the epoch that is held.
        if gate.state().accepted.is_none() {
            books.check_not_held(name)?;
            // If the epoch was over already, nothing of it is committed any more.
            self.finish_epoch(books, name)?;
            self.check_current_in(books, name, epoch)?;
        }
        let state = gate.state();
        let mission = self.mission(&state.purpose)?;
        let (unknown, is_done) = books.effects(name, &mission);
        // What the gate itself refuses, it refuses for its own reasons.
        let is_verified = matches!(gate.verdict(ticket), Ok((Verdict::Pass, _)));
        if is_verified && unknown > 0 {
            let why = "nobody knows whether everything outside has happened";
            return refuse(RefusalCode::OutcomeUnknown, why);
        }
        if is_verified && !is_done {
            let why = "not everything outside has happened";
            return refuse(RefusalCode::WrongState, why);
        }
        // To read the mission and to look at all calls takes time, too.
        end.map_or(Ok(()), check_time)?;
        let receipt = gate.commit(ticket)?;
        self.note_gate_in(books, name);
        self.changed.notify_all();
        Ok(receipt.value.id())
    }

    /// How many calls there are that matter for the task as it is now, and of which nobody
    /// knows whether they have happened.
    fn unknown(&self, books: &Books, name: &str) -> Refusable<u32> {
        let mission = self.mission(&books.tasks[name].gate.state().purpose)?;
        Ok(books.effects(name, &mission).0)
    }

    /// Ask the services what has become of calls whose outcome is unknown. Returns how many
    /// were performed, were not, and are still unknown.
    ///
    /// The caller has the turn. Services take their time, and the books are not locked
    /// meanwhile, so `may_write` decides anew each time that they are.
    fn reconcile_in_turn(
        &self,
        name: &str,
        may_write: impl Fn(&mut Books) -> Refusable<()>,
    ) -> Refusable<[u32; 3]> {
        let open: Vec<_> = {
            let books = self.books();
            let all = books.canon.state().operations.iter();
            all.filter(|(_, o)| o.task == name && o.outcome.is_open())
                .map(|(&id, o)| (id, o.clone()))
                .collect()
        };
        let mut counts = [0; 3];
        for (id, mut operation) in open {
            let services = &self.config.services;
            let service = services.iter().find(|s| s.name() == operation.tool);
            let answer = service.map_or(Lookup::Unknown, |s| s.lookup(&id.to_string()));
            let (n, outcome) = match answer {
                Lookup::Performed(output) => (0, Outcome::performed(output)),
                Lookup::NotPerformed => (1, Outcome::NotPerformed("the service says so".into())),
                Lookup::Unknown => {
                    counts[2] += 1;
                    continue;
                }
            };
            operation.outcome = outcome;
            let mut books = self.books();
            may_write(&mut books)?;
            write_operation(&mut books.canon, &self.ledger, id, operation)
                .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
            counts[n] += 1;
        }
        let mut books = self.books();
        may_write(&mut books)?;
        books.task(name)?.is_reconciled = true;
        Ok(counts)
    }

    /// If nobody knows what has happened outside for a task, ask the services, and hold the
    /// task if they do not know either. Returns whether it is held for that.
    ///
    /// The supervisor does this on its own whenever there can be something new that is
    /// unknown: after each worker, in each new epoch, and after a restart. No order is
    /// needed for it, and none can prevent it.
    fn hold_unknown(&self, name: &str) -> Refusable<bool> {
        let turn = self.effects_of(name)?;
        let _turn = turn.lock().unwrap_or_else(PoisonError::into_inner);
        self.hold_unknown_in_turn(name)
    }

    /// After a restart: end a hold for something unknown, if that is known by now, or a
    /// service can tell. The supervisor may have crashed right before it could do so.
    fn release_known(&self, name: &str) -> Result<()> {
        let turn = self.effects_of(name)?;
        let _turn = turn.lock().unwrap_or_else(PoisonError::into_inner);
        let is_known = |books: &Books| matches!(self.unknown(books, name), Ok(0));
        let mut books = self.books();
        if books.hold(name) != Some(HoldReason::OutcomeUnknown) {
            return Ok(());
        }
        if !is_known(&books) {
            drop(books);
            // What cannot be noted stays unknown.
            let _ = self.reconcile_in_turn(name, |_| Ok(()));
            books = self.books();
        }
        if is_known(&books) {
            let task = name.into();
            books.canon.write(Record::Released { task })?;
        }
        Ok(())
    }

    fn hold_unknown_in_turn(&self, name: &str) -> Refusable<bool> {
        {
            let books = self.books();
            if let Some(reason) = books.hold(name) {
                return Ok(reason == HoldReason::OutcomeUnknown);
            }
            // If that cannot be found out, it is not known either.
            if matches!(self.unknown(&books, name), Ok(0)) {
                return Ok(false);
            }
        }
        // What cannot be noted stays unknown.
        let _ = self.reconcile_in_turn(name, |_| Ok(()));
        let mut books = self.books();
        if matches!(self.unknown(&books, name), Ok(0)) {
            return Ok(false);
        }
        let epoch = books.task(name)?.gate.state().epoch;
        self.hold(&mut books, name, epoch, HoldReason::OutcomeUnknown)?;
        drop(books);
        self.changed.notify_all();
        Ok(true)
    }

    /// Have what was handed in for a task that is held judged, once. That it is held is no
    /// reason not to learn from it, and nobody can order it any more. This is still a part
    /// of what began when there were `kills`, and ends with that.
    fn learn(self: &Arc<Self>, name: &str, kills: u64) {
        let (gate, tickets) = {
            let mut books = self.books();
            if self.check_since(kills).is_err() {
                return;
            }
            let Ok(task) = books.task(name) else { return };
            let mut candidates = task.gate.candidates();
            candidates.retain(|(_, _, verdict)| *verdict == Verdict::NotRun);
            let gate = task.gate.clone();
            let mut tickets: Vec<_> = candidates.iter().map(|(ticket, _, _)| *ticket).collect();
            tickets.retain(|ticket| books.count_judgment(name, *ticket).is_ok());
            (gate, tickets)
        };
        for ticket in tickets {
            if self.check_since(kills).is_ok() {
                self.judge(name, &gate, &ticket, kills);
            }
        }
    }

    /// [`Self::fence_and`], and nothing else.
    #[cfg(test)]
    pub(crate) fn fence(&self, instance: u64, kills: u64) -> Result<Option<(u64, Vec<Killer>)>> {
        self.fence_and(instance, kills, |_| {})
    }

    /// Put another management machine in charge, unless `instance` is not in charge any more.
    /// This is on the disk before the next one starts. Returns its number, and all of those
    /// that it replaces and that have a process.
    ///
    /// Once it is in charge, and before anybody else can see that, `begin` changes what is
    /// known about these machines. If this fails, or there is no other one, nothing is changed.
    ///
    /// Fails if the kill switch was pulled since there were `kills`: the next one would get no
    /// process, and nobody would replace it.
    pub(crate) fn fence_and(
        &self,
        instance: u64,
        kills: u64,
        begin: impl FnOnce(&mut Management),
    ) -> Result<Option<(u64, Vec<Killer>)>> {
        let fenced = {
            let mut books = self.books();
            self.check_since(kills)?;
            let fenced = self.fence_all_in(&mut books, instance);
            if let Ok(Some(_)) = &fenced {
                begin(&mut books.management);
            }
            fenced
        };
        self.changed.notify_all();
        fenced
    }

    /// The same while the books are locked. Whoever waits for a change has to be told
    /// afterwards.
    pub(crate) fn fence_all_in(
        &self,
        books: &mut Books,
        instance: u64,
    ) -> Result<Option<(u64, Vec<Killer>)>> {
        let number = self.fence_in(books, instance)?;
        // While the books are still locked, so none in the list is a later one. An earlier
        // one that is not in there yet finds out that it was replaced once it has booted.
        let earlier = |number| {
            let killers = self.domains().killers(|d| d.role == VmRole::Management);
            (number, killers)
        };
        Ok(number.map(earlier))
    }

    /// While the books are locked. Whoever waits for a change has to be told afterwards.
    pub(crate) fn fence_in(&self, books: &mut Books, instance: u64) -> Result<Option<u64>> {
        if books.canon.state().instance != instance {
            return Ok(None);
        }
        self.check_running()?;
        let number = self.management.advance_epoch()?.0;
        books.canon.write(Record::Instance {
            number,
            gate: self.management.head(),
        })?;
        Ok(Some(number))
    }

    /// An execution is about to hand something in, which is what `submit` does. Its `attempt`
    /// is on the disk before the Done Gate has the candidate, so there is none of which nobody
    /// knows the grant. Nothing is taken from a worker that began before the kill switch was
    /// pulled, see [`Self::check_since`], or whose time is over at `end`. It may have had to
    /// wait for the books, so that is found out after that.
    pub(crate) fn submit_from(
        &self,
        task: &str,
        identity: &ExecutionIdentity,
        attempt: Attempt,
        kills: u64,
        end: Instant,
        submit: impl FnOnce() -> Refusable<Vec<u8>>,
    ) -> Refusable<Vec<u8>> {
        // Whoever pulls the kill switch either prevents all of this, or comes after it. So the
        // books stay locked until the gate has the candidate.
        let mut books = self.books();
        self.check_since(kills)?;
        check_time(end)?;
        let execution = identity.branch.execution().as_str();
        // The gate refuses what is of an earlier epoch.
        let is_current = books.task(task)?.gate.state().epoch == identity.epoch;
        let attempts = &books.canon.state().tasks[task].attempts;
        if is_current && !attempts.contains_key(execution) {
            books.canon.write(Record::Attempt {
                task: task.into(),
                execution: execution.into(),
                attempt,
            })?;
        }
        // To note it takes time, too.
        check_time(end)?;
        submit()
    }

    /// Note how long an execution took, if it has handed something in in this epoch.
    pub(crate) fn note_ended(&self, task: &str, report: &Report) {
        let mut books = self.books();
        let book = books.canon.state().tasks.get(task);
        if book.is_some_and(|b| b.attempts.contains_key(&report.execution)) {
            // If this fails, the time until it handed something in is still there.
            let _ = books.canon.write(Record::Attempt {
                task: task.into(),
                execution: report.execution.clone(),
                attempt: Attempt {
                    grant: report.grant.clone(),
                    duration_us: report.duration.as_micros() as u64,
                },
            });
        }
    }

    pub(crate) fn attempt_of(&self, task: &str, execution: &str) -> Refusable<Attempt> {
        let books = self.books();
        let book = books.canon.state().tasks.get(task);
        let attempt = book.and_then(|b| b.attempts.get(execution)).cloned();
        let why = "it was not noted whose grant the candidate was made with";
        attempt.ok_or_else(|| ActionableRefusal::unmeasurable(why))
    }

    pub(crate) fn cost_of(&self, grant: &str) -> Refusable<u64> {
        Ok(self.ledger.status(grant)?.spent_micro_usd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{Ending, Event, Stopped};
    use crate::domain::Format;
    use crate::ports::SubmitPort;
    use ivm_devices::bus::{BusDevice, Context};
    use ivm_devices::gate::{Candidate, GatePort, Judgment};
    use ivm_devices::wag::Policy;
    use ivm_devices::{GuestMemory, GuestMemoryMut, Shelf, VirtioTap};
    use ivm_proto::bus::{Finding, Function};
    use ivm_proto::intent::IntentFrame;
    use ivm_proto::{AgentId, BranchIdentity, ExecutionId};
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl ExternalService for Counter {
        fn name(&self) -> &str {
            "counter"
        }

        fn policy(&self) -> Policy {
            Policy {
                reversibility: Reversibility::Irreversible,
                cost_micro_usd: 0,
            }
        }

        fn perform(&self, _: &str, _: &[u8]) -> std::result::Result<Vec<u8>, CallError> {
            self.0.fetch_add(1, SeqCst);
            Ok(Vec::new())
        }
    }

    /// Its domains are processes that end at once, and never become machines.
    fn config(dir: &std::path::Path) -> Config {
        Config {
            root: dir.join("supervisor"),
            program: "/usr/bin/true".into(),
            kernel: b"none".to_vec(),
            workers: None,
            services: Vec::new(),
            budget: 1000,
            limits: Limits::default(),
        }
    }

    fn supervisor(dir: &std::path::Path) -> Supervisor {
        Supervisor::create(config(dir)).unwrap()
    }

    /// Submit `t`, which needs nothing outside.
    fn submit(supervisor: &Supervisor) {
        let mission = Mission {
            seed: [0; 32],
            rounds: 1,
            effects: Vec::new(),
        };
        let spec = TaskSpec {
            budget: 100,
            attempt_cost: 1,
            ..TaskSpec::named("t")
        };
        supervisor.submit(spec, &mission, None).unwrap();
    }

    /// Order a worker for `t` like a controller that was started when there were `kills`.
    fn launch(supervisor: &Supervisor, kills: u64) -> Refusable<Vec<u8>> {
        let order = Order::Launch {
            strategy: 0,
            cost_cap: 1,
        };
        let instance = supervisor.instance().0;
        supervisor.0.obey(instance, kills, "t", Epoch(1), order)
    }

    /// How the only worker of `t` has ended.
    fn ending(supervisor: &Supervisor) -> Ending {
        let plenty = Duration::from_secs(30);
        let status = supervisor.wait("t", plenty, |s| s.running == 0).unwrap();
        assert_eq!((status.running, status.attempts), (0, 1));
        let reports = supervisor.reports("t").unwrap();
        assert_eq!(reports.len(), 1);
        reports[0].ending.clone()
    }

    #[test]
    fn an_order_from_before_the_kill_switch_is_not_carried_out_after_a_release() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let core = &supervisor.0;
        let before = core.kills();
        let instance = supervisor.instance();
        // The order is on its way while all of this happens.
        supervisor.kill("enough").unwrap();
        supervisor.release().unwrap();
        assert_eq!(supervisor.instance(), instance);
        let grants = core.ledger.grants().unwrap().len();
        let hold = Order::Hold(HoldReason::Unmanageable);
        for refused in [
            launch(&supervisor, before),
            core.obey(instance.0, before, "t", Epoch(1), hold),
            core.obey(instance.0, before, "t", Epoch(1), Order::Reconcile),
        ] {
            let code = refused.unwrap_err().refusal_code;
            assert_eq!(code, RefusalCode::KillSwitchEngaged);
        }
        let status = supervisor.status("t").unwrap();
        assert_eq!((status.phase, status.attempts), (Phase::Open, 0));
        assert_eq!(core.ledger.grants().unwrap().len(), grants);
        // Control: one of a controller that was started since then is.
        launch(&supervisor, core.kills()).unwrap();
        assert!(matches!(ending(&supervisor), Ending::Failed(_)));
    }

    #[test]
    fn a_worker_for_which_there_is_no_thread_is_refused_and_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let core = &supervisor.0;
        let grants = core.ledger.grants().unwrap().len();
        NO_THREADS.set(true);
        let refused = launch(&supervisor, core.kills());
        NO_THREADS.set(false);
        assert_eq!(
            refused.unwrap_err().refusal_code,
            RefusalCode::ResourceLimit
        );
        // The books are not locked any more, and nothing is in them.
        let status = supervisor.status("t").unwrap();
        assert_eq!((status.running, status.attempts), (0, 0));
        assert_eq!(core.ledger.grants().unwrap().len(), grants);
        // Control: once there is one, the same order is carried out.
        launch(&supervisor, core.kills()).unwrap();
        ending(&supervisor);
    }

    #[test]
    fn no_management_machine_is_put_in_charge_without_a_thread_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let before = supervisor.instance();
        NO_THREADS.set(true);
        let started = supervisor.start_management();
        let replaced = supervisor.replace_management();
        NO_THREADS.set(false);
        for refused in [started, replaced] {
            let Err(SupervisorError::Refused(refusal)) = &refused else {
                panic!("{refused:?}");
            };
            assert_eq!(refusal.refusal_code, RefusalCode::ResourceLimit);
        }
        assert_eq!(supervisor.instance(), before);
        // Control: once there is one, the next machine is in charge.
        assert!(supervisor.start_management().unwrap() > before.0);
    }

    #[test]
    fn a_management_machine_that_has_ended_is_replaced_without_another_thread() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let core = &supervisor.0;
        let fenced = core.fence(supervisor.instance().0, core.kills()).unwrap();
        let (first, _) = fenced.unwrap();
        core.books().management.is_wanted = true;
        NO_THREADS.set(true);
        core.run_instances(first, core.kills());
        NO_THREADS.set(false);
        // None of them ever becomes a machine, so there is an end to this.
        let replaced = u64::from(MAX_BARREN);
        assert_eq!(supervisor.instance(), (first + replaced, replaced));
        assert!(supervisor.management_failure().is_some());
        for number in first..=first + replaced {
            assert!(supervisor.management_output(number).is_some(), "{number}");
        }
    }

    #[test]
    fn a_start_without_a_thread_leaves_it_noted_why_there_is_no_management_machine() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let core = &supervisor.0;
        let fenced = core.fence(supervisor.instance().0, core.kills()).unwrap();
        core.books().management.is_wanted = true;
        core.run_instances(fenced.unwrap().0, core.kills());
        let seen = || {
            let books = core.books();
            let management = &books.management;
            let failure = management.failure.clone();
            (management.is_wanted, management.barren, failure)
        };
        let (before, instance) = (seen(), supervisor.instance());
        assert_eq!((before.0, before.1), (false, MAX_BARREN + 1));
        assert!(before.2.is_some());

        NO_THREADS.set(true);
        let refused = supervisor.start_management();
        NO_THREADS.set(false);
        let Err(SupervisorError::Refused(refusal)) = &refused else {
            panic!("{refused:?}");
        };
        assert_eq!(refusal.refusal_code, RefusalCode::ResourceLimit);
        // Nobody waits for a machine that is not there.
        assert_eq!((seen(), supervisor.instance()), (before, instance));

        // Neither does anything change if somebody else has just put another one in charge.
        let begin = |management: &mut Management| management.failure = None;
        let fenced = core.fence_and(instance.0 - 1, core.kills(), begin);
        assert!(fenced.unwrap().is_none());
        assert!(supervisor.management_failure().is_some());

        // Control: with a thread, it begins anew, and as many are tried as the first time.
        supervisor.start_management().unwrap();
        let end = deadline(Duration::from_secs(60));
        let replaced = 2 * u64::from(MAX_BARREN);
        while (supervisor.instance().1, seen().0) != (replaced, false) {
            assert!(Instant::now() < end, "{:?}", seen());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(supervisor.management_failure().is_some());
    }

    #[test]
    fn a_task_has_no_more_strategies_than_can_be_said_to_have_failed() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let mission = Mission {
            seed: [0; 32],
            rounds: 1,
            effects: Vec::new(),
        };
        let submit = |strategies| {
            let spec = TaskSpec {
                strategies,
                ..TaskSpec::named("t")
            };
            supervisor.submit(spec, &mission, None)
        };
        let refused = submit(MAX_STRATEGIES + 1);
        let Err(SupervisorError::Refused(refusal)) = &refused else {
            panic!("{refused:?}");
        };
        assert_eq!(refusal.refusal_code, RefusalCode::InvalidRequest);
        assert!(supervisor.status("t").is_err());
        // Control: each of these has a bit.
        submit(MAX_STRATEGIES).unwrap();
    }

    #[test]
    fn a_worker_goes_on_only_if_it_is_noted_that_its_task_is_not_parked_any_more() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let mission = Mission {
            seed: [0; 32],
            rounds: 1,
            effects: Vec::new(),
        };
        let spec = TaskSpec {
            budget: 100,
            attempt_cost: 1,
            ..TaskSpec::named("t")
        };
        supervisor.submit(spec, &mission, Some("label")).unwrap();
        let core = &supervisor.0;
        let snapshot = Snapshot {
            task: "t".into(),
            label: "label".into(),
            path: core.dir.join("snapshots").join("saved"),
            id: Sha256Digest::ZERO,
            epoch: Epoch(1),
            identity: BranchIdentity::root(crate::machine::new_vm(VmRole::Worker)),
            grant: "t/1/1".into(),
            purpose_version: 1,
            shelf: Shelf::new(core.store.clone()),
        };
        let in_time = Some(deadline(Duration::MAX));
        assert!(core.saved(snapshot.clone(), in_time, core.kills()).unwrap());
        let parking = || {
            let mut books = core.books();
            let noted = &books.canon.state().tasks["t"];
            let noted = (noted.is_parked, noted.park_at.clone());
            let task = books.task("t").unwrap();
            assert_eq!((task.is_parked, task.park_at.clone()), noted);
            noted
        };
        let open_grants = || {
            let grants = core.ledger.grants().unwrap();
            grants.iter().filter(|g| !g.settled).count()
        };
        let all_grants = || core.ledger.grants().unwrap().len();
        let (before, grants, all) = (parking(), open_grants(), all_grants());
        assert_eq!(before, (true, Some("label".into())));

        NO_PARKING.set(true);
        let refused = supervisor.resume(&snapshot);
        NO_PARKING.set(false);
        assert!(refused.is_err());
        assert_eq!(parking(), before);
        assert_eq!(open_grants(), grants);
        // Each grant would count as an attempt after a restart, even one that is closed.
        assert_eq!(all_grants(), all);
        let status = supervisor.status("t").unwrap();
        assert_eq!((status.phase, status.running), (Phase::Parked, 0));
        assert_eq!(status.attempts, 0);
        assert!(supervisor.reports("t").unwrap().is_empty());

        // Control: once it can be noted, the worker is started.
        supervisor.resume(&snapshot).unwrap();
        assert_eq!(parking(), (false, None));
        let plenty = Duration::from_secs(30);
        supervisor.wait("t", plenty, |s| s.running == 0).unwrap();
        assert_eq!(supervisor.reports("t").unwrap().len(), 1);
        assert_eq!(supervisor.status("t").unwrap().attempts, 1);
    }

    /// Submit `t`, which is parked at `label`, and return what a worker of it would save.
    fn submit_parking(supervisor: &Supervisor, budget: u64, attempts: u32) -> Snapshot {
        let mission = Mission {
            seed: [0; 32],
            rounds: 1,
            effects: Vec::new(),
        };
        let spec = TaskSpec {
            budget,
            attempts,
            attempt_cost: 1,
            ..TaskSpec::named("t")
        };
        supervisor.submit(spec, &mission, Some("label")).unwrap();
        let core = &supervisor.0;
        Snapshot {
            task: "t".into(),
            label: "label".into(),
            path: core.dir.join("snapshots").join("saved"),
            id: Sha256Digest::ZERO,
            epoch: Epoch(1),
            identity: BranchIdentity::root(crate::machine::new_vm(VmRole::Worker)),
            grant: "t/1/1".into(),
            purpose_version: 1,
            shelf: Shelf::new(core.store.clone()),
        }
    }

    #[test]
    fn a_worker_that_could_not_go_on_leaves_the_last_attempt_to_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let snapshot = submit_parking(&supervisor, 100, 2);
        let core = &supervisor.0;
        let plenty = Duration::from_secs(30);
        launch(&supervisor, core.kills()).unwrap();
        supervisor.wait("t", plenty, |s| s.running == 0).unwrap();
        let in_time = Some(deadline(Duration::MAX));
        let saved = core.saved(snapshot.clone(), in_time, core.kills());
        assert!(saved.unwrap());

        NO_PARKING.set(true);
        let refused = supervisor.resume(&snapshot);
        NO_PARKING.set(false);
        assert!(refused.is_err());
        let status = supervisor.status("t").unwrap();
        assert_eq!((status.phase, status.attempts), (Phase::Parked, 1));
        supervisor.resume(&snapshot).unwrap();
        let status = supervisor.wait("t", plenty, |s| s.running == 0).unwrap();
        assert_eq!(status.attempts, 2);
        // Control: that was the last one.
        assert!(supervisor.resume(&snapshot).is_err());
        assert_eq!(supervisor.status("t").unwrap().attempts, 2);
    }

    #[test]
    fn a_task_stays_parked_if_there_is_no_money_for_its_worker_to_go_on() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        // An attempt costs more than there is.
        let snapshot = submit_parking(&supervisor, 0, 2);
        let core = &supervisor.0;
        let in_time = Some(deadline(Duration::MAX));
        let saved = core.saved(snapshot.clone(), in_time, core.kills());
        assert!(saved.unwrap());
        assert!(supervisor.resume(&snapshot).is_err());
        let status = supervisor.status("t").unwrap();
        assert_eq!((status.phase, status.attempts), (Phase::Parked, 0));
        // The canon says so again, too.
        let books = core.books();
        let noted = &books.canon.state().tasks["t"];
        assert!(noted.is_parked);
        assert_eq!(noted.park_at.as_deref(), Some("label"));
    }

    /// Whether `t` is parked, where, and who was about to go on with it, by the canon.
    fn parking(supervisor: &Supervisor) -> (bool, Option<String>, Option<String>) {
        let books = supervisor.0.books();
        let noted = &books.canon.state().tasks["t"];
        (
            noted.is_parked,
            noted.park_at.clone(),
            noted.resuming.clone(),
        )
    }

    #[test]
    fn a_task_is_still_parked_after_a_restart_if_its_worker_could_not_go_on() {
        let label = || Some("label".to_owned());
        // Without money, there is no grant. With it, there is one that has to be closed.
        for (budget, attempts) in [(0, 0), (100, 1)] {
            let dir = tempfile::tempdir().unwrap();
            let first = supervisor(dir.path());
            let snapshot = submit_parking(&first, budget, 2);
            let in_time = Some(deadline(Duration::MAX));
            let saved = first.0.saved(snapshot.clone(), in_time, first.0.kills());
            assert!(saved.unwrap());
            // What has come of it cannot be noted, and that this is so cannot be either.
            NO_COMPLETION.set(true);
            let refused = first.resume(&snapshot);
            NO_COMPLETION.set(false);
            assert!(refused.is_err());
            let intent = Some("t/1/1".to_owned());
            assert_eq!(parking(&first), (true, label(), intent));
            let status = first.status("t").unwrap();
            assert_eq!((status.phase, status.running), (Phase::Parked, 0));
            let anchor = first.anchor();
            drop(first);

            let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
            assert_eq!(parking(&opened), (true, label(), None));
            let status = opened.status("t").unwrap();
            assert_eq!((status.phase, status.attempts), (Phase::Parked, attempts));
            assert!(opened.0.books().to_decide().is_none());
            let grants = opened.ledger().grants().unwrap();
            let mut of_worker = grants.iter().filter(|g| g.grant.jti == "t/1/1");
            assert!(of_worker.all(|g| g.settled));
            // Control: if there is money, the worker can still go on, and is not parked again.
            let resumed = opened.resume(&snapshot);
            assert_eq!(resumed.is_ok(), budget > 0, "{resumed:?}");
            if resumed.is_ok() {
                assert_eq!(parking(&opened), (false, None, None));
                let plenty = Duration::from_secs(30);
                let status = opened.wait("t", plenty, |s| s.running == 0).unwrap();
                assert_eq!((status.phase, status.attempts), (Phase::Open, 2));
            }
        }
    }

    #[test]
    fn a_crash_while_a_worker_is_about_to_go_on_leaves_its_task_parked() {
        // Before there is a grant for it, and after that.
        for has_grant in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let first = supervisor(dir.path());
            let snapshot = submit_parking(&first, 100, 2);
            let in_time = Some(deadline(Duration::MAX));
            let saved = first.0.saved(snapshot, in_time, first.0.kills());
            assert!(saved.unwrap());
            first.0.books().note_resuming("t", "t/1/1").unwrap();
            if has_grant {
                let made = grant("t/1/1", "t/1", 1);
                first.ledger().allocate_child(made, 0).unwrap();
            }
            let anchor = first.anchor();
            drop(first);

            let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
            assert_eq!(parking(&opened), (true, Some("label".into()), None));
            let status = opened.status("t").unwrap();
            let expected = (Phase::Parked, u32::from(has_grant));
            assert_eq!((status.phase, status.attempts), expected);
            assert_eq!(opened.ledger().status("t/1").unwrap().reserved_micro_usd, 0);
            // Control: only the operator ends that.
            opened.unpark("t").unwrap();
            assert_eq!(opened.0.books().to_decide().as_deref(), Some("t"));
        }
    }

    #[test]
    fn a_worker_from_before_the_kill_switch_does_not_park_its_task_after_a_release() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let snapshot = submit_parking(&supervisor, 100, 2);
        let core = &supervisor.0;
        let in_time = Some(deadline(Duration::MAX));
        let before = core.kills();
        fs::write(&snapshot.path, "state").unwrap();
        // It has saved itself, and waits for the books while all of this happens.
        supervisor.kill("enough").unwrap();
        supervisor.release().unwrap();
        let head = supervisor.anchor();
        assert!(core.saved(snapshot.clone(), in_time, before).is_err());
        assert_eq!(supervisor.anchor(), head);
        assert!(!snapshot.path.exists());
        let status = supervisor.status("t").unwrap();
        assert_eq!((status.phase, status.snapshots.len()), (Phase::Open, 0));
        assert_eq!(core.books().to_decide().as_deref(), Some("t"));
        // Control: one that began since then parks it.
        assert!(core.saved(snapshot, in_time, core.kills()).unwrap());
        assert_eq!(supervisor.status("t").unwrap().phase, Phase::Parked);
        assert!(core.books().to_decide().is_none());
    }

    #[test]
    fn a_worker_that_waits_for_the_books_until_its_time_is_over_is_not_parked() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let mission = Mission {
            seed: [0; 32],
            rounds: 1,
            effects: Vec::new(),
        };
        let spec = TaskSpec {
            budget: 100,
            ..TaskSpec::named("t")
        };
        supervisor.submit(spec, &mission, Some("label")).unwrap();
        let core = &supervisor.0;
        let snapshot = |file: &str| Snapshot {
            task: "t".into(),
            label: "label".into(),
            path: core.dir.join("snapshots").join(file),
            id: Sha256Digest::ZERO,
            epoch: Epoch(1),
            identity: BranchIdentity::root(crate::machine::new_vm(VmRole::Worker)),
            grant: "t/1/1".into(),
            purpose_version: 1,
            shelf: Shelf::new(core.store.clone()),
        };
        let (late, kills) = (snapshot("late"), core.kills());
        let is_parked = std::thread::scope(|scope| {
            let books = core.books();
            let end = deadline(Duration::from_millis(100));
            let saving = scope.spawn(move || core.saved(late, Some(end), kills));
            while Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(books);
            saving.join().unwrap().unwrap()
        });
        assert!(!is_parked);
        assert!(!core.books().canon.state().tasks["t"].is_parked);
        // It is still there to be put back.
        let status = supervisor.status("t").unwrap();
        assert_eq!((status.phase, status.snapshots.len()), (Phase::Open, 1));
        // Control: with time left, the same label parks it.
        let in_time = Some(deadline(Duration::MAX));
        assert!(core.saved(snapshot("in-time"), in_time, kills).unwrap());
        assert_eq!(supervisor.status("t").unwrap().phase, Phase::Parked);
    }

    fn grant(jti: &str, parent: &str, cap: u64) -> WagGrant {
        WagGrant {
            jti: jti.into(),
            parent_jti: Some(parent.into()),
            tool_scopes: Default::default(),
            reversibility: Reversibility::Irreversible,
            exp_unix: NEVER,
            cost_cap_micro_usd: cap,
        }
    }

    #[test]
    fn only_grants_that_were_made_from_that_of_a_task_are_revoked_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
        let root = WagGrant {
            parent_jti: None,
            ..grant(ROOT_GRANT, "", 1000)
        };
        ledger.issue_root(root, 0).unwrap();
        for (jti, parent, cap) in [
            ("t", "root", 100),
            ("t/1", "t", 50),
            ("t/1/1", "t/1", 10),
            ("t/2", "t", 50),
            // By its name, nobody would know whose this is.
            ("a", "t/2", 10),
            ("other", "root", 100),
            ("t/foreign", "other", 10),
        ] {
            ledger.allocate_child(grant(jti, parent, cap), 0).unwrap();
        }
        let open = || {
            let grants = ledger.grants().unwrap().into_iter();
            let open = grants.filter(|g| !g.settled).map(|g| g.grant.jti);
            open.collect::<Vec<_>>()
        };
        revoke(&ledger, "t", Some(Epoch(2))).unwrap();
        assert_eq!(open(), ["other", "root", "t", "t/2", "t/foreign"]);
        revoke(&ledger, "t", None).unwrap();
        assert_eq!(open(), ["other", "root", "t", "t/foreign"]);
        // It is not one of a task that was never begun either.
        abandon(&ledger, "t/foreign").unwrap();
        assert_eq!(open(), ["other", "root", "t", "t/foreign"]);
        // Control: whoever it was made for can give it back.
        abandon(&ledger, "other").unwrap();
        assert_eq!(open(), ["root", "t"]);
    }

    #[test]
    fn a_grant_of_somebody_else_does_not_become_that_of_an_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let ledger = &supervisor.0.ledger;
        let allocate = |jti, parent, cap| {
            let made = grant(jti, parent, cap);
            ledger.allocate_child(made, 0).unwrap();
        };
        allocate("other", ROOT_GRANT, 100);
        let ledger_of = |jti: &str| ledger.status(jti).unwrap();
        allocate("t/1", "other", 10);
        submit(&supervisor);
        let epoch = ledger_of("t~2/1");
        assert_eq!(epoch.grant.parent_jti.as_deref(), Some("t~2"));
        assert_eq!(epoch.grant.cost_cap_micro_usd, 100);
        launch(&supervisor, supervisor.0.kills()).unwrap();
        ending(&supervisor);
        assert_eq!(supervisor.reports("t").unwrap()[0].grant, "t~2/1/1");
        assert_eq!(ledger_of("t/1").reserved_micro_usd, 0);

        // Control: the next epoch has a grant of its own, too.
        assert_eq!(supervisor.advance_epoch("t", false).unwrap(), Epoch(2));
        // The name of the one after that is taken meanwhile, so it does not begin.
        allocate("t~2/3", "other", 10);
        assert!(supervisor.advance_epoch("t", false).is_err());
        assert_eq!(supervisor.status("t").unwrap().epoch, Epoch(2));
        assert!(!ledger_of("t~2/2").settled);
        for foreign in ["other", "t/1", "t~2/3"] {
            assert!(!ledger_of(foreign).settled, "{foreign}");
        }
    }

    #[test]
    fn grants_that_others_have_made_from_the_root_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let first = supervisor(dir.path());
        for (jti, parent, cap) in [("other", ROOT_GRANT, 100), ("t/1", "other", 10)] {
            let made = grant(jti, parent, cap);
            first.ledger().allocate_child(made, 0).unwrap();
        }
        submit(&first);
        let mut anchor = first.anchor();
        drop(first);
        for _ in 0..2 {
            let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
            let status = |jti: &str| opened.ledger().status(jti).unwrap();
            for jti in ["other", "t/1", "t~2", "t~2/1"] {
                assert!(!status(jti).settled, "{jti}");
            }
            assert_eq!(status(ROOT_GRANT).reserved_micro_usd, 200);
            // It can still be used by whoever it was made for.
            opened.ledger().charge("t/1", 1, 0).unwrap();
            anchor = opened.anchor();
        }
    }

    #[test]
    fn a_restart_only_gives_back_the_grant_that_a_submission_has_made() {
        let spec = TaskSpec {
            budget: 100,
            ..TaskSpec::named("t")
        };
        let foreign = grant("t~2", ROOT_GRANT, 50);
        // Control: the one that the submission has made is given back.
        for (made, is_returned) in [(task_grant(&spec, "t~2"), true), (foreign, false)] {
            let dir = tempfile::tempdir().unwrap();
            let first = supervisor(dir.path());
            let submission = Record::Submission {
                spec: spec.clone(),
                jti: "t~2".into(),
            };
            first.0.books().canon.write(submission).unwrap();
            first.ledger().allocate_child(made, 0).unwrap();
            let anchor = first.anchor();
            drop(first);
            let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
            let status = opened.ledger().status("t~2").unwrap();
            assert_eq!(status.settled, is_returned);
            assert!(opened.status("t").is_err());
            let books = opened.0.books();
            let state = books.canon.state();
            assert!(state.unfinished.is_empty() && state.tasks.is_empty());
        }
    }

    #[test]
    fn a_name_that_a_submission_has_left_is_free_for_the_grants_of_others() {
        let mission = Mission {
            seed: [0; 32],
            rounds: 1,
            effects: Vec::new(),
        };
        let dir = tempfile::tempdir().unwrap();
        let first = supervisor(dir.path());
        // More than there is, so there is never a grant.
        let spec = TaskSpec {
            budget: 1001,
            ..TaskSpec::named("t")
        };
        assert!(first.submit(spec, &mission, None).is_err());
        assert!(first.0.books().canon.state().unfinished.is_empty());
        assert!(first.ledger().status("t").is_err());
        let made = grant("t", ROOT_GRANT, 100);
        first.ledger().allocate_child(made, 0).unwrap();
        // Another submission has crashed before it had a grant, and somebody takes that name
        // once this was seen to.
        let left = TaskSpec {
            budget: 100,
            ..TaskSpec::named("u")
        };
        let record = Record::Task(left.clone());
        first.0.books().canon.write(record).unwrap();
        let anchor = first.anchor();
        drop(first);
        let second = Supervisor::open(config(dir.path()), anchor).unwrap();
        let made = task_grant(&left, "u");
        second.ledger().allocate_child(made, 0).unwrap();
        let anchor = second.anchor();
        drop(second);
        let third = Supervisor::open(config(dir.path()), anchor).unwrap();
        for jti in ["t", "u"] {
            assert!(!third.ledger().status(jti).unwrap().settled, "{jti}");
        }
        // Control: the task can still be submitted, and has another grant.
        submit(&third);
        assert!(!third.ledger().status("t~2/1").unwrap().settled);
    }

    #[test]
    fn a_submission_whose_name_was_taken_in_between_gives_back_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let core = &supervisor.0;
        let spec = TaskSpec {
            budget: 100,
            ..TaskSpec::named("t")
        };
        let mission = Mission {
            seed: [0; 32],
            rounds: 1,
            effects: Vec::new(),
        };
        // It is the very same, and still not the one of the submission.
        let made = task_grant(&spec, "t");
        supervisor.ledger().allocate_child(made, 0).unwrap();
        let begin = |jti: &str| {
            let purpose = core.purpose("t", &mission).unwrap();
            let mut books = core.books();
            let submission = Record::Submission {
                spec: spec.clone(),
                jti: jti.into(),
            };
            books.canon.write(submission).unwrap();
            let canon = &mut books.canon;
            let begun = core.begin_task(canon, spec.clone(), jti.into(), purpose, None);
            assert!(canon.state().unfinished.is_empty());
            begun.map(drop)
        };
        let refused = begin("t");
        let is_taken = matches!(
            refused,
            Err(SupervisorError::Ledger(WagError::DuplicateGrant { .. }))
        );
        assert!(is_taken, "{refused:?}");
        assert!(!supervisor.ledger().status("t").unwrap().settled);
        // Control: with another name, it gets to its first epoch.
        begin("t~2").unwrap();
        assert!(!supervisor.ledger().status("t~2/1").unwrap().settled);
    }

    #[test]
    fn an_epoch_does_not_end_if_the_next_one_has_a_grant_already() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let ledger = supervisor.ledger();
        let epochs = || {
            let mut books = supervisor.0.books();
            let noted = books.canon.state().tasks["t"].epoch;
            (books.task("t").unwrap().gate.state().epoch, noted)
        };
        // Control: usually, there is none.
        assert_eq!(supervisor.advance_epoch("t", false).unwrap(), Epoch(2));
        assert_eq!(epochs(), (Epoch(2), Epoch(2)));

        ledger.allocate_child(grant("t/3", "t", 0), 0).unwrap();
        let head = ledger.head().unwrap();
        for _ in 0..2 {
            assert!(supervisor.advance_epoch("t", false).is_err());
            assert_eq!(epochs(), (Epoch(2), Epoch(2)));
            assert_eq!(ledger.head().unwrap(), head);
        }
        // This one goes on with its rights.
        assert!(!ledger.status("t/2").unwrap().settled);
        // Neither does it if that grant is closed.
        ledger.settle("t/3").unwrap();
        assert!(supervisor.advance_epoch("t", false).is_err());
        assert_eq!(epochs(), (Epoch(2), Epoch(2)));
        assert!(!ledger.status("t/2").unwrap().settled);
    }

    #[test]
    fn a_grant_that_an_epoch_has_already_has_to_be_the_one_that_it_needs() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let core = &supervisor.0;
        let begin = |epoch: u64, cap: u64, is_settled: bool| {
            let mut books = core.books();
            let Books { canon, tasks, .. } = &mut *books;
            let task = tasks.get_mut("t").unwrap();
            revoke(&core.ledger, "t", None).unwrap();
            assert_eq!(task.gate.advance_epoch().unwrap(), Epoch(epoch));
            let jti = epoch_grant("t", Epoch(epoch));
            let made = grant(&jti, "t", cap);
            core.ledger.allocate_child(made, 0).unwrap();
            if is_settled {
                core.ledger.settle(&jti).unwrap();
            }
            core.begin_epoch(canon, task)
        };
        // Less than the task has, and one that is closed.
        assert!(begin(2, 50, false).is_err());
        assert!(begin(3, 100, true).is_err());
        // Control: as it is left by a crash before the epoch is noted.
        begin(4, 100, false).unwrap();
        assert_eq!(core.books().canon.state().tasks["t"].epoch, Epoch(4));
    }

    /// Submit `t` with a single attempt for each epoch.
    fn submit_once(supervisor: &Supervisor) {
        let mission = Mission {
            seed: [0; 32],
            rounds: 1,
            effects: Vec::new(),
        };
        let spec = TaskSpec {
            budget: 100,
            attempt_cost: 1,
            attempts: 1,
            ..TaskSpec::named("t")
        };
        supervisor.submit(spec, &mission, None).unwrap();
    }

    #[test]
    fn only_grants_of_workers_count_as_attempts_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let first = supervisor(dir.path());
        submit_once(&first);
        // None of these is of a worker, whether it is closed or not.
        for (jti, is_settled) in [("aux", true), ("t/1/aux", true), ("other", false)] {
            let made = grant(jti, "t/1", 0);
            first.ledger().allocate_child(made, 0).unwrap();
            if is_settled {
                first.ledger().settle(jti).unwrap();
            }
        }
        assert_eq!(first.status("t").unwrap().attempts, 0);
        let anchor = first.anchor();
        drop(first);

        let second = Supervisor::open(config(dir.path()), anchor).unwrap();
        assert_eq!(second.status("t").unwrap().attempts, 0);
        launch(&second, second.0.kills()).unwrap();
        ending(&second);
        let anchor = second.anchor();
        drop(second);

        // Control: that one was, and there is no other one, before a restart or after it.
        let third = Supervisor::open(config(dir.path()), anchor).unwrap();
        assert_eq!(third.status("t").unwrap().attempts, 1);
        let refused = launch(&third, third.0.kills()).unwrap_err();
        assert_eq!(refused.refusal_code, RefusalCode::ResourceLimit);
    }

    #[test]
    fn a_grant_counts_as_an_attempt_only_if_a_worker_could_have_got_it() {
        let spec = TaskSpec {
            attempt_cost: 5,
            tools: ["tool".to_owned()].into(),
            ..TaskSpec::named("t")
        };
        let count = |made: &[WagGrant]| {
            let status = |grant: &WagGrant| GrantStatus {
                grant: grant.clone(),
                spent_micro_usd: 0,
                reserved_micro_usd: 0,
                settled: true,
            };
            let grants: Vec<_> = made.iter().map(status).collect();
            count_attempts(&grants, &spec, "t/1")
        };
        let worker = |number, cap| worker_grant(&spec, "t/1", number, cap);
        // Controls: in any order, and whatever each of them may cost, up to the limit.
        assert_eq!(count(&[]), 0);
        assert_eq!(count(&[worker(2, 0), worker(1, 5), worker(3, 1)]), 3);
        // These are of others: they may do more or less, or are of another epoch.
        let less = grant("t/1/1", "t/1", 1);
        let elsewhere = grant("t/1/1", "other", 1);
        let next = worker_grant(&spec, "t/2", 1, 1);
        for foreign in [worker(1, 6), less, elsewhere, next, worker(2, 1)] {
            assert_eq!(count(std::slice::from_ref(&foreign)), 0, "{foreign:?}");
        }
    }

    #[test]
    fn an_epoch_that_cannot_be_noted_has_nothing_of_the_last_one_and_begins_later() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        // Its workers never get ready, and nobody but the supervisor ends them in time.
        config.limits.worker = Duration::from_secs(120);
        config.workers = Some(Substrate {
            program: "/bin/bash".into(),
            uses_virtualization_framework: false,
            args: vec!["-c".into(), "read -t 120".into()],
            readable: Vec::new(),
            format: Format::Opaque,
        });
        let supervisor = Supervisor::create(config.clone()).unwrap();
        submit_once(&supervisor);
        let core = &supervisor.0;
        let launch = |epoch| {
            let order = Order::Launch {
                strategy: 0,
                cost_cap: 1,
            };
            let instance = supervisor.instance().0;
            core.obey(instance, core.kills(), "t", epoch, order)
        };
        let wait_for_domains = |count: usize| {
            let end = deadline(Duration::from_secs(30));
            while supervisor.domains().len() != count {
                assert!(Instant::now() < end, "{:?}", supervisor.domains());
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let seen = || {
            let status = supervisor.status("t").unwrap();
            let noted = core.books().canon.state().tasks["t"].epoch;
            (status.epoch, status.running, status.attempts, noted)
        };
        launch(Epoch(1)).unwrap();
        wait_for_domains(1);
        assert_eq!(seen(), (Epoch(1), 1, 1, Epoch(1)));

        NO_EPOCH.set(true);
        let failed = supervisor.advance_epoch("t", false);
        let after = seen();
        // Nobody starts in an epoch that would be forgotten.
        let refused = launch(Epoch(2));
        let asked = core.next(supervisor.instance().0, core.kills(), 0);
        NO_EPOCH.set(false);
        assert!(failed.is_err());
        assert_eq!(after, (Epoch(2), 0, 0, Epoch(1)));
        for refused in [refused, asked] {
            let code = refused.unwrap_err().refusal_code;
            assert_eq!(code, RefusalCode::Unmeasurable);
        }
        assert!(supervisor.ledger().status("t/1").unwrap().settled);
        assert!(supervisor.ledger().status("t/2/1").is_err());
        // Whoever worked in the last one was stopped.
        wait_for_domains(0);

        // Control: once it can be noted, it is, and has all of its attempts.
        launch(Epoch(2)).unwrap();
        assert_eq!(seen(), (Epoch(2), 1, 1, Epoch(2)));
        assert!(!supervisor.ledger().status("t/2/1").unwrap().settled);
        wait_for_domains(1);
        // And another one can follow, as usual.
        assert_eq!(supervisor.advance_epoch("t", false).unwrap(), Epoch(3));
        assert_eq!(seen(), (Epoch(3), 0, 0, Epoch(3)));
        drop(supervisor);
        let anchor = Supervisor::watermark(&config.root).unwrap();
        let opened = Supervisor::open(config, anchor).unwrap();
        let status = opened.status("t").unwrap();
        assert_eq!((status.epoch, status.attempts), (Epoch(3), 0));
    }

    /// Have the gate of `t` fail to note the next epoch, after the rights of this one are gone.
    fn fail_to_advance(supervisor: &Supervisor) {
        let unwritten = |_: &DoneGate| Err(GateError::Unreadable("nothing can be written".into()));
        assert!(supervisor.0.change_epoch("t", false, unwritten).is_err());
    }

    #[test]
    fn an_epoch_that_has_lost_its_rights_is_followed_by_another_one() {
        // The controller asks what there is to do, or has an order already.
        for asks in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let supervisor = supervisor(dir.path());
            submit(&supervisor);
            launch(&supervisor, supervisor.0.kills()).unwrap();
            ending(&supervisor);
            let core = &supervisor.0;
            let seen = || {
                let status = supervisor.status("t").unwrap();
                let noted = core.books().canon.state().tasks["t"].epoch;
                (status.epoch, noted, status.attempts)
            };
            // Control: as long as there are rights, the epoch goes on.
            core.finish_epoch(&mut core.books(), "t").unwrap();
            assert_eq!(seen(), (Epoch(1), Epoch(1), 1));

            fail_to_advance(&supervisor);
            assert_eq!(seen(), (Epoch(1), Epoch(1), 1));
            assert!(supervisor.ledger().status("t/1").unwrap().settled);

            let instance = supervisor.instance().0;
            if asks {
                core.next(instance, core.kills(), 0).unwrap();
                assert_eq!(seen(), (Epoch(2), Epoch(2), 0));
            }
            // An order for the one that is over is not one for the next.
            let stale = launch(&supervisor, core.kills()).unwrap_err();
            assert_eq!(stale.refusal_code, RefusalCode::StaleEpoch);
            assert_eq!(seen(), (Epoch(2), Epoch(2), 0));
            let order = Order::Launch {
                strategy: 0,
                cost_cap: 1,
            };
            core.obey(instance, core.kills(), "t", Epoch(2), order)
                .unwrap();
            let plenty = Duration::from_secs(30);
            supervisor.wait("t", plenty, |s| s.running == 0).unwrap();
            assert_eq!(seen(), (Epoch(2), Epoch(2), 1));
            assert_eq!(supervisor.reports("t").unwrap()[1].grant, "t/2/1");
        }
    }

    #[test]
    fn a_task_that_is_held_stays_so_if_its_next_epoch_could_not_be_noted() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let core = &supervisor.0;
        let held = Phase::Held(HoldReason::Exhausted);
        let hold = core.hold(&mut core.books(), "t", Epoch(1), HoldReason::Exhausted);
        hold.unwrap();
        fail_to_advance(&supervisor);
        core.finish_epoch(&mut core.books(), "t").unwrap();
        let status = supervisor.status("t").unwrap();
        assert_eq!((status.epoch, status.phase), (Epoch(1), held));
        assert!(launch(&supervisor, core.kills()).is_err());
        // Control: the operator can still end that.
        assert_eq!(supervisor.advance_epoch("t", false).unwrap(), Epoch(2));
        assert_eq!(supervisor.status("t").unwrap().phase, Phase::Open);
    }

    #[test]
    fn a_restart_does_not_end_a_hold_though_the_rights_of_its_epoch_are_gone() {
        let dir = tempfile::tempdir().unwrap();
        let first = supervisor(dir.path());
        submit(&first);
        let core = &first.0;
        let hold = core.hold(&mut core.books(), "t", Epoch(1), HoldReason::Exhausted);
        hold.unwrap();
        fail_to_advance(&first);
        let anchor = first.anchor();
        drop(first);

        let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
        let status = opened.status("t").unwrap();
        let held = Phase::Held(HoldReason::Exhausted);
        assert_eq!((status.epoch, status.phase), (Epoch(1), held));
        let refused = launch(&opened, opened.0.kills()).unwrap_err();
        assert_eq!(refused.refusal_code, RefusalCode::WrongState);
        assert!(opened.ledger().status("t/2").is_err());
        // Control: the operator can still end that.
        assert_eq!(opened.advance_epoch("t", false).unwrap(), Epoch(2));
        assert_eq!(opened.status("t").unwrap().phase, Phase::Open);
        assert!(!opened.ledger().status("t/2").unwrap().settled);
        let anchor = opened.anchor();
        drop(opened);
        // Control: a hold of an earlier epoch keeps nobody in the one after it.
        let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
        fail_to_advance(&opened);
        let anchor = opened.anchor();
        drop(opened);
        let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
        let status = opened.status("t").unwrap();
        assert_eq!((status.epoch, status.phase), (Epoch(3), Phase::Open));
    }

    #[test]
    fn a_held_epoch_that_was_never_noted_and_has_lost_its_rights_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let first = supervisor(dir.path());
        submit(&first);
        NO_EPOCH.set(true);
        let failed = first.advance_epoch("t", false);
        NO_EPOCH.set(false);
        assert!(failed.is_err());
        let core = &first.0;
        let hold = core.hold(&mut core.books(), "t", Epoch(2), HoldReason::Exhausted);
        hold.unwrap();
        fail_to_advance(&first);
        assert!(first.ledger().status("t/2").unwrap().settled);
        let anchor = first.anchor();
        drop(first);

        let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
        let core = &opened.0;
        let seen = || {
            let noted = core.books().canon.state().tasks["t"].epoch;
            (opened.status("t").unwrap().epoch, noted)
        };
        let held = Phase::Held(HoldReason::Exhausted);
        assert_eq!(opened.status("t").unwrap().phase, held);
        assert_eq!(seen(), (Epoch(2), Epoch(1)));
        // Control: once nothing holds it any more, the next one begins.
        let released = Record::Released { task: "t".into() };
        core.books().canon.write(released).unwrap();
        core.finish_epoch(&mut core.books(), "t").unwrap();
        assert_eq!(seen(), (Epoch(3), Epoch(3)));
        assert_eq!(opened.status("t").unwrap().phase, Phase::Open);
    }

    #[test]
    fn a_restart_does_not_adopt_a_grant_that_was_made_before_its_epoch() {
        // Without one, with one that is just as it would have to be, and with a closed one.
        for premature in [None, Some(false), Some(true)] {
            let dir = tempfile::tempdir().unwrap();
            let first = supervisor(dir.path());
            submit(&first);
            fail_to_advance(&first);
            if let Some(is_settled) = premature {
                let ledger = first.ledger();
                ledger.allocate_child(grant("t/2", "t", 100), 0).unwrap();
                if is_settled {
                    ledger.settle("t/2").unwrap();
                }
            }
            let mut anchor = first.anchor();
            drop(first);
            for restart in 1..=2 {
                let opened = Supervisor::open(config(dir.path()), anchor);
                if premature.is_some() {
                    // A refusal must leave the same anchor valid and the grant premature.
                    let why = opened.err().expect("it was adopted").to_string();
                    assert!(why.contains("was made before its epoch"), "{why}");
                    continue;
                }
                // Control: the next epoch begins with a grant of its own.
                let opened = opened.unwrap();
                assert_eq!(opened.status("t").unwrap().epoch, Epoch(2));
                assert!(!opened.ledger().status("t/2").unwrap().settled);
                // Only the first restart needs to record the new epoch.
                let recovered = opened.anchor();
                if restart == 1 {
                    assert!(recovered.seq > anchor.seq);
                    anchor = recovered;
                } else {
                    assert_eq!(recovered, anchor);
                }
            }
        }
    }

    #[test]
    fn nothing_is_committed_in_an_epoch_that_has_lost_its_rights() {
        // The controller has ordered it, or a worker asks for it.
        for is_order in [true, false] {
            for is_over in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let supervisor = supervisor(dir.path());
                let (gate, ticket) = hand_in(&supervisor, 1);
                pass(&gate, &ticket);
                if is_over {
                    fail_to_advance(&supervisor);
                    assert_eq!(gate.state().epoch, Epoch(1));
                }
                let core = &supervisor.0;
                let (kills, plenty) = (core.kills(), deadline(Duration::MAX));
                let commit = || core.commit("t", Epoch(1), kills, plenty, &ticket);
                let committed = match is_order {
                    true => {
                        let (instance, order) = (supervisor.instance().0, Order::Commit(ticket));
                        core.obey(instance, kills, "t", Epoch(1), order).map(drop)
                    }
                    false => commit().map(drop),
                };
                if is_over {
                    let code = committed.unwrap_err().refusal_code;
                    assert_eq!(code, RefusalCode::StaleEpoch);
                    assert!(gate.receipts().is_empty() && gate.state().accepted.is_none());
                    // The next one has begun, and is open.
                    let status = supervisor.status("t").unwrap();
                    assert_eq!((status.epoch, status.phase), (Epoch(2), Phase::Open));
                    continue;
                }
                // Control: with its rights, it is committed, and only once.
                committed.unwrap();
                let receipts = gate.receipts();
                assert_eq!(receipts.len(), 1);
                assert_eq!(commit().unwrap(), receipts[0].value.id());
                assert_eq!(gate.receipts().len(), 1);
                assert_eq!(gate.state().epoch, Epoch(1));
            }
        }
    }

    #[test]
    fn a_longer_ledger_without_what_was_spent_is_not_noted() {
        let dir = tempfile::tempdir().unwrap();
        let first = supervisor(dir.path());
        submit(&first);
        let core = &first.0;
        let ledger = first.ledger();
        let path = ledger.path().to_owned();
        let noted = || core.books().canon.state().ledger.unwrap();

        let earlier = fs::read(&path).unwrap();
        ledger.charge("t/1", 5, 0).unwrap();
        core.note_ledger().unwrap();
        let (known, honest) = (noted(), fs::read(&path).unwrap());
        assert_eq!(ledger.head().unwrap(), known);

        // It is put back to before that, and goes on until it is longer than it ever was.
        fs::write(&path, earlier).unwrap();
        for n in 0..3 {
            let made = grant(&format!("other{n}"), ROOT_GRANT, 1);
            ledger.allocate_child(made, 0).unwrap();
        }
        assert!(ledger.head().unwrap().seq > known.seq);
        assert_eq!(ledger.status("t/1").unwrap().spent_micro_usd, 0);
        let unknown = RefusalCode::Unmeasurable;
        assert_eq!(core.note_ledger().unwrap_err().refusal_code, unknown);
        // Neither does anybody start with a grant of that one, or do anything outside.
        let refused = launch(&first, core.kills()).unwrap_err();
        assert_eq!(refused.refusal_code, unknown);
        let service = Counter::default();
        let perform = || {
            let (whose, plenty) = (("t", Epoch(1), "g"), deadline(Duration::MAX));
            core.perform(&service, whose, core.kills(), plenty, b"payload")
        };
        assert!(perform().is_err());
        assert_eq!(service.0.load(SeqCst), 0);
        assert!(first.advance_epoch("t", false).is_err());
        assert_eq!(noted(), known);
        let other = fs::read(&path).unwrap();

        // Control: the one that was noted can go on, and that is noted again.
        fs::write(&path, &honest).unwrap();
        ledger.charge("t/1", 1, 0).unwrap();
        core.note_ledger().unwrap();
        assert_eq!(noted(), ledger.head().unwrap());
        assert_eq!(noted().seq, known.seq + 1);
        perform().unwrap();
        assert_eq!(service.0.load(SeqCst), 1);
        let (anchor, honest) = (first.anchor(), fs::read(&path).unwrap());
        drop(first);
        // The same after a restart.
        fs::write(&path, other).unwrap();
        assert!(Supervisor::open(config(dir.path()), anchor).is_err());
        fs::write(&path, honest).unwrap();
        let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
        assert_eq!(opened.ledger().status("t").unwrap().spent_micro_usd, 6);
    }

    #[test]
    fn a_restart_begins_an_epoch_that_could_not_be_noted() {
        let dir = tempfile::tempdir().unwrap();
        let first = supervisor(dir.path());
        submit_once(&first);
        launch(&first, first.0.kills()).unwrap();
        ending(&first);
        NO_EPOCH.set(true);
        let failed = first.advance_epoch("t", false);
        NO_EPOCH.set(false);
        assert!(failed.is_err());
        let anchor = first.anchor();
        drop(first);
        let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
        let status = opened.status("t").unwrap();
        assert_eq!((status.epoch, status.attempts), (Epoch(2), 0));
        let noted = opened.0.books().canon.state().tasks["t"].epoch;
        assert_eq!(noted, Epoch(2));
        assert!(!opened.ledger().status("t/2").unwrap().settled);
    }

    #[test]
    fn what_a_gate_had_when_it_was_recovered_cannot_be_put_back() {
        let dir = tempfile::tempdir().unwrap();
        let first = supervisor(dir.path());
        submit(&first);
        let gates = first.0.dir.join("gates");
        let files = ["t", "t.head"].map(|file| gates.join(file));
        let noted = files.each_ref().map(|file| fs::read(file).unwrap());
        // It crashes before it can note this.
        let blob = |text: &str| {
            let store = &first.0.store;
            store.put(text.as_bytes(), MediaType::text()).unwrap()
        };
        let candidate = Candidate {
            task: TaskId::new("t").unwrap(),
            attempt: ExecutionId::mint(),
            epoch: Epoch(1),
            artifact: blob("good"),
            claims: blob("it works"),
        };
        let submitted = first.0.books().task("t").unwrap().gate.submit(&candidate);
        submitted.unwrap();
        let anchor = first.anchor();
        drop(first);

        let candidates = |supervisor: &Supervisor| {
            let mut books = supervisor.0.books();
            books.task("t").unwrap().gate.candidates().len()
        };
        let mut anchor = anchor;
        // Control: it can be opened as it is, also again, and has the candidate.
        for _ in 0..2 {
            let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
            assert_eq!(candidates(&opened), 1);
            anchor = opened.anchor();
        }
        for (file, earlier) in files.iter().zip(noted) {
            fs::write(file, earlier).unwrap();
        }
        assert!(Supervisor::open(config(dir.path()), anchor).is_err());
    }

    #[test]
    fn a_console_that_does_not_take_charge_leaves_the_controller_to_be_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let core = &supervisor.0;
        // A controller is in charge. The first one does not follow the number of another.
        let fenced = core.fence(supervisor.instance().0, core.kills()).unwrap();
        let before = supervisor.instance();
        assert_eq!(before.0, fenced.unwrap().0);
        core.books().management.is_wanted = true;
        core.closing.store(true, SeqCst);
        assert!(supervisor.console().is_err());
        core.closing.store(false, SeqCst);
        assert_eq!(supervisor.instance(), before);
        assert!(core.books().management.is_wanted);
        // Control: once it is in charge, nobody replaces it, although its machine never boots.
        assert!(supervisor.console().is_err());
        assert_eq!(supervisor.instance().0, before.0 + 1);
        assert!(!core.books().management.is_wanted);
    }

    /// Have a candidate judged, and accepted by both sides.
    fn pass(gate: &DoneGate, ticket: &Sha256Digest) {
        let case = gate.begin(ticket, Sha256Digest::ZERO).unwrap();
        let finding = Finding {
            nonce: case.nonce,
            artifact: case.candidate.artifact.sha256,
            oracle: case.oracle,
            structure: Verdict::Pass,
            domain: Verdict::Pass,
            rule: 0,
            observation: 0,
        };
        gate.report(finding).unwrap();
        gate.powered_off(&case).unwrap();
        let judgment = Judgment {
            verdict: Verdict::Pass,
            reason: "it is as it has to be".into(),
            evidence: vec![1],
            agent: AgentId::new("worker").unwrap(),
            parent: None,
            before: Sha256Digest::ZERO,
            after: case.candidate.artifact.sha256,
            duration_us: 1,
            cost_micro_usd: 0,
        };
        gate.conclude(&case, judgment).unwrap();
    }

    #[test]
    fn a_commit_of_a_worker_from_before_the_kill_switch_is_refused_after_a_release() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let core = &supervisor.0;
        let gate = core.books().task("t").unwrap().gate.clone();
        let blob = |text: &str| core.store.put(text.as_bytes(), MediaType::text()).unwrap();
        let candidate = Candidate {
            task: TaskId::new("t").unwrap(),
            attempt: ExecutionId::mint(),
            epoch: Epoch(1),
            artifact: blob("good"),
            claims: blob("it works"),
        };
        let (ticket, _) = gate.submit(&candidate).unwrap();
        pass(&gate, &ticket);

        // The request is on its way while all of this happens.
        let before = core.kills();
        supervisor.kill("enough").unwrap();
        supervisor.release().unwrap();
        let plenty = deadline(Duration::MAX);
        let refused = core.commit("t", Epoch(1), before, plenty, &ticket);
        assert_eq!(
            refused.unwrap_err().refusal_code,
            RefusalCode::KillSwitchEngaged
        );
        assert!(supervisor.receipts("t").unwrap().is_empty());
        // Control: for one that began since then, the same ticket is committed.
        let committed = core.commit("t", Epoch(1), core.kills(), plenty, &ticket);
        committed.unwrap();
        assert_eq!(supervisor.receipts("t").unwrap().len(), 1);
    }

    #[test]
    fn a_thread_that_is_given_nothing_does_nothing() {
        let (done, is_done) = mpsc::channel();
        let work = |done: mpsc::Sender<u32>| move |n| done.send(n).unwrap();
        // Control: with something, it does what it is for.
        background(work(done.clone())).unwrap().send(1).unwrap();
        assert_eq!(is_done.recv(), Ok(1));
        drop(background(work(done)).unwrap());
        // It has ended without having said anything.
        assert!(is_done.recv().is_err());
    }

    #[test]
    fn the_time_that_a_machine_takes_to_start_is_not_given_to_its_worker_again() {
        let message = |event: &Event| {
            let body = rmp_serde::to_vec_named(event).unwrap();
            let framed = [&(body.len() as u32).to_le_bytes()[..], &body].concat();
            let octal = framed.iter().map(|byte| format!("\\{byte:03o}"));
            octal.collect::<String>()
        };
        let completed = Event::Stopped(Stopped {
            ending: Ending::Completed(0),
            output: Vec::new(),
            events: Vec::new(),
        });
        // Takes 2 s to start, and has then done everything at once.
        let script = format!(
            "read -t 2; printf '{}{}{}'; read -t 60",
            message(&Event::Ready),
            message(&Event::Done),
            message(&completed),
        );
        for (limit, expected) in [
            (Duration::from_secs(1), Ending::TimedOut),
            // Control: with enough time for both, it gets to its end.
            (Duration::from_secs(20), Ending::Completed(0)),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config(dir.path());
            config.limits.worker = limit;
            config.workers = Some(Substrate {
                program: "/bin/bash".into(),
                uses_virtualization_framework: false,
                args: vec!["-c".into(), script.clone().into()],
                readable: Vec::new(),
                format: Format::Opaque,
            });
            let supervisor = Supervisor::create(config).unwrap();
            submit(&supervisor);
            launch(&supervisor, supervisor.0.kills()).unwrap();
            assert_eq!(ending(&supervisor), expected, "{limit:?}");
        }
    }

    #[test]
    fn a_machine_that_never_gets_ready_has_no_more_time_than_its_worker() {
        let ready = rmp_serde::to_vec_named(&Event::Ready).unwrap();
        let framed = [&(ready.len() as u32).to_le_bytes()[..], &ready].concat();
        let octal = framed.iter().map(|byte| format!("\\{byte:03o}"));
        let ready = octal.collect::<String>();
        // One does not boot, and the other one does not take its identity.
        for script in [
            "read -t 60".to_owned(),
            format!("printf '{ready}'; read -t 60"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config(dir.path());
            config.limits.worker = Duration::from_secs(1);
            config.workers = Some(Substrate {
                program: "/bin/bash".into(),
                uses_virtualization_framework: false,
                args: vec!["-c".into(), script.clone().into()],
                readable: Vec::new(),
                format: Format::Opaque,
            });
            let supervisor = Supervisor::create(config).unwrap();
            submit(&supervisor);
            launch(&supervisor, supervisor.0.kills()).unwrap();
            assert_eq!(ending(&supervisor), Ending::TimedOut, "{script}");
            let took = supervisor.reports("t").unwrap()[0].duration;
            assert!(took < Duration::from_secs(10), "{script}: {took:?}");
        }
    }

    #[test]
    fn what_began_before_the_kill_switch_gets_no_process_after_a_release() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let core = &supervisor.0;
        let before = core.kills();
        // Its thread is still on its way while all of this happens.
        supervisor.kill("enough").unwrap();
        supervisor.release().unwrap();
        for role in [VmRole::Worker, VmRole::Verifier, VmRole::Management] {
            let started = core.domains().last;
            let Err(error) = core.start(role, None, before) else {
                panic!("{role:?} was started");
            };
            assert!(error.to_string().contains("stopped before"), "{error}");
            assert_eq!(core.domains().last, started, "{role:?} had a process");
            // Control: what begins now has one, if only for a moment.
            assert!(core.start(role, None, core.kills()).is_err());
            assert_eq!(core.domains().last, started + 1, "{role:?}");
        }
    }

    #[test]
    fn a_machine_whose_time_is_over_gets_no_process() {
        let dir = tempfile::tempdir().unwrap();
        let first = supervisor(dir.path());
        let core = &first.0;
        for role in [VmRole::Worker, VmRole::Verifier] {
            let started = core.domains().last;
            let over = Instant::now();
            let Err(error) = core.start_by(role, None, core.kills(), over) else {
                panic!("{role:?} was started");
            };
            assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
            assert_eq!(core.domains().last, started, "{role:?} had a process");
            assert!(first.domains().is_empty());
            // Control: with time left, there is one, if only for a moment.
            let end = deadline(Duration::from_secs(20));
            assert!(core.start_by(role, None, core.kills(), end).is_err());
            assert_eq!(core.domains().last, started + 1, "{role:?}");
        }

        // The same for a worker that has no time at all.
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.limits.worker = Duration::ZERO;
        let second = Supervisor::create(config).unwrap();
        submit(&second);
        launch(&second, second.0.kills()).unwrap();
        assert_eq!(ending(&second), Ending::TimedOut);
        assert_eq!(second.0.domains().last, 0);
    }

    /// Submit `t`, whose solution takes that many `rounds`, and hand in a candidate for it.
    fn hand_in(supervisor: &Supervisor, rounds: u32) -> (DoneGate, Sha256Digest) {
        let mission = Mission {
            seed: [0; 32],
            rounds,
            effects: Vec::new(),
        };
        supervisor
            .submit(TaskSpec::named("t"), &mission, None)
            .unwrap();
        let core = &supervisor.0;
        let blob = |text: &str| core.store.put(text.as_bytes(), MediaType::text()).unwrap();
        let candidate = Candidate {
            task: TaskId::new("t").unwrap(),
            attempt: ExecutionId::mint(),
            epoch: Epoch(1),
            artifact: blob("good"),
            claims: blob("it works"),
        };
        let mut books = core.books();
        let attempt = Record::Attempt {
            task: "t".into(),
            execution: candidate.attempt.as_str().into(),
            attempt: Attempt {
                grant: "t/1".into(),
                duration_us: 1,
            },
        };
        books.canon.write(attempt).unwrap();
        let gate = books.task("t").unwrap().gate.clone();
        let (ticket, _) = gate.submit(&candidate).unwrap();
        (gate, ticket)
    }

    #[test]
    fn a_verifier_only_has_the_time_that_the_host_has_left_of_it() {
        let (short, plenty) = (Duration::from_millis(200), Duration::from_secs(20));
        for (rounds, read_for, limit, is_started) in [
            // It would take the host many minutes to find out what is right.
            (u32::MAX, Duration::ZERO, short, false),
            // It knows that at once, but only after the time is over.
            (1, 2 * short, short, false),
            // Control: with time left, there is a process, which is no machine here.
            (1, Duration::ZERO, plenty, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config(dir.path());
            config.limits.verifier = limit;
            let supervisor = Supervisor::create(config).unwrap();
            let (gate, ticket) = hand_in(&supervisor, rounds);
            let core = &supervisor.0;
            let begun = Instant::now();
            READ_UNTIL.set(Some(begun + read_for));
            core.judge("t", &gate, &ticket, core.kills());
            let took = begun.elapsed();
            assert!(took < Duration::from_secs(15), "{rounds}: {took:?}");
            assert_eq!(core.domains().last, u64::from(is_started), "{rounds}");
            // That nobody knows is noted in any case.
            let experiences = supervisor.experiences("t").unwrap();
            let [atom] = &experiences[..] else {
                panic!("{experiences:?}");
            };
            assert_eq!(atom.value.verdict(), Verdict::Unmeasurable);
            let why = &atom.value.experience().verification.reason;
            assert_eq!(why.contains("TimedOut"), !is_started, "{why}");
        }
    }

    #[test]
    fn the_kill_switch_ends_what_the_host_computes_for_a_verifier() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.limits.verifier = Duration::from_secs(600);
        let supervisor = Supervisor::create(config).unwrap();
        let (gate, ticket) = hand_in(&supervisor, u32::MAX);
        let core = &supervisor.0;
        let kills = core.kills();
        let begun = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| core.judge("t", &gate, &ticket, kills));
            std::thread::sleep(Duration::from_millis(100));
            supervisor.kill("enough").unwrap();
        });
        let took = begun.elapsed();
        assert!(took < Duration::from_secs(60), "{took:?}");
        assert_eq!(core.domains().last, 0);
        // Nobody has looked, so there is nothing to learn from it.
        assert!(supervisor.experiences("t").unwrap().is_empty());
    }

    #[test]
    fn a_call_of_a_worker_from_before_the_kill_switch_is_not_made_after_a_release() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let mission = Mission {
            seed: [0; 32],
            rounds: 1,
            effects: Vec::new(),
        };
        let spec = TaskSpec {
            budget: 100,
            ..TaskSpec::named("t")
        };
        supervisor.submit(spec, &mission, None).unwrap();
        let core = &supervisor.0;
        let before = core.kills();
        supervisor.kill("enough").unwrap();
        supervisor.release().unwrap();
        let service = Counter::default();
        let plenty = deadline(Duration::MAX);
        let perform = |kills| {
            let whose = ("t", Epoch(1), "g");
            core.perform(&service, whose, kills, plenty, b"payload")
        };
        assert!(perform(before).is_err());
        assert_eq!(service.0.load(SeqCst), 0);
        assert!(supervisor.operations("t").is_empty());
        // Control: one that began since then can make it.
        perform(core.kills()).unwrap();
        assert_eq!(service.0.load(SeqCst), 1);
    }

    #[test]
    fn a_call_is_not_made_once_the_time_of_its_worker_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let core = &supervisor.0;
        let (service, kills) = (Counter::default(), core.kills());
        let perform = |end| {
            let whose = ("t", Epoch(1), "g");
            core.perform(&service, whose, kills, end, b"payload")
        };
        // There is time left when it is asked for, but not when it gets the books.
        let late = std::thread::scope(|scope| {
            let books = core.books();
            let end = deadline(Duration::from_millis(100));
            let call = scope.spawn(move || perform(end));
            while Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(books);
            call.join().unwrap()
        });
        assert!(late.is_err());
        assert_eq!(service.0.load(SeqCst), 0);
        assert!(supervisor.operations("t").is_empty());
        // Control: with time left, the same call is made.
        perform(deadline(Duration::MAX)).unwrap();
        assert_eq!(service.0.load(SeqCst), 1);
    }

    /// The identity of a new worker of `t`, in its first epoch.
    fn worker() -> ExecutionIdentity {
        ExecutionIdentity {
            agent: AgentId::new("worker").unwrap(),
            task: TaskId::new("t").unwrap(),
            epoch: Epoch(1),
            branch: BranchIdentity::root(crate::machine::new_vm(VmRole::Worker)),
        }
    }

    /// The Done Gate as a worker of `t` has it that began when there were `kills`.
    fn port(core: &Arc<Core>, shelf: &Shelf, kills: u64) -> SubmitPort {
        let gate = core.books().task("t").unwrap().gate.clone();
        SubmitPort {
            core: core.clone(),
            task: "t".into(),
            port: GatePort::submitting(gate.clone(), shelf.clone()),
            gate,
            grant: "t/1/1".into(),
            started: Instant::now(),
            kills,
            end: deadline(Duration::MAX),
        }
    }

    /// What `port` answers to the machine `identity`.
    fn ask(
        port: &mut SubmitPort,
        identity: &ExecutionIdentity,
        function: Function,
        body: &[u8],
    ) -> Refusable<Vec<u8>> {
        struct NoMemory;
        impl GuestMemory for NoMemory {
            fn read(&self, _: u64, _: &mut [u8]) -> bool {
                false
            }
        }
        impl GuestMemoryMut for NoMemory {
            fn is_writable(&self, _: u64, _: usize) -> bool {
                false
            }

            fn write(&self, _: u64, _: &[u8]) -> bool {
                false
            }
        }
        let frame = IntentFrame {
            epoch_id: identity.epoch,
            execution_id: identity.branch.execution().clone(),
            call_seq: 1,
            capability_id: None,
            reversibility: function.class(),
            intent_op: function.op(),
            payload_bytes: body.to_vec(),
        };
        let mut tap = VirtioTap::new(identity.branch.vm().clone(), 8);
        let mut context = Context {
            memory: &NoMemory,
            tap: &mut tap,
            wag: None,
            identity,
            reply_space: 1024,
            frame: &frame,
            epoch: identity.epoch,
            deadline: None,
        };
        port.call(function, body, &mut context)
    }

    /// A candidate that `identity` has made, with all that it consists of on `shelf`.
    fn candidate_of(identity: &ExecutionIdentity, shelf: &Shelf) -> Candidate {
        let blob = |text: &str| shelf.put(text.as_bytes(), MediaType::text()).unwrap();
        Candidate {
            task: identity.task.clone(),
            attempt: identity.branch.execution().clone(),
            epoch: identity.epoch,
            artifact: blob("good"),
            claims: blob("it works"),
        }
    }

    #[test]
    fn a_submission_of_a_worker_from_before_the_kill_switch_is_refused_after_a_release() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let core = &supervisor.0;
        let shelf = Shelf::new(core.store.clone());
        let me = worker();
        let body = candidate_of(&me, &shelf).encode();
        let taken = || {
            let mut books = core.books();
            let attempts = books.canon.state().tasks["t"].attempts.len();
            (attempts, books.task("t").unwrap().gate.candidates().len())
        };
        // The request is on its way while all of this happens.
        let mut early = port(core, &shelf, core.kills());
        supervisor.kill("enough").unwrap();
        supervisor.release().unwrap();
        let refused = ask(&mut early, &me, Function::DoneGateSubmit, &body);
        assert_eq!(
            refused.unwrap_err().refusal_code,
            RefusalCode::KillSwitchEngaged
        );
        assert_eq!(taken(), (0, 0));
        // Control: from one that began since then, the same is taken.
        let mut later = port(core, &shelf, core.kills());
        ask(&mut later, &me, Function::DoneGateSubmit, &body).unwrap();
        assert_eq!(taken(), (1, 1));
    }

    #[test]
    fn a_candidate_is_only_committed_for_the_execution_that_has_made_it() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let core = &supervisor.0;
        let shelf = Shelf::new(core.store.clone());
        let (maker, other) = (worker(), worker());
        let candidate = candidate_of(&maker, &shelf);
        let ticket = candidate.ticket();
        let mut port = port(core, &shelf, core.kills());
        let body = candidate.encode();
        ask(&mut port, &maker, Function::DoneGateSubmit, &body).unwrap();
        pass(&port.gate, &ticket);
        let refused = ask(&mut port, &other, Function::DoneGateCommit, &ticket.0);
        assert_eq!(
            refused.unwrap_err().refusal_code,
            RefusalCode::IdentityMismatch
        );
        assert!(supervisor.receipts("t").unwrap().is_empty());
        // Control: whoever has made it can have it committed.
        ask(&mut port, &maker, Function::DoneGateCommit, &ticket.0).unwrap();
        assert_eq!(supervisor.receipts("t").unwrap().len(), 1);
    }

    /// Whoever waits for the books until its time is over, and what it gets then.
    fn too_late<T: Send>(core: &Core, call: impl FnOnce(Instant) -> T + Send) -> T {
        std::thread::scope(|scope| {
            let books = core.books();
            let end = deadline(Duration::from_millis(100));
            let waiting = scope.spawn(move || call(end));
            while Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(books);
            waiting.join().unwrap()
        })
    }

    #[test]
    fn nothing_is_taken_or_committed_once_the_time_of_a_worker_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let (core, kills) = (&supervisor.0, supervisor.0.kills());
        let shelf = Shelf::new(core.store.clone());
        let me = worker();
        let candidate = candidate_of(&me, &shelf);
        let (body, ticket) = (candidate.encode(), candidate.ticket());
        let gate = core.books().task("t").unwrap().gate.clone();
        let taken = || {
            let books = core.books();
            let attempts = books.canon.state().tasks["t"].attempts.len();
            (attempts, gate.candidates().len(), gate.receipts().len())
        };
        let is_late = |refused: Refusable<()>| {
            let code = refused.unwrap_err().refusal_code;
            assert_eq!(code, RefusalCode::InProgress);
        };

        // There is time left when it hands something in, but not when it gets the books.
        is_late(too_late(core, |end| {
            let attempt = Attempt {
                grant: "t/1/1".into(),
                duration_us: 1,
            };
            let submit = || gate.submit(&candidate).map(|_| Vec::new());
            let submitted = core.submit_from("t", &me, attempt, kills, end, submit);
            submitted.map(drop)
        }));
        // The port says when its time is over.
        let mut late = port(core, &shelf, kills);
        late.end = Instant::now();
        is_late(ask(&mut late, &me, Function::DoneGateSubmit, &body).map(drop));
        assert_eq!(taken(), (0, 0, 0));
        // Control: with time left, the same is taken.
        let mut in_time = port(core, &shelf, kills);
        ask(&mut in_time, &me, Function::DoneGateSubmit, &body).unwrap();
        assert_eq!(taken(), (1, 1, 0));

        pass(&gate, &ticket);
        is_late(too_late(core, |end| {
            core.commit("t", Epoch(1), kills, end, &ticket).map(drop)
        }));
        is_late(ask(&mut late, &me, Function::DoneGateCommit, &ticket.0).map(drop));
        assert_eq!(taken(), (1, 1, 0));
        // Control: with time left, the same ticket is committed.
        ask(&mut in_time, &me, Function::DoneGateCommit, &ticket.0).unwrap();
        assert_eq!(taken(), (1, 1, 1));
    }

    #[test]
    fn nothing_is_committed_if_the_time_is_over_once_the_mission_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let (core, kills) = (&supervisor.0, supervisor.0.kills());
        let shelf = Shelf::new(core.store.clone());
        let candidate = candidate_of(&worker(), &shelf);
        let gate = core.books().task("t").unwrap().gate.clone();
        let (ticket, _) = gate.submit(&candidate).unwrap();
        pass(&gate, &ticket);

        // There is time left when it gets the books, but not when it knows what is needed.
        let end = deadline(Duration::from_secs(1));
        READ_UNTIL.set(Some(end));
        let refused = core.commit("t", Epoch(1), kills, end, &ticket);
        assert_eq!(READ_UNTIL.take(), None, "it did not get that far");
        let code = refused.unwrap_err().refusal_code;
        assert_eq!(code, RefusalCode::InProgress);
        assert!(gate.receipts().is_empty() && gate.state().accepted.is_none());
        // Control: with time left after that, the same ticket is committed.
        READ_UNTIL.set(Some(deadline(Duration::from_millis(100))));
        let plenty = deadline(Duration::MAX);
        core.commit("t", Epoch(1), kills, plenty, &ticket).unwrap();
        assert_eq!(READ_UNTIL.take(), None);
        assert_eq!(gate.receipts().len(), 1);
    }

    /// Has more to say than fits into a record. If it `is_lossy`, nobody hears that at first.
    struct Talkative {
        is_lossy: bool,
    }

    impl Talkative {
        fn output() -> Vec<u8> {
            (0..3 << 19).map(|n| (n % 251) as u8).collect()
        }
    }

    impl ExternalService for Talkative {
        fn name(&self) -> &str {
            "talkative"
        }

        fn policy(&self) -> Policy {
            Counter::default().policy()
        }

        fn perform(&self, _: &str, _: &[u8]) -> std::result::Result<Vec<u8>, CallError> {
            match self.is_lossy {
                true => Err(CallError::Unknown("the answer was lost".into())),
                false => Ok(Self::output()),
            }
        }

        fn lookup(&self, _: &str) -> Lookup {
            Lookup::Performed(Self::output())
        }
    }

    #[test]
    fn a_call_that_has_happened_is_known_to_have_however_much_it_returns() {
        // The service says so at once or later, or the operator does.
        for (is_lossy, is_resolved) in [(false, false), (true, false), (true, true)] {
            let dir = tempfile::tempdir().unwrap();
            let config = || Config {
                services: vec![Arc::new(Talkative { is_lossy })],
                ..config(dir.path())
            };
            let first = Supervisor::create(config()).unwrap();
            submit(&first);
            let core = &first.0;
            let whose = ("t", Epoch(1), "t/1");
            let plenty = deadline(Duration::MAX);
            let service = Talkative { is_lossy };
            let performed = core.perform(&service, whose, core.kills(), plenty, b"payload");
            assert_eq!(performed.ok(), (!is_lossy).then(Talkative::output));
            let (id, operation) = first.operations("t").remove(0);
            // Control: until somebody says so, it is not known.
            assert_eq!(operation.outcome.is_open(), is_lossy);
            if is_resolved {
                first.resolve(&id, Some(Talkative::output())).unwrap();
            }
            assert!(!core.hold_unknown("t").unwrap());

            let is_noted = |supervisor: &Supervisor| {
                let (_, operation) = supervisor.operations("t").remove(0);
                let Outcome::PerformedLong { start, len, digest } = operation.outcome else {
                    panic!("it is not known that it has happened");
                };
                let output = Talkative::output();
                assert_eq!((len, digest), (3 << 19, Sha256Digest::of(&output)));
                assert!(start.len() < output.len() && output.starts_with(&start));
                assert_eq!(supervisor.status("t").unwrap().phase, Phase::Open);
            };
            is_noted(&first);
            let anchor = first.anchor();
            drop(first);
            is_noted(&Supervisor::open(config(), anchor).unwrap());
        }
    }

    #[test]
    fn a_worker_does_not_run_without_its_objective() {
        let message = |event: &Event| {
            let body = rmp_serde::to_vec_named(event).unwrap();
            let framed = [&(body.len() as u32).to_le_bytes()[..], &body].concat();
            let octal = framed.iter().map(|byte| format!("\\{byte:03o}"));
            octal.collect::<String>()
        };
        let completed = Event::Stopped(Stopped {
            ending: Ending::Completed(0),
            output: Vec::new(),
            events: Vec::new(),
        });
        let script = format!(
            "printf '{}{}{}'; read -t 60",
            message(&Event::Ready),
            message(&Event::Done),
            message(&completed),
        );
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.workers = Some(Substrate {
            program: "/bin/bash".into(),
            uses_virtualization_framework: false,
            args: vec!["-c".into(), script.into()],
            readable: Vec::new(),
            format: Format::Opaque,
        });
        let supervisor = Supervisor::create(config).unwrap();
        submit(&supervisor);
        let core = &supervisor.0;
        let work = || {
            let job = Job {
                task: "t".into(),
                epoch: Epoch(1),
                grant: "t/1".into(),
                purpose_version: 1,
                start: Start::Fresh { strategy: 0 },
                may_park: false,
                kills: core.kills(),
            };
            core.clone().work(job).ending
        };
        let gate = core.books().task("t").unwrap().gate.clone();
        let objective = gate.state().purpose.objective;
        // Others are on the shelf already, and there is room for up to 1024.
        let provide = |others: u32| {
            let other = |n: u32| ivm_proto::TypedBlobRef {
                sha256: Sha256Digest::of(&n.to_le_bytes()),
                size_bytes: 4,
                media_type: MediaType::octets(),
            };
            let entries = (0..others).map(other).collect();
            let shelf = Shelf::with_entries(core.store.clone(), entries);
            core.provide_objective(&gate, &shelf)?;
            Ok::<_, ActionableRefusal>(shelf.entries().contains(&objective))
        };
        // Controls: it gets it, and runs.
        assert_eq!(work(), Ending::Completed(0));
        assert!(provide(0).unwrap());
        assert!(provide(1023).unwrap());

        let full = provide(1024).unwrap_err();
        assert_eq!(full.refusal_code, RefusalCode::ResourceLimit);
        fs::remove_file(core.store.path(&objective.sha256)).unwrap();
        let missing = provide(0).unwrap_err();
        assert_eq!(missing.refusal_code, RefusalCode::Unmeasurable);
        let ending = work();
        let Ending::Failed(why) = &ending else {
            panic!("{ending:?}");
        };
        assert!(why.contains("the objective cannot be read"), "{why}");
    }

    #[test]
    fn a_replacement_from_before_the_kill_switch_does_not_take_charge_after_a_release() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        let core = &supervisor.0;
        let (before, instance) = (core.kills(), supervisor.instance());
        // Its thread is being made while all of this happens.
        supervisor.kill("enough").unwrap();
        supervisor.release().unwrap();
        let Err(SupervisorError::Refused(refusal)) = core.fence(instance.0, before) else {
            panic!("it is in charge");
        };
        assert_eq!(refusal.refusal_code, RefusalCode::KillSwitchEngaged);
        assert_eq!(supervisor.instance(), instance);
        // Control: one that was ordered since then is in charge.
        let fenced = core.fence(instance.0, core.kills()).unwrap();
        assert_eq!(fenced.unwrap().0, supervisor.instance().0);
        assert!(supervisor.instance().0 > instance.0);
    }

    #[test]
    fn everything_stays_stopped_after_a_restart_however_long_the_reason_is() {
        for reason in ["enough".to_owned(), "x".repeat(1 << 20)] {
            let dir = tempfile::tempdir().unwrap();
            let first = supervisor(dir.path());
            submit(&first);
            first.kill(&reason).unwrap();
            let anchor = first.anchor();
            drop(first);
            let opened = Supervisor::open(config(dir.path()), anchor).unwrap();
            assert!(opened.is_killed());
            let is_stopped = |gate: &DoneGate| gate.state().stopped.is_some();
            assert!(is_stopped(&opened.0.management));
            assert!(is_stopped(&opened.0.books().task("t").unwrap().gate));
            // Control: a release ends it.
            opened.release().unwrap();
            assert!(!opened.is_killed());
        }
    }

    #[test]
    fn a_task_whose_next_epoch_cannot_begin_is_not_parked() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = supervisor(dir.path());
        submit(&supervisor);
        let is_parked = || supervisor.0.books().canon.state().tasks["t"].is_parked;
        // Control: usually, it can begin, and nobody starts in it.
        assert_eq!(supervisor.advance_epoch("t", true).unwrap(), Epoch(2));
        assert_eq!(supervisor.status("t").unwrap().phase, Phase::Parked);
        assert!(is_parked());
        supervisor.unpark("t").unwrap();

        let ledger = supervisor.ledger();
        ledger.allocate_child(grant("t/3", "t", 0), 0).unwrap();
        assert!(supervisor.advance_epoch("t", true).is_err());
        let status = supervisor.status("t").unwrap();
        assert_eq!((status.epoch, status.phase), (Epoch(2), Phase::Open));
        assert!(!is_parked());
        assert_eq!(supervisor.0.books().to_decide().as_deref(), Some("t"));
    }

    /// Has a name, and says how it is to be used only if it `is_sound`.
    struct Named {
        name: String,
        is_sound: bool,
    }

    impl ExternalService for Named {
        fn name(&self) -> &str {
            &self.name
        }

        fn policy(&self) -> Policy {
            assert!(self.is_sound, "this service is broken");
            Counter::default().policy()
        }

        fn perform(&self, _: &str, _: &[u8]) -> std::result::Result<Vec<u8>, CallError> {
            Ok(Vec::new())
        }
    }

    fn named(name: &str, is_sound: bool) -> Arc<dyn ExternalService> {
        let name = name.into();
        Arc::new(Named { name, is_sound })
    }

    #[test]
    fn services_have_names_that_machines_can_tell_apart_and_say() {
        let dir = tempfile::tempdir().unwrap();
        let longest = "x".repeat(MAX_TOOL_NAME as usize);
        let with = |names: [&str; 2]| Config {
            services: names.map(|name| named(name, true)).into(),
            ..config(dir.path())
        };
        let refused = |result: Result<Supervisor>| {
            let Err(SupervisorError::Refused(refusal)) = result else {
                panic!("these are no good names");
            };
            assert_eq!(refusal.refusal_code, RefusalCode::InvalidRequest);
        };
        let longer = format!("{longest}x");
        let bad = [["a", "a"], ["a", &longer]];
        for names in bad {
            refused(Supervisor::create(with(names)));
            // Nothing is left that would be in the way of the next one.
            assert!(!config(dir.path()).root.exists());
        }
        // Control: these are good ones.
        let supervisor = Supervisor::create(with(["a", &longest])).unwrap();
        let anchor = supervisor.anchor();
        drop(supervisor);
        for names in bad {
            refused(Supervisor::open(with(names), anchor));
        }
        Supervisor::open(with(["a", &longest]), anchor).unwrap();
    }

    #[test]
    fn a_worker_whose_thread_panics_gives_back_its_grant() {
        let message = |event: &Event| {
            let body = rmp_serde::to_vec_named(event).unwrap();
            let framed = [&(body.len() as u32).to_le_bytes()[..], &body].concat();
            let octal = framed.iter().map(|byte| format!("\\{byte:03o}"));
            octal.collect::<String>()
        };
        let completed = Event::Stopped(Stopped {
            ending: Ending::Completed(0),
            output: Vec::new(),
            events: Vec::new(),
        });
        let script = format!(
            "printf '{}{}{}'; read -t 60",
            message(&Event::Ready),
            message(&Event::Done),
            message(&completed),
        );
        // Control: with a sound service, there is a report, and the grant is given back, too.
        for (is_sound, reports) in [(true, 1), (false, 0)] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config(dir.path());
            config.services = vec![named("service", is_sound)];
            config.workers = Some(Substrate {
                program: "/bin/bash".into(),
                uses_virtualization_framework: false,
                args: vec!["-c".into(), script.clone().into()],
                readable: Vec::new(),
                format: Format::Opaque,
            });
            let supervisor = Supervisor::create(config).unwrap();
            submit(&supervisor);
            launch(&supervisor, supervisor.0.kills()).unwrap();
            let plenty = Duration::from_secs(30);
            let status = supervisor.wait("t", plenty, |s| s.running == 0).unwrap();
            assert_eq!((status.running, status.attempts), (0, 1));
            assert_eq!(supervisor.reports("t").unwrap().len(), reports);
            assert!(supervisor.ledger().status("t/1/1").unwrap().settled);
        }
    }
}
