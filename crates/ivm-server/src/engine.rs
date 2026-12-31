// SPDX-License-Identifier: Apache-2.0
//! The control plane: whatever is decided about work, independent of how it is
//! asked for ([`server`](crate::server), [`adapter`](crate::adapter)) and of how
//! it is run ([`SandboxBackend`]).
//!
//! * `tasks`: goals, limits, attempts, schedules.
//! * `vms`: which execution a VM is on, and who may use it.
//! * `patch`: edits of single files, without a command.
//! * `intents`: the 12 operations.
//! * `effects`: what is done to the outside, exactly once or on hold.
//! * `views`: what an agent gets to see of all this.
//! * `recovery`: starting after a crash, a restore or an upgrade.
//!
//! All of it is in the [`Spine`]. A decision and its record are one transaction,
//! and whatever has an effect outside is recorded before it is done.

mod court;
pub use court::{CourtPolicy, CourtRunner, frozen_oracle};
mod effects;
mod experience;
mod export;
mod handoff;
mod intents;
pub mod model;
mod patch;
mod recorder;
mod recovery;
mod reuse;
mod tasks;
mod views;
mod vms;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use ivm_proto::{
    ActionableRefusal, AgentId, BackendError, CapabilityId, EffectClass, EffectOutbox, ExecutionId,
    HeldEffect, LedgerHead, NextAction, PeerIdentity, Receipt, RefusalCode, SandboxBackend, Sealed,
    Sha256Digest, TaskId, VmId, WagError, WagLedger, random_hex,
};

use crate::artifacts::Artifacts;
use crate::capability::{CallGate, CallPermit, Capability, PerformError, Verifier};
use crate::spine::{Spine, Tx, Unmeasurable};
use crate::state::now_unix;
use crate::upgrade::UpgradeReport;
pub use effects::ResolveEffect;
use model::*;
pub use recovery::{
    RestoreReport, StartReport, check_grants, engage_offline, restore, resume_restore,
};
pub(crate) use recovery::{check_ledger, fence_epoch};
pub use tasks::{RegisterTask, ResolveTask};
pub use views::Status;
pub use vms::{NewVm, VmError};

pub type Refusable<T> = Result<T, ActionableRefusal>;

/// What the host lends to agents. Everything else is in the control directory.
#[derive(Clone)]
pub struct Config {
    pub cas_max_bytes: u64,
    pub flight_retention_ms: u64,
    pub egress: crate::egress_proxy::EgressProxy,
    pub recording_secrets: Vec<ivm_devices::Secret>,
    pub capabilities: Vec<Arc<dyn Capability>>,
    /// Without one, nothing can be verified, and so nothing can be committed.
    pub court: Option<CourtRunner>,
    pub verifier: Option<Arc<dyn Verifier>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            flight_retention_ms: crate::cas::DEFAULT_FLIGHT_RETENTION_MS,
            cas_max_bytes: crate::cas::DEFAULT_MAX_BYTES,
            egress: Default::default(),
            recording_secrets: Vec::new(),
            capabilities: Vec::new(),
            verifier: None,
            court: None,
        }
    }
}

/// Who makes a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub agent: AgentId,
    /// Whether the request proves to come from the operator of the host.
    pub operator: bool,
}

/// Paths in the control directory.
#[derive(Debug, Clone)]
pub struct Layout(PathBuf);

impl Layout {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self(dir.into())
    }

    /// The control directory that belongs to a ledger.
    pub fn beside(ledger: &Path) -> Self {
        let mut path = ledger.as_os_str().to_owned();
        path.push(".control");
        Self(path.into())
    }

    pub fn dir(&self) -> &Path {
        &self.0
    }

    pub fn spine(&self) -> PathBuf {
        self.0.join("spine")
    }

    pub fn cas(&self) -> PathBuf {
        self.0.join("cas")
    }

    pub fn artifacts(&self) -> PathBuf {
        self.0.join("artifacts")
    }

    /// Whoever can read this file is the operator.
    pub fn operator_token(&self) -> PathBuf {
        self.0.join("operator.token")
    }

    pub fn upgrades(&self) -> PathBuf {
        self.0.join("upgrades")
    }
}

pub struct Engine {
    layout: Layout,
    spine: Spine,
    ledger: WagLedger,
    artifacts: Artifacts,
    cas: crate::cas::Cas,
    staged_scratch: Mutex<u64>,
    flight_retention_ms: u64,
    backend: Arc<dyn SandboxBackend>,
    egress: crate::egress_proxy::EgressProxy,
    capabilities: BTreeMap<CapabilityId, Arc<dyn Capability>>,
    court: Option<CourtRunner>,
    verifier: Option<Arc<dyn Verifier>>,
    /// Tells this run of the daemon apart from earlier ones.
    run: String,
    operator_sha256: Sha256Digest,
    call_gate: Arc<Mutex<CallGate>>,
    // Stop the machines before waiting for the durable decision lock.
    // The count fences releases until all pending stops have been recorded.
    pending_stops: Mutex<usize>,
    switch_lock: Mutex<()>,
    /// The operations that another agent is being asked about because it wanted that, and
    /// whether it has wanted it again since.
    asking: Mutex<BTreeMap<(String, u32), bool>>,
    /// What has become of operations whose record still says that they are being performed.
    unrecorded: Mutex<BTreeMap<String, effects::Outcome>>,
    /// Grants that were to be closed after a decision that is on record, which could be neither
    /// done nor noted then. A restart finds them by itself.
    unsettled: Mutex<BTreeSet<String>>,
    completions: Mutex<BTreeMap<String, intents::Completion>>,
    /// Grants that the ledger may have for calls that are not on record, by name: of which
    /// execution, and with which number. A restart finds them by itself.
    pending_grants: Mutex<BTreeMap<String, (ExecutionId, u64)>>,
    /// Held from the check whether an execution may act until its VM has, so that the VM
    /// is not put on another execution in between. Only of VMs in use.
    vm_locks: Mutex<BTreeMap<VmId, Arc<Mutex<()>>>>,
    /// Files that are being handed over in chunks. Lost with the daemon, like the VMs.
    chunks: Mutex<BTreeMap<VmId, patch::Assemblies>>,
    /// Failed creations still awaiting cleanup, and whether the backend VM remains.
    failed_creations: Mutex<BTreeMap<VmId, (TaskId, bool)>>,
    /// For what the backend calls on a thread of its own.
    this: Weak<Engine>,
}

/// Takes calls that guests may not make yet. Weak, as the engine has the backend
/// and the backend has this.
struct Outbox(Weak<Engine>);

impl EffectOutbox for Outbox {
    fn hold(&self, effect: HeldEffect) -> Result<(), String> {
        let engine = self.0.upgrade().ok_or("the control plane is gone")?;
        engine.hold(effect).map_err(|refusal| refusal.to_string())
    }
}

/// A transaction, and what has to follow once it is committed.
struct Change<'a, 'b> {
    tx: &'a mut Tx<'b>,
    stopped: bool,
    now: u64,
    /// Grants to close, together with those below them. If a crash prevents
    /// that, the next start does it. If the ledger does, see [`Settlement`].
    settle: Vec<String>,
    /// VMs that nobody uses for now, or that somebody is about to.
    idle: Vec<(VmId, bool)>,
}

impl Engine {
    /// Open the control plane in the directory of `layout`, or create it if it
    /// does not exist, and bring its state in line with reality.
    pub fn open(
        layout: Layout,
        backend: Arc<dyn SandboxBackend>,
        ledger: WagLedger,
        config: Config,
    ) -> Refusable<Arc<Self>> {
        let spine = Self::open_spine(&layout, &ledger)?;
        Self::with_spine(layout, backend, ledger, config, spine)
    }

    pub(crate) fn open_spine(layout: &Layout, ledger: &WagLedger) -> Refusable<Spine> {
        resume_restore(layout, ledger.path())?;
        let io = |e: io::Error| {
            ActionableRefusal::unmeasurable(format!("{}: {e}", layout.dir().display()))
        };
        let mut builder = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        match builder.create(layout.dir()) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(io(e)),
            _ => {}
        }
        for entry in fs::read_dir(layout.dir()).map_err(io)? {
            let entry = entry.map_err(io)?;
            // A creator may have stopped before publishing spine/ or still
            // be working. Leave its private staging directory alone.
            if entry.file_name().as_encoded_bytes().starts_with(b".spine-")
                && entry.file_type().map_err(io)?.is_dir()
            {
                continue;
            }
            // Any other entry requires an existing Spine. Never recreate it.
            return Ok(Spine::open(layout.spine())?);
        }
        Ok(Spine::create(layout.spine())?)
    }

    pub(crate) fn with_spine(
        layout: Layout,
        backend: Arc<dyn SandboxBackend>,
        ledger: WagLedger,
        config: Config,
        spine: Spine,
    ) -> Refusable<Arc<Self>> {
        if let Some(court) = &config.court {
            court.policy.validate()?;
        }
        let io = |e: io::Error| {
            ActionableRefusal::unmeasurable(format!("{}: {e}", layout.dir().display()))
        };
        let token = operator_token(&layout.operator_token()).map_err(io)?;
        let artifacts = Artifacts::open(layout.artifacts()).map_err(io)?;
        let mut secrets = config.recording_secrets;
        secrets.extend(config.egress.secrets().cloned());
        if let Ok(secret) = ivm_devices::Secret::new(token.as_bytes()) {
            secrets.push(secret);
        }
        let cas = crate::cas::Cas::open(layout.cas(), config.cas_max_bytes, secrets)?;
        let mut capabilities = BTreeMap::new();
        for capability in config
            .capabilities
            .into_iter()
            .chain(config.egress.capabilities())
        {
            let info = capability.info();
            let id = info.id;
            // What another agent does cannot be held back until its result is
            // accepted, so it must not matter.
            if info.delegate && info.reversibility == EffectClass::Irreversible {
                let why = format!("{id} is an agent, whose work must not be irreversible");
                return Err(invalid(why));
            }
            if capabilities.insert(id.clone(), capability).is_some() {
                let why = format!("there are two capabilities named {id}");
                return Err(ActionableRefusal::new(RefusalCode::InvalidRequest, why));
            }
        }
        let engine = Arc::new_cyclic(|this| Self {
            layout,
            spine,
            ledger,
            artifacts,
            cas,
            staged_scratch: Default::default(),
            flight_retention_ms: config.flight_retention_ms,
            backend,
            capabilities,
            egress: config.egress,
            court: config.court,
            verifier: config.verifier,
            run: random_hex(),
            switch_lock: Mutex::new(()),
            pending_stops: Mutex::new(0),
            call_gate: Arc::default(),
            asking: Mutex::default(),
            unrecorded: Mutex::default(),
            unsettled: Mutex::default(),
            completions: Mutex::default(),
            pending_grants: Mutex::default(),
            vm_locks: Mutex::default(),
            chunks: Mutex::default(),
            failed_creations: Mutex::default(),
            this: this.clone(),
            operator_sha256: Sha256Digest::of(token.as_bytes()),
        });
        engine
            .backend
            .attach_outbox(Arc::new(Outbox(Arc::downgrade(&engine))));
        engine.start()?;
        Ok(engine)
    }

    pub fn spine(&self) -> &Spine {
        &self.spine
    }

    pub fn ledger(&self) -> &WagLedger {
        &self.ledger
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn backend(&self) -> &dyn SandboxBackend {
        &*self.backend
    }

    fn change<T>(&self, f: impl FnOnce(&mut Change<'_, '_>) -> Refusable<T>) -> Refusable<T> {
        self.change_with_recovery(f, drop)
    }

    fn change_with_recovery<T>(
        &self,
        f: impl FnOnce(&mut Change<'_, '_>) -> Refusable<T>,
        recover: impl FnOnce(T),
    ) -> Refusable<T> {
        let mut settle = Vec::new();
        let mut idle = Vec::new();
        let mut committed = false;
        let result = self.spine.transact_with_recovery(
            |tx| {
                let mut change = Change::new(tx, self.stopped());
                let result = f(&mut change)?;
                settle = change.settle;
                idle = change.idle;
                Ok::<_, ActionableRefusal>(result)
            },
            |result| {
                committed = true;
                recover(result);
            },
        );
        let result = match result {
            Ok(result) => result,
            Err(refusal) => {
                if committed {
                    // The decision stands, and nobody makes it again. Until the index was
                    // repaired, its grants can be neither closed nor noted.
                    self.unsettled().extend(settle);
                }
                return Err(refusal);
            }
        };
        // Closing one again changes nothing, but takes as long.
        let mut seen = BTreeSet::new();
        settle.retain(|jti| seen.insert(jti.clone()));
        for jti in settle {
            self.settle_or_note(&jti);
        }
        for (vm, is_idle) in idle {
            let done = match is_idle {
                true => self.backend.suspend(&vm),
                false => self.backend.resume(&vm),
            };
            // Neither matters to whoever has asked: a VM that is not suspended only
            // takes up RAM, and one that is not resumed is when it is used next. If
            // it cannot be then either, that is reported there.
            if let Err(e) = done {
                eprintln!("ivm: vm {vm}: {e}");
            }
        }
        Ok(result)
    }

    /// Settle a grant and all below it. If that fails, record it, so that it is made up for.
    fn settle_or_note(&self, jti: &str) {
        let Err(error) = self.settle_tree(jti) else {
            return;
        };
        let noted = self.spine.transact(|tx| {
            if tx.get::<Settlement>(stream::SETTLEMENT, jti)?.is_some() {
                return Ok(());
            }
            let row = Settlement {
                jti: jti.into(),
                error: error.to_string(),
                since_unix: now_unix(),
            };
            tx.put(stream::SETTLEMENT, jti, &row)
        });
        if let Err(e) = noted {
            // The next start finds it all the same.
            eprintln!("ivm: grant {jti} could not be closed: {error}, nor that be noted: {e}");
            self.unsettled().insert(jti.into());
        }
    }

    fn unsettled(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.unsettled.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Close, or at least note, what could be neither when it was decided. Fails if the state
    /// is still not there, in which case nothing is forgotten.
    fn settle_left_over(&self) -> Refusable<()> {
        if self.unsettled().is_empty() {
            return Ok(());
        }
        self.spine.frozen(|_, _| Ok(()))?;
        let left = std::mem::take(&mut *self.unsettled());
        for jti in left {
            self.settle_or_note(&jti);
        }
        Ok(())
    }

    /// Verify and reload the state, and make up for what had to wait for that.
    pub(crate) fn reload(&self) -> Refusable<LedgerHead> {
        let head = self.spine.reload()?;
        if let Err(e) = self.settle_left_over() {
            // The clock tries again.
            eprintln!("ivm: grants could not be closed after the reload: {e}");
        }
        Ok(head)
    }

    /// Try again to close what could not be closed. Returns whether something is left.
    fn retry_settlements(&self) -> Refusable<bool> {
        self.settle_left_over()?;
        let mut is_left = self.settle_unrecorded()?;
        is_left |= !self.unsettled().is_empty();
        for row in self.spine.list::<Settlement>(stream::SETTLEMENT)? {
            if self.settle_tree(&row.jti).is_err() {
                // It is recorded already. Another record would only wake up the clock.
                is_left = true;
                continue;
            }
            self.spine.transact(|tx| {
                tx.delete(stream::SETTLEMENT, &row.jti);
                Ok::<_, Unmeasurable>(())
            })?;
        }
        Ok(is_left)
    }

    /// Settle a grant and all below it, as far as possible. Returns the first error.
    ///
    /// The budget of another task that is not over is left alone, whatever it was taken out
    /// of. Until that task has ended, the ledger does not close what is above it.
    fn settle_tree(&self, jti: &str) -> Result<(), WagError> {
        let grants = self.ledger.grants()?;
        if !grants.iter().any(|g| g.grant.jti == jti) {
            // It was never made, so nothing is reserved.
            return Ok(());
        }
        // Read after the grants: one is made within the transaction that records its task, so
        // the tasks of all of those are there by now.
        let tasks: Vec<Task> = self.spine.list(stream::TASK)?;
        let in_use: BTreeSet<&str> = tasks
            .iter()
            .filter(|t| t.owns_grant && !t.state.is_final())
            .map(|t| t.grant_jti.as_str())
            .collect();
        let mut order = vec![jti.to_owned()];
        let mut next = 0;
        while let Some(parent) = order.get(next).cloned() {
            let children = grants
                .iter()
                .filter(|g| g.grant.parent_jti.as_ref() == Some(&parent) && !g.settled)
                .filter(|g| !in_use.contains(g.grant.jti.as_str()));
            order.extend(children.map(|g| g.grant.jti.clone()));
            next += 1;
        }
        let mut result = Ok(());
        for jti in order.iter().rev() {
            result = result.and(self.ledger.settle(jti).map(drop));
        }
        result
    }

    // Who is asking.

    /// Whether a request with this token comes from the operator. Does not need the spine, so
    /// that the operator can ask for its repair. A wrong token is refused.
    pub(crate) fn is_operator(&self, token: Option<&str>) -> Refusable<bool> {
        match token {
            None => Ok(false),
            // Comparing digests does not tell how much of the token was right.
            Some(token) if Sha256Digest::of(token.as_bytes()) == self.operator_sha256 => Ok(true),
            Some(_) => {
                let why = "the operator token is wrong";
                Err(ActionableRefusal::new(RefusalCode::OperatorRequired, why))
            }
        }
    }

    /// `operator_token` is what the request has with it, if anything.
    pub fn caller(&self, peer: &PeerIdentity, operator_token: Option<&str>) -> Refusable<Caller> {
        let operator = self.is_operator(operator_token)?;
        let bindings = self.spine.list(stream::AGENT)?;
        Self::bound_caller(peer, operator, bindings)
    }

    fn bound_caller(
        peer: &PeerIdentity,
        operator: bool,
        bindings: Vec<AgentBinding>,
    ) -> Refusable<Caller> {
        let bound = bindings
            .into_iter()
            .find(|b| b.processes.contains(&peer.audit_token_sha256));
        let agent = match bound {
            Some(binding) => binding.agent,
            None => AgentId::new(format!("{ANONYMOUS}{}", peer.uid))
                .map_err(|_| internal("invalid peer identity"))?,
        };
        Ok(Caller { agent, operator })
    }

    /// Let the process `peer` act as `agent`, for which nobody else can pass then.
    /// Returns a token with which further processes can do the same, such as a
    /// restarted one.
    pub fn register_agent(
        &self,
        peer: &PeerIdentity,
        agent: &AgentId,
        token: Option<&str>,
    ) -> Refusable<String> {
        if agent.as_str().starts_with(ANONYMOUS) || agent.as_str() == HOST {
            return Err(invalid(format!("the name {agent} is reserved")));
        }
        let process = peer.audit_token_sha256;
        let mismatch = |why: String| ActionableRefusal::new(RefusalCode::IdentityMismatch, why);
        self.change(|c| {
            let bindings: Vec<AgentBinding> = c.tx.list(stream::AGENT)?;
            if let Some(other) = bindings
                .iter()
                .find(|b| b.agent != *agent && b.processes.contains(&process))
            {
                let why = format!("this process is agent {} already", other.agent);
                return Err(mismatch(why));
            }
            let (mut binding, token) = match bindings.into_iter().find(|b| b.agent == *agent) {
                None => {
                    let token = random_hex();
                    let binding = AgentBinding {
                        agent: agent.clone(),
                        processes: Vec::new(),
                        token_sha256: Sha256Digest::of(token.as_bytes()),
                    };
                    (binding, token)
                }
                Some(binding) => match token {
                    Some(t) if Sha256Digest::of(t.as_bytes()) == binding.token_sha256 => {
                        (binding, t.to_owned())
                    }
                    _ => return Err(mismatch(format!("{agent} belongs to another process"))),
                },
            };
            binding.processes.retain(|p| *p != process);
            binding.processes.push(process);
            // The oldest are the most likely to have ended.
            let surplus = binding.processes.len().saturating_sub(MAX_PROCESSES);
            binding.processes.drain(..surplus);
            c.tx.put(stream::AGENT, agent.as_str(), &binding)?;
            Ok(token)
        })
    }

    /// Recheck the particular execution or released operation after any wait.
    /// Keep the gate through the transport write, in spine then gate lock order. Whoever has a
    /// deadline waits for the spine until then at most, which can be busy for long.
    fn call_permit(
        &self,
        deadline: Option<u64>,
        check: impl Fn(&Engine, &Change<'_, '_>) -> Refusable<()> + Send + Sync + 'static,
    ) -> CallPermit {
        let this = self.this.clone();
        CallPermit::new(&self.call_gate, deadline).with_authority(move |gate, end| {
            let engine = this
                .upgrade()
                .ok_or_else(|| PerformError::Refused("the control plane is gone".into()))?;
            let admit = |c: &Change<'_, '_>| -> Refusable<MutexGuard<'_, CallGate>> {
                c.check_running()?;
                check(&engine, c)?;
                Ok(gate
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner))
            };
            let admitted = match end {
                None => engine.change(|c| admit(c)),
                // It only reads.
                Some(end) => engine
                    .spine
                    .read_by(end, |tx| Ok(admit(&Change::new(tx, engine.stopped()))))
                    .map_err(ActionableRefusal::from)
                    .and_then(|admitted| {
                        admitted.unwrap_or_else(|| {
                            let why = "the call was not admitted in time";
                            Err(ActionableRefusal::unmeasurable(why))
                        })
                    }),
            };
            admitted.map_err(|e| PerformError::Refused(e.to_string()))
        })
    }

    // The kill switch.

    pub(crate) fn stopped(&self) -> bool {
        self.call_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .halted()
    }

    pub fn kill_switch(&self) -> Refusable<Option<KillSwitch>> {
        Ok(self.spine.get(stream::CONTROL, KILL_SWITCH)?)
    }

    /// Stop everything, until the operator says otherwise. Anybody may do this.
    ///
    /// The VMs are stopped even if that cannot be recorded, in which case this
    /// fails and has to be repeated.
    pub fn engage_kill_switch(&self, caller: &Caller, reason: &str) -> Refusable<KillSwitch> {
        self.stop_and_record(reason, || {}, || Ok(caller.agent.clone()))
    }

    pub(crate) fn stop_and_record(
        &self,
        reason: &str,
        stop_jobs: impl FnOnce(),
        agent: impl FnOnce() -> Refusable<AgentId>,
    ) -> Refusable<KillSwitch> {
        struct Pending<'a>(&'a Mutex<usize>);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                *self.0.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
            }
        }
        {
            let mut stops = self.pending_stops.lock().unwrap_or_else(|e| e.into_inner());
            *stops += 1;
            self.call_gate
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .halt();
        }
        let pending = Pending(&self.pending_stops);
        // A failure of either backend must still allow the other to stop.
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let halted = catch_unwind(AssertUnwindSafe(|| self.backend.set_halted(true)));
        let jobs = catch_unwind(AssertUnwindSafe(stop_jobs));
        let _guard = self.switch_lock.lock().unwrap_or_else(|e| e.into_inner());
        let recorded = agent().and_then(|by| {
            self.change(|c| {
                let current: Option<KillSwitch> = c.tx.get(stream::CONTROL, KILL_SWITCH)?;
                // The first reason is the one to look into.
                if let Some(current) = current.filter(|k| k.engaged) {
                    return Ok(current);
                }
                let switch = KillSwitch {
                    engaged: true,
                    reason: reason.into(),
                    by,
                    at_unix: c.now,
                };
                c.tx.put(stream::CONTROL, KILL_SWITCH, &switch)?;
                Ok(switch)
            })
        });
        drop(pending);
        halted
            .map_err(|_| internal("the backend panicked while stopping"))?
            .map_err(|e| internal(e.to_string()))?;
        jobs.map_err(|_| internal("the fleet panicked while stopping"))?;
        recorded
    }

    /// Permit work again. Only the operator can do this, and nothing else does:
    /// neither a restart, nor a rollback, nor a restored backup.
    pub fn release_kill_switch(&self, caller: &Caller, reason: &str) -> Refusable<KillSwitch> {
        require_operator(caller)?;
        let _guard = self.switch_lock.lock().unwrap_or_else(|e| e.into_inner());
        let pending_stop =
            || ActionableRefusal::new(RefusalCode::KillSwitchEngaged, "another stop is pending");
        let switch = self.change(|c| {
            if *self.pending_stops.lock().unwrap_or_else(|e| e.into_inner()) != 0 {
                return Err(pending_stop());
            }
            let switch = KillSwitch {
                engaged: false,
                reason: reason.into(),
                by: caller.agent.clone(),
                at_unix: c.now,
            };
            c.tx.put(stream::CONTROL, KILL_SWITCH, &switch)?;
            Ok(switch)
        })?;
        let pending = self.pending_stops.lock().unwrap_or_else(|e| e.into_inner());
        if *pending != 0 {
            return Err(pending_stop());
        }
        self.backend
            .set_halted(false)
            .map_err(|e| ActionableRefusal::new(RefusalCode::Internal, e.to_string()))?;
        self.call_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release();
        Ok(switch)
    }

    pub fn record_upgrade(&self, report: &UpgradeReport) -> Refusable<()> {
        self.change(|c| Ok(c.tx.put(stream::CONTROL, LAST_UPGRADE, report)?))
    }

    /// Note a position of the ledger that it must not fall behind any more. Fails if it has
    /// fallen behind the last one, which stays then.
    fn anchor_ledger(&self) -> Refusable<()> {
        self.change(|c| self.note_ledger(c))
    }

    /// Fails if the ledger has fallen behind the last position that was noted.
    fn check_anchor(&self, c: &Change<'_, '_>) -> Refusable<()> {
        let last: Option<LedgerHead> = c.tx.get(stream::CONTROL, LEDGER_ANCHOR)?;
        if let Some(last) = &last {
            self.ledger.verify_extends(last)?;
        }
        Ok(())
    }

    /// Like [`Self::anchor_ledger`], together with what else is recorded. Nothing is put if
    /// this fails.
    fn note_ledger(&self, c: &mut Change<'_, '_>) -> Refusable<()> {
        self.check_anchor(c)?;
        // Read here, so that no other thread can note a later one in between.
        let head = self.ledger.head()?;
        Ok(c.tx.put(stream::CONTROL, LEDGER_ANCHOR, &head)?)
    }
}

const ANONYMOUS: &str = "uid-";
pub(crate) const HOST: &str = "host";
/// That can act as the same agent.
const MAX_PROCESSES: usize = 16;

pub(crate) fn require_operator(caller: &Caller) -> Refusable<()> {
    if caller.operator {
        return Ok(());
    }
    Err(operator_required())
}

pub(crate) fn operator_required() -> ActionableRefusal {
    let why = "this takes the operator token";
    ActionableRefusal::new(RefusalCode::OperatorRequired, why)
}

/// Read the operator token, or make one if there is none.
fn operator_token(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let token = random_hex() + &random_hex();
            // Complete, or not there at all: a part of one would be refused from then on.
            let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
            let dir = dir.unwrap_or(Path::new("."));
            // Only the user can read it.
            let mut file = tempfile::NamedTempFile::new_in(dir)?;
            file.write_all(token.as_bytes())?;
            file.as_file().sync_all()?;
            file.persist_noclobber(path)?;
            crate::spine::sync_dir(dir)?;
            Ok(token)
        }
        Ok(token) if token.len() < 32 => Err(io::Error::other("the operator token is too short")),
        other => other,
    }
}

impl<'a, 'b> Change<'a, 'b> {
    fn new(tx: &'a mut Tx<'b>, stopped: bool) -> Self {
        Self {
            tx,
            stopped,
            now: now_unix(),
            settle: Vec::new(),
            idle: Vec::new(),
        }
    }

    fn check_running(&self) -> Refusable<()> {
        let switch: Option<KillSwitch> = self.tx.get(stream::CONTROL, KILL_SWITCH)?;
        match switch {
            Some(KillSwitch {
                engaged: true,
                reason,
                ..
            }) => Err(ActionableRefusal::new(
                RefusalCode::KillSwitchEngaged,
                format!("the kill switch is engaged: {reason}"),
            )),
            _ if self.stopped => Err(ActionableRefusal::new(
                RefusalCode::KillSwitchEngaged,
                "the host is stopped",
            )),
            _ => Ok(()),
        }
    }

    fn task(&self, id: &TaskId) -> Refusable<Task> {
        let task = self.tx.get(stream::TASK, id.as_str())?;
        task.ok_or_else(|| not_found(format!("there is no task {id}")))
    }

    fn put_task(&mut self, task: &mut Task) -> Refusable<()> {
        task.updated_unix = self.now;
        Ok(self.tx.put(stream::TASK, task.id.as_str(), task)?)
    }

    /// Change the state of a task according to [`TRANSITIONS`].
    fn transition(
        &mut self,
        task: &mut Task,
        next: TaskState,
        reason: impl Into<String>,
    ) -> Refusable<()> {
        if !task.state.may_become(next) {
            let why = format!("a task that is {:?} cannot become {next:?}", task.state);
            return Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch));
        }
        task.state = next;
        task.unconfirmed = false;
        task.reason = reason.into();
        task.options.clear();
        if next == TaskState::Held {
            task.options = vec![NextAction::AskHuman];
        }
        self.put_task(task)?;
        if next.is_final() {
            let finalized_ms = crate::state::since_epoch().as_millis() as u64;
            self.tx
                .put(stream::FINALIZED_MS, task.id.as_str(), &finalized_ms)?;
            // Effects of a task that is over do not need the grants any more that they were
            // asked for under, whoever has derived those.
            self.close_derived(&task.id)?;
        }
        Ok(())
    }
}

fn not_found(why: String) -> ActionableRefusal {
    ActionableRefusal::new(RefusalCode::NotFound, why)
}

/// Check that every row is one that this program understands.
pub(crate) fn check_rows(spine: &Spine) -> Refusable<()> {
    spine.transact(|tx| tx.flights().map(drop))?;
    spine.list::<AgentBinding>(stream::AGENT)?;
    spine.list::<Task>(stream::TASK)?;
    spine.list::<u64>(stream::FINALIZED_MS)?;
    spine.list::<Schedule>(stream::SCHEDULE)?;
    spine.list::<VmRow>(stream::VM)?;
    spine.list::<SnapshotRow>(stream::SNAPSHOT)?;
    spine.list::<Execution>(stream::EXECUTION)?;
    spine.list::<Evidence>(stream::EVIDENCE)?;
    spine.list::<Call>(stream::CALL)?;
    spine.list::<Operation>(stream::OPERATION)?;
    spine.list::<Submission>(stream::SUBMISSION)?;
    spine.list::<ExperienceRow>(stream::EXPERIENCE)?;
    spine.list::<ReuseDecisionRecord>(stream::REUSE)?;
    spine.list::<Handoff>(stream::HANDOFF)?;
    spine.list::<Sealed<Receipt>>(stream::RECEIPT)?;
    spine.list::<TokenReservation>(stream::TOKENS)?;
    spine.list::<GrantRow>(stream::GRANT)?;
    spine.list::<Settlement>(stream::SETTLEMENT)?;
    spine.get::<KillSwitch>(stream::CONTROL, KILL_SWITCH)?;
    spine.get::<LedgerHead>(stream::CONTROL, LEDGER_ANCHOR)?;
    spine.get::<StartReport>(stream::CONTROL, LAST_START)?;
    spine.get::<RestoreReport>(stream::CONTROL, LAST_RESTORE)?;
    spine.get::<UpgradeReport>(stream::CONTROL, LAST_UPGRADE)?;
    Ok(())
}

/// Turn what a backend says into a refusal.
pub(crate) fn refusal_of(error: &BackendError) -> ActionableRefusal {
    let code = match error {
        BackendError::VmNotFound(_) | BackendError::SnapshotNotFound(_) => RefusalCode::NotFound,
        BackendError::VmExists(_) => RefusalCode::AlreadyExists,
        BackendError::InvalidRequest(_) => RefusalCode::InvalidRequest,
        BackendError::ResourceExhausted(_) => RefusalCode::ResourceExhausted,
        BackendError::Wag(e) => return e.into(),
        BackendError::Uncommitted(_) => RefusalCode::UncommittedBranch,
        BackendError::Halted => RefusalCode::KillSwitchEngaged,
        _ => RefusalCode::Internal,
    };
    ActionableRefusal::new(code, error.to_string())
}

fn internal(why: impl Into<String>) -> ActionableRefusal {
    ActionableRefusal::new(RefusalCode::Internal, why)
}

fn invalid(why: impl Into<String>) -> ActionableRefusal {
    ActionableRefusal::new(RefusalCode::InvalidRequest, why)
}

impl From<Unmeasurable> for BackendError {
    fn from(e: Unmeasurable) -> Self {
        Self::Wag(e.into())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn only_unpublished_spine_directories_allow_initial_creation() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
        let layout = Layout::beside(ledger.path());
        let stage = layout.dir().join(".spine-partial");
        fs::create_dir_all(&stage).unwrap();
        fs::write(stage.join("LOCK"), []).unwrap();
        let other = layout.dir().join("artifacts");
        fs::create_dir(&other).unwrap();
        assert!(Engine::open_spine(&layout, &ledger).is_err());
        assert!(!layout.spine().exists());
        fs::remove_dir(other).unwrap();
        let spine = Engine::open_spine(&layout, &ledger).unwrap();
        spine.transact(|tx| tx.put("test", "value", &1)).unwrap();
        let head = spine.head();
        drop(spine);
        assert_eq!(Engine::open_spine(&layout, &ledger).unwrap().head(), head);
    }

    #[test]
    fn an_operator_token_is_there_completely_or_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("operator.token");
        let allow = |mode| fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode));
        // It cannot be made now, and that does not keep the next start from making it.
        allow(0o500).unwrap();
        let failed = operator_token(&path);
        allow(0o700).unwrap();
        assert!(failed.is_err() && !path.exists());
        let token = operator_token(&path).unwrap();
        assert_eq!(token.len(), 64);
        assert_eq!(fs::read_to_string(&path).unwrap(), token);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "something was left behind"
        );
        // Controls: it stays the same, and one that somebody has cut is still refused.
        assert_eq!(operator_token(&path).unwrap(), token);
        fs::write(&path, &token[..8]).unwrap();
        assert!(operator_token(&path).is_err());
    }
}
