// SPDX-License-Identifier: Apache-2.0
//! VMs, and the executions they are on.
//!
//! The backend decides which execution a VM is on, since it knows when a machine
//! was copied or put back. This records it, and whom the VM belongs to.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use ivm_proto::{
    ActionableRefusal, AgentId, BackendError, DiffEntry, Epoch, ExecReceipt, ExecRequest,
    ExecutionId, ExecutionIdentity, ForkRequest, RefusalCode, SettlementReceipt, Sha256Digest,
    SnapshotId, TapEvent, TaskId, VmId, VmSpec, WagError,
};

use super::intents::DERIVED_PREFIX;
use super::model::*;
use super::reuse::withheld;
use super::tasks::{Ending, GRANT_PREFIX, check_controls, check_deadline};
use super::{Caller, Change, Engine, Refusable, effects, internal, invalid, require_operator};
use crate::cas::{Batch, FlightRecord};
use crate::spine::Unmeasurable;
use crate::state::{self, Assignment, StartCheck, Watcher, since_epoch, within_deadline};

/// Either side can say no.
#[derive(Debug, thiserror::Error)]
pub enum VmError {
    #[error(transparent)]
    Backend(#[from] BackendError),
    #[error(transparent)]
    Refused(#[from] ActionableRefusal),
}

impl From<Unmeasurable> for VmError {
    fn from(e: Unmeasurable) -> Self {
        Self::Refused(e.into())
    }
}

type Result<T> = std::result::Result<T, VmError>;

pub(super) const PUT_BACK: &str = "the machine was put back";
const ROLLED_BACK: &str = "the VM was rolled back";

/// A VM that is ready for use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVm {
    pub snapshot: SnapshotId,
    pub identity: ExecutionIdentity,
}

/// A VM that is being made.
struct Pending {
    vm: VmId,
    /// Whom it will belong to.
    agent: AgentId,
    task: TaskId,
    epoch: Epoch,
    grant_jti: String,
    /// Of a fork.
    parent: Option<ExecutionId>,
    /// Staged by the parent so far.
    inherited: BTreeSet<String>,
    /// Head of the execution log of the parent, which may go on before the copy is judged.
    before: Sha256Digest,
}

impl Pending {
    /// Have the backend make it, which has to know whom it is for.
    fn make<T>(&self, make: impl FnOnce() -> T) -> T {
        let assignment = Assignment {
            task: self.task.clone(),
            agent: self.agent.clone(),
            epoch: self.epoch,
        };
        state::assigned(assignment, make)
    }
}

/// Whether the control plane has made a grant, going by its name.
fn is_internal(jti: &str) -> bool {
    [GRANT_PREFIX, DERIVED_PREFIX, effects::PREFIX]
        .iter()
        .any(|prefix| jti.starts_with(prefix))
}

/// The task whose budget the grant with this lineage is part of, if it is that of one.
fn registered_task(c: &Change<'_, '_>, lineage: &[String]) -> Refusable<Option<Task>> {
    let Some(jti) = lineage.iter().find(|jti| jti.starts_with(GRANT_PREFIX)) else {
        return Ok(None);
    };
    task_for_grant(c, jti)
}

/// A task ID cannot contain a colon. Only the exact version recorded by
/// registration belongs to it, even if another grant shares the prefix.
fn task_for_grant(c: &Change<'_, '_>, jti: &str) -> Refusable<Option<Task>> {
    let name = jti
        .strip_prefix(GRANT_PREFIX)
        .ok_or_else(|| ActionableRefusal::unmeasurable("invalid task grant"))?;
    let id = name.split_once(':').map_or(name, |(id, _)| id);
    let task = c.tx.get::<Task>(stream::TASK, id)?;
    Ok(task.filter(|t| t.owns_grant && t.grant_jti == jti))
}

pub(super) fn check_access(row: &VmRow, caller: &Caller) -> Refusable<()> {
    if caller.operator || row.agent == caller.agent {
        return Ok(());
    }
    let why = format!("VM {} belongs to another agent", row.vm);
    Err(ActionableRefusal::new(RefusalCode::IdentityMismatch, why))
}

impl Change<'_, '_> {
    /// Check that the execution `id` may do something now.
    pub(super) fn check_acting(&self, id: &ExecutionId) -> Refusable<(Execution, Task)> {
        let execution = self.execution(id)?;
        let task = self.task(&execution.identity.task)?;
        super::tasks::check_epoch(&task, execution.identity.epoch)?;
        let refuse = |code, why: String| Err(ActionableRefusal::new(code, why).at(task.epoch));
        if execution.state == ExecutionState::Suspended {
            let why = format!("execution {id} is suspended: {}", execution.reason);
            return refuse(RefusalCode::Suspended, why);
        }
        if execution.rolling_back {
            let why = format!("the VM of execution {id} is being put back");
            return refuse(RefusalCode::WrongState, why);
        }
        if execution.state == ExecutionState::Ended || !task.state.is_active() {
            let why = format!(
                "execution {id} is {:?} ({}), and its task {:?} ({})",
                execution.state, execution.reason, task.state, task.reason
            );
            return refuse(RefusalCode::WrongState, why);
        }
        Ok((execution, task))
    }

    pub(super) fn check_acting_for(
        &self,
        caller: &Caller,
        id: &ExecutionId,
    ) -> Refusable<(Execution, Task)> {
        let (execution, task) = self.check_acting(id)?;
        self.check_clean_scope(caller, &task, &execution)?;
        Ok((execution, task))
    }

    /// Put a VM on the execution that the backend says it is on.
    pub(super) fn start_execution(
        &mut self,
        task: &mut Task,
        row: &mut VmRow,
        execution: Execution,
    ) -> Refusable<()> {
        let id = execution.identity.branch.execution().clone();
        if execution.identity.branch.vm() != &row.vm
            || self
                .tx
                .get::<Execution>(stream::EXECUTION, id.as_str())?
                .is_some()
        {
            return Err(ActionableRefusal::unmeasurable(
                "backend returned a mismatched VM or reused execution",
            ));
        }
        self.tx.put(stream::EXECUTION, id.as_str(), &execution)?;
        task.executions.insert(id.clone());
        row.execution = Some(id);
        row.state = VmState::Live;
        Ok(self.tx.put(stream::VM, row.vm.as_str(), row)?)
    }
}

impl Engine {
    /// The row of a VM, if the caller may use it. `None` if there is no such VM.
    fn vm_row(&self, caller: &Caller, vm: &VmId) -> Refusable<Option<VmRow>> {
        let row: Option<VmRow> = self.spine.get(stream::VM, vm.as_str())?;
        if let Some(row) = &row {
            check_access(row, caller)?;
        }
        Ok(row)
    }

    /// The row of a VM that exists, if the caller may use it. Once this has
    /// returned it, no other VM can get the name.
    pub(super) fn live_vm(&self, caller: &Caller, vm: &VmId) -> Result<VmRow> {
        let row = self.vm_row(caller, vm)?;
        let row = row.filter(|row| row.state == VmState::Live);
        row.ok_or_else(|| BackendError::VmNotFound(vm.clone()).into())
    }

    /// Do something with a VM while nothing else puts it on another execution.
    pub(super) fn with_vm<T>(&self, vm: &VmId, f: impl FnOnce() -> T) -> T {
        let all = || self.vm_locks.lock().unwrap_or_else(PoisonError::into_inner);
        let lock = Arc::clone(all().entry(vm.clone()).or_default());
        let result = {
            let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            f()
        };
        let mut locks = all();
        // This one and that in the map: nobody else waits for it.
        if Arc::strong_count(&lock) == 2 {
            locks.remove(vm);
        }
        result
    }

    /// Check that the VM of `row` may see what is in `snapshot`.
    ///
    /// The backend would take any, but a snapshot has the RAM and the files of
    /// the VM that it was taken of. What counts is whom the VM belongs to, not
    /// who asks: that agent reads it afterwards. If it is of somebody else, it
    /// is reported as missing, as the name can tell what it contains.
    pub(super) fn check_snapshot(&self, row: &VmRow, snapshot: &SnapshotId) -> Result<SnapshotRow> {
        let wanted = SnapshotRow {
            execution: None,
            log_head: None,
            snapshot: snapshot.clone(),
            task: row.task.clone(),
            agent: row.agent.clone(),
        };
        let found: Option<SnapshotRow> = self.spine.get(stream::SNAPSHOT, &wanted.key())?;
        found
            .filter(|stored| stored.key() == wanted.key())
            .ok_or_else(|| BackendError::SnapshotNotFound(snapshot.clone()).into())
    }

    /// A grant and those that it was taken out of, up to the root. This never
    /// changes, so it can be looked up before a transaction.
    pub(super) fn lineage(&self, jti: &str) -> std::result::Result<Vec<String>, WagError> {
        let grants = self.ledger.grants()?;
        let mut lineage = Vec::new();
        let mut current = Some(jti.to_owned());
        while let Some(jti) = current {
            let found = grants.iter().find(|g| g.grant.jti == jti);
            current = found.and_then(|g| g.grant.parent_jti.clone());
            lineage.push(jti);
        }
        Ok(lineage)
    }

    /// Check that the grant with this lineage is paid for by the budget of
    /// `task`, and may be spent by the caller, who works on it.
    pub(super) fn check_grant_of(
        &self,
        c: &mut Change<'_, '_>,
        caller: &Caller,
        task: &Task,
        lineage: &[String],
    ) -> Refusable<()> {
        // The nearest task counts: what was set aside for a part of the work has the limits of
        // that part, which would not be looked at here.
        let nearest = lineage.iter().find(|jti| jti.starts_with(GRANT_PREFIX));
        // Otherwise the task has no budget, but its VMs bring their own.
        if task.owns_grant && nearest != Some(&task.grant_jti) {
            let why = format!("grant {} is not one of task {}", lineage[0], task.id);
            return Err(ActionableRefusal::new(RefusalCode::ScopeDenied, why).at(task.epoch));
        }
        self.check_may_spend(c, caller, lineage)?;
        // The limits of a task go with its budget, so nothing else can use that.
        if !task.owns_grant
            && let Some(owner) = registered_task(c, lineage)?
        {
            let why = format!("grant {} is for work on task {}", lineage[0], owner.id);
            return Err(ActionableRefusal::new(RefusalCode::ScopeDenied, why).at(task.epoch));
        }
        Ok(())
    }

    /// Check that the caller may take something out of the grant with this
    /// lineage. Whoever is the first to do so with one from outside of the control
    /// plane is its holder from then on, see [`GrantRow`].
    pub(super) fn check_may_spend(
        &self,
        c: &mut Change<'_, '_>,
        caller: &Caller,
        lineage: &[String],
    ) -> Refusable<()> {
        c.check_open(&lineage[0])?;
        self.hold_grant(c, caller, lineage)?;
        // The ledger may have to keep the budget of a task open that is over, but only for the
        // tasks that have a part of it already.
        if let Some(owner) = registered_task(c, lineage)?
            && owner.state.is_final()
        {
            let why = format!("grant {} was closed with task {}", lineage[0], owner.id);
            return Err(ActionableRefusal::new(RefusalCode::GrantSettled, why));
        }
        Ok(())
    }

    fn hold_grant(
        &self,
        c: &mut Change<'_, '_>,
        caller: &Caller,
        lineage: &[String],
    ) -> Refusable<()> {
        let unheld = self.check_holds(c, caller, lineage)?;
        // Names of grants that do not exist yet cannot be taken.
        if let Some(jti) = unheld.filter(|jti| self.ledger.status(jti).is_ok()) {
            let row = GrantRow {
                jti: jti.clone(),
                holders: [caller.agent.clone()].into(),
            };
            c.tx.put(stream::GRANT, &jti, &row)?;
        }
        Ok(())
    }

    /// Check that the grant with this lineage is not that of another agent.
    /// Returns its name if it is not that of anybody yet.
    pub(super) fn check_holds(
        &self,
        c: &Change<'_, '_>,
        caller: &Caller,
        lineage: &[String],
    ) -> Refusable<Option<String>> {
        if caller.operator {
            return Ok(None);
        }
        let refuse = || {
            let why = format!("grant {} belongs to another agent", lineage[0]);
            Err(ActionableRefusal::new(RefusalCode::IdentityMismatch, why))
        };
        // One from outside has holders, or else is for whoever may use what the
        // operator has taken it out of.
        let mut unheld = None;
        if !is_internal(&lineage[0]) {
            match c.tx.get::<GrantRow>(stream::GRANT, &lineage[0])? {
                Some(row) if row.holders.contains(&caller.agent) => return Ok(None),
                Some(_) => return refuse(),
                None => unheld = Some(lineage[0].clone()),
            }
        }
        // The nearest one decides: a task can be paid for by that of another
        // agent, which has handed over this part of its budget.
        for jti in lineage {
            if jti.starts_with(GRANT_PREFIX) {
                return match task_for_grant(c, jti)? {
                    Some(task) if check_controls(&task, caller).is_ok() => Ok(unheld),
                    _ => refuse(),
                };
            }
            if jti.starts_with(DERIVED_PREFIX) {
                return match c.maker(jti)? {
                    Some(maker) if maker.identity.agent == caller.agent => Ok(unheld),
                    _ => refuse(),
                };
            }
            if jti.starts_with(effects::PREFIX) {
                // Only for that one effect.
                return refuse();
            }
            // What was taken out of it from outside is for its holders.
            if let Some(row) = c.tx.get::<GrantRow>(stream::GRANT, jti)? {
                let holds = row.holders.contains(&caller.agent);
                return if holds { Ok(unheld) } else { refuse() };
            }
        }
        Ok(unheld)
    }

    /// Say who may use a grant from outside of the control plane, instead of
    /// whoever could until now. What was started with it goes on.
    pub fn assign_grant(
        &self,
        caller: &Caller,
        jti: &str,
        holders: BTreeSet<AgentId>,
    ) -> Refusable<GrantRow> {
        require_operator(caller)?;
        if is_internal(jti) {
            return Err(invalid(format!("grant {jti} belongs to its task")));
        }
        self.ledger.status(jti)?;
        let jti = jti.to_owned();
        self.change(|c| {
            let row = GrantRow { jti, holders };
            c.tx.put(stream::GRANT, &row.jti, &row)?;
            Ok(row)
        })
    }

    /// Use a grant for what the host does itself. Fails if it is that of an agent.
    pub(crate) fn keep_grant(&self, jti: &str) -> Refusable<()> {
        self.ledger.status(jti)?;
        let host = AgentId::new(super::HOST).map_err(|_| internal("invalid host identity"))?;
        let holders = BTreeSet::from([host]);
        self.change(|c| {
            let known: Option<GrantRow> = c.tx.get(stream::GRANT, jti)?;
            if is_internal(jti) || known.is_some_and(|k| k.holders != holders) {
                return Err(invalid(format!("grant {jti} belongs to somebody else")));
            }
            let row = GrantRow {
                jti: jti.into(),
                holders,
            };
            c.tx.put(stream::GRANT, jti, &row)?;
            Ok(())
        })
    }

    /// Refuse to copy the keys of the control plane into a VM.
    fn check_source(&self, source: &Path) -> Refusable<()> {
        let resolved = state::source_directory(source).map_err(|e| {
            invalid(format!(
                "cannot check source {} against the control directory: {e}",
                source.display()
            ))
        })?;
        self.egress.check_source(&resolved)?;
        let control = self.layout.dir().canonicalize().map_err(|e| {
            ActionableRefusal::unmeasurable(format!("{}: {e}", self.layout.dir().display()))
        })?;
        if resolved.starts_with(&control) || control.starts_with(&resolved) {
            let why = format!("source {} overlaps the control directory", source.display());
            return Err(invalid(why));
        }
        Ok(())
    }

    /// Reserve the name of a VM. `None` if it was used before.
    fn begin_vm(
        &self,
        caller: &Caller,
        agent: &AgentId,
        vm: &VmId,
        grant_jti: &str,
        task: impl FnOnce(&mut Change<'_, '_>, &[String]) -> Refusable<(Task, Option<Execution>)>,
    ) -> Result<Option<Pending>> {
        let lineage = self.lineage(grant_jti).map_err(BackendError::from)?;
        self.retry_failed_creations()?;
        let reserve = |c: &mut Change<'_, '_>| {
            c.check_running()?;
            if c.tx.get::<VmRow>(stream::VM, vm.as_str())?.is_some() {
                return Ok(None);
            }
            let (mut task, parent) = task(c, &lineage)?;
            check_deadline(&task, c.now)?;
            self.check_grant_of(c, caller, &task, &lineage)?;
            if let Some(max) = task.constraints.max_vms {
                let rows: Vec<VmRow> = c.tx.list(stream::VM)?;
                // Those of an earlier attempt can do nothing any more, and whoever works on
                // the task now cannot remove them.
                let of_task = |r: &&VmRow| {
                    r.task == task.id
                        && r.state != VmState::Gone
                        && r.epoch.is_none_or(|epoch| epoch == task.epoch)
                };
                if rows.iter().filter(of_task).count() >= max as usize {
                    let why = format!("task {} may have {max} VMs, and has them", task.id);
                    let refusal = ActionableRefusal::new(RefusalCode::ResourceLimit, why);
                    return Err(refusal.at(task.epoch));
                }
            }
            if task.unconfirmed {
                // Somebody does work on it.
                task.unconfirmed = false;
                c.put_task(&mut task)?;
            }
            let mut inherited = BTreeSet::new();
            let mut before = Sha256Digest::ZERO;
            if let Some(parent) = &parent {
                let own = parent.identity.branch.execution();
                before = c.log_head(own)?;
                for op in c.tx.list::<Operation>(stream::OPERATION)? {
                    if parent.has(&op) && op.state == OperationState::Staged {
                        inherited.insert(op.op_id);
                    }
                }
            }
            let row = VmRow {
                vm: vm.clone(),
                task: task.id.clone(),
                agent: agent.clone(),
                state: VmState::Creating,
                initial_snapshot: None,
                execution: None,
                epoch: Some(task.epoch),
            };
            c.tx.put(stream::VM, vm.as_str(), &row)?;
            Ok(Some(Pending {
                vm: vm.clone(),
                agent: agent.clone(),
                task: task.id,
                epoch: task.epoch,
                grant_jti: grant_jti.into(),
                parent: parent.map(|p| p.identity.branch.execution().clone()),
                inherited,
                before,
            }))
        };
        Ok(self.change_with_recovery(reserve, |pending| {
            // No backend worker receives a reservation on index failure.
            if let Some(pending) = pending {
                self.note_failed_creation(pending, false);
            }
        })?)
    }

    fn note_failed_creation(&self, pending: Pending, backend_remains: bool) {
        self.failed_creations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(pending.vm, (pending.task, backend_remains));
    }

    /// Only clean reservations known to have lost their creator. Other
    /// Creating rows can belong to concurrent backend calls.
    pub(super) fn retry_failed_creations(&self) -> Refusable<()> {
        let mut failed = self
            .failed_creations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if failed.is_empty() {
            return Ok(());
        }
        let mut committed = false;
        let result = self.change_with_recovery(
            |c| {
                for (vm, (task, backend_remains)) in failed.iter() {
                    let key = vm.as_str();
                    let Some(mut row) = c.tx.get::<VmRow>(stream::VM, key)? else {
                        continue;
                    };
                    if row.state != VmState::Creating
                        || row.task != *task
                        || row.execution.is_some()
                    {
                        continue;
                    }
                    if *backend_remains {
                        // Without an execution it can only be destroyed.
                        row.state = VmState::Live;
                        c.tx.put(stream::VM, key, &row)?;
                    } else {
                        c.tx.delete(stream::VM, key);
                    }
                    c.release_task(task, "its VM could not be made")?;
                }
                Ok(())
            },
            |()| committed = true,
        );
        if committed || result.is_ok() {
            failed.clear();
        }
        result
    }

    /// Take the VM that the backend has made into use, or remove it.
    fn finish_vm(
        &self,
        pending: Pending,
        made: std::result::Result<(), BackendError>,
    ) -> Result<NewVm> {
        let mut admitted = false;
        let result = made
            .map_err(VmError::from)
            .and_then(|()| self.admit_vm(&pending, &mut admitted));
        // The signed Live row owns the machine even if the index needs repair.
        if !admitted && let Err(e) = &result {
            // If it is the one of somebody else, that one is not touched.
            let is_ours = !matches!(e, VmError::Backend(BackendError::VmExists(_)));
            let is_left = is_ours
                && match self.backend.destroy(&pending.vm) {
                    Ok(()) | Err(BackendError::VmNotFound(_)) => false,
                    Err(e) => {
                        eprintln!("ivm: vm {} could not be removed: {e}", pending.vm);
                        true
                    }
                };
            self.note_failed_creation(pending, is_left);
            self.retry_failed_creations()?;
        }
        result
    }

    fn admit_vm(&self, pending: &Pending, admitted: &mut bool) -> Result<NewVm> {
        // A VM without a base could be neither compared nor put back.
        let branch = self.backend.identity(&pending.vm)?;
        let tree = self.prepare_tree(&pending.vm)?;
        let snapshot = self.backend.snapshot(&pending.vm)?;
        let identity = self.change_with_recovery(
            |c| {
                c.check_running()?;
                if pending.parent.is_some() && branch.may_commit() {
                    return Err(ActionableRefusal::unmeasurable(
                        "a backend fork retained commit authority",
                    ));
                }
                let mut task = c.task(&pending.task)?;
                super::tasks::check_epoch(&task, pending.epoch)?;
                if !task.state.is_active() || task.accepted.is_some() {
                    let why = format!("task {} is {:?} by now", task.id, task.state);
                    return Err(ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch));
                }
                // It can have passed while the VM was being made.
                check_deadline(&task, c.now)?;
                for op_id in &pending.inherited {
                    if c.operation(&task, op_id)?.state != OperationState::Staged {
                        let why = format!("operation {op_id} was dropped while the VM was copied");
                        return Err(
                            ActionableRefusal::new(RefusalCode::WrongState, why).at(task.epoch)
                        );
                    }
                }
                let identity = ExecutionIdentity {
                    agent: pending.agent.clone(),
                    task: task.id.clone(),
                    epoch: task.epoch,
                    branch,
                };
                let mut row = VmRow {
                    vm: pending.vm.clone(),
                    task: task.id.clone(),
                    agent: pending.agent.clone(),
                    state: VmState::Live,
                    initial_snapshot: Some(snapshot.clone()),
                    execution: None,
                    epoch: Some(task.epoch),
                };
                let execution = Execution {
                    identity: identity.clone(),
                    tap_start: Some(0),
                    parent: pending.parent.clone(),
                    grant_jti: pending.grant_jti.clone(),
                    state: ExecutionState::Active,
                    reason: if pending.parent.is_some() {
                        "forked".into()
                    } else {
                        "created".into()
                    },
                    wake_on: None,
                    last_seq: 0,
                    started_unix_ms: since_epoch().as_millis() as u64,
                    experience: None,
                    inherited: pending.inherited.clone(),
                    authorized: Default::default(),
                    before: Some(pending.before),
                    spent_micro_usd: 0,
                    discarded: false,
                    canceled: Default::default(),
                    rolling_back: false,
                };
                let event = if execution.parent.is_some() {
                    "vm.fork"
                } else {
                    "vm.create"
                };
                let record = FlightRecord::new(&task, event, "live").branch(&execution);
                let record = self.stage_tree(c, record, tree)?;
                let mode = if pending.parent.is_some() {
                    ReuseMode::Fork
                } else {
                    task.reuse_mode.unwrap_or_default()
                };
                self.record_reuse(c, &task, &execution, mode, &record)?;
                record.append(c)?;
                c.start_execution(&mut task, &mut row, execution)?;
                let owned = SnapshotRow {
                    execution: row.execution.clone(),
                    log_head: Some(pending.before),
                    snapshot: snapshot.clone(),
                    task: task.id.clone(),
                    agent: pending.agent.clone(),
                };
                c.tx.put(stream::SNAPSHOT, &owned.key(), &owned)?;
                c.refresh(&mut task, "a VM works on it")?;
                Ok(identity)
            },
            |_| *admitted = true,
        );
        if identity.is_err() && !*admitted {
            self.backend.release_snapshot(&snapshot)?;
        }
        Ok(NewVm {
            snapshot,
            identity: identity?,
        })
    }

    /// Create a VM for a task. Without one, it is for the task that the grant belongs to. If
    /// that is none either, it gets a task of its own that lasts as long as its VMs.
    pub fn create_vm(
        &self,
        caller: &Caller,
        spec: &VmSpec,
        task: Option<&TaskId>,
    ) -> Result<NewVm> {
        self.provision(caller, spec, task, None)
    }

    pub(crate) fn create_management(
        &self,
        caller: &Caller,
        spec: &VmSpec,
        destinations: ivm_proto::backend::Destinations,
    ) -> Result<NewVm> {
        require_operator(caller)?;
        // The same peer without its token must never inherit the VM.
        let host = Caller {
            agent: AgentId::new(super::HOST).map_err(|_| internal("invalid host identity"))?,
            operator: true,
        };
        self.provision(&host, spec, None, Some(destinations))
    }

    fn provision(
        &self,
        caller: &Caller,
        spec: &VmSpec,
        task: Option<&TaskId>,
        management: Option<ivm_proto::backend::Destinations>,
    ) -> Result<NewVm> {
        for source in spec.source.iter().chain(&spec.dependency_source) {
            self.check_source(source)?;
        }
        let (agent, jti) = (&caller.agent, &spec.grant_jti);
        let pending = self.begin_vm(caller, agent, &spec.id, jti, |c, lineage| {
            let task = match task {
                Some(id) => Some(c.task(id)?),
                None => registered_task(c, lineage)?,
            };
            if let Some(task) = task {
                let id = &task.id;
                if !caller.operator && task.agent.as_ref() != Some(&caller.agent) {
                    let why = format!("task {id} was not claimed by this agent");
                    let refusal = ActionableRefusal::new(RefusalCode::IdentityMismatch, why);
                    return Err(refusal.at(task.epoch));
                }
                if !task.state.is_active() || task.accepted.is_some() {
                    let why = format!("task {id} is {:?}: {}", task.state, task.reason);
                    let refusal = ActionableRefusal::new(RefusalCode::WrongState, why);
                    return Err(refusal.at(task.epoch));
                }
                if task.reuse_mode == Some(ReuseMode::Resume) {
                    return Err(invalid(
                        "resume requires a checked checkpoint, not a new machine",
                    ));
                }
                return Ok((task, None));
            }
            let mut task = Task {
                reuse_mode: None,
                handoff: None,
                id: TaskId::mint(),
                owner: caller.agent.clone(),
                agent: Some(caller.agent.clone()),
                objective: String::new(),
                constraints: Constraints {
                    max_attempts: 1,
                    ..Constraints::default()
                },
                grant_jti: spec.grant_jti.clone(),
                owns_grant: false,
                state: TaskState::Running,
                reason: format!("for VM {}", spec.id),
                options: Vec::new(),
                epoch: Epoch::FIRST,
                failed_attempts: 0,
                model_index: 0,
                tokens_used: 0,
                tokens_reserved: 0,
                accepted: None,
                executions: Default::default(),
                unconfirmed: false,
                created_unix: c.now,
                updated_unix: c.now,
            };
            self.prompt(c, &mut task, "task.register")?;
            c.put_task(&mut task)?;
            Ok((task, None))
        })?;
        let pending = pending.ok_or_else(|| BackendError::VmExists(spec.id.clone()))?;
        let made = pending.make(|| match management {
            Some(destinations) => self.backend.create_management(spec, destinations),
            None => self.backend.create(spec),
        });
        self.finish_vm(pending, made)
    }

    /// Copy a VM. The copy belongs to the same task and, whoever makes it, to the
    /// same agent.
    pub fn fork_vm(&self, caller: &Caller, request: &ForkRequest) -> Result<NewVm> {
        self.fork_at(caller, request, None)
    }

    pub fn fork_at(
        &self,
        caller: &Caller,
        request: &ForkRequest,
        snapshot: Option<&SnapshotId>,
    ) -> Result<NewVm> {
        self.with_vm(&request.parent, || {
            self.fork_locked(caller, request, snapshot)
        })
    }

    fn fork_locked(
        &self,
        caller: &Caller,
        request: &ForkRequest,
        snapshot: Option<&SnapshotId>,
    ) -> Result<NewVm> {
        self.live_vm(caller, &request.parent)?;
        // It may have been put back without that being recorded.
        self.follow_vm(&request.parent, PUT_BACK)?;
        let row = self.live_vm(caller, &request.parent)?;
        self.clean_view(caller, &row)?;
        // Validate provenance before reserving the child VM.
        let saved_head = snapshot
            .map(|snapshot| -> Result<Sha256Digest> {
                self.check_snapshot(&row, snapshot)?
                    .log_head
                    .ok_or_else(|| {
                        ActionableRefusal::unmeasurable("snapshot has no execution log head").into()
                    })
            })
            .transpose()?;
        let Some(parent) = row.execution else {
            return Err(BackendError::VmNotFound(request.parent.clone()).into());
        };
        let (child, jti) = (&request.child, &request.grant_jti);
        let pending = self.begin_vm(caller, &row.agent, child, jti, |c, _| {
            let (execution, task) = c.check_acting_for(caller, &parent)?;
            if task.clean_room() {
                return Err(invalid("clean-room execution cannot import a checkpoint"));
            }
            Ok((task, Some(execution)))
        })?;
        let mut pending = pending.ok_or_else(|| BackendError::VmExists(request.child.clone()))?;
        if let Some(head) = saved_head {
            pending.before = head;
            // A historical snapshot never inherits staged actions of the live parent.
            pending.inherited.clear();
        }
        let made = pending.make(|| {
            self.backend.fork(request)?;
            if let Some(snapshot) = snapshot {
                self.backend.rollback(&request.child, snapshot)?;
            }
            Ok(())
        });
        self.finish_vm(pending, made)
    }

    pub fn exec(&self, caller: &Caller, request: &ExecRequest) -> Result<ExecReceipt> {
        self.with_vm(&request.vm, || self.exec_locked(caller, request))
    }

    fn exec_locked(&self, caller: &Caller, request: &ExecRequest) -> Result<ExecReceipt> {
        self.live_vm(caller, &request.vm)?;
        // It may have been put back without that being recorded.
        self.follow_vm(&request.vm, PUT_BACK)?;
        let Some(execution) = self.live_vm(caller, &request.vm)?.execution else {
            return Err(BackendError::VmNotFound(request.vm.clone()).into());
        };
        let lineage = self
            .lineage(&request.grant_jti)
            .map_err(BackendError::from)?;
        let deadline = self.change(|c| {
            c.check_running()?;
            let (_, task) = c.check_acting_for(caller, &execution)?;
            check_deadline(&task, c.now)?;
            self.check_grant_of(c, caller, &task, &lineage)?;
            Ok(task.constraints.deadline_unix)
        })?;
        let watcher = Arc::new(self.watcher(&request.vm));
        let (result, refused) =
            self.run_command(caller, &execution, lineage, deadline, request, &watcher);
        // Before the VM gets another execution, which starts from there.
        let recorded = self.record_command(&request.vm, &execution, result.as_ref(), &watcher);
        // Only then can the machine be another than before.
        if !matches!(&result, Ok(receipt) if receipt.exit_code.is_some()) {
            self.follow_vm(&request.vm, PUT_BACK)?;
        }
        recorded?;
        if let Some(refusal) = refused {
            return Err(refusal.into());
        }
        Ok(result?)
    }

    /// Have the backend run a command of `execution`, whose task ends at `deadline`. If it was
    /// the control plane that has kept it from starting, this also returns why.
    pub(super) fn run_command(
        &self,
        caller: &Caller,
        execution: &ExecutionId,
        lineage: Vec<String>,
        deadline: Option<u64>,
        request: &ExecRequest,
        watcher: &Arc<Watcher>,
    ) -> (
        std::result::Result<ExecReceipt, BackendError>,
        Option<ActionableRefusal>,
    ) {
        let mut request = request.clone();
        if let Some(deadline) = deadline {
            let now = since_epoch().as_millis() as u64;
            request.timeout_ms = within_deadline(request.timeout_ms, deadline, now);
        }
        // It may have to wait for others there, so the backend looks at the clock again, and
        // asks whether the execution may still act, and spend the grant.
        let refused = Arc::new(Mutex::new(None));
        let check = self.start_check(execution, caller, lineage, &refused);
        let result = state::checked(check, || {
            state::watched(Arc::clone(watcher), || {
                state::until(deadline, || self.backend.exec(&request))
            })
        });
        let refused = refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        (result, refused)
    }

    /// The charge, receipt and flight are one decision. Evidence storage can
    /// fail after execution. Keep the charge and an explicit gap in that case.
    fn record_command(
        &self,
        vm: &VmId,
        id: &ExecutionId,
        result: std::result::Result<&ExecReceipt, &BackendError>,
        watcher: &Watcher,
    ) -> Refusable<()> {
        let mut output = Batch::default();
        let mut cost = watcher.tool_charges();
        let state = match result {
            Ok(r) => {
                cost = cost.saturating_add(r.cost_micro_usd);
                self.cas.capture(&mut output, "stdout", &r.stdout);
                self.cas.capture(&mut output, "stderr", &r.stderr);
                self.cas.capture(
                    &mut output,
                    "exit_code",
                    serde_json::json!(r.exit_code).to_string().as_bytes(),
                );
                if r.timed_out {
                    "timed_out"
                } else if r.exit_code == Some(0) {
                    "uncommitted_normal_exit"
                } else if r.exit_code.is_none() {
                    "interrupted"
                } else {
                    "failed"
                }
            }
            Err(e) => {
                cost = cost.saturating_add(watcher.charged().unwrap_or(0));
                self.cas
                    .capture(&mut output, "error", e.to_string().as_bytes());
                "failed"
            }
        };
        let tree = self.prepare_tree(vm).map(|mut tree| {
            tree.batch.refs.extend(output.refs.clone());
            tree.batch.bodies.extend(output.bodies.clone());
            tree
        });
        self.change(|c| {
            let anchored = if result.is_ok() || cost != 0 || watcher.charged().is_some() {
                self.note_ledger(c)
            } else {
                Ok(())
            };
            if let Ok(r) = result {
                c.tx.put(
                    stream::EVIDENCE,
                    id.as_str(),
                    &Evidence {
                        vm: vm.clone(),
                        exit_code: r.exit_code,
                        timed_out: r.timed_out,
                        stdout_sha256: Sha256Digest::of(&r.stdout),
                        stderr_sha256: Sha256Digest::of(&r.stderr),
                        cost_micro_usd: r.cost_micro_usd,
                        tap_head: r.tap_head,
                    },
                )?;
            }
            c.add_cost(id, cost)?;
            let execution = c.execution(id)?;
            let task = c.task(&execution.identity.task)?;
            let mut record = FlightRecord::new(&task, "vm.exec", state).branch(&execution);
            record.exit_code = result.ok().and_then(|r| r.exit_code);
            if let Some(reason) = watcher.output_gap.get() {
                record.state = "unmeasurable".into();
                record.reason = Some(reason.clone());
            }
            match tree.and_then(|tree| self.stage_tree(c, record.clone(), tree)) {
                Ok(complete) => complete.append(c)?,
                Err(e) => {
                    record.state = "unmeasurable".into();
                    let mut reason = e.to_string();
                    // Preserve both streams even if the extra numeric blob
                    // will not fit. The signed row always carries the exit code.
                    let mut published = self.cas.publish(c.tx, &output);
                    if published.is_err() && output.refs.contains_key("exit_code") {
                        output.remove("exit_code");
                        published = self.cas.publish(c.tx, &output);
                    }
                    match published {
                        Ok(()) => record.blobs = output.refs,
                        Err(e) => reason.push_str(&format!(". Command output: {e}")),
                    }
                    record.reason = Some(self.cas.text(&reason));
                    record.append(c)?;
                }
            }
            Ok(anchored)
        })?
    }

    /// Has the execution of `vm` fenced before the backend puts its machine back by itself, as
    /// after a command that ran out of time. If that cannot be recorded, the backend must not
    /// do it: see [`Self::fence_vm`].
    pub(super) fn watcher(&self, vm: &VmId) -> Watcher {
        let (this, vm) = (self.this.clone(), vm.clone());
        let mut watcher = Watcher::new(move || {
            let fenced = match this.upgrade() {
                Some(engine) => engine.fence_vm(&vm),
                None => Err(internal("the control plane is gone")),
            };
            fenced.map_err(|refusal| std::io::Error::other(refusal.to_string()).into())
        });
        watcher.protected_files = self.egress.credential_files().map(Path::to_owned).collect();
        watcher
    }

    /// Checks that `execution` may still act when its command starts, and that `caller` may
    /// still spend the grant with this lineage on it: what that was derived for can have ended,
    /// which the ledger does not know. The backend can only pass on a text, so the refusal
    /// itself is left in `refused`.
    fn start_check(
        &self,
        execution: &ExecutionId,
        caller: &Caller,
        lineage: Vec<String>,
        refused: &Arc<Mutex<Option<ActionableRefusal>>>,
    ) -> StartCheck {
        let (this, execution) = (self.this.clone(), execution.clone());
        let (caller, refused) = (caller.clone(), Arc::clone(refused));
        Arc::new(move || {
            // Whoever waits for the command keeps the engine, so this is never the last one.
            let checked = match this.upgrade() {
                Some(engine) => engine.change(|c| {
                    // It can have been stopped since the command was asked for.
                    c.check_running()?;
                    // Or it would permit once more what was paid with it already.
                    engine.check_anchor(c)?;
                    let (_, task) = c.check_acting_for(&caller, &execution)?;
                    engine.check_grant_of(c, &caller, &task, &lineage)
                }),
                None => Err(internal("the control plane is gone")),
            };
            checked.map_err(|refusal| {
                let error = BackendError::InvalidRequest(refusal.to_string());
                *refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(refusal);
                error
            })
        })
    }

    /// Before the machine of a VM is put back: nothing of what its execution has asked for or
    /// handed in may count from now on, also if [`Self::follow_vm`] should fail afterwards.
    fn fence_vm(&self, vm: &VmId) -> Refusable<()> {
        self.change(|c| {
            let row = c.tx.get::<VmRow>(stream::VM, vm.as_str())?;
            let row = row.filter(|row| row.state == VmState::Live);
            let Some(id) = row.and_then(|row| row.execution) else {
                return Ok(());
            };
            let mut execution = c.execution(&id)?;
            if execution.state != ExecutionState::Ended {
                execution.rolling_back = true;
                c.put_execution(&execution)?;
            }
            Ok(())
        })
    }

    /// If the backend has put the VM on another execution, record that. What the
    /// old one has asked for is dropped, as the machine may ask for it again. If it has not,
    /// the old one goes on.
    pub(super) fn follow_vm(&self, vm: &VmId, reason: &str) -> Refusable<()> {
        let Ok(branch) = self.backend.identity(vm) else {
            return Ok(());
        };
        // Stage the restored files outside the writer. Never associate a new
        // execution with the workspace that was just discarded.
        let previous = self.spine.get::<VmRow>(stream::VM, vm.as_str())?;
        let changed =
            previous.as_ref().and_then(|r| r.execution.as_ref()) != Some(branch.execution());
        let tree = changed.then(|| self.prepare_tree(vm));
        let tap_start = changed.then(|| self.tap_cursor(vm).ok()).flatten();
        self.change(|c| {
            let Some(mut row) = c.tx.get::<VmRow>(stream::VM, vm.as_str())? else {
                return Ok(());
            };
            let Some(old) = row.execution.clone() else {
                return Ok(());
            };
            if row.state != VmState::Live {
                return Ok(());
            }
            let mut before = c.execution(&old)?;
            if old == *branch.execution() {
                if before.rolling_back {
                    before.rolling_back = false;
                    c.put_execution(&before)?;
                }
                return Ok(());
            }
            let mut task = c.task(&row.task)?;
            // Restoring computation cannot reauthorize an execution fenced
            // by cancellation or by a change of objective.
            if before.state == ExecutionState::Ended || before.identity.epoch != task.epoch {
                return Ok(());
            }
            c.end_execution(&mut task, &old, reason, Ending::Discard)?;
            if !task.state.is_active() || task.accepted.is_some() {
                // Nobody works on it any more, so the VM is of no use.
                return c.put_task(&mut task);
            }
            let head = c.log_head(&old)?;
            let execution = Execution {
                identity: ExecutionIdentity {
                    epoch: task.epoch,
                    branch,
                    ..before.identity
                },
                tap_start,
                parent: Some(old),
                grant_jti: before.grant_jti,
                state: ExecutionState::Active,
                reason: reason.into(),
                wake_on: None,
                last_seq: 0,
                started_unix_ms: since_epoch().as_millis() as u64,
                experience: None,
                inherited: Default::default(),
                authorized: Default::default(),
                before: Some(head),
                spent_micro_usd: 0,
                discarded: false,
                canceled: Default::default(),
                rolling_back: false,
            };
            let record = FlightRecord::new(&task, "vm.rollback", "uncommitted_normal_exit")
                .branch(&execution);
            let tree = tree.ok_or_else(|| {
                ActionableRefusal::unmeasurable("rollback changed during capture")
            })?;
            let record = match tree.and_then(|tree| self.stage_tree(c, record.clone(), tree)) {
                Ok(captured) => captured,
                Err(e) if e.refusal_code == RefusalCode::ResourceExhausted => {
                    let mut gap = record;
                    gap.state = "unmeasurable".into();
                    gap.reason = Some(self.cas.text(&e.to_string()));
                    gap
                }
                Err(e) => return Err(e),
            };
            self.record_reuse(c, &task, &execution, ReuseMode::Resume, &record)?;
            record.append(c)?;
            c.start_execution(&mut task, &mut row, execution)?;
            c.refresh(&mut task, reason)
        })
    }

    /// Put a VM back to a snapshot of its own task, see `check_snapshot`.
    pub fn rollback(&self, caller: &Caller, vm: &VmId, to: &SnapshotId) -> Result<()> {
        // Before waiting for a command that may be running.
        let row = self.live_vm(caller, vm)?;
        self.check_rollback(caller, &row, to)?;
        self.with_vm(vm, || {
            // Ownership may have changed while waiting for the machine.
            self.check_rollback(caller, &self.live_vm(caller, vm)?, to)?;
            self.forget_chunks(vm);
            // An earlier one may not have been recorded.
            self.follow_vm(vm, ROLLED_BACK)?;
            self.fence_vm(vm)?;
            let done = self.backend.rollback(vm, to);
            // Also if it has failed, as the execution goes on then.
            let recorded = self.follow_vm(vm, ROLLED_BACK);
            done?;
            Ok(recorded?)
        })
    }

    fn check_rollback(&self, caller: &Caller, row: &VmRow, to: &SnapshotId) -> Result<()> {
        self.clean_view(caller, row)?;
        if self.task(&row.task)?.clean_room() {
            return Err(withheld().into());
        }
        self.check_snapshot(row, to)?;
        Ok(())
    }

    pub fn snapshot(&self, caller: &Caller, vm: &VmId) -> Result<SnapshotId> {
        self.with_vm(vm, || {
            let row = self.live_vm(caller, vm)?;
            let id = row
                .execution
                .ok_or_else(|| BackendError::VmNotFound(vm.clone()))?;
            self.change(|c| {
                c.check_running()?;
                c.check_acting_for(caller, &id)?;
                Ok(())
            })?;
            let tree = self.prepare_tree(vm)?;
            let snapshot = match self.backend.snapshot(vm) {
                Ok(id) => id,
                Err(e) => {
                    self.change(|c| {
                        let mut record =
                            FlightRecord::new(&c.task(&row.task)?, "vm.snapshot", "failed")
                                .branch(&c.execution(&id)?);
                        record.reason = Some(self.cas.text(&e.to_string()));
                        record.append(c)
                    })?;
                    return Err(e.into());
                }
            };
            let mut durable = false;
            let committed = self.change_with_recovery(
                |c| {
                    c.check_running()?;
                    let (execution, task) = c.check_acting_for(caller, &id)?;
                    let record =
                        FlightRecord::new(&task, "vm.snapshot", "captured").branch(&execution);
                    self.stage_tree(c, record, tree)?.append(c)?;
                    let owned = SnapshotRow {
                        execution: Some(id.clone()),
                        log_head: Some(c.log_head(&id)?),
                        snapshot: snapshot.clone(),
                        task: row.task,
                        agent: row.agent,
                    };
                    Ok(c.tx.put(stream::SNAPSHOT, &owned.key(), &owned)?)
                },
                |()| durable = true,
            );
            // A failed hot index write can follow a durable Cold commit.
            if committed.is_err() && !durable {
                self.backend.release_snapshot(&snapshot)?;
            }
            committed?;
            Ok(snapshot)
        })
    }

    pub fn destroy(&self, caller: &Caller, vm: &VmId) -> Result<()> {
        self.live_vm(caller, vm)?;
        // Not between a rollback and its record, which drops what the VM has submitted before.
        self.with_vm(vm, || {
            let row = self.live_vm(caller, vm)?;
            let tree = self.prepare_tree(vm);
            let mut durable = false;
            let recorded = self.change_with_recovery(
                |c| {
                    let task = c.task(&row.task)?;
                    let mut record = FlightRecord::new(&task, "before_destroy", "captured");
                    if let Some(id) = &row.execution {
                        record = record.branch(&c.execution(id)?);
                    }
                    match tree.and_then(|t| self.stage_tree(c, record.clone(), t)) {
                        Ok(captured) => captured.append(c),
                        Err(e) => {
                            record.state = "unmeasurable".into();
                            record.reason = Some(self.cas.text(&e.to_string()));
                            record.append(c)
                        }
                    }
                },
                |()| durable = true,
            );
            if !durable {
                recorded?;
            }
            match self.backend.destroy(vm) {
                // It is on record, so it was destroyed before without that being recorded.
                Ok(()) | Err(BackendError::VmNotFound(_)) => {}
                Err(e) => return Err(e.into()),
            }
            self.forget_chunks(vm);
            Ok(self.change(|c| {
                self.end_record(c, &row, "vm.destroy")?;
                c.vm_is_gone(vm, "the VM was destroyed")
            })?)
        })
    }

    /// Capture under the VM lock, outside the Spine writer. The tap is
    /// append-only and sequence numbers begin at zero.
    pub(super) fn tap_cursor(&self, vm: &VmId) -> Refusable<u64> {
        let events = self
            .backend
            .tap_read(vm, 0)
            .map_err(|e| super::refusal_of(&e))?;
        Ok(events.len() as u64)
    }

    /// Return the execution restricting the view, or None for an unrestricted
    /// view. A previous clean-room task remains private after its claim ends.
    fn clean_view(&self, caller: &Caller, row: &VmRow) -> Refusable<Option<Execution>> {
        if caller.operator {
            return Ok(None);
        }
        self.change(|c| {
            let task = c.task(&row.task)?;
            if !task.clean_room() && !c.clean_worker(caller)? {
                return Ok(None);
            }
            if !task.clean_claim(caller) {
                return Err(withheld());
            }
            let execution = c.execution(row.execution.as_ref().ok_or_else(withheld)?)?;
            c.check_clean_scope(caller, &task, &execution)?;
            Ok(Some(execution))
        })
    }

    pub fn tap_read(&self, caller: &Caller, vm: &VmId, from_seq: u64) -> Result<Vec<TapEvent>> {
        // Also of a VM that is gone. Do not wait on a running exec.
        let row = self
            .vm_row(caller, vm)?
            .ok_or_else(|| BackendError::VmNotFound(vm.clone()))?;
        let start = match self.clean_view(caller, &row)? {
            Some(execution) => execution.tap_start.ok_or_else(withheld)?,
            None => 0,
        };
        let events = self.backend.tap_read(vm, from_seq.max(start))?;
        // A handoff or a new clean-room claim could have intervened while
        // fetching the log. Never return a suffix crossing that boundary.
        if !caller.operator {
            let current = self.vm_row(caller, vm)?.ok_or_else(withheld)?;
            if let Some(execution) = self.clean_view(caller, &current)?
                && (current.execution != row.execution || execution.tap_start != Some(start))
            {
                return Err(withheld().into());
            }
        }
        if from_seq < start && events.is_empty() {
            return Err(withheld().into());
        }
        Ok(events)
    }

    fn check_diff_base(&self, caller: &Caller, row: &VmRow, base: &SnapshotId) -> Result<()> {
        if let Some(current) = self.clean_view(caller, row)? {
            let saved = match self.check_snapshot(row, base) {
                Err(VmError::Backend(BackendError::SnapshotNotFound(_))) => {
                    return Err(withheld().into());
                }
                other => other?,
            };
            let source = saved.execution.ok_or_else(withheld)?;
            let origin = self.change(|c| c.execution(&source))?.identity;
            if origin.epoch != current.identity.epoch
                || origin.task != current.identity.task
                || origin.agent != current.identity.agent
            {
                return Err(withheld().into());
            }
        } else {
            self.check_snapshot(row, base)?;
        }
        Ok(())
    }

    /// Only the VM's recorded creation root may be reviewed across a handoff.
    fn export_root<'a>(&self, row: &'a VmRow) -> Result<&'a SnapshotId> {
        let id = row
            .initial_snapshot
            .as_ref()
            .ok_or_else(|| invalid("no recorded initial snapshot, specify --base"))?;
        match self.check_snapshot(row, id) {
            Ok(_) => return Ok(id),
            Err(VmError::Backend(BackendError::SnapshotNotFound(_))) => {}
            Err(e) => return Err(e),
        }

        // Handoff changes the VM owner, but snapshot keys retain the creator.
        // Follow this VM's executions only, stopping at a fork boundary.
        let mut origin = row.clone();
        origin.agent = self.change(|c| {
            let mut execution = c.execution(row.execution.as_ref().ok_or_else(withheld)?)?;
            while let Some(parent) = &execution.parent {
                let previous = c.execution(parent)?;
                if previous.identity.branch.vm() != &row.vm || previous.identity.task != row.task {
                    break;
                }
                execution = previous;
            }
            Ok(execution.identity.agent)
        })?;
        self.check_snapshot(&origin, id)?;
        Ok(id)
    }

    /// Bind review, hashing and publication to the same quiescent VM execution.
    pub fn export_workspace(
        &self,
        caller: &Caller,
        p: &crate::rpc::ExportWorkspaceParams,
    ) -> Result<crate::rpc::ExportReport> {
        self.export_workspace_with_reserved(caller, p, &[])
    }

    /// Apply additional reserved workspace components throughout export.
    pub fn export_workspace_with_reserved(
        &self,
        caller: &Caller,
        p: &crate::rpc::ExportWorkspaceParams,
        reserved: &[&str],
    ) -> Result<crate::rpc::ExportReport> {
        p.validate().map_err(invalid)?;
        self.with_vm(&p.vm, || {
            let row = self.live_vm(caller, &p.vm)?;
            let identity = self.backend.identity(&p.vm)?;
            if row.execution.as_ref() != Some(identity.execution()) || identity.vm() != &p.vm {
                return Err(invalid("workspace execution does not match the VM").into());
            }
            let base = if let Some(id) = &p.base {
                self.check_diff_base(caller, &row, id)?;
                Some(id)
            } else {
                self.clean_view(caller, &row)?;
                if p.unreviewed {
                    None
                } else {
                    Some(self.export_root(&row)?)
                }
            };
            let dest = super::export::destination(&p.dest).map_err(BackendError::from)?;
            let control = self.layout.dir().canonicalize().map_err(BackendError::from)?;
            state::check_export(&control, &dest)?;
            self.egress.check_source(&dest)?;
            let before = self.backend.export_base(&p.vm, base, &dest)?;
            let root = self.backend.workspace_root(&p.vm)?;
            super::export::publish(p, &root, before.as_deref(), &dest, reserved).map_err(Into::into)
        })
    }

    pub fn diff(&self, caller: &Caller, vm: &VmId, base: &SnapshotId) -> Result<Vec<DiffEntry>> {
        self.with_vm(vm, || {
            let row = self.live_vm(caller, vm)?;
            self.check_diff_base(caller, &row, base)?;
            Ok(self.backend.diff(vm, base)?)
        })
    }

    /// Close a grant. Those that the control plane has made are closed by it.
    pub fn settle(&self, caller: &Caller, jti: &str) -> Result<SettlementReceipt> {
        let is_internal = jti.starts_with(GRANT_PREFIX) || jti.starts_with(effects::PREFIX);
        if is_internal && !caller.operator {
            return Err(invalid(format!("grant {jti} is closed with its task")).into());
        }
        let lineage = self.lineage(jti).map_err(BackendError::from)?;
        // Also one that nobody can use any more.
        self.change(|c| {
            self.check_anchor(c)?;
            self.hold_grant(c, caller, &lineage)
        })?;
        let receipt = self.ledger.settle(jti).map_err(BackendError::from)?;
        // Before anybody hears of it: a ledger in which the grant is still open must not pass
        // for the current one. If this fails, it can be repeated, which refunds nothing twice.
        self.anchor_ledger()?;
        Ok(receipt)
    }
}

impl Change<'_, '_> {
    /// Record that a VM does not exist any more. What it has submitted can still
    /// be accepted.
    pub(super) fn vm_is_gone(&mut self, vm: &VmId, reason: &str) -> Refusable<()> {
        let Some(mut row) = self.tx.get::<VmRow>(stream::VM, vm.as_str())? else {
            return Ok(());
        };
        row.state = VmState::Gone;
        self.tx.put(stream::VM, vm.as_str(), &row)?;
        let Some(execution) = row.execution else {
            return self.release_task(&row.task, reason);
        };
        let mut task = self.task(&row.task)?;
        if task.pending_handoff(&execution) {
            return self.fail_attempt(&mut task, reason);
        }
        let submissions = self.submissions(&task)?;
        // Nothing of it can be accepted any more, and it cannot submit anything else.
        let is_void =
            self.execution(&execution)?.rolling_back || self.is_refuted(&task, &execution)?;
        let ending = if !is_void && submissions.iter().any(|s| s.execution == execution) {
            Ending::Keep
        } else {
            Ending::Discard
        };
        self.end_execution(&mut task, &execution, reason, ending)?;
        self.refresh(&mut task, reason)
    }

    /// End a task that has only existed for its VMs, unless there still is one, or one is
    /// being made. As long as any row refers to it, it stays on record.
    fn release_task(&mut self, id: &TaskId, reason: &str) -> Refusable<()> {
        let Some(mut task) = self.tx.get::<Task>(stream::TASK, id.as_str())? else {
            return Ok(());
        };
        if task.owns_grant || !task.executions.is_empty() || task.state.is_final() {
            return Ok(());
        }
        let mut rows: Vec<VmRow> = self.tx.list(stream::VM)?;
        rows.retain(|row| row.task == *id);
        if rows.is_empty() {
            // The registration flight survives an aborted reservation. Preserve a
            // signed TTL origin without leaving a claimable phantom task.
            FlightRecord::new(&task, "vm.create", "failed").append(self)?;
            self.tx.put(
                stream::FINALIZED_MS,
                id.as_str(),
                &(since_epoch().as_millis() as u64),
            )?;
            self.tx.delete(stream::TASK, id.as_str());
            return Ok(());
        }
        if rows.iter().all(|row| row.state == VmState::Gone) {
            return self.refresh(&mut task, reason);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ivm_proto::WagLedger;
    use serde_json::json;

    use super::*;
    use crate::DirBackend;
    use crate::engine::{Config, Layout};

    #[test]
    fn capture_publication_tracks_durable_ownership_and_concurrent_changes() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti":"root","parent_jti":null,"tool_scopes":["shell"],
            "reversibility":"reversible","exp_unix":u64::MAX,"cost_cap_micro_usd":10});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(
            layout,
            Arc::new(backend),
            ledger,
            Config {
                flight_retention_ms: 0,
                ..Config::default()
            },
        )
        .unwrap();
        let me = Caller {
            agent: AgentId::new("me").unwrap(),
            operator: true,
        };
        let spec: VmSpec = serde_json::from_value(json!({"id":"a","grant_jti":"root",
            "vcpus":1,"memory_bytes":1 << 20,"source":null}))
        .unwrap();
        let made = engine.create_vm(&me, &spec, None).unwrap();
        let vm = &spec.id;
        let root = engine.backend.workspace_root(vm).unwrap();
        let count = || {
            std::fs::read_dir(dir.path().join("state/snapshots"))
                .unwrap()
                .count()
        };
        std::fs::write(root.join("source"), b"version A").unwrap();
        engine.spine.fail_next_write();
        assert!(engine.snapshot(&me, vm).is_err());
        assert_eq!(count(), 1);
        assert!(engine.backend.diff(vm, &made.snapshot).is_ok());
        let pending = engine.prepare_tree(vm).unwrap();
        let expected = pending.batch.refs["tree"].body.sha256;
        std::fs::write(root.join("source"), b"version B").unwrap();
        engine.spine.fail_index_after(0);
        assert!(engine.snapshot(&me, vm).is_err());
        engine.spine.reload().unwrap();
        assert_eq!(count(), 2);
        let rows = engine.flights(&me, None).unwrap();
        let newer = rows.last().unwrap();
        assert!(newer.blobs.contains_key("diff"));
        assert_ne!(expected, newer.blobs["tree"].body.sha256);
        let staged = engine
            .change(|c| engine.stage_tree(c, newer.clone(), pending))
            .unwrap();
        assert!(!staged.blobs.contains_key("diff"));
        let omitted = staged.diff_omitted.unwrap();
        assert_eq!(omitted.reason, "concurrent update");
        assert_eq!(omitted.before_tree, Some(newer.blobs["tree"].body.sha256));
        assert_eq!(omitted.after_tree, expected);

        // An unsigned gap cannot authorize removing the only working copy.
        std::fs::File::create(root.join("oversize"))
            .unwrap()
            .set_len((64 << 20) + 1)
            .unwrap();
        engine.spine.fail_next_write();
        assert!(engine.destroy(&me, vm).is_err());
        assert!(root.exists());
        engine.destroy(&me, vm).unwrap();
        assert!(!root.exists());

        // A failed pruning append leaves expired files available for retry.
        let id = newer.blobs["tree"].body.sha256;
        engine.spine.fail_next_write();
        assert!(engine.cas_gc(&me).is_err());
        assert!(engine.cas_get(&me, id).is_ok());
        assert!(engine.cas_gc(&me).unwrap().removed.contains(&id));
        assert!(engine.cas_get(&me, id).is_err());
    }

    #[test]
    fn only_a_durable_admission_keeps_the_backend_machine_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti":"root","parent_jti":null,"tool_scopes":["shell"],
            "reversibility":"reversible","exp_unix":u64::MAX,"cost_cap_micro_usd":10});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(layout, Arc::new(backend), ledger, Config::default()).unwrap();
        let me = Caller {
            agent: AgentId::new("me").unwrap(),
            operator: false,
        };
        let spec: VmSpec = serde_json::from_value(json!({"id":"a","grant_jti":"root",
            "vcpus":1,"memory_bytes":1 << 20,"source":null}))
        .unwrap();
        engine.spine.fail_index_after(0);
        assert!(engine.create_vm(&me, &spec, None).is_err());
        engine.spine.reload().unwrap();
        assert!(matches!(
            engine.backend.identity(&spec.id),
            Err(BackendError::VmNotFound(_))
        ));
        engine.retry_failed_creations().unwrap();
        assert!(engine.vm(&me, &spec.id).unwrap().is_none());
        assert!(engine.tasks(&me).unwrap().is_empty());

        engine.spine.fail_index_after(1);
        let failure = engine.create_vm(&me, &spec, None).unwrap_err();
        assert!(failure.to_string().contains("injected index failure"));
        engine.spine.reload().unwrap();
        let (row, execution) = engine.vm(&me, &spec.id).unwrap().unwrap();
        let execution = execution.unwrap();
        assert_eq!(
            (row.state, execution.state),
            (VmState::Live, ExecutionState::Active)
        );
        assert_eq!(
            engine.backend.identity(&spec.id).unwrap(),
            execution.identity.branch
        );

        // Before the cold append a failed admission still removes its fork.
        let child = VmId::new("child").unwrap();
        let pending = engine
            .begin_vm(&me, &me.agent, &child, "root", |c, _| {
                Ok((c.task(&row.task)?, Some(execution.clone())))
            })
            .unwrap()
            .unwrap();
        let request = ForkRequest {
            parent: spec.id.clone(),
            child: child.clone(),
            grant_jti: "root".into(),
        };
        pending.make(|| engine.backend.fork(&request)).unwrap();
        engine.spine.fail_next_write();
        assert!(engine.finish_vm(pending, Ok(())).is_err());
        assert!(engine.vm(&me, &child).unwrap().is_none());
        assert!(matches!(
            engine.backend.identity(&child),
            Err(BackendError::VmNotFound(_))
        ));
        assert_eq!(engine.task(&row.task).unwrap().executions.len(), 1);
        engine.destroy(&me, &spec.id).unwrap();
        assert_eq!(
            engine.vm(&me, &spec.id).unwrap().unwrap().0.state,
            VmState::Gone
        );
    }

    #[test]
    fn a_backend_that_puts_a_machine_back_by_itself_has_its_execution_fenced_before() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti": "root", "parent_jti": null, "tool_scopes": ["shell"],
                           "reversibility": "reversible", "exp_unix": u64::MAX,
                           "cost_cap_micro_usd": 10});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(layout, Arc::new(backend), ledger, Config::default()).unwrap();
        let me = Caller {
            agent: AgentId::new("me").unwrap(),
            operator: false,
        };
        let spec = json!({"id": "a", "grant_jti": "root", "vcpus": 1,
                          "memory_bytes": 1 << 20, "source": null});
        let spec: VmSpec = serde_json::from_value(spec).unwrap();
        let made = engine.create_vm(&me, &spec, None).unwrap();
        let id = made.identity.branch.execution();
        let check = || engine.change(|c| c.check_acting(id).map(drop));
        let watcher = engine.watcher(&spec.id);
        // Control: until the backend is about to do it, nothing is fenced.
        check().unwrap();
        watcher.before_rewind().unwrap();
        assert!(engine.change(|c| c.execution(id)).unwrap().rolling_back);
        assert_eq!(check().unwrap_err().refusal_code, RefusalCode::WrongState);
        // If it has not done it after all, the execution goes on.
        engine.follow_vm(&spec.id, PUT_BACK).unwrap();
        check().unwrap();
        // Without a record, it may not do it.
        drop(engine);
        watcher.before_rewind().unwrap_err();
    }

    #[test]
    fn a_command_whose_turn_comes_after_the_kill_switch_does_not_start() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti": "root", "parent_jti": null, "tool_scopes": ["shell"],
                           "reversibility": "reversible", "exp_unix": u64::MAX,
                           "cost_cap_micro_usd": 10});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(layout, Arc::new(backend), ledger, Config::default()).unwrap();
        let me = Caller {
            agent: AgentId::new("me").unwrap(),
            operator: false,
        };
        let operator = Caller {
            operator: true,
            ..me.clone()
        };
        let spec = json!({"id": "a", "grant_jti": "root", "vcpus": 1,
                          "memory_bytes": 1 << 20, "source": null});
        let spec: VmSpec = serde_json::from_value(spec).unwrap();
        let made = engine.create_vm(&me, &spec, None).unwrap();
        let refused = Arc::default();
        let lineage = engine.lineage("root").unwrap();
        let id = made.identity.branch.execution();
        let check = engine.start_check(id, &me, lineage, &refused);
        // Control: until then, it may.
        check().unwrap();
        assert!(refused.lock().unwrap().is_none());
        engine.engage_kill_switch(&me, "stop").unwrap();
        check().unwrap_err();
        let refusal = refused.lock().unwrap().take().unwrap();
        assert_eq!(refusal.refusal_code, RefusalCode::KillSwitchEngaged);
        // Control: it was only that.
        engine.release_kill_switch(&operator, "go on").unwrap();
        check().unwrap();

        // Another connection of the same worker can claim a clean-room task
        // while the command is in the backend queue. Recheck at actual start.
        let request = json!({"objective": "isolated", "reuse_mode": "clean-room",
            "grant": {"parent_jti":"root","tool_scopes":["shell"],"exp_unix":u64::MAX,
            "reversibility":"reversible","cost_cap_micro_usd":1}});
        let task = engine
            .register_task(&me, serde_json::from_value(request).unwrap())
            .unwrap();
        check().unwrap();
        engine.claim_task(&me).unwrap().unwrap();
        check().unwrap_err();
        assert_eq!(
            refused.lock().unwrap().take().unwrap().refusal_code,
            RefusalCode::PermissionDenied
        );
        engine.cancel_task(&me, &task.id, "finished").unwrap();
        check().unwrap();
    }

    #[test]
    fn commands_do_not_outlast_the_deadline_of_their_task() {
        assert_eq!(within_deadline(60_000, 100, 99_000), 1_000);
        assert_eq!(within_deadline(500, 100, 99_000), 500);
        // Zero could mean no limit to somebody.
        assert_eq!(within_deadline(60_000, 100, 100_500), 1);
        assert_eq!(within_deadline(60_000, u64::MAX, 99_000), 60_000);
    }
}
