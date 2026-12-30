// SPDX-License-Identifier: Apache-2.0
//! What an agent gets to see.
//!
//! Records have more in them than their subject: the goals of others, and the
//! names of their grants and snapshots. So each of them is only for the agent that
//! it belongs to, and for the operator. Everybody else learns no more than how
//! many there are in each state.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ivm_proto::{
    ActionableRefusal, PeerIdentity, Receipt, RefusalCode, Sealed, Sha256Digest, TaskId, VmId,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::model::*;
use super::recovery::{RestoreReport, StartReport};
use super::tasks::{check_controls, check_owns};
use super::vms::check_access;
use super::{Caller, Change, Engine, Refusable};
use crate::spine::hot::{Changes, IndexedRow, Reader};
use crate::upgrade::UpgradeReport;

/// Nobody waits for longer than this, and the clock can still express when that is over.
const LONGEST_WAIT: Duration = Duration::from_secs(365 * 24 * 3600);

/// What the control plane looks like from a distance.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Status {
    #[serde(default)]
    pub last_hot_rebuild_ms: Option<u64>,
    pub version: String,
    pub run: String,
    pub kill_switch: Option<KillSwitch>,
    pub spine_head: ivm_proto::LedgerHead,
    pub state_sha256: Sha256Digest,
    /// How many there are in each state.
    pub tasks: BTreeMap<String, u64>,
    pub executions: BTreeMap<String, u64>,
    pub operations: BTreeMap<String, u64>,
    /// Tasks that wait for a human, as far as the caller may read them.
    pub held: Vec<Task>,
    /// The VMs, tasks and effects in this and the next one are those that the caller may see.
    pub last_start: Option<StartReport>,
    pub last_restore: Option<RestoreReport>,
    pub last_upgrade: Option<UpgradeReport>,
}

fn count<T>(rows: &[T], state: impl Fn(&T) -> Value) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for row in rows {
        let name = state(row).as_str().unwrap_or_default().to_owned();
        *counts.entry(name).or_default() += 1;
    }
    counts
}

/// A row that is not understood is nobody's.
fn is_ok<T: DeserializeOwned>(body: &Value, check: impl FnOnce(T) -> bool) -> bool {
    T::deserialize(body).is_ok_and(check)
}

fn unchanged(after: u64) -> Changes {
    Changes {
        rows: Vec::new(),
        next_seq: after,
        incomplete: false,
    }
}

impl Engine {
    pub(crate) fn wait_for_peer(
        &self,
        peer: &PeerIdentity,
        token: Option<&str>,
        after: u64,
        limit: u32,
        timeout: Duration,
    ) -> Refusable<Changes> {
        let deadline = Instant::now() + timeout.min(LONGEST_WAIT);
        let operator = self.is_operator(token)?;
        let Some(bindings) = self.spine.read_by(deadline, |tx| tx.list(stream::AGENT))? else {
            return Ok(unchanged(after));
        };
        let caller = Self::bound_caller(peer, operator, bindings)?;
        self.changes_by(&caller, after, limit, deadline)
    }

    pub fn read_task(&self, caller: &Caller, id: &TaskId) -> Refusable<Task> {
        let task = self.task(id)?;
        check_controls(&task, caller)?;
        Ok(task)
    }

    pub fn tasks(&self, caller: &Caller) -> Refusable<Vec<Task>> {
        let mut tasks: Vec<Task> = self.spine.list(stream::TASK)?;
        tasks.retain(|task| check_controls(task, caller).is_ok());
        Ok(tasks)
    }

    pub fn schedules(&self, caller: &Caller) -> Refusable<Vec<Schedule>> {
        let mut schedules: Vec<Schedule> = self.spine.list(stream::SCHEDULE)?;
        schedules.retain(|schedule| check_owns(schedule, caller).is_ok());
        Ok(schedules)
    }

    /// A VM, and the execution that it is on.
    pub fn vm(&self, caller: &Caller, vm: &VmId) -> Refusable<Option<(VmRow, Option<Execution>)>> {
        self.change(|c| {
            let Some(row) = c.tx.get::<VmRow>(stream::VM, vm.as_str())? else {
                return Ok(None);
            };
            check_access(&row, caller)?;
            let execution = row.execution.as_ref().map(|id| c.execution(id));
            Ok(Some((row.clone(), execution.transpose()?)))
        })
    }

    pub fn status(&self, caller: &Caller) -> Refusable<Status> {
        self.change(|c| {
            let last_start: Option<StartReport> = c.tx.get(stream::CONTROL, LAST_START)?;
            let last_restore: Option<RestoreReport> = c.tx.get(stream::CONTROL, LAST_RESTORE)?;
            let (spine_head, state_sha256) = c.tx.snapshot();
            let tasks: Vec<Task> = c.tx.list(stream::TASK)?;
            let executions: Vec<Execution> = c.tx.list(stream::EXECUTION)?;
            let operations: Vec<Operation> = c.tx.list(stream::OPERATION)?;
            Ok(Status {
                last_hot_rebuild_ms: self.spine.last_hot_rebuild_ms,
                version: env!("CARGO_PKG_VERSION").into(),
                run: self.run.clone(),
                kill_switch: c.tx.get(stream::CONTROL, KILL_SWITCH)?,
                spine_head,
                state_sha256,
                tasks: count(&tasks, |t| json!(t.state)),
                executions: count(&executions, |e| json!(e.state)),
                operations: count(&operations, |o| json!(o.state)),
                held: tasks
                    .into_iter()
                    .filter(|t| t.state == TaskState::Held && check_controls(t, caller).is_ok())
                    .collect(),
                last_start: last_start.map(|report| c.start_for(caller, report)),
                last_restore: last_restore.map(|report| c.restore_for(caller, report)),
                last_upgrade: c.tx.get(stream::CONTROL, LAST_UPGRADE)?,
            })
        })
    }

    /// Wait until something has happened after transaction `after` that the
    /// caller may see, but no longer than `timeout`. If the index does not have it by then,
    /// there is nothing yet.
    pub fn wait_for_changes(
        &self,
        caller: &Caller,
        after: u64,
        limit: u32,
        timeout: Duration,
    ) -> Refusable<Changes> {
        let deadline = Instant::now() + timeout.min(LONGEST_WAIT);
        self.changes_by(caller, after, limit, deadline)
    }

    fn changes_by(
        &self,
        caller: &Caller,
        mut after: u64,
        limit: u32,
        deadline: Instant,
    ) -> Refusable<Changes> {
        loop {
            if !self.spine.wait_at(after, deadline)? {
                return Ok(unchanged(after));
            }
            let reader = Reader::open(self.spine.dir())?;
            let read = reader.changes_with_last_bodies_by(after, limit, deadline)?;
            let Some((mut changes, last_bodies)) = read else {
                // Report a broken writer even if the index has timed out.
                self.spine.read_by(deadline, |_| Ok(()))?;
                return Ok(unchanged(after));
            };
            if !caller.operator && !changes.rows.is_empty() {
                let Some(rows) = self.visible(caller, changes.rows, last_bodies, deadline)? else {
                    // Never advance past rows that have yet to be checked.
                    return Ok(unchanged(after));
                };
                changes.rows = rows;
            }
            // Without progress, the time is over or the daemon stops. It is also over if
            // there is ever more that the caller may not see.
            let is_over = changes.next_seq == after || Instant::now() >= deadline;
            if !changes.rows.is_empty() || changes.incomplete || is_over {
                return Ok(changes);
            }
            after = changes.next_seq;
        }
    }

    fn visible(
        &self,
        caller: &Caller,
        rows: Vec<IndexedRow>,
        last_bodies: Vec<Option<Value>>,
        deadline: Instant,
    ) -> Refusable<Option<Vec<IndexedRow>>> {
        let with_body = |(row, last): (IndexedRow, Option<Value>)| {
            // That something is gone is for whom it has belonged to.
            let body = match &row.body {
                Value::Null => last.unwrap_or_default(),
                body => body.clone(),
            };
            (row, body)
        };
        let mut with_bodies: Vec<_> = rows.into_iter().zip(last_bodies).map(with_body).collect();
        Ok(self.spine.read_by(deadline, |tx| {
            let c = Change::new(tx, false);
            let clean = c.clean_worker(caller).unwrap_or(true);
            with_bodies.retain(|(row, body)| {
                // Never return a prior atom through the event cursor when
                // the worker's selected read set is empty.
                if clean
                    && !matches!(
                        row.stream.as_str(),
                        stream::CONTROL | stream::AGENT | stream::TASK
                    )
                {
                    return false;
                }
                c.may_see(caller, row, body)
            });
            Ok(with_bodies.into_iter().map(|(row, _)| row).collect())
        })?)
    }

    /// Add to a refusal what the caller may know about its task and its grant.
    /// See [`Self::explain`].
    pub fn explain_to(
        &self,
        caller: &Caller,
        refusal: ActionableRefusal,
        vm: &VmId,
        task: Option<&TaskId>,
        grant_jti: Option<&str>,
    ) -> ActionableRefusal {
        if matches!(
            refusal.refusal_code,
            RefusalCode::IdentityMismatch | RefusalCode::PermissionDenied
        ) {
            return refusal;
        }
        let of_vm = self.vm(caller, vm).ok().flatten().map(|(row, _)| row.task);
        let task = task.or(of_vm.as_ref());
        let task = task.filter(|id| self.read_task(caller, id).is_ok());
        let grant_jti = grant_jti.filter(|jti| {
            let lineage = self.lineage(jti);
            lineage.is_ok_and(|l| self.change(|c| self.check_holds(c, caller, &l)).is_ok())
        });
        self.explain(refusal, task, grant_jti)
    }
}

impl Change<'_, '_> {
    fn controls(&self, caller: &Caller, id: &TaskId) -> bool {
        self.task(id)
            .is_ok_and(|task| check_controls(&task, caller).is_ok())
    }

    fn controls_operation(&self, caller: &Caller, op_id: &str) -> bool {
        let op = self.tx.get::<Operation>(stream::OPERATION, op_id);
        op.is_ok_and(|op| op.is_some_and(|op| self.controls(caller, &op.task)))
    }

    /// What the caller may see of what a start has found.
    fn start_for(&self, caller: &Caller, mut report: StartReport) -> StartReport {
        if caller.operator {
            return report;
        }
        report.vms_lost.retain(|vm| {
            let row = self.tx.get::<VmRow>(stream::VM, vm.as_str());
            row.is_ok_and(|row| row.is_some_and(|row| check_access(&row, caller).is_ok()))
        });
        for tasks in [
            &mut report.tasks_requeued,
            &mut report.tasks_held,
            &mut report.tasks_dropped,
            &mut report.commits_resumed,
        ] {
            tasks.retain(|id| self.controls(caller, id));
        }
        report
            .effects_unknown
            .retain(|op_id| self.controls_operation(caller, op_id));
        report
    }

    /// The same for what a restored host does not know.
    fn restore_for(&self, caller: &Caller, mut report: RestoreReport) -> RestoreReport {
        if !caller.operator {
            report
                .effects_unknown
                .retain(|op_id| self.controls_operation(caller, op_id));
        }
        report
    }

    /// Whether a row of the log is for the caller, given the last body it had.
    fn may_see(&self, caller: &Caller, row: &IndexedRow, body: &Value) -> bool {
        let controls = |id: &TaskId| self.controls(caller, id);
        // The first part of the key names the execution.
        let is_own_execution = || {
            let id = row.key.split('/').next().unwrap_or_default();
            let execution = self.tx.get::<Execution>(stream::EXECUTION, id);
            execution.is_ok_and(|e| e.is_some_and(|e| e.identity.agent == caller.agent))
        };
        match row.stream.as_str() {
            stream::CONTROL => match row.key.as_str() {
                KILL_SWITCH | LAST_UPGRADE => true,
                // Only if nothing in it is about others. `status` has the rest.
                LAST_START => is_ok(body, |r: StartReport| {
                    self.start_for(caller, r.clone()) == r
                }),
                LAST_RESTORE => is_ok(body, |r: RestoreReport| {
                    self.restore_for(caller, r.clone()) == r
                }),
                _ => false,
            },
            stream::AGENT => row.key == caller.agent.as_str(),
            stream::TASK => is_ok(body, |t: Task| check_controls(&t, caller).is_ok()),
            stream::SCHEDULE => is_ok(body, |s: Schedule| check_owns(&s, caller).is_ok()),
            stream::VM => is_ok(body, |r: VmRow| r.agent == caller.agent),
            stream::SNAPSHOT => is_ok(body, |r: SnapshotRow| r.agent == caller.agent),
            stream::EXECUTION => is_ok(body, |e: Execution| e.identity.agent == caller.agent),
            stream::EVIDENCE | stream::CALL => is_own_execution(),
            stream::OPERATION => is_ok(body, |o: Operation| controls(&o.task)),
            stream::SUBMISSION => is_ok(body, |s: Submission| controls(&s.task)),
            // Raw flight and sealed experience rows contain private evidence.
            // Workers use the filtered flight.list and reuse.list views.
            stream::FLIGHT | stream::EXPERIENCE => false,
            stream::RECEIPT => is_ok(body, |r: Sealed<Receipt>| controls(&r.value.task)),
            stream::TOKENS => is_ok(body, |t: TokenReservation| controls(&t.task)),
            stream::GRANT => is_ok(body, |g: GrantRow| g.holders.contains(&caller.agent)),
            _ => false,
        }
    }
}
