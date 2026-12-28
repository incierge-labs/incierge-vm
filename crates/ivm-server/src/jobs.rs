// SPDX-License-Identifier: Apache-2.0
//! Jobs that the lifecycle manager runs on its own, see [`ivm_lifecycle`].
//!
//! They are for the operator, who pays for them with a grant that no agent can use.
//! The kill switch applies to them like to everything else: as long as it is engaged,
//! there is no manager, and so no machine. When it is released, jobs continue, as they
//! do after a restart.

use std::sync::{Mutex, MutexGuard, PoisonError};

use ivm_lifecycle::fleet::{Config, Error, Fleet};
use ivm_lifecycle::model::{Job, Phase};
use ivm_proto::{ActionableRefusal, Epoch, RefusalCode, TaskId, WagError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::engine::Refusable;

pub struct Jobs {
    config: Config,
    /// `None` while everything is stopped.
    fleet: Mutex<Option<Fleet>>,
}

/// What the operator sees of a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JobView {
    pub job: TaskId,
    pub phase: Phase,
    pub epoch: Epoch,
    /// Why it is in this phase.
    pub reason: String,
    pub model: Option<String>,
    /// Where the result is, once there is one.
    pub result: Option<std::path::PathBuf>,
}

impl Jobs {
    /// Nothing runs before [`Self::resume`] permits it.
    pub fn new(config: Config) -> Self {
        Self {
            config,
            fleet: Mutex::new(None),
        }
    }

    pub(crate) fn grant_jti(&self) -> &str {
        &self.config.grant_jti
    }

    fn lock(&self) -> MutexGuard<'_, Option<Fleet>> {
        self.fleet.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stop all machines. When this returns, none is left. The kill switch has to be
    /// engaged before, or [`Self::resume`] can undo it at once.
    pub fn halt(&self) {
        *self.lock() = None;
    }

    /// [`Self::halt`], unless the kill switch turns out to be released again, in which case
    /// whoever has released it may have let the jobs go on already. If nobody knows, halt.
    pub(crate) fn halt_unless(&self, is_released: impl FnOnce() -> Refusable<bool>) {
        let mut fleet = self.lock();
        if !is_released().unwrap_or(false) {
            *fleet = None;
        }
    }

    /// Go on with all jobs, unless the kill switch is engaged. It is asked while nobody can
    /// halt: somebody may have engaged it since it was released, and whoever does so later
    /// halts after this.
    pub fn resume(&self, is_engaged: impl FnOnce() -> Refusable<bool>) -> Refusable<()> {
        let mut fleet = self.lock();
        if is_engaged()? {
            *fleet = None;
        } else if fleet.is_none() {
            *fleet = Some(Fleet::open(self.config.clone()).map_err(refusal)?);
        }
        Ok(())
    }

    pub(crate) fn with<T>(&self, f: impl FnOnce(&Fleet) -> Result<T, Error>) -> Refusable<T> {
        match &*self.lock() {
            Some(fleet) => f(fleet).map_err(refusal),
            None => {
                let why = "the kill switch is engaged";
                Err(ActionableRefusal::new(RefusalCode::KillSwitchEngaged, why))
            }
        }
    }

    pub(crate) fn view(&self, id: &TaskId) -> Refusable<JobView> {
        self.with(|fleet| {
            let job = fleet.job(id);
            let job = job.ok_or_else(|| Error::Refused(format!("there is no job {id}")))?;
            Ok(view(fleet, &job))
        })
    }
}

fn view(fleet: &Fleet, job: &Job) -> JobView {
    let path = || fleet.result_path(&job.spec.id);
    JobView {
        job: job.spec.id.clone(),
        phase: job.phase,
        epoch: job.epoch,
        reason: job.reason.clone(),
        model: job.model.clone(),
        result: (job.phase == Phase::Done).then(path),
    }
}

fn refusal(e: Error) -> ActionableRefusal {
    let why = e.to_string();
    match e {
        Error::Wag(WagError::Unmeasurable { .. }) | Error::Unmeasurable(_) => {
            ActionableRefusal::unmeasurable(why)
        }
        Error::Refused(_) => ActionableRefusal::new(RefusalCode::InvalidRequest, why),
        Error::Wag(e) => e.into(),
        _ => ActionableRefusal::new(RefusalCode::Internal, why),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use ivm_proto::{Reversibility, WagGrant, WagLedger};

    use super::*;

    /// Found by the ninth audit for docs/M18_CVP.md: whoever had released the switch opened
    /// the fleet after somebody else had engaged it again.
    #[test]
    fn a_switch_that_was_engaged_again_is_not_overtaken_by_its_release() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = WagGrant {
            jti: "jobs".into(),
            parent_jti: None,
            tool_scopes: [ivm_lifecycle::fleet::SCOPE.to_owned()].into(),
            reversibility: Reversibility::Reversible,
            exp_unix: 4_102_444_800,
            cost_cap_micro_usd: 1,
        };
        ledger.issue_root(grant, 1).unwrap();
        let jobs = Jobs::new(Config {
            root: dir.path().join("fleet"),
            ledger,
            grant_jti: "jobs".into(),
            kernel: Vec::new(),
            worker: Vec::new(),
            limits: Default::default(),
            models: Vec::new(),
            rules: Default::default(),
            pool_heap: 0,
            lease_ms: 1000,
            retention: Default::default(),
        });
        let is_open = || jobs.lock().is_some();

        // Control: it does open, and the switch is asked while nobody can halt.
        let was_locked = Cell::new(false);
        let ask = |engaged: Refusable<bool>| {
            was_locked.set(jobs.fleet.try_lock().is_err());
            engaged
        };
        jobs.resume(|| ask(Ok(false))).unwrap();
        assert!(was_locked.get() && is_open());
        jobs.halt();
        assert!(!is_open());

        // Whoever had engaged the switch comes late: it was released again meanwhile.
        jobs.resume(|| Ok(false)).unwrap();
        jobs.halt_unless(|| ask(Ok(true)));
        assert!(was_locked.get() && is_open());
        // Controls: it was not, or nobody knows.
        jobs.halt_unless(|| Ok(false));
        assert!(!is_open());
        jobs.resume(|| Ok(false)).unwrap();
        let unknown = ActionableRefusal::new(RefusalCode::Unmeasurable, "?");
        jobs.halt_unless(|| Err(unknown));
        assert!(!is_open());

        // The switch was engaged again after it was released, and before this.
        jobs.resume(|| ask(Ok(true))).unwrap();
        assert!(!is_open());
        // If nobody knows, it stays closed.
        let unknown = ActionableRefusal::new(RefusalCode::Unmeasurable, "?");
        assert!(jobs.resume(|| ask(Err(unknown))).is_err());
        assert!(!is_open());
        let refused = jobs.with(|_| Ok(())).unwrap_err();
        assert_eq!(refused.refusal_code, RefusalCode::KillSwitchEngaged);
    }
}
