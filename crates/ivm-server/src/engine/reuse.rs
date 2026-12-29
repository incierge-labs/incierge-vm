// SPDX-License-Identifier: Apache-2.0
//! A decision is recorded in the same signed transaction as each execution.
//! Reading prior judgments never imports their proofs or verifier output.
use super::{
    Caller, Change, Engine, Refusable, experience::POLICY, internal, model::*,
    tasks::check_controls,
};
use crate::cas::FlightRecord;
use ivm_proto::{
    ActionableRefusal, ExecutionId, RefusalCode, Sha256Digest, TaskId, Verdict, wire::Writer,
};

pub(super) fn withheld() -> ActionableRefusal {
    ActionableRefusal::new(
        RefusalCode::PermissionDenied,
        "clean-room policy withholds data outside the current task and epoch",
    )
}

pub(super) const SCOPE: &str = "same owner, worker, purpose and starting conditions";

pub(super) fn invalidation_conditions() -> Vec<String> {
    [
        "objective changes",
        "constraints, scope, dependencies or environment change",
        "verification oracle or acceptance policy changes",
    ]
    .map(str::to_owned)
    .into()
}

pub(super) fn purpose(task: &Task) -> Sha256Digest {
    Sha256Digest::of(
        &Writer::new()
            .text(task.owner.as_str())
            .text(&task.objective)
            .finish(),
    )
}

impl Engine {
    /// The input tree includes lockfiles and dotfiles. Never equate two
    /// redacted or incomplete inputs just because their public hashes agree.
    fn assumptions(
        &self,
        c: &Change<'_, '_>,
        task: &Task,
        execution: &Execution,
        start: &FlightRecord,
    ) -> Refusable<Option<Sha256Digest>> {
        let Some(tree) = start.blobs.get("tree").filter(|tree| !tree.redacted) else {
            return Ok(None);
        };
        if start.blobs.contains_key("unmeasurable")
            || c.tx
                .flights()?
                .prompts
                .get(&task.id)
                .copied()
                .unwrap_or(false)
        {
            return Ok(None);
        }
        let Some(environment) = self.backend.environment_digest() else {
            return Ok(None);
        };
        let grant = self.ledger.status(&execution.grant_jti)?.grant;
        let inputs = (
            &task.constraints,
            &grant.tool_scopes,
            grant.reversibility,
            tree.body.sha256,
            environment,
            env!("CARGO_PKG_VERSION"),
        );
        let bytes = serde_json::to_vec(&inputs).map_err(|e| internal(e.to_string()))?;
        Ok(Some(Sha256Digest::of(&bytes)))
    }

    pub(super) fn record_reuse(
        &self,
        c: &mut Change<'_, '_>,
        task: &Task,
        execution: &Execution,
        mode: ReuseMode,
        start: &FlightRecord,
    ) -> Refusable<()> {
        let assumptions_digest = self.assumptions(c, task, execution, start)?;
        let id = execution.identity.branch.execution();
        let mut decision = ReuseDecisionRecord {
            execution: id.clone(),
            task: task.id.clone(),
            epoch: task.epoch,
            mode,
            referenced_atoms: Vec::new(),
            selected: Vec::new(),
            excluded: Vec::new(),
            precondition_drift_detected: false,
            outcome: ReuseOutcome::Pending,
            assumptions_digest,
        };
        // Deliberately do not enumerate candidates for the other three modes.
        if mode == ReuseMode::ExperienceReuse {
            let oracle = self
                .verifier
                .as_ref()
                .and_then(|v| v.digest().ok())
                .and_then(|host| self.reuse_oracle(host));
            for row in c.tx.list::<ExperienceRow>(stream::EXPERIENCE)? {
                let previous = c.task(&row.task)?;
                if previous.owner != task.owner
                    || row.sealed.value.experience().execution.agent_id != execution.identity.agent
                {
                    continue;
                }
                let atom_id = row.sealed.value.id();
                let mut exclude = |why: &str, drift: bool| {
                    decision.excluded.push(ExcludedAtom {
                        candidate_id: atom_id,
                        why_excluded: why.into(),
                        precondition_drift: drift,
                    });
                    decision.precondition_drift_detected |= drift;
                };
                let Ok(atom) = row.sealed.verified(&*c.tx.sealer()) else {
                    exclude("signature could not be verified", false);
                    continue;
                };
                let exp = atom.experience();
                if !exp.reuse.eligible || !matches!(atom.verdict(), Verdict::Pass | Verdict::Fail) {
                    exclude("no reusable verdict", false);
                } else if exp.purpose_id != purpose(task) {
                    exclude("objective changed", true);
                } else if exp.decision.policy_version != POLICY
                    || exp.reuse.scope != SCOPE
                    || exp.reuse.invalidation_conditions != invalidation_conditions()
                {
                    exclude("policy or scope changed", true);
                } else if Some(exp.verification.oracle_digest) != oracle {
                    exclude("verification oracle changed or unavailable", true);
                } else if Some(exp.decision.assumptions_digest) != assumptions_digest {
                    exclude(
                        "constraints, scope, dependencies or environment changed or unavailable",
                        true,
                    );
                } else if self.cas.get(exp.verification.evidence_digest).is_err() {
                    exclude("verification record unavailable", false);
                } else {
                    decision.referenced_atoms.push(atom_id);
                    decision.selected.push(SelectedAtom {
                        atom_id,
                        why_selected:
                            "sealed verdict with matching purpose, scope, inputs, policy and oracle"
                                .into(),
                        verdict: atom.verdict(),
                        artifact: exp.state.delta_digest,
                        duration_us: exp.execution.duration_us,
                        cost_micro_usd: exp.execution.cost_micro_usd,
                    });
                }
            }
        }
        Ok(c.tx.put(stream::REUSE, id.as_str(), &decision)?)
    }

    pub fn reuse_list(
        &self,
        caller: &Caller,
        task: Option<&TaskId>,
    ) -> Refusable<Vec<ReuseDecisionRecord>> {
        self.change(|c| {
            if let Some(task) = task {
                check_controls(&c.task(task)?, caller)?;
            }
            let clean = c.clean_worker(caller)?;
            let mut results = Vec::new();
            for row in c.tx.list::<ReuseDecisionRecord>(stream::REUSE)? {
                if task.is_some_and(|id| *id != row.task) {
                    continue;
                }
                let owner = c.task(&row.task)?;
                if check_controls(&owner, caller).is_err() {
                    continue;
                }
                if clean
                    && (!owner.clean_claim(caller)
                        || !owner.executions.contains(&row.execution)
                        || row.mode != ReuseMode::CleanRoom)
                {
                    continue;
                }
                if !caller.operator && owner.clean_room() && row.epoch != owner.epoch {
                    continue;
                }
                results.push(row);
            }
            Ok(results)
        })
    }
}

impl Task {
    pub(super) fn clean_room(&self) -> bool {
        self.reuse_mode == Some(ReuseMode::CleanRoom)
            || self
                .handoff
                .as_ref()
                .is_some_and(|h| h.base_reuse_mode == Some(ReuseMode::CleanRoom))
    }

    pub(super) fn clean_claim(&self, caller: &Caller) -> bool {
        self.agent.as_ref() == Some(&caller.agent) && self.state.is_active() && self.clean_room()
    }
}

impl Change<'_, '_> {
    /// RPC callers carry an agent binding rather than an execution ID.
    /// While a clean worker runs, close historical reads on every
    /// connection with that binding. Operators retain the audit surface.
    pub(super) fn clean_worker(&self, caller: &Caller) -> Refusable<bool> {
        if caller.operator {
            return Ok(false);
        }
        Ok(self
            .tx
            .list::<Task>(stream::TASK)?
            .iter()
            .any(|task| task.clean_claim(caller)))
    }

    /// Check in the admitting transaction, including for replays and
    /// read-only intents which otherwise do not require a live execution.
    pub(super) fn check_clean_scope(
        &self,
        caller: &Caller,
        task: &Task,
        execution: &Execution,
    ) -> Refusable<()> {
        if caller.operator {
            return Ok(());
        }
        let identity = &execution.identity;
        if task.clean_claim(caller) {
            if identity.task != task.id
                || identity.agent != caller.agent
                || identity.epoch != task.epoch
                || !task.executions.contains(identity.branch.execution())
            {
                return Err(withheld());
            }
        } else if self.clean_worker(caller)? {
            return Err(withheld());
        }
        Ok(())
    }

    /// Only independent verdicts count. A rejected submission remains visible
    /// even if a later submission succeeds. Ending alone gives no verdict.
    pub(super) fn reuse_result(
        &mut self,
        id: &ExecutionId,
        verdict: Option<Verdict>,
    ) -> Refusable<()> {
        let Some(mut row) = self
            .tx
            .get::<ReuseDecisionRecord>(stream::REUSE, id.as_str())?
        else {
            return Ok(()); // pre-migration execution
        };
        use ReuseOutcome::*;
        if row.outcome == NegativeTransfer
            || (!matches!(verdict, Some(Verdict::Pass | Verdict::Fail)) && row.outcome != Pending)
        {
            return Ok(());
        }
        row.outcome = match verdict {
            Some(Verdict::Pass | Verdict::Fail) if row.referenced_atoms.is_empty() => Neutral,
            Some(Verdict::Fail) => NegativeTransfer,
            Some(Verdict::Pass) => PositiveTransfer,
            _ => Unverified,
        };
        Ok(self.tx.put(stream::REUSE, id.as_str(), &row)?)
    }
}
