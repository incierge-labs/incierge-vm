// SPDX-License-Identifier: Apache-2.0
//! What is kept of a judgment: a sealed atom of experience, whatever the verdict was, and
//! a sealed receipt for the one result of a task that was accepted.

use ivm_proto::experience::{
    Decision, ExecutionRecord, Experience, MAX_TEXT, Reuse, StateChange, Verification,
};
use ivm_proto::wire::Writer;
use ivm_proto::{
    ActionableRefusal, ExecutionId, ExperienceAtom, IntentOp, Receipt, RefusalCode, SealError,
    Sealed, Sha256Digest, Verdict,
};

use super::model::*;
use super::{Change, Refusable, internal};
use crate::state::since_epoch;

/// Of the rules by which this control plane accepts results.
const POLICY: &str = "incierge-vm.accept.court.v2";

/// What a verifier has said.
pub(super) struct Judgment {
    pub verdict: Verdict,
    pub evidence: String,
    pub oracle: Sha256Digest,
}

fn refused(e: SealError) -> ActionableRefusal {
    ActionableRefusal::unmeasurable(e.to_string())
}

fn shortened(text: &str) -> String {
    let mut end = text.len().min(MAX_TEXT);
    // The start of a text is always a boundary.
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].into()
}

/// The clock can be set back in between, or be of no use at all.
fn elapsed_us(from_ms: u64, to_ms: u64) -> u64 {
    to_ms.saturating_sub(from_ms).saturating_mul(1000)
}

impl Change<'_, '_> {
    /// Head of the execution log after the last command of an execution or, before its first
    /// one, where it has started from. Nothing at all has the digest zero.
    pub(super) fn log_head(&self, id: &ExecutionId) -> Refusable<Sha256Digest> {
        let evidence: Option<Evidence> = self.tx.get(stream::EVIDENCE, id.as_str())?;
        if let Some(evidence) = evidence {
            return Ok(evidence.tap_head);
        }
        Ok(self.execution(id)?.before.unwrap_or(Sha256Digest::ZERO))
    }

    /// Note what a command or a call of an execution has cost.
    pub(super) fn add_cost(&mut self, id: &ExecutionId, micro_usd: u64) -> Refusable<()> {
        if micro_usd == 0 {
            return Ok(());
        }
        let mut execution = self.execution(id)?;
        execution.spent_micro_usd = execution.spent_micro_usd.saturating_add(micro_usd);
        self.put_execution(&execution)
    }

    /// Record what `judgment` says about `submission`. Returns the id of the atom.
    pub(super) fn learn(
        &mut self,
        task: &Task,
        submission: &Submission,
        judgment: &Judgment,
    ) -> Refusable<Sha256Digest> {
        let mut execution = self.execution(&submission.execution)?;
        let parent = execution.parent.as_ref().map(|id| self.execution(id));
        let parent = parent.transpose()?;
        // The heads of the execution logs stand for the states, as they depend on
        // everything that has happened. The parent may have gone on since.
        let before = match (execution.before, &parent) {
            (Some(before), _) => before,
            (None, Some(parent)) => self.log_head(parent.identity.branch.execution())?,
            (None, None) => Sha256Digest::ZERO,
        };
        let evidence: Option<Evidence> = self
            .tx
            .get(stream::EVIDENCE, submission.execution.as_str())?;
        let after = evidence.as_ref().map_or(before, |e| e.tap_head);
        let encode = |e: serde_json::Error| internal(e.to_string());
        let evidence_digest = Writer::new()
            .text(&serde_json::to_string(&evidence).map_err(encode)?)
            .text(&judgment.evidence)
            .finish();
        let constraints = serde_json::to_string(&task.constraints).map_err(encode)?;
        let assumptions = Writer::new()
            .text(&constraints)
            .text(&execution.grant_jti)
            .text(env!("CARGO_PKG_VERSION"))
            .finish();
        let purpose = Writer::new()
            .text(task.id.as_str())
            .text(&task.objective)
            .finish();
        let is_known = judgment.verdict != Verdict::Unmeasurable;
        let now_ms = since_epoch().as_millis() as u64;
        let reason = match judgment.evidence.as_str() {
            "" => "the verifier has given no reason",
            reason => reason,
        };
        let atom = ExperienceAtom::new(Experience {
            parent_id: execution
                .experience
                .or(parent.and_then(|parent| parent.experience)),
            purpose_id: Sha256Digest::of(&purpose),
            state: StateChange {
                before_digest: before,
                after_digest: after,
                delta_digest: submission.artifact,
            },
            decision: Decision {
                intent_op: IntentOp::Submit,
                assumptions_digest: Sha256Digest::of(&assumptions),
                policy_version: POLICY.into(),
            },
            execution: ExecutionRecord {
                agent_id: execution.identity.agent.clone(),
                branch_id: submission.execution.clone(),
                epoch: submission.epoch,
                duration_us: elapsed_us(execution.started_unix_ms, now_ms),
                cost_micro_usd: execution.spent_micro_usd,
            },
            verification: Verification {
                verdict: judgment.verdict,
                oracle_digest: judgment.oracle,
                evidence_digest: Sha256Digest::of(&evidence_digest),
                reason: shortened(reason),
            },
            reuse: Reuse {
                eligible: is_known,
                scope: if is_known {
                    "this artifact, for this purpose"
                } else {
                    "none"
                }
                .into(),
                invalidation_conditions: vec![
                    "the verifier changes".into(),
                    "the objective changes".into(),
                ],
            },
        });
        let sealed = atom
            .map_err(|e| internal(e.to_string()))?
            .seal(&*self.tx.sealer())
            .map_err(refused)?;
        let id = sealed.value.id();
        let row = ExperienceRow {
            task: task.id.clone(),
            sealed,
        };
        let key = ExperienceRow::key(&submission.execution, &id);
        self.tx.put(stream::EXPERIENCE, &key, &row)?;
        execution.experience = Some(id);
        self.put_execution(&execution)?;
        Ok(id)
    }

    /// Sign that `submission` is final. That takes the atom with its verdict, sealed by
    /// this host. A row that merely says that it has passed is not enough.
    pub(super) fn write_receipt(&mut self, task: &Task, submission: &Submission) -> Refusable<()> {
        let refuse = |why: &str| {
            let refusal = ActionableRefusal::new(RefusalCode::NotVerified, why);
            Err(refusal.at(task.epoch))
        };
        let Some(id) = submission.experience else {
            return refuse("there is no sealed record of the verdict");
        };
        let key = ExperienceRow::key(&submission.execution, &id);
        let Some(row) = self.tx.get::<ExperienceRow>(stream::EXPERIENCE, &key)? else {
            return refuse("the sealed record of the verdict is missing");
        };
        let atom = row.sealed.verified(&*self.tx.sealer()).map_err(refused)?;
        let experience = atom.experience();
        if atom.id() != id
            || atom.verdict() != Verdict::Pass
            || experience.decision.policy_version != POLICY
            || experience.verification.reason != submission.evidence
            || experience.state.delta_digest != submission.artifact
            || experience.execution.branch_id != submission.execution
            || experience.execution.epoch != task.epoch
        {
            return refuse("the sealed record is about something else");
        }
        let receipt = Receipt {
            task: task.id.clone(),
            branch: submission.execution.clone(),
            epoch: task.epoch,
            artifact: submission.artifact,
            experience_id: id,
            at_unix_ms: since_epoch().as_millis() as u64,
        };
        let sealed: Sealed<Receipt> = receipt.seal(&*self.tx.sealer()).map_err(refused)?;
        Ok(self.tx.put(stream::RECEIPT, task.id.as_str(), &sealed)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_texts_are_cut_between_characters() {
        let longest = "x".repeat(MAX_TEXT);
        assert_eq!(shortened(""), "");
        assert_eq!(shortened(&longest), longest);
        assert_eq!(shortened(&(longest.clone() + "é")), longest);
        // The last one that would fit in part only is left out.
        let cut = &longest[..MAX_TEXT - 1];
        assert_eq!(shortened(&format!("{cut}é")), cut);
    }

    #[test]
    fn durations_stay_within_their_type_whatever_the_clock_says() {
        assert_eq!(elapsed_us(1_000, 1_250), 250_000);
        assert_eq!(elapsed_us(1_250, 1_000), 0);
        assert_eq!(elapsed_us(1_000, u64::MAX), u64::MAX);
    }
}
