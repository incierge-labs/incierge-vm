// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Pure ranking and export rules over a consistent, owner-scoped snapshot.
use crate::*;
use rusqlite::params;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize)]
pub struct AsOf {
    pub head_seq: u64,
    pub head_sha256: String,
    pub current_epoch: u32,
}
#[derive(Debug, Serialize)]
pub struct Hit {
    pub atom: Atom,
    pub epoch_lag: u32,
    pub disposition: ReuseDisposition,
    pub terms_matched: usize,
    pub score: usize,
}
#[derive(Debug, Serialize)]
pub struct Answer {
    pub as_of: AsOf,
    pub serving_shelf: Vec<Hit>,
    pub stacks: Vec<Hit>,
    pub invalidated_count: usize,
}

fn score(a: &Atom, terms: &BTreeSet<String>) -> Option<(usize, usize)> {
    if terms.is_empty() {
        return Some((0, 0));
    }
    let text = [
        &a.task,
        &a.purpose_digest,
        &a.atom_id,
        &a.verification.reason,
        &a.preconditions.policy_version,
    ]
    .into_iter()
    .chain(&a.touched_paths)
    .chain(&a.verification.violated_rules)
    .chain(&a.verification.failed_gate)
    .chain(&a.verification.classification)
    .map(|s| s.to_lowercase())
    .collect::<Vec<_>>();
    let mut matched = 0;
    let mut score = 0;
    for term in terms {
        let n: usize = text.iter().map(|s| s.matches(term).count()).sum();
        if n > 0 {
            matched += 1;
            score += n;
        }
    }
    (matched > 0).then_some((matched, score))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrainingTarget {
    Internal,
    OpenWeights,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind")]
pub enum TrainingRow {
    Trajectory {
        atom: Box<Atom>,
    },
    Contrastive {
        rejected: Box<Atom>,
        chosen: Box<Atom>,
    },
}

fn training_view(a: &Atom, target: TrainingTarget, salt: Option<&str>) -> Result<Option<Atom>> {
    use TrainingAllowance::*;
    let policy = &a.training_policy;
    let allowed = matches!(
        (policy.allowance, target),
        (InternalModelTrainingAllowed, TrainingTarget::Internal)
            | (OpenWeightsDistillationAllowed, TrainingTarget::OpenWeights)
    );
    if !allowed
        || policy.license_basis.trim().is_empty()
        || a.provenance != Provenance::CourtVerified
        || a.verification.verdict == Verdict::Unmeasurable
        || a.visibility != VisibilityPlane::WorkerVisible
        || a.lineage.disposition == BranchDisposition::UnmeasurableAbort
        || a.historical
    {
        return Ok(None);
    }
    if let Some(salt) = salt {
        let config = EdgeProjectionConfig {
            salt: salt.into(),
            allowed_lanes: vec![a.project_lane.clone()],
            forbidden_terms: vec![],
        };
        return Ok(Some(project_anonymized_structural_edge(a, &config)?));
    }
    if (policy.requires_structural_anonymization || a.rights_class == RightsClass::ScrubbedDiffHunk)
        && a.rights_class != RightsClass::AnonymizedStructuralEdge
    {
        return Ok(None);
    }
    Ok(Some(a.clone()))
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct StructuralPattern {
    pub classification: Option<String>,
    pub atom_kind: AtomKind,
    pub files_changed: u32,
    pub changed_lines: u32,
}

/// Fold a newest-first iterator. Equal lexical scores preserve ledger order.
/// Lag compares effective stream epochs, independent of task handoffs.
pub fn pull_query(
    caller: &Caller,
    as_of: AsOf,
    terms: &[String],
    rows: impl IntoIterator<Item = Result<(Atom, ReuseDisposition, u32)>>,
) -> Result<Answer> {
    caller.check()?;
    let terms = terms
        .iter()
        .map(|w| w.trim().to_lowercase())
        .filter(|w| !w.is_empty())
        .collect();
    let mut answer = Answer {
        as_of,
        serving_shelf: Vec::new(),
        stacks: Vec::new(),
        invalidated_count: 0,
    };
    for row in rows {
        let (atom, disposition, stream_epoch) = row?;
        if !caller.visible(&atom) {
            continue;
        }
        let Some((terms_matched, score)) = score(&atom, &terms) else {
            continue;
        };
        let shelf = match disposition {
            ReuseDisposition::ValidReuse if atom.base_disposition() == disposition => {
                &mut answer.serving_shelf
            }
            ReuseDisposition::ReferenceOnly
                if atom.base_disposition() != ReuseDisposition::Invalidated =>
            {
                &mut answer.stacks
            }
            ReuseDisposition::Invalidated => {
                answer.invalidated_count += 1;
                continue;
            }
            _ => return Err("LedgerCorrupt: invalid shelf".into()),
        };
        let epoch_lag = answer
            .as_of
            .current_epoch
            .checked_sub(stream_epoch)
            .ok_or("LedgerCorrupt: epoch lag")?;
        shelf.push(Hit {
            atom,
            epoch_lag,
            disposition,
            terms_matched,
            score,
        });
    }
    for shelf in [&mut answer.serving_shelf, &mut answer.stacks] {
        shelf.sort_by_key(|hit| std::cmp::Reverse((hit.terms_matched, hit.score)));
    }
    Ok(answer)
}

impl Store {
    pub fn ask(&self, caller: &Caller, terms: &[String]) -> Result<Answer> {
        self.locked(|s| {
            let as_of = AsOf {
                head_seq: s.anchor.seq,
                head_sha256: s.anchor.head.clone(),
                current_epoch: store::current_epoch(s.db)?,
            };
            let mut q = s.db.prepare(
                "SELECT seq,disposition,stream_epoch FROM atoms
                 WHERE owner_id=? AND lane=? AND visibility='WorkerVisible' ORDER BY seq DESC",
            )?;
            let rows = q.query_map(params![caller.owner, caller.lane], |row| {
                Ok((row.get(0)?, row.get::<_, String>(1)?, row.get(2)?))
            })?;
            pull_query(
                caller,
                as_of,
                terms,
                rows.map(|row| {
                    let (seq, status, epoch) = row?;
                    let disposition = match status.as_str() {
                        "ValidReuse" => ReuseDisposition::ValidReuse,
                        "ReferenceOnly" => ReuseDisposition::ReferenceOnly,
                        "Invalidated" => ReuseDisposition::Invalidated,
                        _ => return Err("LedgerCorrupt: invalid disposition".into()),
                    };
                    Ok((s.candidate(seq, caller.lane)?.atom, disposition, epoch))
                }),
            )
        })
    }

    /// No cross-boundary query returns source identifiers, paths or free text.
    pub fn structural_patterns(&self, caller: &Caller) -> Result<Vec<StructuralPattern>> {
        caller.check()?;
        self.locked(|s| {
            let mut q = s.db.prepare(
                "SELECT seq,lane FROM atoms WHERE verdict='Fail' AND visibility='WorkerVisible'
                 AND scope IN ('CrossProjectStructural','CrossOwnerAnonymized','PublicAnonymized')
                 AND disposition='ValidReuse' ORDER BY seq DESC",
            )?;
            let mut rows = q.query([])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let a = s.candidate(row.get(0)?, &row.get::<_, String>(1)?)?.atom;
                let granted = match a.reuse_policy.scope {
                    ReuseScope::CrossProjectStructural => caller.owner == a.owner_id,
                    ReuseScope::CrossOwnerAnonymized => a.trust_tier != TrustTier::RawInternal,
                    ReuseScope::PublicAnonymized => a.trust_tier == TrustTier::PublicShareable,
                    _ => false,
                };
                if granted
                    && caller.permitted(&a.reuse_policy, a.runner(), &a.task)
                    && a.visibility == VisibilityPlane::WorkerVisible
                    && a.source.is_none()
                    && a.verification.scrubbed_hunks.is_empty()
                    && (a.rights_class == RightsClass::AnonymizedStructuralEdge
                        || (a.rights_class == RightsClass::MechanicalFact
                            && a.touched_paths.is_empty()))
                {
                    out.push(StructuralPattern {
                        classification: a.verification.classification.clone(),
                        atom_kind: a.atom_kind,
                        files_changed: a.state_change.files_changed,
                        changed_lines: a.state_change.changed_lines,
                    });
                }
            }
            Ok(out)
        })
    }

    pub fn export_training_pairs(
        &self,
        owner: &str,
        lane: &str,
        target: TrainingTarget,
        salt: Option<&str>,
    ) -> Result<Vec<TrainingRow>> {
        Caller::new(owner, lane).check()?;
        if salt.is_some_and(|s| s.trim().is_empty()) {
            return Err("empty anonymization salt".into());
        }
        self.locked(|s| {
            let mut q = s.db.prepare(
                "SELECT seq,stream_epoch FROM atoms
                 WHERE owner_id=? AND lane=? AND visibility='WorkerVisible'
                 AND reason IS NULL AND training IN
                 ('InternalModelTrainingAllowed','OpenWeightsDistillationAllowed') ORDER BY seq",
            )?;
            let mut rows = q.query(params![owner, lane])?;
            let mut out = Vec::new();
            let mut trials = Vec::new();
            let mut tasks = BTreeMap::<String, Vec<usize>>::new();
            let mut parents = BTreeMap::<String, Vec<usize>>::new();
            while let Some(row) = rows.next()? {
                let a = s.candidate(row.get(0)?, lane)?.atom;
                if a.owner_id != owner {
                    return Err("LedgerCorrupt: training owner".into());
                }
                let Some(view) = training_view(&a, target, salt)? else {
                    continue;
                };
                let index = trials.len();
                if a.verification.verdict == Verdict::Fail
                    || a.lineage.disposition == BranchDisposition::RolledBack
                {
                    tasks.entry(a.task.clone()).or_default().push(index);
                    if let Some(parent) = &a.lineage.parent_snapshot_id {
                        parents.entry(parent.clone()).or_default().push(index);
                    }
                }
                trials.push((a, view, row.get::<_, u32>(1)?));
            }
            for (i, (a, view, epoch)) in trials.iter().enumerate() {
                out.push(TrainingRow::Trajectory {
                    atom: Box::new(view.clone()),
                });
                if a.verification.verdict != Verdict::Pass
                    || a.lineage.disposition != BranchDisposition::Committed
                {
                    continue;
                }
                let siblings = a
                    .lineage
                    .parent_snapshot_id
                    .as_ref()
                    .and_then(|p| parents.get(p));
                for &j in tasks
                    .get(&a.task)
                    .into_iter()
                    .chain(siblings)
                    .flatten()
                    .collect::<BTreeSet<_>>()
                {
                    let (failed, rejected, prior) = &trials[j];
                    let sibling = failed.lineage.branch_id != a.lineage.branch_id
                        && !failed.lineage.branch_id.is_empty()
                        && failed.lineage.parent_snapshot_id.is_some()
                        && failed.lineage.parent_snapshot_id == a.lineage.parent_snapshot_id;
                    if prior < epoch || prior == epoch && (j < i || sibling) {
                        out.push(TrainingRow::Contrastive {
                            rejected: Box::new(rejected.clone()),
                            chosen: Box::new(view.clone()),
                        })
                    }
                }
            }
            Ok(out)
        })
    }
}
