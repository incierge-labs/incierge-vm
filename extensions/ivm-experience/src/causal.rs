// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! A graph of explicit declarations. Only aliases unify distinct node names.
use crate::{
    Result, ReusePolicy, ReuseScope, TrainingPolicy, Verdict,
    cascade::{Graph, topology},
    scrub_and_bound,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum Polarity {
    Promotes,
    Prevents,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub enum Testability {
    Untestable,
    Declared,
    ObservedBothSides,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CausalEdge {
    pub id: String,
    pub owner_id: String,
    pub project_lane: String,
    pub cause: String,
    pub effect: String,
    pub polarity: Polarity,
    pub condition: Option<String>,
    pub breaker: Option<String>,
    pub counterfactual: Option<String>,
    pub arm_with_cause: Option<String>,
    pub arm_without_cause: Option<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub approved: bool,
    #[serde(default)]
    pub reuse_policy: ReusePolicy,
    #[serde(default)]
    pub training_policy: TrainingPolicy,
}

fn clean(s: &str) -> bool {
    !s.trim().is_empty() && scrub_and_bound(s, 4096) == s
}

impl CausalEdge {
    pub fn validate(&self) -> Result<()> {
        if self.arm_with_cause.is_some() != self.arm_without_cause.is_some()
            || [&self.id, &self.owner_id, &self.project_lane]
                .iter()
                .any(|s| s.trim() != s.as_str())
            || [
                &self.id,
                &self.owner_id,
                &self.project_lane,
                &self.cause,
                &self.effect,
            ]
            .into_iter()
            .chain(&self.arm_with_cause)
            .chain(&self.arm_without_cause)
            .chain(&self.evidence_refs)
            .chain(&self.reuse_policy.allowed_runners)
            .any(|s| !clean(s))
            || self
                .condition
                .iter()
                .chain(&self.breaker)
                .chain(&self.counterfactual)
                .chain([&self.training_policy.license_basis])
                .any(|s| scrub_and_bound(s, 4096) != *s)
        {
            return Err("MalformedCausalEdge".into());
        }
        Ok(())
    }

    /// `verified` contains only Court-verified outcomes from the same authority
    /// and lane. Neither prose nor approval can promote an unidentified arm.
    pub fn testability(&self, verified: &BTreeMap<String, Verdict>) -> Testability {
        if !self
            .breaker
            .iter()
            .chain(&self.counterfactual)
            .any(|x| !x.trim().is_empty())
        {
            return Testability::Untestable;
        }
        let outcome = |arm: &Option<String>| arm.as_ref().and_then(|id| verified.get(id)).copied();
        match (
            outcome(&self.arm_with_cause),
            outcome(&self.arm_without_cause),
        ) {
            (Some(Verdict::Pass), Some(Verdict::Fail))
            | (Some(Verdict::Fail), Some(Verdict::Pass)) => Testability::ObservedBothSides,
            _ if self.evidence_refs.iter().any(|s| !s.trim().is_empty()) => Testability::Declared,
            _ => Testability::Untestable,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CausalAlias {
    pub canonical: String,
    pub aliases: Vec<String>,
}

/// Resolve exactly one hop. Check *all* canonical names first so declaration
/// order can never turn an invalid chain into a valid one.
pub fn validate_aliases(aliases: &[CausalAlias]) -> Result<BTreeMap<String, String>> {
    let names: BTreeSet<_> = aliases.iter().map(|a| a.canonical.trim()).collect();
    let mut map = BTreeMap::new();
    for declaration in aliases {
        let name = declaration.canonical.trim();
        if !clean(&declaration.canonical) || declaration.aliases.is_empty() {
            return Err("MalformedAlias".into());
        }
        for alias in &declaration.aliases {
            if !clean(alias)
                || names.contains(alias.trim())
                || map
                    .insert(alias.trim().to_owned(), name.to_owned())
                    .is_some_and(|prev| prev != name)
            {
                return Err("MalformedAlias".into());
            }
        }
    }
    Ok(map)
}

fn canonical<'a>(names: &'a BTreeMap<String, String>, node: &'a str) -> &'a str {
    names
        .get(node.trim())
        .map(String::as_str)
        .unwrap_or_else(|| node.trim())
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct CausalContradiction {
    pub cause: String,
    pub effect: String,
    pub promotes_edge_ids: Vec<String>,
    pub prevents_edge_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct CausalReport {
    pub edges: Vec<CausalEdge>,
    pub aliases: BTreeMap<String, String>,
    /// Cycle witnesses use edge IDs, preserving the evidence lookup path.
    pub cycles: Vec<Vec<String>>,
    pub contradictions: Vec<CausalContradiction>,
    pub tiers: BTreeMap<String, Testability>,
    pub constraint_pack: Vec<CausalEdge>,
}

/// Audit one owner and project at a time. Keep unapproved, blocked and
/// contradicted edges in the audit, separate from actionable constraints.
/// The caller supplies the IDs blocked by precision or caller-specific policy.
pub fn causal_check(
    edges: &[CausalEdge],
    aliases: &[CausalAlias],
    verified: &BTreeMap<String, Verdict>,
    blocked: &BTreeSet<String>,
) -> Result<CausalReport> {
    let aliases = validate_aliases(aliases)?;
    let mut graph = Graph::new();
    let mut pairs = BTreeMap::new();
    let mut tiers = BTreeMap::new();
    let mut sorted = edges.to_vec();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    for edge in &sorted {
        edge.validate()?;
        if edge.owner_id != sorted[0].owner_id || edge.project_lane != sorted[0].project_lane {
            return Err("mixed causal authority or project".into());
        }
        if tiers
            .insert(edge.id.clone(), edge.testability(verified))
            .is_some()
        {
            return Err("duplicate causal edge".into());
        }
        let cause = canonical(&aliases, &edge.cause);
        let effect = canonical(&aliases, &edge.effect);
        graph.entry(cause).or_default().push((effect, &edge.id));
        let (positive, negative) = pairs
            .entry((cause, effect))
            .or_insert_with(|| (Vec::new(), Vec::new()));
        match edge.polarity {
            Polarity::Promotes => positive.push(edge.id.clone()),
            Polarity::Prevents => negative.push(edge.id.clone()),
        }
    }
    let (_, cycles) = topology(graph);
    let mut contradictions = Vec::new();
    let mut quarantined = BTreeSet::new();
    for ((cause, effect), (promotes_edge_ids, prevents_edge_ids)) in pairs {
        if !promotes_edge_ids.is_empty() && !prevents_edge_ids.is_empty() {
            quarantined.extend(promotes_edge_ids.iter().chain(&prevents_edge_ids).cloned());
            contradictions.push(CausalContradiction {
                cause: cause.to_owned(),
                effect: effect.to_owned(),
                promotes_edge_ids,
                prevents_edge_ids,
            });
        }
    }
    let constraint_pack = sorted
        .iter()
        .filter(|edge| {
            edge.approved
                && edge.reuse_policy.scope != ReuseScope::Deny
                && tiers[&edge.id] != Testability::Untestable
                && !quarantined.contains(&edge.id)
                && !blocked.contains(&edge.id)
        })
        .cloned()
        .collect();
    Ok(CausalReport {
        edges: sorted,
        aliases,
        cycles,
        contradictions,
        tiers,
        constraint_pack,
    })
}

impl CausalReport {
    /// Breadth-first audit trail. Forward starts at a cause, reverse at an
    /// effect. Emit all reachable edge declarations, including parallel paths
    /// and evidence, exactly once. This also terminates on feedback cycles.
    pub fn why_chain(&self, node: &str, reverse: bool) -> Vec<CausalEdge> {
        let mut by_node: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for edge in &self.edges {
            let (from, to) = if reverse {
                (&edge.effect, &edge.cause)
            } else {
                (&edge.cause, &edge.effect)
            };
            by_node
                .entry(canonical(&self.aliases, from))
                .or_default()
                .push((canonical(&self.aliases, to), edge));
        }
        let start = canonical(&self.aliases, node);
        let mut pending = VecDeque::from([start]);
        let mut visited = BTreeSet::from([start]);
        let mut steps = Vec::new();
        while let Some(current) = pending.pop_front() {
            for &(next, edge) in by_node.get(current).into_iter().flatten() {
                steps.push(edge.clone());
                if visited.insert(next) {
                    pending.push_back(next);
                }
            }
        }
        steps
    }
}
