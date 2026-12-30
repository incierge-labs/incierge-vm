// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Deterministic invalidation over directed, possibly cyclic, dependencies.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub enum DependencyKind {
    DependsOn,
    DerivedFrom,
    Summarizes,
    Indexes,
    Supersedes,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub upstream: String,
    pub downstream: String,
    pub kind: DependencyKind,
    pub upstream_content_hash: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum UpstreamState {
    Active,
    Stale,
    Superseded,
    Quarantined,
    Tombstoned,
    Revoked,
}

/// The derived ordering is the merge operator. A later path can only raise it.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub enum CascadeDisposition {
    Reindex = 1,
    Regenerate = 2,
    Revoke = 3,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct CascadeReport {
    /// All nodes, including isolated seeds, in evaluation order.
    pub order: Vec<String>,
    /// Directed cycle witnesses, smallest node first, without a repeated endpoint.
    pub cycles: Vec<Vec<String>>,
    /// Includes non-active seeds. Apply entries in `order` after convergence.
    pub dispositions: BTreeMap<String, CascadeDisposition>,
}

/// Each outgoing arc has a destination and a label. The label is the upstream
/// node in a dependency graph, and the edge ID in a causal graph.
pub(crate) type Graph<'a> = BTreeMap<&'a str, Vec<(&'a str, &'a str)>>;

/// Kahn's algorithm with a sorted ready set. With cycles, also visit the
/// unresolved nodes in stable order. No part of propagation relies on a DAG.
pub(crate) fn topology(mut graph: Graph<'_>) -> (Vec<String>, Vec<Vec<String>>) {
    let mut incoming = BTreeMap::new();
    for (&node, arcs) in &mut graph {
        incoming.entry(node).or_insert(0usize);
        arcs.sort_unstable();
        arcs.dedup();
        for &(dest, _) in arcs.iter() {
            *incoming.entry(dest).or_default() += 1;
        }
    }
    let mut ready: BTreeSet<_> = incoming
        .iter()
        .filter_map(|(&n, &count)| (count == 0).then_some(n))
        .collect();
    let mut order = Vec::with_capacity(incoming.len());
    while let Some(node) = ready.pop_first() {
        order.push(node.to_owned());
        for &(dest, _) in graph.get(node).into_iter().flatten() {
            let count = incoming.get_mut(dest).expect("arc counted above");
            *count -= 1;
            if *count == 0 {
                ready.insert(dest);
            }
        }
    }
    if order.len() == incoming.len() {
        return (order, Vec::new());
    }
    order.extend(
        incoming
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .map(|(n, _)| n.to_owned()),
    );
    (order, cycle_witnesses(&graph))
}

/// Iterative DFS avoids call-stack limits on deep provenance chains. Record
/// back edges, rotating each cycle without reversing its directed edges.
fn cycle_witnesses(graph: &Graph<'_>) -> Vec<Vec<String>> {
    let mut cycles = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut on_path = BTreeMap::new();
    let mut path = Vec::new();
    for &root in graph.keys() {
        if !visited.insert(root) {
            continue;
        }
        on_path.insert(root, 0);
        let mut frames = vec![(root, graph[root].iter())];
        while let Some((node, arcs)) = frames.last_mut() {
            if let Some(&(dest, label)) = arcs.next() {
                if let Some(&start) = on_path.get(dest) {
                    let mut cycle: Vec<_> = path[start..].iter().copied().chain([label]).collect();
                    let first = cycle
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, id)| **id)
                        .unwrap()
                        .0;
                    cycle.rotate_left(first);
                    cycles.insert(cycle.into_iter().map(str::to_owned).collect());
                } else if visited.insert(dest) {
                    path.push(label);
                    on_path.insert(dest, path.len());
                    frames.push((
                        dest,
                        graph
                            .get(dest)
                            .map(Vec::as_slice)
                            .unwrap_or_default()
                            .iter(),
                    ));
                }
            } else {
                on_path.remove(*node);
                frames.pop();
                path.pop();
            }
        }
    }
    cycles.into_iter().collect()
}

fn rebuild(kind: DependencyKind) -> CascadeDisposition {
    if kind == DependencyKind::Indexes {
        CascadeDisposition::Reindex
    } else {
        CascadeDisposition::Regenerate
    }
}

/// Missing current content for a pinned upstream is treated as drift. Drift
/// affects only that edge and its descendants, not the upstream's other users.
pub fn cascade(
    edges: &[Dependency],
    states: &BTreeMap<String, UpstreamState>,
    hashes: &BTreeMap<String, String>,
) -> CascadeReport {
    use CascadeDisposition::*;
    use UpstreamState::*;
    let mut graph = Graph::new();
    let mut outgoing: BTreeMap<&str, Vec<&Dependency>> = BTreeMap::new();
    let mut statuses: BTreeMap<&str, CascadeDisposition> = BTreeMap::new();
    for (node, state) in states {
        graph.entry(node).or_default();
        let disposition = match state {
            Active => continue,
            Stale | Superseded => Regenerate,
            Revoked | Quarantined | Tombstoned => Revoke,
        };
        statuses.insert(node, disposition);
    }
    for edge in edges {
        graph
            .entry(&edge.upstream)
            .or_default()
            .push((&edge.downstream, &edge.upstream));
        outgoing.entry(&edge.upstream).or_default().push(edge);
        if let Some(pin) = &edge.upstream_content_hash
            && hashes.get(&edge.upstream) != Some(pin)
        {
            let drift = rebuild(edge.kind);
            let current = statuses.entry(&edge.downstream).or_insert(drift);
            *current = (*current).max(drift);
        }
    }
    let (order, cycles) = topology(graph);
    // One topological pass suffices on a DAG. For cycles, revisit a node
    // only on strict increases, at most three more times even on self-loops.
    let mut queue: VecDeque<_> = order.iter().map(String::as_str).collect();
    let mut budget = 0..order.len().saturating_mul(4);
    while let Some(node) = queue.pop_front() {
        budget.next().expect("non-monotonic cascade propagation");
        let Some(&state) = statuses.get(node) else {
            continue;
        };
        for edge in outgoing.get(node).into_iter().flatten() {
            let next = if state == Revoke {
                Revoke
            } else {
                rebuild(edge.kind)
            };
            let dest = edge.downstream.as_str();
            if statuses.get(dest).is_none_or(|&current| current < next) {
                statuses.insert(dest, next);
                if !cycles.is_empty() {
                    queue.push_back(dest);
                }
            }
        }
    }
    CascadeReport {
        order,
        cycles,
        dispositions: statuses
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    }
}
