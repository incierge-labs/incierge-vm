// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use ivm_experience::*;
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

fn dep(up: &str, down: &str, kind: DependencyKind) -> Dependency {
    Dependency {
        upstream: up.into(),
        downstream: down.into(),
        kind,
        upstream_content_hash: None,
    }
}

#[test]
fn cascade_priorities_topology_and_pin_drift_are_independent() {
    use CascadeDisposition::*;
    use DependencyKind::*;
    use UpstreamState::*;

    let mut edges = vec![
        dep("initial", "index", Indexes),
        dep("initial", "report", Summarizes),
        dep("index", "leaf", DerivedFrom),
        dep("report", "leaf", Indexes),
        dep("other", "report", DependsOn),
        dep("leaf", "end", Supersedes),
    ];
    let mut states = BTreeMap::from([("initial".into(), Superseded), ("other".into(), Active)]);
    let clean = cascade(&edges, &states, &BTreeMap::new());
    assert_eq!(
        clean.order,
        ["initial", "index", "other", "report", "leaf", "end"]
    );
    assert!(clean.cycles.is_empty());
    assert_eq!(clean.dispositions["index"], Reindex);
    assert_eq!(clean.dispositions["leaf"], Regenerate);
    assert!(!clean.dispositions.contains_key("other"));
    for state in [Revoked, Tombstoned, Quarantined] {
        states.insert("other".into(), state);
        let report = cascade(&edges, &states, &BTreeMap::new());
        assert_eq!(report.dispositions["index"], Reindex);
        for node in ["report", "leaf", "end"] {
            assert_eq!(report.dispositions[node], Revoke);
        }
    }
    states.clear();
    let cycle = [("root_a", "b"), ("b", "c"), ("c", "b")].map(|(a, b)| dep(a, b, DependsOn));
    let report = cascade(&cycle, &states, &BTreeMap::new());
    assert_eq!(report.order.len(), 3);
    edges[0].upstream_content_hash = Some(sha256("original"));
    let hashes = BTreeMap::from([("initial".into(), sha256("original"))]);
    assert!(cascade(&edges, &states, &hashes).dispositions.is_empty());
    let changed = BTreeMap::from([("initial".into(), sha256("different"))]);
    let drift = cascade(&edges, &states, &changed);
    assert_eq!(
        drift.dispositions,
        BTreeMap::from([
            ("index".into(), Reindex),
            ("leaf".into(), Regenerate),
            ("end".into(), Regenerate),
        ])
    );
    assert_eq!(drift, cascade(&edges, &states, &BTreeMap::new()));
    edges[1].upstream_content_hash = Some(sha256("original"));
    assert_eq!(
        cascade(&edges, &states, &changed).dispositions["report"],
        Regenerate
    );
}

#[test]
fn later_revoke_converges_around_cycle_and_propagates_past_it() {
    use DependencyKind::*;
    let edges = [
        dep("c", "a", Indexes),
        dep("a", "b", DerivedFrom),
        dep("b", "c", Summarizes),
        dep("c", "downstream", Indexes),
        dep("isolated", "isolated", DependsOn),
        dep("z", "c", Supersedes),
    ];
    let states = BTreeMap::from([
        ("a".into(), UpstreamState::Stale),
        ("z".into(), UpstreamState::Revoked),
    ]);
    let report = cascade(&edges, &states, &BTreeMap::new());
    assert_eq!(report.cycles, [vec!["a", "b", "c"], vec!["isolated"]]);
    assert_eq!(report.dispositions.len(), 5);
    for node in ["a", "b", "c", "downstream", "z"] {
        assert_eq!(report.dispositions[node], CascadeDisposition::Revoke);
    }
}

#[test]
fn deep_cycle_uses_heap_and_preserves_all_witnesses() {
    let n = 20_000;
    let edges: Vec<_> = (0..n)
        .map(|i| {
            dep(
                &i.to_string(),
                &((i + 1) % n).to_string(),
                DependencyKind::DerivedFrom,
            )
        })
        .collect();
    let report = cascade(
        &edges,
        &BTreeMap::from([("10000".into(), UpstreamState::Stale)]),
        &BTreeMap::new(),
    );
    assert_eq!(report.dispositions.len(), n);
    assert_eq!(report.cycles.len(), 1);
    assert_eq!(report.cycles[0].len(), n);
    assert_eq!(report.cycles[0][0], "0");
    assert_eq!(report.cycles[0][n - 1], "19999");
}

proptest! {
    #![proptest_config(ProptestConfig {cases: 256, failure_persistence: None, ..ProptestConfig::default()})]
    #[test]
    fn cascade_matches_independent_reachability(
        graph in prop::collection::vec((0u8..9,0u8..9,any::<bool>()),0..40)
    ) {
        // Warshall transitive closure as an oracle independent of worklist
        // ordering and edge kinds. Node zero revokes and node one goes stale.
        let mut paths = [[false;9];9];
        let mut edges = Vec::new();
        for (from,to,index) in graph {
            paths[from as usize][to as usize] = true;
            edges.push(dep(&from.to_string(), &to.to_string(), if index {DependencyKind::Indexes} else {DependencyKind::DerivedFrom}));
        }
        for k in 0..9 {
            for i in 0..9 {
                for j in 0..9 {
                    paths[i][j] |= paths[i][k] && paths[k][j];
                }
            }
        }
        let states = BTreeMap::from([("0".into(),UpstreamState::Quarantined), ("1".into(),UpstreamState::Stale)]);
        let report = cascade(&edges,&states,&BTreeMap::new());
        prop_assert_eq!(report.cycles.is_empty(), (0..9).all(|i| !paths[i][i]));
        for idx in 0..9 {
            let found = report.dispositions.get(&idx.to_string());
            prop_assert_eq!(found == Some(&CascadeDisposition::Revoke), idx == 0 || paths[0][idx]);
            prop_assert_eq!(found.is_some(), idx < 2 || paths[0][idx] || paths[1][idx]);
        }
        edges.reverse();
        prop_assert_eq!(report, cascade(&edges,&states,&BTreeMap::new()));
    }
}

fn edge(id: &str, cause: &str, effect: &str) -> CausalEdge {
    CausalEdge {
        id: id.into(),
        owner_id: "owner".into(),
        project_lane: "lane".into(),
        cause: cause.into(),
        effect: effect.into(),
        polarity: Polarity::Promotes,
        condition: None,
        breaker: Some("reset".into()),
        counterfactual: None,
        arm_with_cause: None,
        arm_without_cause: None,
        evidence_refs: vec![format!("evidence/{id}")],
        approved: true,
        reuse_policy: ReusePolicy {
            scope: ReuseScope::SameProjectCrossRunner,
            ..Default::default()
        },
        training_policy: TrainingPolicy::default(),
    }
}

fn alias(canonical: &str, aliases: &[&str]) -> CausalAlias {
    CausalAlias {
        canonical: canonical.into(),
        aliases: aliases.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn alias_conflicts_are_rejected_in_either_order() {
    for mut declarations in [
        vec![alias("a", &["a"])],
        vec![alias("a", &["same"]), alias("b", &[" same "])],
        vec![alias("a", &["b"]), alias("b", &["c"])],
        vec![alias("a", &[])],
        vec![alias("", &["a"])],
    ] {
        for _ in 0..2 {
            assert_eq!(
                validate_aliases(&declarations).unwrap_err().to_string(),
                "MalformedAlias"
            );
            declarations.reverse();
        }
    }
    let names = validate_aliases(&[
        alias("canonical", &["one", "two"]),
        alias("canonical", &["two"]),
    ])
    .unwrap();
    assert_eq!(names.len(), 2);
    assert_eq!(names["one"], "canonical");
}

#[test]
fn audit_resolves_aliases_without_merging_opposing_edges_or_losing_evidence() {
    let mut contrary = edge("contrary", "origin", "middle");
    contrary.polarity = Polarity::Prevents;
    let mut edges = [
        edge("first", "start", " middle "),
        edge("second", "mid", "conclusion"),
        contrary,
        edge("last", "conclusion", "origin"),
    ];
    let aliases = [alias("middle", &["mid"]), alias("origin", &["start"])];
    let audit = |edges: &[CausalEdge]| {
        causal_check(edges, &aliases, &BTreeMap::new(), &BTreeSet::new()).unwrap()
    };
    let report = audit(&edges);
    edges.reverse();
    assert_eq!(report, audit(&edges));
    assert_eq!(
        report.contradictions,
        [CausalContradiction {
            cause: "origin".into(),
            effect: "middle".into(),
            promotes_edge_ids: vec!["first".into()],
            prevents_edge_ids: vec!["contrary".into()],
        }]
    );
    assert_eq!(
        report
            .constraint_pack
            .iter()
            .map(|e| e.id.as_str())
            .collect::<Vec<_>>(),
        ["last", "second"]
    );
    assert!(
        report
            .cycles
            .contains(&vec!["contrary".into(), "second".into(), "last".into()])
    );
    assert_eq!(report.why_chain("start", false).len(), 4);
    let chain = audit(&edges[2..]);
    assert!(chain.cycles.is_empty());
    assert_eq!(
        chain.why_chain("origin", false),
        [edges[3].clone(), edges[2].clone()]
    );
    let backwards = chain.why_chain("conclusion", true);
    assert_eq!(backwards, [edges[2].clone(), edges[3].clone()]);
    assert_eq!(backwards[1].evidence_refs, ["evidence/first"]);
    assert!(chain.why_chain("Origin", false).is_empty());
}

#[test]
fn natural_experiments_require_a_test_and_verified_opposing_arms() {
    let mut e = edge("claim", "input", "output");
    e.arm_with_cause = Some("with".into());
    e.arm_without_cause = Some("without".into());
    let mut outcomes = BTreeMap::from([("with".into(), Verdict::Fail)]);
    for outcome in [Verdict::Unmeasurable, Verdict::Fail] {
        outcomes.insert("without".into(), outcome);
        assert_eq!(e.testability(&outcomes), Testability::Declared);
    }
    outcomes.insert("without".into(), Verdict::Pass);
    assert_eq!(e.testability(&outcomes), Testability::ObservedBothSides);
    let audit = |e: &CausalEdge, blocked: &BTreeSet<String>| {
        causal_check(std::slice::from_ref(e), &[], &outcomes, blocked).unwrap()
    };
    let blocked = BTreeSet::from([e.id.clone()]);
    assert!(audit(&e, &blocked).constraint_pack.is_empty());
    let pack = |e: &CausalEdge| audit(e, &BTreeSet::new()).constraint_pack;
    assert_eq!(pack(&e), [e.clone()]);
    e.breaker = Some(" ".into());
    assert_eq!(e.testability(&outcomes), Testability::Untestable);
    assert!(pack(&e).is_empty());
    e.counterfactual = Some("alternative".into());
    e.arm_with_cause = None;
    assert!(e.validate().is_err());
    e.arm_without_cause = None;
    e.evidence_refs.clear();
    assert_eq!(e.testability(&outcomes), Testability::Untestable);
    e.evidence_refs.push("receipt".into());
    assert_eq!(e.testability(&outcomes), Testability::Declared);
    e.approved = false;
    assert!(pack(&e).is_empty());
    e.approved = true;
    e.reuse_policy.scope = ReuseScope::Deny;
    assert!(pack(&e).is_empty());
    let mut other = edge("another", "different", "claim");
    other.owner_id = "another".into();
    assert!(causal_check(&[other, e], &[], &outcomes, &blocked).is_err());
}
