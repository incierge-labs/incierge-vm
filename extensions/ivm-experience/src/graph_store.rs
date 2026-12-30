// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Persist graph declarations as ledger events. Replay recomputes every cascade.
use crate::{store::Row, *};
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const DDL:&str="
CREATE TABLE edges(id TEXT PRIMARY KEY,owner_id TEXT,lane TEXT,seq INTEGER UNIQUE,disposition TEXT,reason TEXT,body_sha256 TEXT NOT NULL);
CREATE INDEX edge_scope ON edges(owner_id,lane,seq);
CREATE TABLE aliases(seq INTEGER PRIMARY KEY,owner_id TEXT,lane TEXT,body TEXT);
CREATE TABLE dependencies(seq INTEGER PRIMARY KEY,owner_id TEXT,lane TEXT,body TEXT UNIQUE);
CREATE INDEX deps ON dependencies(owner_id,lane);";

fn authority(db: &Connection, id: &str) -> Result<(String, String)> {
    Ok(
        db.query_row("SELECT owner_id,lane FROM atoms WHERE id=?", [id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?,
    )
}

fn aliases(db: &Connection, caller: &Caller) -> Result<Vec<CausalAlias>> {
    let mut q = db.prepare("SELECT body FROM aliases WHERE owner_id=? AND lane=? ORDER BY seq")?;
    q.query_map(params![caller.owner, caller.lane], |r| {
        r.get::<_, String>(0)
    })?
    .map(|r| Ok(serde_json::from_str(&r?)?))
    .collect()
}

pub(crate) fn index(db: &Connection, seq: u64, row: &Row) -> Result<()> {
    match row {
        Row::Edge(e) => {
            e.validate()?;
            if e.id.starts_with("EA-") {
                return Err("reserved atom address".into());
            }
            for id in e.arm_with_cause.iter().chain(&e.arm_without_cause) {
                let mut arm = db.prepare_cached(
                    "SELECT 1 FROM atoms WHERE id=? AND owner_id=? AND lane=?
                     AND visibility='WorkerVisible'",
                )?;
                if !arm.exists(params![id, e.owner_id, e.project_lane])? {
                    return Err("missing or foreign causal arm".into());
                }
            }
            let active = e.approved
                && e.reuse_policy.scope != ReuseScope::Deny
                && (e
                    .breaker
                    .iter()
                    .chain(&e.counterfactual)
                    .any(|x| !x.trim().is_empty()))
                && (!e.evidence_refs.is_empty() || e.arm_with_cause.is_some());
            db.execute(
                "INSERT INTO edges VALUES(?,?,?,?,?,NULL,?)",
                params![
                    e.id,
                    e.owner_id,
                    e.project_lane,
                    seq,
                    if active {
                        "ValidReuse"
                    } else {
                        "ReferenceOnly"
                    },
                    sha256(serde_json::to_vec(e)?)
                ],
            )?;
        }
        Row::Alias {
            owner_id,
            lane,
            alias,
        } => {
            let caller = Caller::new(owner_id, lane);
            caller.check()?;
            if [owner_id, lane]
                .iter()
                .any(|s| scrub_and_bound(s, 4096) != **s)
            {
                return Err("invalid alias authority".into());
            }
            let mut all = aliases(db, &caller)?;
            all.push(alias.clone());
            validate_aliases(&all)?;
            db.execute(
                "INSERT INTO aliases VALUES(?,?,?,?)",
                params![seq, owner_id, lane, serde_json::to_string(alias)?],
            )?;
        }
        Row::Dependency(edge) => {
            let (owner, lane) = authority(db, &edge.upstream)?;
            if authority(db, &edge.downstream)? != (owner.clone(), lane.clone())
                || edge
                    .upstream_content_hash
                    .as_ref()
                    .is_some_and(|s| !hex(s, 64))
            {
                return Err("invalid dependency boundary or content hash".into());
            }
            db.execute(
                "INSERT INTO dependencies VALUES(?,?,?,?)",
                params![seq, owner, lane, serde_json::to_string(edge)?],
            )?;
            propagate(db, &owner, &lane, None)?;
        }
        Row::Cascade { upstream, state } => {
            let (owner, lane) = authority(db, upstream)?;
            propagate(db, &owner, &lane, Some((upstream, *state)))?;
        }
        _ => return Err("expected graph row".into()),
    }
    Ok(())
}

fn evaluation(
    db: &Connection,
    owner: &str,
    lane: &str,
    seed: Option<(&str, UpstreamState)>,
) -> Result<CascadeReport> {
    let mut q =
        db.prepare("SELECT body FROM dependencies WHERE owner_id=? AND lane=? ORDER BY seq")?;
    let mut edges = Vec::new();
    let mut nodes = BTreeSet::new();
    for row in q.query_map(params![owner, lane], |r| r.get::<_, String>(0))? {
        let edge: Dependency = serde_json::from_str(&row?)?;
        nodes.insert(edge.upstream.clone());
        nodes.insert(edge.downstream.clone());
        edges.push(edge);
    }
    if let Some((id, _)) = seed {
        nodes.insert(id.to_owned());
    }
    let mut states = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    let mut q =
        db.prepare("SELECT reason,verdict FROM atoms WHERE id=? AND owner_id=? AND lane=?")?;
    for id in nodes {
        let (reason, verdict): (Option<String>, String) =
            q.query_row(params![id, owner, lane], |r| Ok((r.get(0)?, r.get(1)?)))?;
        // The content address is SHA-256 of the complete canonical Fields.
        hashes.insert(
            id.clone(),
            id.strip_prefix("EA-").ok_or("invalid atom address")?.into(),
        );
        let state = match reason.as_deref() {
            Some("Revoke" | "quarantined") => UpstreamState::Revoked,
            _ if verdict == "Unmeasurable" => UpstreamState::Quarantined,
            Some("Regenerate" | "superseded" | "canon_contradiction") => UpstreamState::Stale,
            _ => UpstreamState::Active,
        };
        states.insert(id, state);
    }
    if let Some((id, state)) = seed
        && state != UpstreamState::Active
        && !matches!(
            states[id],
            UpstreamState::Revoked | UpstreamState::Quarantined | UpstreamState::Tombstoned
        )
    {
        states.insert(id.to_owned(), state);
    }
    Ok(cascade(&edges, &states, &hashes))
}

pub(crate) fn propagate(
    db: &Connection,
    owner: &str,
    lane: &str,
    seed: Option<(&str, UpstreamState)>,
) -> Result<()> {
    let report = evaluation(db, owner, lane, seed)?;
    let mut update = db.prepare_cached(
        "UPDATE atoms SET disposition='Invalidated',reason=?1
         WHERE id=?2 AND (reason IS NULL OR reason='low_precision'
         OR ?1='Revoke' OR (reason='Reindex' AND ?1='Regenerate'))",
    )?;
    for (id, disposition) in report.dispositions {
        update.execute(params![format!("{disposition:?}"), id])?;
    }
    Ok(())
}

impl Store {
    pub fn add_dependency(&self, edge: &Dependency) -> Result<bool> {
        self.locked(|s| Ok(s.write([Row::Dependency(edge.clone())])? > 0))
    }
    pub fn cascade_invalidate(
        &self,
        upstream: &str,
        state: UpstreamState,
    ) -> Result<CascadeReport> {
        self.locked(|s| {
            let (owner, lane) = authority(s.db, upstream)?;
            let report = evaluation(s.db, &owner, &lane, Some((upstream, state)))?;
            s.write([Row::Cascade {
                upstream: upstream.into(),
                state,
            }])?;
            Ok(report)
        })
    }
    pub fn add_causal_edge(&self, edge: &CausalEdge) -> Result<bool> {
        self.locked(|s| Ok(s.write([Row::Edge(Box::new(edge.clone()))])? > 0))
    }
    pub fn add_causal_alias(&self, owner: &str, lane: &str, alias: &CausalAlias) -> Result<bool> {
        self.locked(|s| {
            Ok(s.write([Row::Alias {
                owner_id: owner.into(),
                lane: lane.into(),
                alias: alias.clone(),
            }])? > 0)
        })
    }
    pub fn causal_check(&self, caller: &Caller) -> Result<CausalReport> {
        caller.check()?;
        self.locked(|s| {
            let mut edges = Vec::new();
            let mut verified = BTreeMap::new();
            let mut blocked = BTreeSet::new();
            let mut hidden = BTreeSet::new();
            let mut q = s.db.prepare(
                "SELECT seq,disposition FROM edges WHERE owner_id=? AND lane=? ORDER BY id",
            )?;
            let mut rows = q.query(params![caller.owner, caller.lane])?;
            while let Some(row) = rows.next()? {
                let Row::Edge(edge) = s.record(row.get(0)?)? else {
                    return Err("LedgerCorrupt: expected edge".into());
                };
                if edge.owner_id != caller.owner || edge.project_lane != caller.lane {
                    return Err("LedgerCorrupt: edge authority".into());
                }
                if row.get::<_, String>(1)? != "ValidReuse" {
                    blocked.insert(edge.id.clone());
                }
                if !caller.permitted(&edge.reuse_policy, "", "") {
                    hidden.insert(edge.id.clone());
                }
                for id in edge.arm_with_cause.iter().chain(&edge.arm_without_cause) {
                    let (seq, reason): (u64, Option<String>) =
                        s.db.query_row("SELECT seq,reason FROM atoms WHERE id=?", [id], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?;
                    let a = s.candidate(seq, caller.lane)?.atom;
                    if a.atom_id != *id
                        || a.owner_id != caller.owner
                        || a.visibility != VisibilityPlane::WorkerVisible
                    {
                        return Err("LedgerCorrupt: causal arm".into());
                    }
                    if !caller.visible(&a) {
                        hidden.insert(edge.id.clone());
                    }
                    if reason.is_none()
                        && a.provenance == Provenance::CourtVerified
                        && a.lineage.disposition != BranchDisposition::UnmeasurableAbort
                    {
                        verified.insert(id.clone(), a.verification.verdict);
                    } else {
                        blocked.insert(edge.id.clone());
                    }
                }
                edges.push(*edge);
            }
            let names = aliases(s.db, caller)?;
            let audit = causal_check(&edges, &names, &verified, &blocked)?;
            if hidden.is_empty() {
                return Ok(audit);
            }
            // An invisible opposing declaration still quarantines the pair.
            for conflict in audit.contradictions {
                blocked.extend(conflict.promotes_edge_ids);
                blocked.extend(conflict.prevents_edge_ids);
            }
            edges.retain(|edge| !hidden.contains(&edge.id));
            causal_check(&edges, &names, &verified, &blocked)
        })
    }
    pub fn why_chain(&self, caller: &Caller, node: &str, reverse: bool) -> Result<Vec<CausalEdge>> {
        Ok(self.causal_check(caller)?.why_chain(node, reverse))
    }
}
