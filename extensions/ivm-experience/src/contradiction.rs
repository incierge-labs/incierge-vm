// SPDX-License-Identifier: Apache-2.0
//! Compare structured references with a caller-supplied topology. A flag contains
//! the spec digest and reason codes, so the journal need not copy private paths.
#![forbid(unsafe_code)]

use crate::{
    Atom, Caller, Result, ReuseDisposition, Store, hex, scrub_and_bound, sha256, store::Row,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CanonSpec {
    pub live_roots: Vec<String>,
    pub archived_roots: Vec<String>,
    pub archived_repo_names: Vec<String>,
    pub obsoleted_policy_versions: Vec<String>,
    pub deprecated_path_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TopologyAck {
    pub atom_id: String,
    pub reason_code: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum CanonReason {
    ArchivedRoot,
    ArchivedRepository,
    DeprecatedPath,
    ObsoletePolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CanonContradictionFlag {
    pub atom_id: String,
    pub spec_sha256: String,
    pub reasons: Vec<CanonReason>,
}

// Treat paths as data, independent of the scanning host's filesystem. Component
// comparisons keep a retired root such as "old" distinct from "older".
fn components(path: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    for part in path.trim().trim_start_matches("~/").split(['/', '\\']) {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
    }
    parts
}

struct Topology<'a> {
    digest: String,
    live: Vec<Vec<&'a str>>,
    archived: Vec<Vec<&'a str>>,
    deprecated: Vec<Vec<&'a str>>,
    repos: BTreeSet<&'a str>,
    obsolete: BTreeSet<&'a str>,
}

impl CanonSpec {
    fn compile(&self) -> Result<Topology<'_>> {
        fn roots(inputs: &[String]) -> Result<Vec<Vec<&str>>> {
            inputs
                .iter()
                .map(|root| {
                    let parts = components(root);
                    if parts.is_empty() {
                        return Err("invalid canon root".into());
                    }
                    Ok(parts)
                })
                .collect()
        }
        if self
            .archived_repo_names
            .iter()
            .any(|name| components(name) != [name.as_str()])
            || self
                .obsoleted_policy_versions
                .iter()
                .any(|v| v.trim().is_empty())
        {
            return Err("invalid canon repository or policy".into());
        }
        Ok(Topology {
            digest: sha256(serde_json::to_vec(self)?),
            live: roots(&self.live_roots)?,
            archived: roots(&self.archived_roots)?,
            deprecated: roots(&self.deprecated_path_prefixes)?,
            repos: self
                .archived_repo_names
                .iter()
                .map(String::as_str)
                .collect(),
            obsolete: self
                .obsoleted_policy_versions
                .iter()
                .map(String::as_str)
                .collect(),
        })
    }

    pub fn evaluate(
        &self,
        atom: &Atom,
        disposition: ReuseDisposition,
        acknowledged: bool,
    ) -> Result<Option<CanonContradictionFlag>> {
        atom.validate()?;
        let topology = self.compile()?;
        if acknowledged || disposition != ReuseDisposition::ValidReuse {
            return Ok(None);
        }
        Ok(topology.flag(atom))
    }
}

impl Topology<'_> {
    fn check_path(&self, path: &str, reasons: &mut BTreeSet<CanonReason>) {
        let parts = components(path);
        if self.archived.iter().any(|root| parts.starts_with(root)) {
            reasons.insert(CanonReason::ArchivedRoot);
        }
        if self.deprecated.iter().any(|root| parts.starts_with(root)) {
            reasons.insert(CanonReason::DeprecatedPath);
        }
        // An explicitly live root can reuse a repository basename. Its
        // descendants still need independent checks for obsolete references.
        let prefix = self
            .live
            .iter()
            .filter(|root| parts.starts_with(root))
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        if parts[prefix..].iter().any(|name| self.repos.contains(name)) {
            reasons.insert(CanonReason::ArchivedRepository);
        }
    }

    fn flag(&self, atom: &Atom) -> Option<CanonContradictionFlag> {
        if atom.historical {
            return None;
        }
        let mut reasons = BTreeSet::new();
        if self
            .obsolete
            .contains(atom.preconditions.policy_version.as_str())
        {
            reasons.insert(CanonReason::ObsoletePolicy);
        }
        for path in &atom.touched_paths {
            self.check_path(path, &mut reasons);
        }
        for rule in &atom.verification.violated_rules {
            // Structured rule identifiers may include a namespace, e.g.
            // "policy:v1" or "path:legacy/library". Never inspect free prose.
            for token in rule.split([':', '=']) {
                if self.obsolete.contains(token.trim()) {
                    reasons.insert(CanonReason::ObsoletePolicy);
                }
                self.check_path(token, &mut reasons);
            }
        }
        (!reasons.is_empty()).then(|| CanonContradictionFlag {
            atom_id: atom.atom_id.clone(),
            spec_sha256: self.digest.clone(),
            reasons: reasons.into_iter().collect(),
        })
    }
}

pub(crate) const DDL: &str = "
CREATE TABLE topology_acks(atom_id TEXT PRIMARY KEY,reason_code TEXT NOT NULL,seq INTEGER UNIQUE);
CREATE TABLE canon_invalidations(atom_id TEXT PRIMARY KEY,spec_sha256 TEXT NOT NULL,seq INTEGER UNIQUE,reasons TEXT NOT NULL);
";

pub(crate) fn already_applied(
    db: &Connection,
    flag: &CanonContradictionFlag,
    merging: bool,
) -> Result<bool> {
    if !hex(&flag.spec_sha256, 64)
        || flag.reasons.is_empty()
        || flag.reasons.windows(2).any(|w| w[0] >= w[1])
    {
        return Err("invalid canon invalidation".into());
    }
    if let Some(reasons) = db
        .prepare_cached(
            "SELECT reasons FROM canon_invalidations WHERE atom_id=? AND spec_sha256=?",
        )?
        .query_row(params![flag.atom_id, flag.spec_sha256], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
    {
        if reasons != serde_json::to_string(&flag.reasons)? {
            return Err("conflicting canon diagnosis".into());
        }
        return Ok(true);
    }
    // A local scan may retain a more specific diagnosis for a descendant.
    // A remote scan must leave an inactive or exempt destination untouched.
    Ok(merging && db.prepare_cached(
        "SELECT 1 FROM atoms WHERE id=? AND visibility='WorkerVisible'
         AND (disposition!='ValidReuse' OR EXISTS (SELECT 1 FROM topology_acks WHERE atom_id=atoms.id))",
    )?.exists([&flag.atom_id])?)
}

pub(crate) fn index(db: &Connection, seq: u64, row: &Row) -> Result<()> {
    match row {
        Row::TopologyAck(ack) => {
            if ack.reason_code.is_empty()
                || !ack
                    .reason_code
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                || scrub_and_bound(&ack.reason_code, 128) != ack.reason_code
            {
                return Err("invalid topology reason code".into());
            }
            if db.execute(
                "INSERT INTO topology_acks SELECT id,?,? FROM atoms WHERE id=? AND visibility='WorkerVisible'",
                params![ack.reason_code, seq, ack.atom_id],
            )? != 1 {
                return Err("unknown topology target".into());
            }
        }
        Row::CanonInvalidation(flag) => {
            // A previous flag in the same scan may already have made a
            // descendant stale. Retain its specific canon diagnosis too,
            // without ever lowering a revocation.
            let (owner, lane): (String, String) = db.query_row(
                "UPDATE atoms SET disposition='Invalidated',reason='canon_contradiction'
                 WHERE id=? AND visibility='WorkerVisible'
                 AND (disposition='ValidReuse' OR reason IN ('Regenerate','Reindex'))
                 AND NOT EXISTS (SELECT 1 FROM topology_acks WHERE atom_id=atoms.id)
                 RETURNING owner_id,lane",
                [&flag.atom_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            crate::graph_store::propagate(db, &owner, &lane, None)?;
            db.execute(
                "INSERT INTO canon_invalidations VALUES(?,?,?,?)",
                params![
                    flag.atom_id,
                    flag.spec_sha256,
                    seq,
                    serde_json::to_string(&flag.reasons)?
                ],
            )?;
        }
        _ => return Err("expected topology record".into()),
    }
    Ok(())
}

impl Store {
    /// Acknowledgment exempts a future scan. It cannot revive an invalid atom.
    pub fn ack_topology(&self, atom_id: &str, reason_code: &str) -> Result<bool> {
        self.locked(|s| {
            Ok(s.write([Row::TopologyAck(TopologyAck {
                atom_id: atom_id.into(),
                reason_code: reason_code.into(),
            })])?
                != 0)
        })
    }

    pub fn check_canon(
        &self,
        owner: &str,
        lane: &str,
        spec: &CanonSpec,
    ) -> Result<Vec<CanonContradictionFlag>> {
        Caller::new(owner, lane).check()?;
        let topology = spec.compile()?;
        self.locked(|s| {
            let mut flags = Vec::new();
            {
                let mut query = s.db.prepare(
                    "SELECT seq FROM atoms
                     WHERE owner_id=? AND lane=? AND disposition='ValidReuse'
                     AND visibility='WorkerVisible'
                     AND NOT EXISTS (SELECT 1 FROM topology_acks WHERE atom_id=atoms.id)
                     ORDER BY seq",
                )?;
                for seq in query.query_map(params![owner, lane], |r| r.get(0))? {
                    let atom = s.candidate(seq?, lane)?.atom;
                    if atom.owner_id != owner {
                        return Err("LedgerCorrupt: topology owner mismatch".into());
                    }
                    if let Some(flag) = topology.flag(&atom) {
                        flags.push(flag);
                    }
                }
            }
            s.write(flags.iter().cloned().map(Row::CanonInvalidation))?;
            Ok(flags)
        })
    }
}
