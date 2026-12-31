// SPDX-License-Identifier: Apache-2.0
//! The JSONL file is authoritative. All cooperating clients lock it before opening
//! SQLite. Commit order is log write, log sync, then a single index transaction.
#![forbid(unsafe_code)]
use crate::*;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const DDL: &str = "
CREATE TABLE anchor(indexed_seq INTEGER PRIMARY KEY,indexed_head_sha256 TEXT,bytes INTEGER,mtime INTEGER,nanos INTEGER);
INSERT INTO anchor VALUES(0,printf('%064d',0),0,0,0);
CREATE TABLE records(seq INTEGER PRIMARY KEY, off INTEGER, size INTEGER, hash TEXT);
CREATE TABLE atoms(seq INTEGER PRIMARY KEY,id TEXT UNIQUE,lane TEXT,purpose TEXT,assumptions TEXT,pre TEXT,
 task TEXT,verdict TEXT,class TEXT,delta TEXT,eligible INTEGER,origin TEXT,external TEXT,epoch BLOB,
 disposition TEXT NOT NULL,reason TEXT,owner_id TEXT NOT NULL,runner TEXT,role TEXT,model TEXT,
 visibility TEXT,trust TEXT,scope TEXT,training TEXT,host_id TEXT,stream_id TEXT,epoch_id INTEGER,
 local_seq BLOB,branch TEXT,parent_snapshot TEXT,branch_state TEXT,court_policy TEXT,stream_epoch INTEGER NOT NULL,
 UNIQUE(owner_id,lane,host_id,stream_id,local_seq,epoch_id));
CREATE INDEX workers ON atoms(owner_id,lane,runner,role,model);
CREATE INDEX lineage ON atoms(owner_id,lane,parent_snapshot,branch,branch_state);
CREATE INDEX policies ON atoms(owner_id,lane,visibility,training,scope,trust);
CREATE INDEX generations ON atoms(stream_epoch,court_policy);
CREATE INDEX lookup ON atoms(owner_id,lane,purpose,pre,seq);
CREATE INDEX exact ON atoms(owner_id,lane,purpose,pre,disposition,seq);
CREATE TABLE epochs(epoch_id INTEGER PRIMARY KEY,prev_epoch_tail_sha256 TEXT UNIQUE,seq INTEGER);
CREATE TABLE merged(hash TEXT PRIMARY KEY,seq INTEGER UNIQUE);
CREATE TABLE imported_epochs(tail TEXT PRIMARY KEY,epoch_id INTEGER);
PRAGMA user_version=4;

CREATE INDEX assumptions ON atoms(lane,assumptions);
CREATE INDEX why ON atoms(owner_id,lane,task,seq);
CREATE INDEX verdicts ON atoms(lane,verdict);
CREATE INDEX origins ON atoms(owner_id,lane,origin,verdict) WHERE origin IS NOT NULL;
CREATE UNIQUE INDEX external ON atoms(owner_id,lane,external) WHERE external IS NOT NULL;
CREATE TABLE rules(lane TEXT,rule TEXT,seq INTEGER,PRIMARY KEY(lane,rule,seq)) WITHOUT ROWID;
CREATE TABLE links(id TEXT PRIMARY KEY,seq INTEGER UNIQUE);";

fn schema(db: &Connection) -> Result<()> {
    for ddl in [DDL, graph_store::DDL, contradiction::DDL, precision::DDL] {
        db.execute_batch(ddl)?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResolutionLinkRow {
    pub project_lane: String,
    pub atom_id: String,
    pub clean_atom_id: Option<String>,
    pub link: ResolutionLink,
}
#[derive(Serialize, Deserialize)]
pub(crate) enum Row {
    EpochAnchor {
        epoch_id: u32,
        prev_epoch_tail_sha256: String,
    },
    Merged {
        hash: String,
        source_seq: u64,
        source_prev: String,
        source_epoch: u32,
        row: Box<Row>,
    },
    Dependency(Dependency),
    Cascade {
        upstream: String,
        state: UpstreamState,
    },
    Edge(Box<CausalEdge>),
    Alias {
        owner_id: String,
        lane: String,
        alias: CausalAlias,
    },
    TopologyAck(TopologyAck),
    CanonInvalidation(CanonContradictionFlag),
    Precision(PrecisionEvent),
    #[serde(rename = "AtomRow")]
    Atom(Box<Atom>),
    ResolutionLinkRow(ResolutionLinkRow),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    seq: u64,
    prev_sha256: String,
    record_sha256: String,
    row: Row,
}
impl Record {
    fn digest(seq: u64, prev: &str, row: &Row) -> Result<String> {
        Ok(sha256(serde_json::to_vec(&(seq, prev, row))?))
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let r: Self = serde_json::from_slice(
            bytes
                .strip_suffix(b"\n")
                .ok_or("TornTail: incomplete record at EOF")?,
        )
        .map_err(|_| "LedgerCorrupt: invalid record or atom seal")?;
        if Self::digest(r.seq, &r.prev_sha256, &r.row)? != r.record_sha256
            || serde_json::to_vec(&r)? != bytes[..bytes.len() - 1]
        {
            return Err("LedgerCorrupt: record digest or encoding".into());
        }
        Ok(r)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Anchor {
    pub(crate) seq: u64,
    pub(crate) head: String,
    bytes: u64,
    mtime: i64,
    nanos: i64,
}
#[derive(PartialEq)]
enum IndexMode {
    Append,
    Replay,
}

fn timestamp(m: &fs::Metadata) -> Result<(i64, i64)> {
    let time = m.modified()?.duration_since(std::time::UNIX_EPOCH)?;
    Ok((time.as_secs().try_into()?, time.subsec_nanos().into()))
}

impl Anchor {
    fn load(db: &Connection) -> Result<Self> {
        Ok(db.query_row("SELECT * FROM anchor", [], |r| {
            Ok(Self {
                seq: r.get(0)?,
                head: r.get(1)?,
                bytes: r.get(2)?,
                mtime: r.get(3)?,
                nanos: r.get(4)?,
            })
        })?)
    }
    fn save(&self, db: &Connection, file: &File) -> Result<()> {
        let m = file.metadata()?;
        if m.len() != self.bytes {
            return Err("LedgerCorrupt: chain length changed".into());
        }
        let (seconds, nanos) = timestamp(&m)?;
        db.execute(
            "UPDATE anchor SET indexed_seq=?,indexed_head_sha256=?,bytes=?,mtime=?,nanos=?",
            params![self.seq, self.head, self.bytes, seconds, nanos],
        )?;
        Ok(())
    }
    fn index(&mut self, db: &Connection, r: &Record, len: u64, mode: IndexMode) -> Result<bool> {
        if r.seq != self.seq + 1 || r.prev_sha256 != self.head {
            return Err("LedgerCorrupt: broken chain".into());
        }
        // Replay retains each physical record even when independently
        // authored events have the same effect.
        let duplicate = r.row.event_applied(db)?;
        if duplicate && mode == IndexMode::Append {
            return Ok(false);
        }
        db.prepare_cached("INSERT INTO records VALUES(?,?,?,?)")?
            .execute(params![r.seq, self.bytes, len, r.record_sha256])?;
        let row = match &r.row {
            Row::Merged {
                hash,
                source_seq,
                source_prev,
                row,
                ..
            } => {
                if *source_seq == 0
                    || !hex(source_prev, 64)
                    || *hash != Record::digest(*source_seq, source_prev, row)?
                {
                    return Err("LedgerCorrupt: foreign record identity".into());
                }
                if db.execute(
                    "INSERT INTO merged VALUES(?,?) ON CONFLICT(hash) DO NOTHING",
                    params![hash, r.seq],
                )? == 0
                    && !duplicate
                {
                    return Err("LedgerCorrupt: repeated foreign record".into());
                }
                row.as_ref()
            }
            row => row,
        };
        if !duplicate {
            self.apply(db, r, row)?;
        }
        self.seq = r.seq;
        self.head.clone_from(&r.record_sha256);
        self.bytes += len;
        Ok(true)
    }
    fn apply(&self, db: &Connection, r: &Record, row: &Row) -> Result<()> {
        let merging = matches!(r.row, Row::Merged { .. });
        match row {
            Row::Merged { .. } => return Err("invalid merge record".into()),
            Row::EpochAnchor {
                epoch_id,
                prev_epoch_tail_sha256,
            } => {
                if let Row::Merged { source_prev, .. } = &r.row {
                    if source_prev != prev_epoch_tail_sha256 || *epoch_id == 0 {
                        return Err("LedgerCorrupt: imported epoch anchor".into());
                    }
                    db.execute(
                        "INSERT OR IGNORE INTO imported_epochs VALUES(?,?)",
                        params![prev_epoch_tail_sha256, epoch_id],
                    )?;
                } else {
                    let next = current_epoch(db)?.checked_add(1).ok_or("epoch overflow")?;
                    // Older ledgers could seal their first rollover after a
                    // handoff-derived coordinate. Verify that exact old fence.
                    let legacy = *epoch_id > next
                        && local_epoch(db)?.is_none()
                        && db
                            .prepare_cached("SELECT 1 WHERE (SELECT max(epoch_id) FROM atoms)+1=?")?
                            .exists([epoch_id])?;
                    if (*epoch_id != next && !legacy)
                        || *prev_epoch_tail_sha256 != r.prev_sha256
                        || self.seq == 0
                    {
                        return Err("LedgerCorrupt: epoch anchor".into());
                    }
                    db.execute(
                        "INSERT INTO epochs VALUES(?,?,?)",
                        params![epoch_id, prev_epoch_tail_sha256, r.seq],
                    )?;
                }
            }
            Row::TopologyAck(_) | Row::CanonInvalidation(_) => {
                contradiction::index(db, r.seq, row)?
            }
            Row::Precision(_) => precision::index(db, r.seq, row, merging)?,
            Row::Dependency(_) | Row::Cascade { .. } | Row::Edge(_) | Row::Alias { .. } => {
                graph_store::index(db, r.seq, row)?
            }
            Row::Atom(a) => {
                let p = &a.preconditions;
                let src = a.source.as_ref();
                let origin = src
                    .filter(|v| v.get("decision").is_some())
                    .and_then(|v| v["experience_id"].as_str());
                let external = crate::metrology::external_id(a);
                // Invalidate quarantined origins,
                // including older passes already indexed before CAS loss.
                let mut eligible = a.reuse.eligible;
                let mut disposition = a.base_disposition();
                let mut reason = None;
                if let Some(id) = origin {
                    let key = params![a.owner_id, a.project_lane, id];
                    if a.verification.verdict == Verdict::Unmeasurable {
                        db.execute("UPDATE atoms SET eligible=0, disposition='Invalidated',reason='quarantined' WHERE owner_id=? AND lane=? AND origin=?", key)?;
                    } else {
                        let sql = "SELECT 1 FROM atoms WHERE owner_id=? AND lane=? AND origin=? AND verdict='Unmeasurable'";
                        if db.prepare_cached(sql)?.exists(key)? {
                            eligible = false;
                            reason = Some("quarantined");
                            disposition = ReuseDisposition::Invalidated;
                        }
                    }
                }
                let c = &a.coordinates;
                let implicit = c == &StreamCoordinates::default();
                let anchor = local_epoch(db)?;
                let (epoch, local) = match &r.row {
                    Row::Merged {
                        source_seq,
                        source_epoch,
                        ..
                    } if implicit => (*source_epoch, *source_seq),
                    _ if implicit => (anchor.as_ref().map_or(0, |v| v.0), r.seq),
                    _ => (c.epoch_id, c.local_seq),
                };
                // Spine handoffs and legacy execution epochs are u64 task fences.
                // Neither should be truncated to a store generation.
                let spine = src.is_some_and(|s| s.get("schema").is_none());
                let execution_epoch = if (implicit && epoch == 0) || spine {
                    a.execution_telemetry.epoch
                } else {
                    u64::from(epoch)
                };
                // Preserve the sealed slot for collision checks. Before the
                // first local anchor, old Spine imports used the task epoch.
                let stream_epoch = if spine
                    && c.stream_id.starts_with("spine-")
                    && c.prev_epoch_tail_sha256.is_none()
                    && u64::from(epoch) == execution_epoch
                {
                    0
                } else {
                    epoch
                };
                if !implicit
                    && !merging
                    && let Some((id, tail)) = &anchor
                    && (epoch != *id || c.prev_epoch_tail_sha256.as_ref() != Some(tail))
                {
                    return Err("LedgerCorrupt: fenced epoch or missing tail".into());
                }
                if let Some(tail) = &c.prev_epoch_tail_sha256
                    && !db
                        .prepare_cached(
                            "SELECT 1 FROM epochs WHERE epoch_id=? AND prev_epoch_tail_sha256=?
                         UNION ALL SELECT 1 FROM imported_epochs WHERE epoch_id=? AND tail=?",
                        )?
                        .exists(params![epoch, tail, epoch, tail])?
                {
                    return Err("LedgerCorrupt: unknown epoch tail".into());
                }
                // Only a later, independently judged record can revoke a prior
                // decision. Claims cannot suppress verified knowledge.
                if let Some(old) = &a.supersedes_atom_id
                    && a.provenance == Provenance::CourtVerified
                    && a.verification.verdict != Verdict::Unmeasurable
                    && reason.is_none()
                    && db.execute(
                        "UPDATE atoms SET disposition='Invalidated',
                         reason=CASE WHEN reason IN ('Revoke','quarantined') THEN reason ELSE 'superseded' END
                         WHERE id=? AND id<>? AND owner_id=? AND lane=? AND (? OR (seq<? AND epoch<=?))",
                        params![
                            old,
                            a.atom_id,
                            a.owner_id,
                            a.project_lane,
                            merging,
                            r.seq,
                            execution_epoch.to_be_bytes()
                        ],
                    )? != 1
                {
                    return Err("missing, foreign or newer supersession target".into());
                }
                db.prepare_cached(
                    "INSERT INTO atoms VALUES(
                       ?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?,?)",
                )?
                .execute(params![
                    r.seq,
                    a.atom_id,
                    a.project_lane,
                    a.purpose_digest,
                    p.assumptions_digest,
                    pre_key(p)?,
                    a.task,
                    format!("{:?}", a.verification.verdict),
                    a.verification.classification,
                    a.state_change.delta_digest,
                    eligible,
                    origin,
                    external,
                    execution_epoch.to_be_bytes(),
                    format!("{disposition:?}"),
                    reason,
                    a.owner_id,
                    a.runner(),
                    format!("{:?}", a.actor.role),
                    a.actor.model_id,
                    format!("{:?}", a.visibility),
                    format!("{:?}", a.trust_tier),
                    format!("{:?}", a.reuse_policy.scope),
                    format!("{:?}", a.training_policy.allowance),
                    c.host_id,
                    c.stream_id,
                    epoch,
                    local.to_be_bytes(),
                    a.lineage.branch_id,
                    a.lineage.parent_snapshot_id,
                    format!("{:?}", a.lineage.disposition),
                    p.court_policy_sha256,
                    stream_epoch
                ])
                .map_err(|e| {
                    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
                        "LedgerCorrupt: conflicting atom coordinate or identity".to_string()
                    } else {
                        e.to_string()
                    }
                })?;
                if a.supersedes_atom_id.is_some()
                    || origin.is_some() && a.verification.verdict == Verdict::Unmeasurable
                {
                    graph_store::propagate(db, &a.owner_id, &a.project_lane, None)?;
                }
                for rule in &a.verification.violated_rules {
                    db.prepare_cached("INSERT OR IGNORE INTO rules VALUES(?,?,?)")?
                        .execute(params![a.project_lane, rule, r.seq])?;
                }
            }
            Row::ResolutionLinkRow(l) => {
                l.link.check()?;
                let (failed, task, epoch,owner): (u64, String, Vec<u8>,String) = db.query_row(
                    "SELECT seq,task,epoch,owner_id FROM atoms WHERE id=? AND lane=? AND visibility='WorkerVisible' AND verdict='Fail'",
                    params![l.atom_id, l.project_lane],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?,r.get(3)?)),
                )?;
                if let Some(id) = &l.clean_atom_id {
                    // Source replay checked ordering. A replica may have seen the pass first.
                    db.query_row(
                        "SELECT 1 FROM atoms WHERE id=? AND id<>? AND lane=? AND task=? AND verdict='Pass'
                         AND class='Class A' AND (? OR (seq>? AND epoch>=?)) AND delta=?
                         AND owner_id=? AND visibility='WorkerVisible'",
                        params![
                            id,
                            l.atom_id,
                            l.project_lane,
                            task,
                            merging,
                            failed,
                            epoch,
                            l.link.clean_diff_sha256,
                            owner
                        ],
                        |_| Ok(()),
                    )?;
                } else {
                    crate::metrology::validate_attestation(db, l, &task)?;
                }
                db.execute("INSERT INTO links VALUES(?,?)", params![l.atom_id, r.seq])?;
            }
        }
        Ok(())
    }
    fn replay(&mut self, file: &mut File, db: &Connection) -> Result<()> {
        file.seek(SeekFrom::Start(self.bytes))?;
        let mut input = BufReader::new(file);
        let mut line = Vec::new();
        loop {
            line.clear();
            if input.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            let record = Record::decode(&line)?;
            self.index(db, &record, line.len() as u64, IndexMode::Replay)
                .map_err(|_| "LedgerCorrupt: invalid chain or row")?;
        }
        Ok(())
    }
}

fn pre_key(p: &PreconditionSet) -> Result<String> {
    Ok(sha256(serde_json::to_vec(p)?))
}

fn read_record(file: &File, db: &Connection, seq: u64) -> Result<Record> {
    let (off, len, hash): (u64, u64, String) = db
        .prepare_cached("SELECT off,size,hash FROM records WHERE seq=?")?
        .query_row([seq], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    if len > file.metadata()?.len().saturating_sub(off) {
        return Err("LedgerCorrupt: record bounds".into());
    }
    let mut buf = vec![0; usize::try_from(len)?];
    #[cfg(unix)]
    file.read_exact_at(&mut buf, off)?;
    #[cfg(windows)]
    {
        use std::io::Read;
        let mut reader = file;
        reader.seek(SeekFrom::Start(off))?;
        reader.read_exact(&mut buf)?;
    }
    // This byte range was already committed. Even a missing delimiter
    // is corruption here, never a recoverable suffix.
    let r = Record::decode(&buf).map_err(|_| "LedgerCorrupt: damaged indexed record")?;
    if r.seq != seq || hash != r.record_sha256 {
        return Err("LedgerCorrupt: index entry".into());
    }
    Ok(Record {
        row: r.row.into_inner(),
        ..r
    })
}

impl Row {
    fn event_applied(&self, db: &Connection) -> Result<bool> {
        let merging = matches!(self, Self::Merged { .. });
        match self.inner() {
            Self::Dependency(edge) => Ok(db
                .prepare_cached("SELECT 1 FROM dependencies WHERE body=?")?
                .exists([serde_json::to_string(edge)?])?),
            Self::Alias {
                owner_id,
                lane,
                alias,
            } => Ok(db
                .prepare_cached("SELECT 1 FROM aliases WHERE owner_id=? AND lane=? AND body=?")?
                .exists(params![owner_id, lane, serde_json::to_string(alias)?])?),
            Self::Edge(edge) => {
                let prior: Option<String> = db
                    .prepare_cached("SELECT body_sha256 FROM edges WHERE id=?")?
                    .query_row([&edge.id], |r| r.get(0))
                    .optional()?;
                if let Some(digest) = prior {
                    if digest != sha256(serde_json::to_vec(edge)?) {
                        return Err("conflicting causal edge".into());
                    }
                    return Ok(true);
                }
                Ok(false)
            }
            Self::TopologyAck(ack) => {
                let prior: Option<String> = db
                    .prepare_cached("SELECT reason_code FROM topology_acks WHERE atom_id=?")?
                    .query_row([&ack.atom_id], |r| r.get(0))
                    .optional()?;
                if prior.as_ref().is_some_and(|code| code != &ack.reason_code) {
                    return Err("conflicting topology acknowledgment".into());
                }
                Ok(prior.is_some())
            }
            Self::CanonInvalidation(flag) => contradiction::already_applied(db, flag, merging),
            Self::Precision(event) => precision::already_applied(db, event, merging),
            _ => Ok(false),
        }
    }
    fn inner(&self) -> &Self {
        match self {
            Self::Merged { row, .. } => row,
            _ => self,
        }
    }
    fn into_inner(self) -> Self {
        match self {
            Self::Merged { row, .. } => *row,
            _ => self,
        }
    }
}
fn local_epoch(db: &Connection) -> Result<Option<(u32, String)>> {
    Ok(db
        .prepare_cached(
            "SELECT epoch_id,prev_epoch_tail_sha256 FROM epochs ORDER BY epoch_id DESC LIMIT 1",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?)
}

pub(crate) fn current_epoch(db: &Connection) -> Result<u32> {
    Ok(db.query_row(
        "SELECT max(coalesce((SELECT max(epoch_id) FROM epochs),0),
                    coalesce((SELECT max(epoch_id) FROM imported_epochs),0),
                    coalesce((SELECT max(stream_epoch) FROM atoms),0))",
        [],
        |r| r.get(0),
    )?)
}

fn legacy(lanes: &[String]) -> Vec<Caller<'_>> {
    lanes.iter().map(|lane| Caller::new(lane, lane)).collect()
}

fn check_lanes(lanes: &[String]) -> Result<()> {
    if lanes.is_empty() || lanes.iter().any(|x| x.trim().is_empty()) {
        return Err("explicit nonempty allowed_projects required".into());
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct EpochSeal {
    pub epoch_id: u32,
    pub prev_epoch_tail_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Candidate {
    pub atom: Atom,
    /// Folded view. The content address still names the immutable original.
    pub causal_links: CausalLinks,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition: Option<ReuseDisposition>,
    pub status: &'static str,
    pub delta: Delta,
}
#[derive(Debug, Serialize, Default)]
pub struct Selection {
    pub valid: Vec<Candidate>,
    pub reference_only: Vec<Candidate>,
    pub rejected: Vec<Candidate>,
}

pub(crate) struct Session<'a> {
    // Keep the chain lock in Store::locked until SQLite and its guards close.
    file: &'a mut File,
    pub(crate) db: &'a Connection,
    pub(crate) anchor: Anchor,
}
impl Session<'_> {
    pub(crate) fn record(&self, seq: u64) -> Result<Row> {
        Ok(read_record(self.file, self.db, seq)?.row)
    }

    pub(crate) fn write(&mut self, rows: impl IntoIterator<Item = Row>) -> Result<usize> {
        let tx = self.db.unchecked_transaction()?;
        let mut bytes = Vec::new();
        // Links from this batch are indexed before their bytes reach the file.
        let mut pending_links = std::collections::BTreeMap::new();
        let mut count = 0;
        for row in rows {
            if let Row::Merged {
                hash, source_seq, ..
            } = &row
                && tx
                    .prepare_cached(
                        "SELECT 1 FROM merged WHERE hash=?1
                     UNION ALL SELECT 1 FROM records WHERE seq=?2 AND hash=?1",
                    )?
                    .exists(params![hash, source_seq])?
            {
                continue;
            }
            let duplicate = match row.inner() {
                Row::Atom(a) => {
                    a.validate()?;
                    let known = tx
                        .prepare_cached("SELECT 1 FROM atoms WHERE id=?")?
                        .exists([&a.atom_id])?;
                    // Legacy atom IDs do not bind their implicit stream slot.
                    // A known ID at a different slot cannot hide a collision.
                    if known
                        && a.coordinates == StreamCoordinates::default()
                        && let Row::Merged {
                            source_seq,
                            source_epoch,
                            ..
                        } = &row
                        && tx
                            .prepare_cached(
                                "SELECT 1 FROM atoms WHERE owner_id=? AND lane=? AND host_id=?
                             AND stream_id=? AND local_seq=? AND epoch_id=? AND id<>?",
                            )?
                            .exists(params![
                                a.owner_id,
                                a.project_lane,
                                a.coordinates.host_id,
                                a.coordinates.stream_id,
                                source_seq.to_be_bytes(),
                                source_epoch,
                                a.atom_id
                            ])?
                    {
                        return Err("LedgerCorrupt: conflicting atom coordinate".into());
                    }
                    known
                }
                Row::ResolutionLinkRow(l) => {
                    let prior: Option<u64> = tx
                        .prepare_cached("SELECT seq FROM links WHERE id=?")?
                        .query_row([&l.atom_id], |r| r.get(0))
                        .optional()?;
                    if let Some(seq) = prior {
                        let same = if let Some(link) = pending_links.get(&seq) {
                            link == l
                        } else {
                            let Row::ResolutionLinkRow(link) = self.record(seq)? else {
                                return Err("LedgerCorrupt: expected link".into());
                            };
                            link == *l
                        };
                        if !same {
                            return Err("conflicting resolution link".into());
                        }
                        true
                    } else {
                        pending_links.insert(self.anchor.seq + 1, l.clone());
                        false
                    }
                }
                _ => false,
            };
            if duplicate {
                continue;
            }
            let seq = self.anchor.seq + 1;
            let prev = self.anchor.head.clone();
            let record = Record {
                seq,
                record_sha256: Record::digest(seq, &prev, &row)?,
                prev_sha256: prev,
                row,
            };
            let start = bytes.len();
            serde_json::to_writer(&mut bytes, &record)?;
            bytes.push(b'\n');
            if self.anchor.index(
                &tx,
                &record,
                (bytes.len() - start) as u64,
                IndexMode::Append,
            )? {
                count += 1;
            } else {
                bytes.truncate(start);
            }
        }
        if count > 0 {
            #[cfg(windows)]
            self.file.seek(SeekFrom::End(0))?;
            self.file.write_all(&bytes)?;
            // Fix the last-write time before recording the index anchor. NTFS
            // may otherwise defer the timestamp update until handle close.
            #[cfg(windows)]
            self.file.set_modified(std::time::SystemTime::now())?;
            self.file.sync_all()?;
            self.anchor.save(&tx, self.file)?;
        }
        tx.commit()?;
        Ok(count)
    }
    fn for_worker(&self, seq: u64, caller: &Caller) -> Result<Candidate> {
        self.candidate_for(seq, caller.lane, Some(caller))
    }
    pub(crate) fn candidate(&self, seq: u64, lane: &str) -> Result<Candidate> {
        self.candidate_for(seq, lane, None)
    }
    fn candidate_for(&self, seq: u64, lane: &str, caller: Option<&Caller>) -> Result<Candidate> {
        let Row::Atom(a) = read_record(self.file, self.db, seq)?.row else {
            return Err("LedgerCorrupt: expected atom".into());
        };
        if a.project_lane != lane {
            return Err("LedgerCorrupt: lane mismatch".into());
        }
        let mut causal_links = a.causal_links.clone();
        let link: Option<u64> = self
            .db
            .prepare_cached("SELECT seq FROM links WHERE id=?")?
            .query_row([&a.atom_id], |r| r.get(0))
            .optional()?;
        if let Some(n) = link {
            let Row::ResolutionLinkRow(l) = read_record(self.file, self.db, n)?.row else {
                return Err("LedgerCorrupt: expected link".into());
            };
            if l.atom_id != a.atom_id || l.project_lane != lane {
                return Err("LedgerCorrupt: resolution mismatch".into());
            }
            let mut authorized = true;
            if let (Some(id), Some(who)) = (&l.clean_atom_id, caller) {
                let n = self
                    .db
                    .query_row("SELECT seq FROM atoms WHERE id=?", [id], |r| r.get(0))?;
                let Row::Atom(clean) = self.record(n)? else {
                    return Err("LedgerCorrupt: missing resolution".into());
                };
                if clean.atom_id != *id {
                    return Err("LedgerCorrupt: resolution identity".into());
                }
                authorized = who.visible(&clean);
            }
            if authorized {
                causal_links.clean_resolution = Some(l.link);
            }
        }
        Ok(Candidate {
            atom: *a,
            causal_links,
            disposition: None,
            status: "OBSERVED",
            delta: Delta::new(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
}
impl Store {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        fs::create_dir_all(root.as_ref())?;
        let store = Self {
            root: root.as_ref().canonicalize()?,
        };
        protect_store_directory(&store.root)?;
        store.locked(|_| Ok(()))?;
        Ok(store)
    }
    pub(crate) fn locked<T>(&self, op: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
        let path = self.root.join("atoms.chain.jsonl");
        let index = self.root.join("index.sqlite");
        let mut options = File::options();
        // A dangling link is an existing index entry, never a fresh store.
        let missing = match fs::symlink_metadata(&index) {
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => return Err(e.into()),
        };
        options.read(true).create(missing);
        #[cfg(windows)]
        let mut file = ivm_windows_fs::open(options.write(true), &path)?;
        #[cfg(unix)]
        let mut file = options
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        file.lock()?;
        // The Windows VFS does not enforce SQLITE_OPEN_NOFOLLOW. Pin both
        // names before SQLite can recover a hot journal. Declaring the guards
        // before db keeps them alive through connection close on every path.
        #[cfg(windows)]
        let _index_guard = ivm_windows_fs::pin_index(&index)?;
        #[cfg(windows)]
        let _journal_guard = ivm_windows_fs::pin_index(&self.root.join("index.sqlite-journal"))?;
        let mut db = Connection::open_with_flags(
            &index,
            rusqlite::OpenFlags::default() | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        #[cfg(windows)]
        {
            // Setting journal_mode can itself trigger recovery in the old
            // DELETE mode. Exclusive locking and a zero size limit finalize
            // that journal in place. TRUNCATE then does so for new writes.
            let lock: String = db.query_row("PRAGMA locking_mode=EXCLUSIVE", [], |r| r.get(0))?;
            let limit: i64 = db.query_row("PRAGMA journal_size_limit=0", [], |r| r.get(0))?;
            if lock != "exclusive" || limit != 0 {
                return Err("could not configure pinned SQLite recovery".into());
            }
            let mode: String = db.query_row("PRAGMA journal_mode=TRUNCATE", [], |r| r.get(0))?;
            if mode != "truncate" {
                return Err("could not enable a pinned SQLite rollback journal".into());
            }
        }
        let m = file.metadata()?;
        if !db.table_exists(None, "anchor")? {
            let tx = db.transaction()?;
            schema(&tx)?;
            tx.commit()?;
            #[cfg(unix)]
            File::open(&self.root)?.sync_all()?;
        }
        let version: u32 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            0 | 2 | 3 => {
                // Rebuild transactionally. A damaged or truncated prefix must
                // never cause migration to discard the trusted old head.
                let old = Anchor::load(&db)?;
                let tx = db.transaction()?;
                tx.execute_batch("DROP TABLE records; DROP TABLE atoms; DROP TABLE rules; DROP TABLE links; DROP TABLE anchor;")?;
                if version == 3 {
                    tx.execute_batch(
                        "
                        DROP TABLE epochs; DROP TABLE merged; DROP TABLE imported_epochs;
                        DROP TABLE edges; DROP TABLE aliases; DROP TABLE dependencies;
                        DROP TABLE topology_acks; DROP TABLE canon_invalidations;
                        DROP TABLE precision_runs; DROP TABLE precision_firings;
                        DROP TABLE precision_grades; DROP TABLE precision_demotions;
                        DROP TABLE precision_totals;",
                    )?;
                }
                schema(&tx)?;
                let mut head = Anchor::load(&tx)?;
                head.replay(&mut file, &tx)?;
                if old.seq != 0
                    && !tx
                        .prepare("SELECT 1 FROM records WHERE seq=? AND hash=? AND off+size=?")?
                        .exists(params![old.seq, old.head, old.bytes])?
                {
                    return Err("LedgerCorrupt: migration prefix".into());
                }
                if head.seq > 0 {
                    head.save(&tx, &file)?;
                }
                tx.commit()?;
            }
            4 => (),
            _ => return Err("unsupported sidecar version".into()),
        }
        let mut anchor = Anchor::load(&db)?;
        if anchor.seq > 0 {
            if m.len() < anchor.bytes
                || (m.len() == anchor.bytes
                    && timestamp(&m)? != (anchor.mtime, anchor.nanos))
            {
                return Err("LedgerCorrupt: indexed chain changed".into());
            }
            let (end, hash): (u64, String) = db.query_row(
                "SELECT off+size,hash FROM records WHERE seq=?",
                [anchor.seq],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if end != anchor.bytes || hash != anchor.head {
                return Err("LedgerCorrupt: index anchor".into());
            }
        } else if anchor.head != "0".repeat(64) || anchor.bytes != 0 {
            return Err("LedgerCorrupt: genesis".into());
        }
        if m.len() != anchor.bytes {
            let tx = db.transaction()?;
            if anchor.seq > 0 {
                // Pending bytes can coincide with an edit earlier in the log.
                // Recheck the indexed prefix before adopting any crash suffix.
                let mut prev = "0".repeat(64);
                for seq in 1..=anchor.seq {
                    let r = read_record(&file, &tx, seq)?;
                    if r.prev_sha256 != prev {
                        return Err("LedgerCorrupt: changed prefix".into());
                    }
                    prev = r.record_sha256;
                }
            }
            anchor.replay(&mut file, &tx)?;
            file.sync_all()?;
            anchor.save(&tx, &file)?;
            tx.commit()?;
        }
        op(&mut Session {
            file: &mut file,
            db: &db,
            anchor,
        })
    }
    pub fn append(&self, atom: &Atom) -> Result<bool> {
        Ok(self.append_batch(std::slice::from_ref(atom))? > 0)
    }
    pub fn append_batch(&self, atoms: &[Atom]) -> Result<usize> {
        self.locked(|s| s.write(atoms.iter().cloned().map(|a| Row::Atom(Box::new(a)))))
    }
    pub(crate) fn append_spine(&self, pending: Vec<Fields>) -> Result<usize> {
        // Read the local fence and seal under the same lock as the append.
        self.locked(|s| {
            let anchor = local_epoch(s.db)?;
            let mut prior = s.db.prepare(
                "SELECT seq FROM atoms WHERE owner_id=? AND lane=? AND host_id=?
                 AND stream_id=? AND local_seq=? AND epoch_id<>? ORDER BY epoch_id LIMIT 1",
            )?;
            let mut rows = Vec::with_capacity(pending.len());
            for mut f in pending {
                let c = &mut f.coordinates;
                // Re-import projects from genesis. Keep previously sealed puts
                // at their original coordinates, including pre-rollover v3 rows.
                let key = params![
                    f.owner_id,
                    f.project_lane,
                    c.host_id,
                    c.stream_id,
                    c.local_seq.to_be_bytes(),
                    anchor.as_ref().map_or(0, |a| a.0)
                ];
                if let Some(seq) = prior.query_row(key, |r| r.get(0)).optional()? {
                    let Row::Atom(a) = s.record(seq)? else {
                        return Err("LedgerCorrupt: expected Spine atom".into());
                    };
                    c.epoch_id = a.coordinates.epoch_id;
                    c.prev_epoch_tail_sha256 = a.coordinates.prev_epoch_tail_sha256.clone();
                    if f.seal()?.atom_id != a.atom_id {
                        return Err("LedgerCorrupt: changed Spine put".into());
                    }
                    continue;
                }
                if let Some((epoch, tail)) = &anchor {
                    c.epoch_id = *epoch;
                    c.prev_epoch_tail_sha256 = Some(tail.clone());
                }
                rows.push(Row::Atom(Box::new(f.seal()?)));
            }
            s.write(rows)
        })
    }
    pub fn merge_stream(&self, input: &str) -> Result<usize> {
        // Validate the complete foreign chain and its state transitions before
        // taking the destination lock. Source sequence numbers are never reused.
        let source = Connection::open("")?;
        schema(&source)?;
        let mut head = Anchor::load(&source)?;
        let tx = source.unchecked_transaction()?;
        let mut rows = Vec::new();
        for line in input.split_inclusive('\n') {
            let record = Record::decode(line.as_bytes())?;
            head.index(&tx, &record, line.len() as u64, IndexMode::Replay)?;
            rows.push(match record.row {
                merged @ Row::Merged { .. } => merged,
                row => Row::Merged {
                    hash: record.record_sha256,
                    source_seq: record.seq,
                    source_prev: record.prev_sha256,
                    source_epoch: source.query_row(
                        "SELECT coalesce(max(epoch_id),0) FROM epochs",
                        [],
                        |r| r.get(0),
                    )?,
                    row: Box::new(row),
                },
            });
        }
        tx.commit()?;
        self.locked(|s| s.write(rows))
    }
    pub fn rollover_epoch(&self) -> Result<EpochSeal> {
        self.locked(|s| {
            let epoch_id = current_epoch(s.db)?
                .checked_add(1)
                .ok_or("epoch overflow")?;
            let prev_epoch_tail_sha256 = s.anchor.head.clone();
            s.write([Row::EpochAnchor {
                epoch_id,
                prev_epoch_tail_sha256: prev_epoch_tail_sha256.clone(),
            }])?;
            Ok(EpochSeal {
                epoch_id,
                prev_epoch_tail_sha256,
            })
        })
    }
    pub fn resolve(
        &self,
        allowed_projects: &[String],
        failed_id: &str,
        clean_id: &str,
        commit: &str,
    ) -> Result<bool> {
        check_lanes(allowed_projects)?;
        self.resolve_for(&legacy(allowed_projects), failed_id, clean_id, commit)
    }
    pub fn resolve_for(
        &self,
        callers: &[Caller],
        failed_id: &str,
        clean_id: &str,
        commit: &str,
    ) -> Result<bool> {
        self.locked(|s| {
            for caller in callers {
                caller.check()?;
                let lane = caller.lane;
                let seq: Option<u64> =
                    s.db.query_row(
                        "SELECT seq FROM atoms WHERE id=? AND lane=? AND owner_id=?",
                        params![clean_id, lane, caller.owner],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(n) = seq {
                    let clean = s.candidate(n, lane)?.atom;
                    let prior = "SELECT 1 FROM atoms WHERE lane=? AND id=? AND task=?
                                 AND verdict='Fail' AND seq<? AND owner_id=?";
                    if !s.db.prepare(prior)?.exists(params![
                        lane,
                        failed_id,
                        clean.task,
                        n,
                        caller.owner
                    ])? {
                        return Err("no earlier failure in this task and lane".into());
                    }
                    if clean.verification.verdict != Verdict::Pass
                        || clean.verification.classification.as_deref() != Some("Class A")
                    {
                        return Err("Class A required".into());
                    }
                    let link = ResolutionLink {
                        subsequent_clean_commit_sha: commit.into(),
                        clean_diff_sha256: clean.state_change.delta_digest.clone(),
                        source: None,
                    };
                    let row = ResolutionLinkRow {
                        project_lane: lane.to_owned(),
                        atom_id: failed_id.into(),
                        clean_atom_id: Some(clean_id.into()),
                        link,
                    };
                    return Ok(s.write([Row::ResolutionLinkRow(row)])? > 0);
                }
            }
            Err("no allowed clean atom".into())
        })
    }
    pub fn why(&self, allowed_projects: &[String], task: &str, k: usize) -> Result<Vec<Candidate>> {
        self.select(allowed_projects, k, "task", task)
    }
    pub fn by_rule(
        &self,
        allowed_projects: &[String],
        rule: &str,
        k: usize,
    ) -> Result<Vec<Candidate>> {
        self.select(allowed_projects, k, "rule", rule)
    }
    pub(crate) fn select(
        &self,
        lanes: &[String],
        k: usize,
        field: &str,
        value: &str,
    ) -> Result<Vec<Candidate>> {
        check_lanes(lanes)?;
        self.locked(|s| s.lookup(&legacy(lanes), k, field, value))
    }
    pub fn why_as(&self, caller: &Caller, task: &str, k: usize) -> Result<Vec<Candidate>> {
        self.locked(|s| s.lookup(&[*caller], k, "task", task))
    }
    pub fn by_rule_as(&self, caller: &Caller, rule: &str, k: usize) -> Result<Vec<Candidate>> {
        self.locked(|s| s.lookup(&[*caller], k, "rule", rule))
    }
    pub fn reuse(
        &self,
        allowed_projects: &[String],
        purpose: &str,
        p: &PreconditionSet,
        k: usize,
    ) -> Result<Selection> {
        check_lanes(allowed_projects)?;
        self.locked(|s| s.reuse_for(&legacy(allowed_projects), purpose, p, k))
    }
    pub fn reuse_as(
        &self,
        caller: &Caller,
        purpose: &str,
        p: &PreconditionSet,
        k: usize,
    ) -> Result<Selection> {
        self.locked(|s| s.reuse_for(&[*caller], purpose, p, k))
    }
    /// Run multiple consistent queries under one lock with one warm SQLite handle.
    pub fn read_snapshot<T>(&self, read: impl FnOnce(&Reader<'_>) -> Result<T>) -> Result<T> {
        self.locked(|s| read(&Reader(s)))
    }
    pub fn verify(&self) -> Result<u64> {
        self.locked(|s| {
            let integrity: String = s.db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
            if integrity != "ok" {
                return Err("LedgerCorrupt: SQLite integrity".into());
            }
            // Independent file-backed rebuild bounds peak memory on large ledgers.
            let mut expected = Connection::open("")?;
            let tx = expected.transaction()?;
            schema(&tx)?;
            let mut head = Anchor::load(&tx)?;
            head.replay(s.file, &tx)?;
            if head.seq > 0 {
                head.save(&tx, s.file)?;
            }
            for table in [
                "sqlite_schema",
                "anchor",
                "records",
                "atoms",
                "rules",
                "links",
                "epochs",
                "merged",
                "imported_epochs",
                "edges",
                "aliases",
                "dependencies",
                "topology_acks",
                "canon_invalidations",
                "precision_runs",
                "precision_firings",
                "precision_grades",
                "precision_demotions",
                "precision_totals",
            ] {
                let sql = if table == "sqlite_schema" {
                    "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name".into()
                } else {
                    format!(
                        "SELECT * FROM {table} ORDER BY {}",
                        if table == "rules" { "1,2,3" } else { "1" }
                    )
                };
                let mut a = tx.prepare(&sql)?;
                let mut b = s.db.prepare(&sql)?;
                let n = a.column_count();
                let mut left = a.query([])?;
                let mut right = b.query([])?;
                loop {
                    match (left.next()?, right.next()?) {
                        (None, None) => break,
                        (Some(x), Some(y))
                            if (0..n).all(|i| x.get_ref(i).ok() == y.get_ref(i).ok()) => {}
                        _ => return Err(format!("LedgerCorrupt: {table} index mismatch").into()),
                    }
                }
            }
            Ok(head.seq)
        })
    }
}
fn top(mut rows: Vec<(u64, Candidate)>, k: usize) -> Vec<Candidate> {
    rows.sort_unstable_by_key(|(n, _)| std::cmp::Reverse(*n));
    rows.dedup_by_key(|(n, _)| *n);
    rows.into_iter().take(k).map(|(_, c)| c).collect()
}

impl Store {
    pub(crate) fn ingest(
        &self,
        lane: &str,
        atoms: Vec<Atom>,
        links: Vec<(String, ResolutionLink)>,
    ) -> Result<usize> {
        self.locked(|s| {
            let mut mapped = std::collections::BTreeMap::new();
            let mut rows = Vec::new();
            let mut external = s
                .db
                .prepare("SELECT seq FROM atoms WHERE owner_id=lane AND lane=? AND external=?")?;
            for atom in atoms {
                let id = crate::metrology::external_id(&atom).ok_or("missing external id")?;
                if let Some(seq) = external
                    .query_row(params![lane, id], |r| r.get(0))
                    .optional()?
                {
                    let Row::Atom(stored) = s.record(seq)? else {
                        return Err("LedgerCorrupt: expected metrology atom".into());
                    };
                    if !crate::metrology::matches_import(&stored, &atom)? {
                        return Err("LedgerCorrupt: conflicting metrology payload".into());
                    }
                    mapped.insert(id.to_owned(), stored.atom_id);
                    continue;
                }
                mapped.insert(id.to_owned(), atom.atom_id.clone());
                rows.push(Row::Atom(Box::new(atom)));
            }
            for (ext, link) in links {
                let id = match mapped.get(&ext) {
                    Some(id) => id.clone(),
                    None => s.db.query_row(
                        "SELECT id FROM atoms WHERE owner_id=lane AND lane=? AND external=?",
                        params![lane, ext],
                        |r| r.get(0),
                    )?,
                };
                rows.push(Row::ResolutionLinkRow(ResolutionLinkRow {
                    project_lane: lane.into(),
                    atom_id: id,
                    clean_atom_id: None,
                    link,
                }));
            }
            s.write(rows)
        })
    }
}

pub struct Reader<'a>(&'a Session<'a>);
impl Reader<'_> {
    pub fn why(&self, caller: &Caller, task: &str, k: usize) -> Result<Vec<Candidate>> {
        self.0.lookup(&[*caller], k, "task", task)
    }
    pub fn reuse(
        &self,
        caller: &Caller,
        purpose: &str,
        p: &PreconditionSet,
        k: usize,
    ) -> Result<Selection> {
        self.0.reuse_for(&[*caller], purpose, p, k)
    }
}
impl Session<'_> {
    pub(crate) fn lookup(
        &self,
        callers: &[Caller],
        k: usize,
        field: &str,
        value: &str,
    ) -> Result<Vec<Candidate>> {
        let s = self;
        let table = match field {
            "rule" => "rules JOIN atoms USING(lane,seq)",
            "task" | "verdict" => "atoms",
            _ => return Err("unknown query field".into()),
        };
        let mut results = Vec::new();

        let mut query = s.db.prepare(&format!(
                "SELECT seq FROM {table} WHERE owner_id=? AND lane=? AND {field}=? AND visibility='WorkerVisible' ORDER BY seq DESC"
            ))?;
        for caller in callers {
            caller.check()?;
            let lane = caller.lane;
            let mut accepted = 0;
            for seq in
                query.query_map(params![caller.owner, lane, value], |r| r.get::<_, u64>(0))?
            {
                if accepted >= k {
                    break;
                }
                let n = seq?;
                let c = s.for_worker(n, caller)?;
                if !caller.visible(&c.atom) {
                    continue;
                }
                accepted += 1;
                let matches = match field {
                    "rule" => c
                        .atom
                        .verification
                        .violated_rules
                        .iter()
                        .any(|x| x == value),
                    "task" => c.atom.task == value,
                    "verdict" => format!("{:?}", c.atom.verification.verdict) == value,
                    _ => false,
                };
                if !matches {
                    return Err("LedgerCorrupt: lookup index".into());
                }
                results.push((n, c));
            }
        }
        Ok(top(results, k))
    }

    fn reuse_for(
        &self,
        callers: &[Caller],
        purpose: &str,
        p: &PreconditionSet,
        k: usize,
    ) -> Result<Selection> {
        p.check()?;
        if !hex(purpose, 64) {
            return Err("invalid purpose digest".into());
        }
        let key = pre_key(p)?;
        let s = self;
        use ReuseDisposition::*;
        let mut valid = vec![];
        let mut references = vec![];
        let mut rejected = vec![];
        // Independent exact seeks keep a flood of claims from crowding out
        // verified matches. Two range seeks sample drift on either side.
        for (predicate, order, disposition) in [
            ("pre=? AND disposition='ValidReuse'", "DESC", ValidReuse),
            (
                "pre=? AND disposition='ReferenceOnly'",
                "DESC",
                ReferenceOnly,
            ),
            ("pre=? AND disposition='Invalidated'", "DESC", Invalidated),
            ("pre<?", "DESC", Invalidated),
            ("pre>?", "ASC", Invalidated),
        ] {
            let sql = format!(
                    "SELECT seq FROM atoms WHERE owner_id=? AND lane=? AND purpose=? AND visibility='WorkerVisible' AND {predicate}
                     ORDER BY pre {order}, seq {order}"
                );
            let mut query = s.db.prepare(&sql)?;
            for caller in callers {
                caller.check()?;
                let lane = caller.lane;
                let mut accepted = 0;
                for seq in query.query_map(params![caller.owner, lane, purpose, key], |r| {
                    r.get::<_, u64>(0)
                })? {
                    if accepted >= k {
                        break;
                    }
                    let n = seq?;
                    let mut c = s.for_worker(n, caller)?;
                    if !caller.visible(&c.atom) {
                        continue;
                    }
                    accepted += 1;
                    c.delta = c.atom.preconditions.drift(p);
                    if c.atom.purpose_digest != purpose
                        || c.delta.is_empty() != predicate.starts_with("pre=")
                        || (disposition == ValidReuse && c.atom.base_disposition() != disposition)
                    {
                        return Err("LedgerCorrupt: reuse index".into());
                    }
                    c.disposition = Some(disposition);
                    let (bucket, status) = match disposition {
                        ValidReuse => (&mut valid, "VALID"),
                        ReferenceOnly => (&mut references, "REFERENCE_ONLY"),
                        Invalidated if !c.delta.is_empty() => (&mut rejected, "REJECT_DRIFTED"),
                        Invalidated => (&mut rejected, "INVALIDATED"),
                    };
                    c.status = status;
                    bucket.push((n, c));
                }
            }
        }
        Ok(Selection {
            valid: top(valid, k),
            reference_only: top(references, k),
            rejected: top(rejected, k),
        })
    }
}
