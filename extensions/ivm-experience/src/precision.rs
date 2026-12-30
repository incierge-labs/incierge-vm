// SPDX-License-Identifier: Apache-2.0
//! Explicit run, firing and grade events. Each grade carries the decision
//! threshold, so replay reproduces demotion even if application defaults change.
#![forbid(unsafe_code)]

use crate::{Caller, Result, ReuseDisposition, Store, scrub_and_bound, store::Row};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionStatus {
    NeverExecuted,
    ManualOnly,
    Automatic,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrecisionCounts {
    pub runs_total: u64,
    pub runs_automatic: u64,
    pub firings: u64,
    pub tp: u64,
    pub fp: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrecisionReport {
    pub subject: String,
    pub disposition: ReuseDisposition,
    pub execution_status: ExecutionStatus,
    #[serde(flatten)]
    pub counts: PrecisionCounts,
    pub precision: Option<f64>,
    pub ungraded: u64,
}

impl PrecisionCounts {
    pub fn report(self, subject: String, disposition: ReuseDisposition) -> Result<PrecisionReport> {
        let graded = self.tp.checked_add(self.fp).ok_or("grade count overflow")?;
        if self.runs_automatic > self.runs_total
            || graded > self.firings
            || (self.firings > 0 && self.runs_total == 0)
        {
            return Err("inconsistent run, firing or grade counts".into());
        }
        let execution_status = match (self.runs_total, self.runs_automatic) {
            (0, _) => ExecutionStatus::NeverExecuted,
            (_, 0) => ExecutionStatus::ManualOnly,
            _ => ExecutionStatus::Automatic,
        };
        Ok(PrecisionReport {
            subject,
            disposition,
            execution_status,
            counts: self,
            precision: if graded == 0 {
                None
            } else {
                Some(self.tp as f64 / graded as f64)
            },
            ungraded: self.firings - graded,
        })
    }
}

impl PrecisionReport {
    pub fn should_demote(&self, min_graded_samples: u64, min_precision: f64) -> Result<bool> {
        check_thresholds(min_graded_samples, min_precision)?;
        Ok(self.disposition == ReuseDisposition::ValidReuse
            && self.counts.tp.saturating_add(self.counts.fp) >= min_graded_samples
            && self.precision.is_some_and(|p| p < min_precision))
    }
}

fn check_thresholds(samples: u64, floor: f64) -> Result<()> {
    if samples == 0 || !(0.0..=1.0).contains(&floor) {
        return Err("invalid precision thresholds".into());
    }
    Ok(())
}

// The ledger stores the shortest round-tripping decimal string. The hash does
// not depend on JSON number parsing or a display precision convention.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum PrecisionEvent {
    Run {
        subject: String,
        run_id: String,
        automatic: bool,
    },
    Firing {
        run_id: String,
        firing_id: String,
    },
    Grade {
        firing_id: String,
        true_positive: bool,
        min_graded_samples: u64,
        min_precision: String,
    },
    Demote {
        subject: String,
        min_graded_samples: u64,
        min_precision: String,
    },
}

pub(crate) const DDL: &str = "
CREATE TABLE precision_runs(run_id TEXT PRIMARY KEY,subject TEXT NOT NULL,automatic INTEGER NOT NULL,seq INTEGER UNIQUE);
CREATE TABLE precision_firings(firing_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,seq INTEGER UNIQUE);
CREATE TABLE precision_grades(firing_id TEXT PRIMARY KEY,tp INTEGER NOT NULL,seq INTEGER UNIQUE,
    min_samples BLOB NOT NULL,min_precision TEXT NOT NULL);
CREATE TABLE precision_demotions(subject TEXT PRIMARY KEY,seq INTEGER UNIQUE,
    min_samples BLOB NOT NULL,min_precision TEXT NOT NULL);
CREATE TABLE precision_totals(subject TEXT PRIMARY KEY,runs INTEGER NOT NULL,automatic INTEGER NOT NULL,
    firings INTEGER NOT NULL DEFAULT 0,tp INTEGER NOT NULL DEFAULT 0,fp INTEGER NOT NULL DEFAULT 0);
";

// Start from the subject registry to include checks which have never run.
// totals is rebuilt from the three event tables during journal replay.
const REPORT: &str = "
WITH subjects AS (
    SELECT id,owner_id,lane,disposition FROM atoms WHERE visibility='WorkerVisible'
    UNION ALL SELECT id,owner_id,lane,disposition FROM edges
)
SELECT id,disposition,coalesce(runs,0),coalesce(automatic,0),
       coalesce(firings,0),coalesce(tp,0),coalesce(fp,0)
FROM subjects LEFT JOIN precision_totals ON id=subject ";

fn report(row: &rusqlite::Row<'_>) -> Result<PrecisionReport> {
    let disposition = match row.get::<_, String>(1)?.as_str() {
        "ValidReuse" => ReuseDisposition::ValidReuse,
        "ReferenceOnly" => ReuseDisposition::ReferenceOnly,
        "Invalidated" => ReuseDisposition::Invalidated,
        _ => return Err("LedgerCorrupt: unknown precision disposition".into()),
    };
    PrecisionCounts {
        runs_total: row.get(2)?,
        runs_automatic: row.get(3)?,
        firings: row.get(4)?,
        tp: row.get(5)?,
        fp: row.get(6)?,
    }
    .report(row.get(0)?, disposition)
}

fn reports(db: &Connection, owner: &str, lane: &str) -> Result<Vec<PrecisionReport>> {
    Caller::new(owner, lane).check()?;
    let mut query = db.prepare(&format!("{REPORT} WHERE owner_id=? AND lane=? ORDER BY id"))?;
    let mut rows = query.query(params![owner, lane])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(report(row)?);
    }
    Ok(out)
}

fn one(db: &Connection, subject: &str) -> Result<PrecisionReport> {
    let mut query = db.prepare_cached(&format!("{REPORT} WHERE id=?"))?;
    let mut rows = query.query([subject])?;
    let result = report(rows.next()?.ok_or("unknown precision subject")?)?;
    if rows.next()?.is_some() {
        return Err("ambiguous precision subject".into());
    }
    Ok(result)
}

fn demote(db: &Connection, seq: u64, subject: &str, samples: u64, floor: &str) -> Result<bool> {
    if !one(db, subject)?.should_demote(samples, floor.parse()?)? {
        return Ok(false);
    }
    let atoms = db.execute(
        "UPDATE atoms SET disposition='ReferenceOnly',reason='low_precision'
         WHERE id=? AND disposition='ValidReuse' AND visibility='WorkerVisible'",
        [subject],
    )?;
    let edges = db.execute(
        "UPDATE edges SET disposition='ReferenceOnly',reason='low_precision'
         WHERE id=? AND disposition='ValidReuse'",
        [subject],
    )?;
    if atoms + edges != 1 {
        return Err("invalid precision demotion target".into());
    }
    db.execute(
        "INSERT INTO precision_demotions VALUES(?,?,?,?)",
        params![subject, seq, samples.to_be_bytes(), floor],
    )?;
    Ok(true)
}

fn check_id(id: &str) -> Result<()> {
    if id.trim().is_empty() || id.chars().any(char::is_control) || scrub_and_bound(id, 256) != id {
        return Err("invalid precision event identifier".into());
    }
    Ok(())
}

pub(crate) fn index(db: &Connection, seq: u64, row: &Row, merging: bool) -> Result<()> {
    let Row::Precision(event) = row else {
        return Err("expected precision event".into());
    };
    match event {
        PrecisionEvent::Run {
            subject,
            run_id,
            automatic,
        } => {
            check_id(run_id)?;
            one(db, subject)?;
            db.execute(
                "INSERT INTO precision_runs VALUES(?,?,?,?)",
                params![run_id, subject, automatic, seq],
            )?;
            db.execute("INSERT INTO precision_totals(subject,runs,automatic) VALUES(?,1,?)
                        ON CONFLICT(subject) DO UPDATE SET runs=runs+1,automatic=automatic+excluded.automatic",
                        params![subject, automatic])?;
        }
        PrecisionEvent::Firing { run_id, firing_id } => {
            check_id(firing_id)?;
            if db.execute(
                "UPDATE precision_totals SET firings=firings+1
                 WHERE subject=(SELECT subject FROM precision_runs WHERE run_id=?)",
                [run_id],
            )? != 1
            {
                return Err("unknown run".into());
            }
            db.execute(
                "INSERT INTO precision_firings VALUES(?,?,?)",
                params![firing_id, run_id, seq],
            )?;
        }
        PrecisionEvent::Grade {
            firing_id,
            true_positive,
            min_graded_samples,
            min_precision,
        } => {
            let subject: String = db.query_row(
                "SELECT subject FROM precision_firings JOIN precision_runs USING(run_id) WHERE firing_id=?",
                [firing_id], |r| r.get(0),
            )?;
            db.execute(
                "INSERT INTO precision_grades VALUES(?,?,?,?,?)",
                params![
                    firing_id,
                    true_positive,
                    seq,
                    min_graded_samples.to_be_bytes(),
                    min_precision
                ],
            )?;
            if db.execute(
                "UPDATE precision_totals SET tp=tp+?,fp=fp+? WHERE subject=?",
                params![true_positive, !true_positive, subject],
            )? != 1
            {
                return Err("missing precision counters".into());
            }
            demote(db, seq, &subject, *min_graded_samples, min_precision)?;
        }
        PrecisionEvent::Demote {
            subject,
            min_graded_samples,
            min_precision,
        } => {
            // Source replay checked the decision against its own grades.
            if !demote(db, seq, subject, *min_graded_samples, min_precision)? && !merging {
                return Err("unjustified precision demotion".into());
            }
        }
    }
    Ok(())
}

pub(crate) fn already_applied(
    db: &Connection,
    event: &PrecisionEvent,
    merging: bool,
) -> Result<bool> {
    let same = match event {
        PrecisionEvent::Run {
            subject,
            run_id,
            automatic,
        } => db
            .query_row(
                "SELECT subject=? AND automatic=? FROM precision_runs WHERE run_id=?",
                params![subject, automatic, run_id],
                |r| r.get::<_, bool>(0),
            )
            .optional()?,
        PrecisionEvent::Firing { run_id, firing_id } => db
            .query_row(
                "SELECT run_id=? FROM precision_firings WHERE firing_id=?",
                params![run_id, firing_id],
                |r| r.get(0),
            )
            .optional()?,
        PrecisionEvent::Grade {
            firing_id,
            true_positive,
            min_graded_samples,
            min_precision,
        } => db
            .query_row(
                "SELECT tp=? AND min_samples=? AND min_precision=?
                 FROM precision_grades WHERE firing_id=?",
                params![
                    true_positive,
                    min_graded_samples.to_be_bytes(),
                    min_precision,
                    firing_id
                ],
                |r| r.get(0),
            )
            .optional()?,
        PrecisionEvent::Demote {
            subject,
            min_graded_samples,
            min_precision,
        } => {
            check_thresholds(*min_graded_samples, min_precision.parse()?)?;
            if merging
                && (one(db, subject)?.disposition != ReuseDisposition::ValidReuse
                    || db
                        .prepare_cached("SELECT 1 FROM topology_acks WHERE atom_id=?")?
                        .exists([subject])?)
            {
                return Ok(true);
            }
            db.query_row(
                "SELECT min_samples=? AND min_precision=? FROM precision_demotions WHERE subject=?",
                params![min_graded_samples.to_be_bytes(), min_precision, subject],
                |r| r.get(0),
            )
            .optional()?
        }
    };
    match same {
        Some(false) => Err("conflicting precision event".into()),
        Some(true) => Ok(true),
        None => Ok(false),
    }
}

impl Store {
    fn record_precision(&self, event: PrecisionEvent) -> Result<bool> {
        self.locked(|s| Ok(s.write([Row::Precision(event)])? != 0))
    }

    pub fn record_run(&self, subject: &str, run_id: &str, automatic: bool) -> Result<bool> {
        self.record_precision(PrecisionEvent::Run {
            subject: subject.into(),
            run_id: run_id.into(),
            automatic,
        })
    }

    pub fn record_firing(&self, run_id: &str, firing_id: &str) -> Result<bool> {
        self.record_precision(PrecisionEvent::Firing {
            run_id: run_id.into(),
            firing_id: firing_id.into(),
        })
    }

    pub fn grade_firing(&self, firing_id: &str, true_positive: bool) -> Result<bool> {
        self.grade_firing_with_thresholds(firing_id, true_positive, 3, 0.5)
    }

    pub fn grade_firing_with_thresholds(
        &self,
        firing_id: &str,
        true_positive: bool,
        min_graded_samples: u64,
        min_precision: f64,
    ) -> Result<bool> {
        check_thresholds(min_graded_samples, min_precision)?;
        self.record_precision(PrecisionEvent::Grade {
            firing_id: firing_id.into(),
            true_positive,
            min_graded_samples,
            min_precision: min_precision.to_string(),
        })
    }

    pub fn precision_report(&self, owner: &str, lane: &str) -> Result<Vec<PrecisionReport>> {
        self.locked(|s| reports(s.db, owner, lane))
    }

    pub fn apply_precision_demotion(
        &self,
        owner: &str,
        lane: &str,
        min_graded_samples: u64,
        min_precision: f64,
    ) -> Result<Vec<String>> {
        check_thresholds(min_graded_samples, min_precision)?;
        self.locked(|s| {
            let mut subjects = Vec::new();
            for report in reports(s.db, owner, lane)? {
                if report.should_demote(min_graded_samples, min_precision)? {
                    subjects.push(report.subject);
                }
            }
            s.write(subjects.iter().map(|id| {
                Row::Precision(PrecisionEvent::Demote {
                    subject: id.clone(),
                    min_graded_samples,
                    min_precision: min_precision.to_string(),
                })
            }))?;
            Ok(subjects)
        })
    }
}
