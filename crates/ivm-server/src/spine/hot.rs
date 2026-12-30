// SPDX-License-Identifier: Apache-2.0
//! The hot index: the current segment of the log in a SQLite database.
//!
//! The table `rows` has every row of the current segment, and the view `latest`
//! only the ones that were not replaced. Everything in it can be derived from
//! the log, and is, each time the spine is opened. So whatever happens to this
//! file cannot change what the control plane believes.
//!
//! Readers get connections that are read-only twice over: the file is opened for
//! reading, and `PRAGMA query_only` is set.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ivm_proto::LedgerHead;
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::cold::{self, Appended, Cold, Opened, Put};
use super::{Result, Unmeasurable};

const FILE: &str = "hot.sqlite";
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the index may be behind the log before readers give up. A writer
/// needs a moment between the two.
const LAG: Duration = Duration::from_secs(2);

/// Whatever is there by these names goes first, as it may be something else than this.
const TABLES: &str = "
DROP VIEW IF EXISTS latest;
DROP TABLE IF EXISTS rows;
DROP TABLE IF EXISTS meta;
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE rows (
    seq INTEGER NOT NULL,
    n INTEGER NOT NULL,
    at_unix_ms INTEGER NOT NULL,
    stream TEXT NOT NULL,
    key TEXT NOT NULL,
    body TEXT NOT NULL,
    carried_from INTEGER,
    PRIMARY KEY (seq, n)
) WITHOUT ROWID;
CREATE INDEX by_key ON rows (stream, key, seq, n);
CREATE VIEW latest AS
SELECT seq, at_unix_ms, stream, key, body, carried_from FROM rows AS r
WHERE body != 'null' AND NOT EXISTS (
    SELECT 1 FROM rows AS later
    WHERE later.stream = r.stream AND later.key = r.key
      AND (later.seq, later.n) > (r.seq, r.n)
);";

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn sql(e: rusqlite::Error) -> Unmeasurable {
    Unmeasurable(format!("index: {e}"))
}

/// The last transaction that the index has, or `None` if there is no index that
/// could be read.
pub(super) fn last_indexed(dir: &Path) -> Option<LedgerHead> {
    let connection = connect_read_only(dir).ok()?;
    head(&connection).ok()
}

fn connect_read_only(dir: &Path) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path(dir), flags)?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.pragma_update(None, "query_only", true)?;
    Ok(connection)
}

fn meta(connection: &Connection, key: &str) -> rusqlite::Result<String> {
    let query = "SELECT value FROM meta WHERE key = ?1";
    connection.query_row(query, [key], |row| row.get(0))
}

fn number(connection: &Connection, key: &str) -> Result<u64> {
    let value = meta(connection, key).map_err(sql)?;
    let number = value.parse();
    number.map_err(|_| Unmeasurable(format!("index: {key} is {value:?}")))
}

fn head(connection: &Connection) -> Result<LedgerHead> {
    // In one statement, as a transaction may be committed between two.
    let query = "SELECT s.value, h.value FROM meta AS s, meta AS h
                 WHERE s.key = 'head_seq' AND h.key = 'head_hash'";
    let (seq, hash): (String, String) = connection
        .query_row(query, [], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(sql)?;
    Ok(LedgerHead {
        seq: seq
            .parse()
            .map_err(|_| Unmeasurable(format!("index: head_seq is {seq:?}")))?,
        hash: hash
            .parse()
            .map_err(|_| Unmeasurable(format!("index: head_hash is {hash:?}")))?,
    })
}

/// The writer's connection.
pub(super) struct Hot(Connection);

impl Hot {
    /// Make the index anew from the log.
    pub(super) fn rebuild(dir: &Path, opened: &Opened) -> Result<Self> {
        let fill = || -> Result<Self> {
            let mut hot = Self::connect(dir).map_err(sql)?;
            hot.write(&opened.cold, |tx| {
                tx.execute_batch(TABLES)?;
                for record in &opened.records {
                    insert(tx, record.seq, record.at_unix_ms, &record.puts)?;
                }
                Ok(())
            })?;
            Ok(hot)
        };
        fill().or_else(|_| {
            // It is not a database, or one of another layout. Nothing is lost.
            for suffix in ["", "-wal", "-shm"] {
                let mut path = path(dir).into_os_string();
                path.push(suffix);
                let _ = fs::remove_file(path);
            }
            fill()
        })
    }

    fn connect(dir: &Path) -> rusqlite::Result<Self> {
        let connection = Connection::open(path(dir))?;
        connection.busy_timeout(BUSY_TIMEOUT)?;
        // Readers do not block the writer. What a crash loses is in the log.
        connection.pragma_update(None, "journal_mode", "wal")?;
        connection.pragma_update(None, "synchronous", "off")?;
        Ok(Self(connection))
    }

    fn write(
        &mut self,
        cold: &Cold,
        f: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<()>,
    ) -> Result<()> {
        let write = || {
            let tx = self.0.transaction()?;
            f(&tx)?;
            let head = cold.head();
            for (key, value) in [
                ("schema", cold::SCHEMA.to_owned()),
                ("segment", cold.segment().to_string()),
                ("segment_len", cold.len().to_string()),
                ("first_seq", cold.first_seq().to_string()),
                ("head_seq", head.seq.to_string()),
                ("head_hash", head.hash.to_string()),
            ] {
                tx.execute("REPLACE INTO meta VALUES (?1, ?2)", [key, &value])?;
            }
            tx.commit()
        };
        write().map_err(sql)
    }

    pub(super) fn append(&mut self, record: &Appended, puts: &[Put], cold: &Cold) -> Result<()> {
        self.write(cold, |tx| insert(tx, record.seq, record.at_unix_ms, puts))
    }

    /// Replace everything by the start of a new segment.
    pub(super) fn restart(&mut self, record: &Appended, puts: &[Put], cold: &Cold) -> Result<()> {
        self.write(cold, |tx| {
            tx.execute("DELETE FROM rows", [])?;
            insert(tx, record.seq, record.at_unix_ms, puts)
        })
    }
}

fn insert(tx: &Transaction<'_>, seq: u64, at: u64, puts: &[Put]) -> rusqlite::Result<()> {
    let mut insert = tx.prepare_cached("INSERT INTO rows VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
    for (n, put) in puts.iter().enumerate() {
        insert.execute(params![
            seq as i64,
            n as i64,
            at as i64,
            put.stream,
            put.key,
            put.body.to_string(),
            put.carried_from.map(|seq| seq as i64),
        ])?;
    }
    Ok(())
}

/// A row, as the index has it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IndexedRow {
    pub seq: u64,
    pub at_unix_ms: u64,
    pub stream: String,
    pub key: String,
    /// `null` if this row deletes an earlier one.
    pub body: Value,
}

/// What happened after some transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Changes {
    pub rows: Vec<IndexedRow>,
    /// Pass this next time.
    pub next_seq: u64,
    /// Some rows in between are only in older segments of the log by now, or were there before
    /// this log was, or the cursor is not one of this log. Read the current state again instead of relying on changes.
    pub incomplete: bool,
}

/// A read-only view of the state, for any process of the same user.
pub struct Reader {
    dir: PathBuf,
    connection: Connection,
}

impl Reader {
    /// `dir` is that of the spine.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        let connection = connect_read_only(&dir).map_err(sql)?;
        Ok(Self { dir, connection })
    }

    /// Fail unless the index has all that the log has.
    fn check_current(&self) -> Result<()> {
        match self.catch_up(Instant::now() + LAG)? {
            None => Ok(()),
            Some(behind) => Err(behind),
        }
    }

    /// Wait until the index has all that the log has. If it has not at `deadline`, returns
    /// what is missing. Fails if it never will.
    fn catch_up(&self, deadline: Instant) -> Result<Option<Unmeasurable>> {
        loop {
            let schema = match meta(&self.connection, "schema") {
                Err(e) if e.sqlite_error_code() == Some(ErrorCode::DatabaseBusy) => {
                    // It has waited for as long as it may.
                    return Ok(Some(sql(e)));
                }
                schema => schema.map_err(sql)?,
            };
            if schema != cold::SCHEMA {
                return Err(Unmeasurable::at(&self.dir, "unsupported index schema"));
            }
            let log = cold::position(&self.dir)?;
            let index = (
                number(&self.connection, "segment")?,
                number(&self.connection, "segment_len")?,
            );
            if index == log {
                return Ok(None);
            }
            // Check again after reading the index to distinguish a concurrent
            // append from a truncation of the authoritative log.
            if index > log && index > cold::position(&self.dir)? {
                return Err(Unmeasurable::at(&self.dir, "index is ahead of the log"));
            }
            if Instant::now() >= deadline {
                return Ok(Some(Unmeasurable::at(
                    &self.dir,
                    format!("the index is behind the log: {index:?}, not {log:?}"),
                )));
            }
            std::thread::sleep(
                Duration::from_millis(5).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }

    pub fn head(&self) -> Result<LedgerHead> {
        self.check_current()?;
        head(&self.connection)
    }

    /// Resolve a flight role and read its body under the same collection
    /// guard, even for viewers running in another process.
    pub fn flight_blob(&self, key: &str, role: &str) -> Result<Vec<u8>> {
        use crate::engine::model::stream::FLIGHT;
        let blobs = self.dir.with_file_name("cas").join("blobs");
        let _guard = crate::cas::reader_guard(&blobs).map_err(|e| Unmeasurable::at(&blobs, e))?;
        let row = self
            .get(FLIGHT, key)?
            .ok_or_else(|| Unmeasurable("missing flight".into()))?;
        let flight: crate::cas::FlightRecord = super::decode(FLIGHT, key, &row.body)?;
        let blob = flight
            .blobs
            .get(role)
            .ok_or_else(|| Unmeasurable("missing flight role".into()))?;
        let body = crate::cas::Cas::read_body(&blobs, blob.body.sha256)
            .map_err(|e| Unmeasurable(e.to_string()))?;
        if body.len() as u64 != blob.body.size_bytes {
            return Err(Unmeasurable("flight size mismatch".into()));
        }
        Ok(body)
    }

    /// The current row for `key`.
    pub fn get(&self, stream: &str, key: &str) -> Result<Option<IndexedRow>> {
        self.check_current()?;
        let query = "SELECT seq, at_unix_ms, stream, key, body FROM latest
                     WHERE stream = ?1 AND key = ?2";
        let row = self
            .connection
            .query_row(query, [stream, key], raw_row)
            .optional()
            .map_err(sql)?;
        row.map(parse_row).transpose()
    }

    /// All current rows of `stream`, by key.
    pub fn list(&self, stream: &str) -> Result<Vec<IndexedRow>> {
        self.check_current()?;
        let query = "SELECT seq, at_unix_ms, stream, key, body FROM latest
                     WHERE stream = ?1 ORDER BY key";
        self.rows(query, params![stream])
    }

    /// All current rows, by stream and key.
    pub(super) fn all(&self) -> Result<Vec<IndexedRow>> {
        self.check_current()?;
        let query = "SELECT seq, at_unix_ms, stream, key, body FROM latest ORDER BY stream, key";
        self.rows(query, params![])
    }

    /// Every row that there is, in the order of the log, and which transaction it was carried
    /// from, if it was.
    pub(super) fn history(&self) -> Result<Vec<(IndexedRow, Option<u64>)>> {
        self.check_current()?;
        let query = "SELECT seq, at_unix_ms, stream, key, body, carried_from FROM rows
                     ORDER BY seq, n";
        let mut statement = self.connection.prepare_cached(query).map_err(sql)?;
        let rows = statement
            .query_map([], |row| Ok((raw_row(row)?, row.get::<_, Option<i64>>(5)?)))
            .map_err(sql)?;
        rows.map(|row| {
            let (row, carried_from) = row.map_err(sql)?;
            Ok((parse_row(row)?, carried_from.map(|seq| seq as u64)))
        })
        .collect()
    }

    /// The first transaction that the index has, before which changes are incomplete.
    pub(super) fn first_seq(&self) -> Result<u64> {
        number(&self.connection, "first_seq")
    }

    /// What the row for `key` was right after transaction `seq` or, if it was
    /// deleted by then, before that.
    pub fn last_body(&self, stream: &str, key: &str, seq: u64) -> Result<Option<Value>> {
        self.check_current()?;
        self.indexed_last_body(stream, key, seq)
    }

    /// Like [`Self::last_body`], for whoever has checked that the index is current.
    fn indexed_last_body(&self, stream: &str, key: &str, seq: u64) -> Result<Option<Value>> {
        let query = "SELECT body FROM rows
                     WHERE stream = ?1 AND key = ?2 AND seq <= ?3 AND body != 'null'
                     ORDER BY seq DESC, n DESC LIMIT 1";
        let seq = i64::try_from(seq).unwrap_or(i64::MAX);
        let body: Option<String> = self
            .connection
            .query_row(query, params![stream, key, seq], |row| row.get(0))
            .optional()
            .map_err(sql)?;
        let parse = |body: String| {
            serde_json::from_str(&body)
                .map_err(|e| Unmeasurable(format!("index: row {stream}/{key}: {e}")))
        };
        body.map(parse).transpose()
    }

    /// At most `limit` transactions after `seq`, as far as they were not only
    /// copies from an older segment.
    pub fn changes(&self, seq: u64, limit: u32) -> Result<Changes> {
        self.check_current()?;
        self.at_once(|| self.indexed_changes(seq, limit))
    }

    /// Like [`Self::changes`], for somebody who does not wait beyond `deadline`. Returns
    /// `None` if the index is still behind the log then.
    #[cfg(test)]
    pub(super) fn changes_by(
        &self,
        seq: u64,
        limit: u32,
        deadline: Instant,
    ) -> Result<Option<Changes>> {
        let changes = self.changes_with_last_bodies_by(seq, limit, deadline)?;
        Ok(changes.map(|(changes, _)| changes))
    }

    /// Like [`Self::changes`], for somebody who does not wait beyond `deadline`. For each row
    /// that deletes another one, there is also what [`Self::last_body`] has for it. Both are
    /// of the same moment, as the segment with the bodies may be replaced at any time. Returns
    /// `None` if the index is still behind the log at `deadline`.
    pub(crate) fn changes_with_last_bodies_by(
        &self,
        seq: u64,
        limit: u32,
        deadline: Instant,
    ) -> Result<Option<(Changes, Vec<Option<Value>>)>> {
        let now = Instant::now();
        let until = deadline.max(now).min(now + LAG);
        self.connection.busy_timeout(until - now).map_err(sql)?;
        match self.catch_up(until)? {
            None => self.at_once(|| {
                let changes = self.indexed_changes(seq, limit)?;
                let last_body = |row: &IndexedRow| match row.body {
                    Value::Null => self.indexed_last_body(&row.stream, &row.key, row.seq),
                    _ => Ok(None),
                };
                let bodies = changes.rows.iter().map(last_body).collect::<Result<_>>()?;
                Ok(Some((changes, bodies)))
            }),
            // Then something is wrong, however much time there is.
            Some(behind) if until < deadline => Err(behind),
            Some(_) => Ok(None),
        }
    }

    /// Let everything that `read` reads be of the same moment.
    fn at_once<T>(&self, read: impl FnOnce() -> Result<T>) -> Result<T> {
        let _until_the_end = self.connection.unchecked_transaction().map_err(sql)?;
        read()
    }

    fn indexed_changes(&self, seq: u64, limit: u32) -> Result<Changes> {
        // Before the rows, so that all up to this one are in there.
        let head = number(&self.connection, "head_seq")?;
        if seq > head {
            // It is from a longer log than this one, for instance from before a backup was
            // restored. What it has seen there says nothing about what is here.
            return Ok(Changes {
                rows: Vec::new(),
                next_seq: head,
                incomplete: true,
            });
        }
        let query = "SELECT seq, at_unix_ms, stream, key, body FROM rows
                     WHERE seq > ?1 AND carried_from IS NULL AND seq <= (
                         SELECT max(seq) FROM (
                             SELECT DISTINCT seq FROM rows
                             WHERE seq > ?1 AND carried_from IS NULL ORDER BY seq LIMIT ?2))
                     ORDER BY seq, n";
        let after = i64::try_from(seq).unwrap_or(i64::MAX);
        let rows = self.rows(query, params![after, limit])?;
        let first = number(&self.connection, "first_seq")?;
        // A log that goes on from the state of another one has that in its very first
        // transaction, so whoever starts from there has not seen it.
        let query = "SELECT EXISTS (SELECT 1 FROM rows WHERE carried_from IS NOT NULL)";
        let is_unseen = seq == 0
            && self
                .connection
                .query_row(query, [], |row| row.get::<_, bool>(0))
                .map_err(sql)?;
        let transactions = rows.chunk_by(|a, b| a.seq == b.seq).count();
        let last = rows.last().map_or(seq, |row| row.seq);
        Ok(Changes {
            // If there are no more, then those after the last one were only such copies.
            next_seq: if transactions < limit as usize {
                last.max(head)
            } else {
                last
            },
            rows,
            incomplete: is_unseen || seq.saturating_add(1) < first,
        })
    }

    fn rows(&self, query: &str, params: impl rusqlite::Params) -> Result<Vec<IndexedRow>> {
        let mut statement = self.connection.prepare_cached(query).map_err(sql)?;
        let rows = statement.query_map(params, raw_row).map_err(sql)?;
        rows.map(|row| parse_row(row.map_err(sql)?)).collect()
    }
}

type RawRow = (i64, i64, String, String, String);

fn raw_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
    ))
}

fn parse_row((seq, at_unix_ms, stream, key, body): RawRow) -> Result<IndexedRow> {
    let body = serde_json::from_str(&body)
        .map_err(|e| Unmeasurable(format!("index: row {stream}/{key}: {e}")))?;
    Ok(IndexedRow {
        seq: seq as u64,
        at_unix_ms: at_unix_ms as u64,
        stream,
        key,
        body,
    })
}

#[cfg(test)]
impl Reader {
    /// Try something else than reading.
    pub(super) fn execute(&self, statement: &str) -> rusqlite::Result<usize> {
        self.connection.execute(statement, [])
    }
}
