// SPDX-License-Identifier: Apache-2.0
//! The state spine: what the control plane must not forget.
//!
//! State is a set of rows, each with a stream, a key and a JSON body. A later
//! row replaces an earlier one with the same stream and key. It is stored twice:
//!
//! * The [cold log](cold) is the truth: JSON lines, each a transaction, linked by
//!   SHA-256 and signed with keys that the Secure Enclave seals. It is only ever appended to. When
//!   a segment gets long, the next one starts with a copy of all current rows, and the old
//!   one is kept as it is.
//! * The [hot index](hot) is a SQLite database derived from it, for others to
//!   query while the daemon runs. They get read-only connections.
//!
//! The writer decides on neither of the files, but on the rows it has verified
//! when it opened the log. There is one writer at a time.
//!
//! What cannot be verified is [`Unmeasurable`], never empty.

pub mod backup;
pub mod cold;
mod epoch;
pub use epoch::{EpochReceipt, RestoreDrillReceipt};
pub mod hot;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use ivm_attest::Attestor;
use ivm_proto::{ActionableRefusal, LedgerHead, Sha256Digest, WagError};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};

use cold::{Cold, Put};
use hot::Hot;

/// Segments are not rotated before they have this size.
const ROTATE_BYTES: u64 = 8 << 20;
/// How many levels a body can have. What reads the log takes no more than 127, of which the
/// record around the body needs some, and so does the message that a client gets it in.
const MAX_DEPTH: usize = 100;

/// The state cannot be read, trusted, or written. Whoever needs it has to stop.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unmeasurable: {0}")]
pub struct Unmeasurable(pub String);

impl Unmeasurable {
    fn at(path: &Path, why: impl std::fmt::Display) -> Self {
        Self(format!("{}: {why}", path.display()))
    }
}

impl From<Unmeasurable> for ActionableRefusal {
    fn from(e: Unmeasurable) -> Self {
        Self::unmeasurable(e.0)
    }
}

impl From<Unmeasurable> for WagError {
    fn from(e: Unmeasurable) -> Self {
        Self::Unmeasurable { detail: e.0 }
    }
}

pub type Result<T, E = Unmeasurable> = std::result::Result<T, E>;

/// Stream and key.
type RowId = (String, String);

/// The current rows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Rows {
    entries: BTreeMap<RowId, Row>,
    flights: crate::cas::FlightIndex,
}

#[derive(Debug, Clone, PartialEq)]
struct Row {
    body: Value,
    /// The transaction that wrote it.
    seq: u64,
}

impl Rows {
    fn apply(&mut self, seq: u64, puts: &[Put]) {
        for put in puts {
            let id = (put.stream.clone(), put.key.clone());
            self.flights.apply(&put.stream, &put.key, &put.body);
            if put.body.is_null() {
                self.entries.remove(&id);
            } else {
                let seq = put.carried_from.unwrap_or(seq);
                let body = put.body.clone();
                self.entries.insert(id, Row { body, seq });
            }
        }
    }

    fn get(&self, stream: &str, key: &str) -> Option<&Value> {
        // Short, and only to look something up.
        let id = (stream.to_owned(), key.to_owned());
        self.entries.get(&id).map(|row| &row.body)
    }

    fn list<'a>(&'a self, stream: &'a str) -> impl Iterator<Item = (&'a str, &'a Value)> {
        self.list_from(stream, "")
    }

    fn list_from<'a>(
        &'a self,
        stream: &'a str,
        first: &str,
    ) -> impl Iterator<Item = (&'a str, &'a Value)> + use<'a> {
        self.entries
            .range((stream.to_owned(), first.to_owned())..)
            .take_while(move |((s, _), _)| s == stream)
            .map(|((_, key), row)| (key.as_str(), &row.body))
    }

    /// A digest of all rows, whichever way they came about.
    pub fn digest(&self) -> Sha256Digest {
        let mut hasher = Sha256::new();
        for ((stream, key), row) in &self.entries {
            for field in [stream, key, &row.body.to_string()] {
                hasher.update((field.len() as u64).to_le_bytes());
                hasher.update(field);
            }
        }
        Sha256Digest(hasher.finalize().into())
    }

    /// Everything, to start the next segment with.
    fn carry(&self) -> Vec<Put> {
        let put = |((stream, key), row): (&RowId, &Row)| Put {
            stream: stream.clone(),
            key: key.clone(),
            body: row.body.clone(),
            carried_from: Some(row.seq),
        };
        self.entries.iter().map(put).collect()
    }
}

fn decode<T: DeserializeOwned>(stream: &str, key: &str, body: &Value) -> Result<T> {
    T::deserialize(body)
        .map_err(|e| Unmeasurable(format!("row {stream}/{key} is not understood: {e}")))
}

/// Whether arrays and objects are nested in `value` no deeper than `levels`.
fn fits(value: &Value, levels: usize) -> bool {
    match value {
        Value::Array(items) => levels > 0 && items.iter().all(|v| fits(v, levels - 1)),
        Value::Object(fields) => levels > 0 && fields.values().all(|v| fits(v, levels - 1)),
        _ => true,
    }
}

/// A read-decide-write sequence that nothing can come in between.
pub struct Tx<'a> {
    head: LedgerHead,
    epoch: u64,
    key: &'a Arc<Attestor>,
    rows: &'a Rows,
    changed: Rows,
    puts: Vec<Put>,
}

impl Tx<'_> {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn flights(&self) -> Result<&crate::cas::FlightIndex> {
        self.rows.flights.checked()
    }

    // Read an immutable prefix in short pages, releasing the writer between
    // them. The upper bound is fixed at authorization time.
    pub(crate) fn flight_page(
        &self,
        first: &str,
        end: &str,
    ) -> Result<Vec<(String, crate::cas::FlightRecord)>> {
        use crate::engine::model::stream::FLIGHT;
        self.rows
            .list_from(FLIGHT, first)
            .take_while(|(key, _)| *key < end)
            .take(64)
            .map(|(key, body)| Ok((key.to_owned(), decode(FLIGHT, key, body)?)))
            .collect()
    }

    pub(crate) fn pending_pins(&self) -> impl Iterator<Item = Sha256Digest> + '_ {
        self.changed.flights.required()
    }

    // A restore under new host keys can restart the physical log at zero.
    // Flight and pruning rows must still sort after all carried references.
    pub(crate) fn next_position(&self) -> (u64, usize) {
        (
            self.head.seq.max(self.rows.flights.last) + 1,
            self.puts.len(),
        )
    }

    /// The committed state at the start of this transaction.
    pub(crate) fn snapshot(&self) -> (LedgerHead, Sha256Digest) {
        (self.head, self.rows.digest())
    }

    /// The keys of this host, to seal what is about to be written.
    pub fn sealer(&self) -> Arc<Attestor> {
        self.key.clone()
    }

    pub fn get<T: DeserializeOwned>(&self, stream: &str, key: &str) -> Result<Option<T>> {
        // Deletions are in `puts`, but not in `changed`.
        let written = |p: &&Put| p.stream == stream && p.key == key;
        let body = match self.puts.iter().rfind(written) {
            Some(_) => self.changed.get(stream, key),
            None => self.rows.get(stream, key),
        };
        body.map(|body| decode(stream, key, body)).transpose()
    }

    /// All rows of a stream, by key.
    pub fn list<T: DeserializeOwned>(&self, stream: &str) -> Result<Vec<T>> {
        let mut bodies: BTreeMap<&str, &Value> = self.rows.list(stream).collect();
        for put in self.puts.iter().filter(|p| p.stream == stream) {
            if put.body.is_null() {
                bodies.remove(&*put.key);
            } else {
                bodies.insert(&put.key, &put.body);
            }
        }
        let decode = |(key, body)| decode(stream, key, body);
        bodies.into_iter().map(decode).collect()
    }

    /// The keys in a stream that start with `prefix`.
    pub fn keys(&self, stream: &str, prefix: &str) -> Vec<String> {
        let mut keys: std::collections::BTreeSet<&str> = self
            .rows
            .list_from(stream, prefix)
            .map(|(key, _)| key)
            .take_while(|key| key.starts_with(prefix))
            .collect();
        for put in &self.puts {
            if put.stream == stream && put.key.starts_with(prefix) {
                if put.body.is_null() {
                    keys.remove(&*put.key);
                } else {
                    keys.insert(&put.key);
                }
            }
        }
        keys.into_iter().map(Into::into).collect()
    }

    pub fn put(&mut self, stream: &str, key: &str, body: &impl Serialize) -> Result<()> {
        use crate::engine::model::stream;
        if matches!(stream, stream::FLIGHT | stream::PRUNING) {
            let (seq, n) = self.next_position();
            let expected = if stream == stream::FLIGHT {
                format!("{seq:020}/{n:020}")
            } else {
                format!("{seq:020}")
            };
            if key != expected || self.changed.get(stream, key).is_some() {
                return Err(Unmeasurable("flight history is append only".into()));
            }
        }
        let body = serde_json::to_value(body)
            .map_err(|e| Unmeasurable(format!("cannot encode {stream}/{key}: {e}")))?;
        if !fits(&body, MAX_DEPTH) {
            // It could be written, but never read again, and nothing after it.
            let why = format!("{stream}/{key} has more than {MAX_DEPTH} levels");
            return Err(Unmeasurable(why));
        }
        self.push(stream, key, body);
        Ok(())
    }

    pub fn delete(&mut self, stream: &str, key: &str) {
        self.push(stream, key, Value::Null);
    }

    fn push(&mut self, stream: &str, key: &str, body: Value) {
        let put = Put {
            stream: stream.into(),
            key: key.into(),
            body,
            carried_from: None,
        };
        self.changed.apply(0, std::slice::from_ref(&put));
        self.puts.push(put);
    }
}

struct Inner {
    cold: Cold,
    hot: Hot,
    rows: Rows,
    /// Set when the files may not be what memory says they are.
    broken: Option<Unmeasurable>,
    rotate_at: u64,
    #[cfg(test)]
    fail_write: bool,
}

/// The writer's handle. See the [module](self) for what it writes.
pub struct Spine {
    pub last_hot_rebuild_ms: Option<u64>,
    pub hot_rebuild_rows: usize,
    dir: PathBuf,
    inner: Mutex<Inner>,
    // The notification lock is never held over backup, signing or disk I/O.
    events: Mutex<Events>,
    changed: Condvar,
    available: Condvar,
    // Drop last so the log and SQLite index close before the next writer starts.
    _lock: WriterLock,
}

struct WriterLock(File);

impl Drop for WriterLock {
    fn drop(&mut self) {
        // A concurrent process launch can retain a duplicate until exec.
        // Closing our descriptor alone would leave the lock held until then.
        let _ = self.0.unlock();
    }
}

struct Events {
    seq: u64,
    ending: bool,
    broken: Option<Unmeasurable>,
}

/// Publish the head and wake timed readers on every writer exit, including unwind.
struct Writer<'a> {
    spine: &'a Spine,
    guard: Option<MutexGuard<'a, Inner>>,
}

impl std::ops::Deref for Writer<'_> {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        self.guard.as_deref().expect("writer is held")
    }
}

impl std::ops::DerefMut for Writer<'_> {
    fn deref_mut(&mut self) -> &mut Inner {
        self.guard.as_deref_mut().expect("writer is held")
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        let mut events = self
            .spine
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let seq = self.cold.head().seq;
        if events.seq != seq || events.broken != self.broken {
            events.seq = seq;
            events.broken.clone_from(&self.broken);
            self.spine.changed.notify_all();
        }
        drop(self.guard.take());
        self.spine.available.notify_all();
    }
}

impl Spine {
    /// Start a new spine in `dir`, which must not exist.
    pub fn create(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        if dir.exists() {
            return Err(Unmeasurable::at(dir, "exists already"));
        }
        let io = |e: io::Error| Unmeasurable::at(dir, e);
        // Complete, or not there at all.
        let parent = match dir.parent() {
            Some(parent) if parent != Path::new("") => parent,
            _ => Path::new("."),
        };
        let staging = tempfile::Builder::new()
            .prefix(".spine-")
            .tempdir_in(parent)
            .map_err(io)?;
        fs::set_permissions(staging.path(), Permissions::from_mode(0o700)).map_err(io)?;
        File::create(staging.path().join("LOCK")).map_err(io)?;
        cold::create(staging.path())?;
        fs::rename(staging.path(), dir).map_err(io)?;
        sync_dir(parent).map_err(io)?;
        Self::open(dir)
    }

    /// Open an existing spine, after verifying the current segment of its log.
    /// Fails if another process has it open.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_budget(dir.as_ref(), Duration::from_secs(60))
    }

    fn open_with_budget(dir: &Path, rebuild_limit: Duration) -> Result<Self> {
        let dir = dir.to_path_buf();
        let lock = OpenOptions::new()
            .write(true)
            .open(dir.join("LOCK"))
            .map_err(|e| Unmeasurable::at(&dir, format!("not a spine: {e}")))?;
        lock.try_lock()
            .map_err(|e| Unmeasurable::at(&dir, format!("in use by another process: {e}")))?;
        let lock = WriterLock(lock);

        let started = Instant::now();
        let missing = !dir
            .join("hot.sqlite")
            .try_exists()
            .map_err(|e| Unmeasurable::at(&dir, e))?;
        let indexed = hot::last_indexed(&dir);
        let opened = Cold::open(&dir)?;
        opened.rows.flights.checked()?;
        // The index is written after the log. If it knows more, then the log has
        // lost records that were already acknowledged.
        if let Some(indexed) = indexed {
            opened.cold.check_contains(&indexed)?;
        }
        // A signed Continue-As-New checkpoint is a replay boundary. Restore
        // drills and verify_history still verify every archived epoch.
        if missing && opened.cold.epoch() == 1 && verify_history(&dir)? != opened.cold.head() {
            return Err(Unmeasurable::at(&dir, "inconsistent Cold history"));
        }
        let hot = Hot::rebuild(&dir, &opened)?;
        let elapsed = started.elapsed();
        if missing && elapsed > rebuild_limit {
            // Close SQLite before unlinking the index and its sidecars. Keep
            // LOCK until the next opener is guaranteed to repeat the check.
            drop(hot);
            for name in ["hot.sqlite", "hot.sqlite-wal", "hot.sqlite-shm"] {
                let path = dir.join(name);
                if let Err(e) = fs::remove_file(&path)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    return Err(Unmeasurable::at(&path, e));
                }
            }
            sync_dir(&dir).map_err(|e| Unmeasurable::at(&dir, e))?;
            return Err(Unmeasurable::at(
                &dir,
                format!(
                    "Cold replay exceeded the {} second budget",
                    rebuild_limit.as_secs()
                ),
            ));
        }
        let spine = Self {
            last_hot_rebuild_ms: (missing && opened.cold.head().seq > 0)
                .then_some(elapsed.as_millis() as u64),
            hot_rebuild_rows: opened.rows.entries.len(),
            dir,
            events: Mutex::new(Events {
                seq: opened.cold.head().seq,
                ending: false,
                broken: None,
            }),
            available: Condvar::new(),
            inner: Mutex::new(Inner {
                rotate_at: rotation_threshold(opened.cold.first_record_len()),
                cold: opened.cold,
                hot,
                rows: opened.rows,
                broken: None,
                #[cfg(test)]
                fail_write: false,
            }),
            changed: Condvar::new(),
            _lock: lock,
        };
        Ok(spine)
    }

    #[cfg(test)]
    pub(crate) fn fail_next_write(&self) {
        self.lock().fail_write = true;
    }

    /// Fail the SQLite insert for a specific future cold record. Rebuilding
    /// the index drops the trigger together with the old rows table.
    #[cfg(test)]
    pub(crate) fn fail_index_after(&self, writes: u64) {
        let seq = self.head().seq + writes + 1;
        let db = rusqlite::Connection::open(self.dir.join("hot.sqlite")).unwrap();
        db.execute_batch(&format!(
            "CREATE TRIGGER fail_insert BEFORE INSERT ON rows WHEN NEW.seq = {seq}
             BEGIN SELECT RAISE(ABORT, 'injected index failure'); END;"
        ))
        .unwrap();
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn lock(&self) -> Writer<'_> {
        Writer {
            spine: self,
            guard: Some(self.inner.lock().unwrap_or_else(PoisonError::into_inner)),
        }
    }

    /// A zero timeout still permits an immediate read. Never block on the
    /// writer while holding the notification lock (the reverse lock order).
    pub(crate) fn read_by<T>(
        &self,
        deadline: Instant,
        read: impl FnOnce(&mut Tx<'_>) -> Result<T>,
    ) -> Result<Option<T>> {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let guard = loop {
            if let Some(e) = &events.broken {
                return Err(e.clone());
            }
            match self.inner.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(e)) => break e.into_inner(),
                Err(TryLockError::WouldBlock) => {}
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || events.ending {
                return Ok(None);
            }
            (events, _) = self
                .available
                .wait_timeout(events, left)
                .unwrap_or_else(PoisonError::into_inner);
        };
        drop(events);
        let inner = Writer {
            spine: self,
            guard: Some(guard),
        };
        let mut tx = inner.transaction()?;
        let value = read(&mut tx)?;
        if !tx.puts.is_empty() {
            return Err(Unmeasurable("a timed read cannot write".into()));
        }
        Ok(Some(value))
    }

    /// Run `f`, and write what it has put, all or nothing. Once this returns
    /// `Ok`, that is on the disk. If `f` fails, nothing has changed.
    pub fn transact<T, E: From<Unmeasurable>>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        self.transact_with_recovery(f, drop)
    }

    /// Only an index failure after a durable append returns the decision to
    /// `recover`. Run it outside the lock, and still report the storage error.
    pub(crate) fn transact_with_recovery<T, E: From<Unmeasurable>>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<T, E>,
        recover: impl FnOnce(T),
    ) -> Result<T, E> {
        let mut inner = self.lock();
        let mut tx = inner.transaction()?;
        let result = f(&mut tx)?;
        tx.changed.flights.checked()?;
        let before = tx.head;
        let puts = tx.puts;
        if !puts.is_empty()
            && let Err(error) = inner.write(&puts)
        {
            let committed = inner.cold.head() != before;
            drop(inner);
            if committed {
                recover(result);
            }
            return Err(error.into());
        }
        Ok(result)
    }

    pub fn get<T: DeserializeOwned>(&self, stream: &str, key: &str) -> Result<Option<T>> {
        self.transact(|tx| tx.get(stream, key))
    }

    pub fn list<T: DeserializeOwned>(&self, stream: &str) -> Result<Vec<T>> {
        self.transact(|tx| tx.list(stream))
    }

    /// The keys of this host.
    pub fn sealer(&self) -> Arc<Attestor> {
        self.lock().cold.key().clone()
    }

    /// The last transaction.
    pub fn head(&self) -> LedgerHead {
        self.lock().cold.head()
    }

    pub fn state_digest(&self) -> Sha256Digest {
        self.lock().rows.digest()
    }

    /// Rebuild the running writer from the signed history without dropping
    /// its lock, losing a concurrent write, or resetting event cursors.
    pub fn reload(&self) -> Result<LedgerHead> {
        let mut inner = self.lock();
        let reload = || {
            let head = inner.cold.head();
            if verify_history(&self.dir)? != head
                || cold::position(&self.dir)? != (inner.cold.segment(), inner.cold.len())
            {
                return Err(Unmeasurable("the log changed outside the writer".into()));
            }
            let opened = Cold::open(&self.dir)?;
            if opened.cold.head() != head || opened.rows != inner.rows {
                return Err(Unmeasurable("replay disagrees with live state".into()));
            }
            let hot = Hot::rebuild(&self.dir, &opened)?;
            Ok((opened, hot))
        };
        match reload() {
            Ok((opened, hot)) => {
                inner.hot = hot;
                inner.rows = opened.rows;
                inner.cold = opened.cold;
                inner.broken = None;
                Ok(inner.cold.head())
            }
            Err(error) => {
                inner.broken = Some(error.clone());
                Err(error)
            }
        }
    }

    /// Start a new segment now.
    pub fn rotate(&self) -> Result<()> {
        self.lock().rotate()
    }

    /// Wait for a transaction after `seq`, for at most `timeout`, or until
    /// [`Self::end_waits`]. Returns whether there is one.
    pub fn wait_beyond(&self, seq: u64, timeout: Duration) -> bool {
        let start = Instant::now();
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let (events, _) = self
            .changed
            .wait_timeout_while(events, timeout.saturating_sub(start.elapsed()), |e| {
                !e.ending && e.seq <= seq
            })
            .unwrap_or_else(PoisonError::into_inner);
        events.seq > seq
    }

    /// A future cursor must be reported immediately by the index.
    pub(crate) fn wait_at(&self, seq: u64, deadline: Instant) -> Result<bool> {
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let left = deadline.saturating_duration_since(Instant::now());
        let (events, _) = self
            .changed
            .wait_timeout_while(events, left, |e| {
                !e.ending && e.broken.is_none() && e.seq == seq
            })
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(error) = &events.broken {
            return Err(error.clone());
        }
        Ok(events.seq != seq)
    }

    /// Make all [`Self::wait_beyond`] return, now and from now on.
    pub fn end_waits(&self) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ending = true;
        self.changed.notify_all();
        self.available.notify_all();
    }

    /// Call `f` while nothing can be written, for a consistent copy.
    pub(crate) fn frozen<T>(&self, f: impl FnOnce(&Rows, LedgerHead) -> Result<T>) -> Result<T> {
        let inner = self.lock();
        if let Some(broken) = &inner.broken {
            return Err(broken.clone());
        }
        f(&inner.rows, inner.cold.head())
    }
}

impl Inner {
    fn transaction(&self) -> Result<Tx<'_>> {
        if let Some(error) = &self.broken {
            return Err(error.clone());
        }
        if self.rows.flights.last == u64::MAX || self.cold.head().seq == u64::MAX {
            return Err(Unmeasurable("transaction sequence exhausted".into()));
        }
        Ok(Tx {
            epoch: self.cold.epoch(),
            head: self.cold.head(),
            key: self.cold.key(),
            rows: &self.rows,
            changed: Rows::default(),
            puts: Vec::new(),
        })
    }

    fn write(&mut self, puts: &[Put]) -> Result<()> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_write) {
            return Err(Unmeasurable("injected append failure".into()));
        }
        let record = match self.cold.append(puts) {
            Ok(record) => record,
            Err(e) => {
                // The log has been put back to what it was, or else:
                if !self.cold.is_intact() {
                    self.broken = Some(e.clone());
                }
                return Err(e);
            }
        };
        self.rows.apply(record.seq, puts);
        // From here on it is in the log, whatever becomes of the index.
        let indexed = self.hot.append(&record, puts, &self.cold);
        if let Err(e) = indexed {
            // The next to open the spine builds a new index.
            let why = format!("the index is behind the log: {}", e.0);
            self.broken = Some(Unmeasurable(why.clone()));
            return Err(Unmeasurable(why));
        }
        if self.cold.len() >= self.rotate_at {
            // What was asked for has been done, and this can be repeated.
            let _ = self.rotate();
        }
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        if let Some(broken) = &self.broken {
            return Err(broken.clone());
        }
        self.checkpoint(None)
    }

    fn checkpoint(&mut self, changes: Option<Vec<Put>>) -> Result<()> {
        let mut puts = self.rows.carry();
        let carry = puts.len();
        let rollover = changes.is_some();
        puts.extend(changes.into_iter().flatten());
        let record = self.cold.rotate(&puts, rollover).inspect_err(|error| {
            if !self.cold.is_intact() {
                self.broken = Some(error.clone());
            }
        })?;
        self.rows.apply(record.seq, &puts[carry..]);
        self.rotate_at = rotation_threshold(self.cold.len());
        let indexed = self.hot.restart(&record, &puts, &self.cold);
        indexed.inspect_err(|e| self.broken = Some(e.clone()))
    }
}

/// Twice what the segment starts with, or it would soon be rotated all the time.
fn rotation_threshold(carried: u64) -> u64 {
    ROTATE_BYTES.max(2 * carried)
}

/// Verify all segments of the log in `dir` from the very first record on, also
/// while a daemon is running. Returns the last record.
pub fn verify_history(dir: &Path) -> Result<LedgerHead> {
    cold::verify_history(dir)
}

/// Number and time of a transaction.
type At = (u64, u64);
/// A row of the index, and the transaction that it was carried over from.
type IndexedPut = (hot::IndexedRow, Option<u64>);

/// Verify the log in `dir` like [`verify_history`], and that the index says the same: what
/// its last record is, what the current rows are, and which transaction has written each row.
pub fn verify_index(dir: &Path) -> Result<LedgerHead> {
    let reader = hot::Reader::open(dir)?;
    // A daemon may be writing. What was read before and after a transaction cannot be compared.
    for _ in 0..20 {
        let head = reader.head()?;
        let log = cold::verify_history(dir)?;
        let records = cold::read_records(dir);
        let indexed = reader.all()?;
        let history = reader.history()?;
        let first_seq = reader.first_seq()?;
        if reader.head()? != head {
            continue;
        }
        if log != head {
            let why = format!("the index ends with {head:?}, and the log with {log:?}");
            return Err(Unmeasurable::at(dir, why));
        }
        let records = records?;
        // The view reports the transaction in this segment, including the carry
        // transaction on rotation. Rows::apply tracks the older origin instead.
        let mut latest = BTreeMap::new();
        for record in &records {
            for put in &record.puts {
                let key = (&put.stream, &put.key);
                if put.body.is_null() {
                    latest.remove(&key);
                } else {
                    latest.insert(key, (record.seq, record.at_unix_ms, &put.body));
                }
            }
        }
        let is_same = latest.len() == indexed.len()
            && latest.into_iter().zip(&indexed).all(|((key, row), found)| {
                key == (&found.stream, &found.key)
                    && row == (found.seq, found.at_unix_ms, &found.body)
            });
        if !is_same {
            return Err(Unmeasurable::at(
                dir,
                "the index has other rows than the log",
            ));
        }
        // Whoever follows the changes goes by the positions, also of rows that were replaced.
        let puts = records.iter().flat_map(|record| {
            let at = (record.seq, record.at_unix_ms);
            record.puts.iter().map(move |put| (at, put))
        });
        let is_logged =
            |(((seq, at_unix_ms), put), (row, carried_from)): ((At, &Put), &IndexedPut)| {
                (seq, at_unix_ms, put.carried_from) == (row.seq, row.at_unix_ms, *carried_from)
                    && (&put.stream, &put.key, &put.body) == (&row.stream, &row.key, &row.body)
            };
        let is_same = puts.clone().count() == history.len()
            && puts.zip(&history).all(is_logged)
            && records
                .first()
                .is_some_and(|record| record.seq == first_seq);
        if !is_same {
            let why = "the index has other transactions than the log";
            return Err(Unmeasurable::at(dir, why));
        }
        return Ok(head);
    }
    Err(Unmeasurable::at(dir, "it changes all the time"))
}

pub(crate) fn root(dir: &Path) -> Result<Sha256Digest> {
    cold::root(dir)
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests;
