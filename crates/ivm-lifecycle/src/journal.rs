// SPDX-License-Identifier: Apache-2.0
//! The write-ahead log of the lifecycle manager.
//!
//! Lines of JSON, linked by SHA-256. State is never stored, but derived by applying
//! the events again. Threads share flushes, see [`GroupCommit`]: the order of events
//! is decided when they are [enqueued](Journal::enqueue), and an event is on the disk,
//! with all before it, once [`Journal::wait`] returns.
//!
//! The log is in segments. A new one starts with a copy of the state, and names the
//! last hash of the one before. Before acknowledging a batch we publish its segment,
//! sequence and hash separately. Recovery must find that exact record, even when the
//! surviving lines form a valid chain. Only a torn suffix beyond it is removed. The chain has
//! no key: it shows damage, not forgery by somebody who can write to the directory of
//! the manager.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use ivm_proto::{GroupCommit, GroupStats, LedgerHead, Sha256Digest, Ticket};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// The log cannot be read, trusted, or written. The manager has to stop.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unmeasurable: {0}")]
pub struct Unmeasurable(pub String);

impl Unmeasurable {
    pub(crate) fn at(path: &Path, why: impl std::fmt::Display) -> Self {
        Self(format!("{}: {why}", path.display()))
    }
}

type Result<T, E = Unmeasurable> = std::result::Result<T, E>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<E> {
    seq: u64,
    prev: Sha256Digest,
    event: E,
    // Related changes (e.g. quota settlement and suspension) share one
    // newline. Recovery cannot apply half a transition after a short write.
    #[serde(skip_serializing_if = "Option::is_none")]
    related: Option<Vec<E>>,
    hash: Sha256Digest,
}

/// The line for a record, and its hash.
fn encode<E: Serialize>(after: LedgerHead, event: &E) -> Result<(String, LedgerHead)> {
    encode_transaction(after, event, &[])
}

fn encode_transaction<E: Serialize>(
    after: LedgerHead,
    event: &E,
    rest: &[E],
) -> Result<(String, LedgerHead)> {
    let encode = |e: serde_json::Error| Unmeasurable(format!("cannot encode a record: {e}"));
    let seq = after.seq + 1;
    let body = if rest.is_empty() {
        serde_json::to_string(&(seq, after.hash, event))
    } else {
        serde_json::to_string(&(seq, after.hash, event, rest))
    }
    .map_err(encode)?;
    let hash = Sha256Digest::of(body.as_bytes());
    let record = Record {
        seq,
        prev: after.hash,
        event,
        related: (!rest.is_empty()).then(|| rest.iter().collect()),
        hash,
    };
    let mut line = serde_json::to_string(&record).map_err(encode)?;
    line.push('\n');
    Ok((line, LedgerHead { seq, hash }))
}

const START: LedgerHead = LedgerHead {
    seq: 0,
    hash: Sha256Digest::ZERO,
};

struct Output {
    file: File,
    path: PathBuf,
    len: u64,
}

/// The directory of a log that nobody else may write to. The lock is of the directory and
/// not of a segment, since there will be others.
struct Claim(File);

impl Claim {
    fn new(dir: &Path) -> Result<Self> {
        let at = |e: io::Error| Unmeasurable::at(dir, e);
        let file = File::open(dir).map_err(at)?;
        match file.try_lock() {
            Ok(()) => Ok(Self(file)),
            Err(TryLockError::WouldBlock) => {
                Err(Unmeasurable::at(dir, "somebody else writes to this log"))
            }
            Err(TryLockError::Error(e)) => Err(at(e)),
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        // A process that is being started may have a copy of the file for a moment, with
        // which the lock would outlive this one.
        let _ = self.0.unlock();
    }
}

pub struct Journal {
    dir: PathBuf,
    segment: u64,
    /// Of what was enqueued.
    head: Mutex<LedgerHead>,
    output: Mutex<Output>,
    group: GroupCommit<(String, LedgerHead), Result<()>>,
    broken: Mutex<Option<Unmeasurable>>,
    /// The last field, so that it is given up after the output is closed.
    _claim: Claim,
}

/// What was found in a log.
pub struct Opened<E> {
    pub journal: Journal,
    /// Those of the last segment.
    pub events: Vec<E>,
    /// Bytes of a record that was cut off.
    pub torn: u64,
}

fn segment_path(dir: &Path, segment: u64) -> PathBuf {
    dir.join(format!("{segment:06}.jsonl"))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Verify a segment. Returns its events, its head and its length without what a crash
/// has cut off.
fn read<E: Serialize + DeserializeOwned>(
    path: &Path,
    mut head: LedgerHead,
    mut anchor: Option<LedgerHead>,
) -> Result<(Vec<E>, LedgerHead, u64)> {
    let bytes = fs::read(path).map_err(|e| Unmeasurable::at(path, e))?;
    let complete = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |n| n + 1);
    let text =
        str::from_utf8(&bytes[..complete]).map_err(|_| Unmeasurable::at(path, "it is not text"))?;

    let mut events = Vec::new();
    for (n, line) in text.split_inclusive('\n').enumerate() {
        let bad = |why: &str| Unmeasurable::at(path, format!("line {}: {why}", n + 1));
        let record: Record<E> = serde_json::from_str(line).map_err(|e| bad(&e.to_string()))?;
        let rest = record.related.unwrap_or_default();
        let (expected, next) = encode_transaction(head, &record.event, &rest)?;
        if expected != line {
            return Err(bad("the hash chain is broken"));
        }
        head = next;
        if anchor == Some(head) {
            anchor = None;
        }
        events.push(record.event);
        events.extend(rest);
    }
    if let Some(missing) = anchor {
        let why = format!("acknowledged record {} is missing or replaced", missing.seq);
        return Err(Unmeasurable::at(path, why));
    }
    Ok((events, head, complete as u64))
}

/// Older journals have only a segment number here, or no marker at all.
const LAST: &str = "last";

struct Segments {
    last: u64,
    anchor: Option<(u64, LedgerHead)>,
}

fn noted_last(dir: &Path) -> Result<(u64, Option<LedgerHead>)> {
    let path = dir.join(LAST);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((1, None)),
        Err(e) => return Err(Unmeasurable::at(&path, e)),
    };
    let bad = || Unmeasurable::at(&path, "invalid journal head");
    let line = text.strip_suffix('\n').ok_or_else(bad)?;
    let mut fields = line.split(' ');
    let segment = fields.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    if segment == 0 {
        return Err(bad());
    }
    let Some(seq) = fields.next() else {
        return Ok((segment, None));
    };
    let seq = seq.parse().map_err(|_| bad())?;
    let hash = fields.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    if seq == 0 || fields.next().is_some() {
        return Err(bad());
    }
    Ok((segment, Some(LedgerHead { seq, hash })))
}

/// Publish only after syncing the segment. The caller must sync the directory
/// after the rename and must never truncate the segment if that sync fails.
fn publish_last(dir: &Path, last: u64, head: LedgerHead) -> io::Result<()> {
    let staged = dir.join("last-next");
    match fs::remove_file(&staged) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    create(&staged, &format!("{last} {} {}\n", head.seq, head.hash))?;
    fs::rename(&staged, dir.join(LAST))
}

/// The number of segments in `dir`, of which none may be missing.
fn last_segment(dir: &Path) -> Result<Segments> {
    let io = |e: io::Error| Unmeasurable::at(dir, e);
    // Before looking for them, since there can be another one meanwhile.
    let (noted, head) = noted_last(dir)?;
    let mut segments = Vec::new();
    for entry in fs::read_dir(dir).map_err(io)? {
        let name = entry.map_err(io)?.file_name();
        let number = name.to_str().and_then(|n| n.strip_suffix(".jsonl"));
        segments.extend(number.and_then(|n| n.parse::<u64>().ok()));
    }
    segments.sort_unstable();
    let last = segments.len() as u64;
    if last == 0 || segments != (1..=last).collect::<Vec<_>>() {
        return Err(Unmeasurable::at(dir, "segments of the log are missing"));
    }
    if noted > last {
        let why = format!("the log had {noted} segments, and {last} are left");
        return Err(Unmeasurable::at(dir, why));
    }
    Ok(Segments {
        last,
        anchor: head.map(|head| (noted, head)),
    })
}

/// Verify the segments up to `last`, and how they are linked. `sealed` gets the events of
/// those before it, and what [`read`] says of the last one is returned.
fn read_all<E: Serialize + DeserializeOwned>(
    dir: &Path,
    segments: &Segments,
    mut sealed: impl FnMut(Vec<E>),
) -> Result<(Vec<E>, LedgerHead, u64)> {
    let last = segments.last;
    let anchor = |segment| {
        segments
            .anchor
            .and_then(|(number, head)| (number == segment).then_some(head))
    };
    let mut previous = START;
    for segment in 1..last {
        let path = segment_path(dir, segment);
        let (events, next, len) = read::<E>(&path, previous, anchor(segment))?;
        let size = fs::metadata(&path).map_err(|e| Unmeasurable::at(&path, e))?;
        if events.is_empty() || size.len() != len {
            return Err(Unmeasurable::at(&path, "incomplete sealed segment"));
        }
        previous = next;
        sealed(events);
    }
    let path = segment_path(dir, last);
    let found = read(&path, previous, anchor(last))?;
    if found.0.is_empty() && last > 1 {
        return Err(Unmeasurable::at(&path, "it does not start with a state"));
    }
    Ok(found)
}

impl Journal {
    /// Open the log in `dir`, or start one if the directory does not exist. Fails as long as
    /// there is another `Journal` for it, in this process or in any other: each would add
    /// records after the same one.
    pub fn open<E: Serialize + DeserializeOwned>(dir: &Path) -> Result<Opened<E>> {
        let io = |e: io::Error| Unmeasurable::at(dir, e);
        if !dir.try_exists().map_err(io)? {
            start(dir).map_err(io)?;
        }
        // Before looking at anything that another one could still change.
        let claim = Claim::new(dir)?;
        let segments = last_segment(dir)?;
        let last = segments.last;
        let path = segment_path(dir, last);
        let (events, head, len) = read_all(dir, &segments, |_: Vec<E>| {})?;
        let at = |e: io::Error| Unmeasurable::at(&path, e);
        let file = OpenOptions::new().append(true).open(&path).map_err(at)?;
        let torn = file.metadata().map_err(at)?.len() - len;
        if torn > 0 {
            file.set_len(len)
                .and_then(|()| file.sync_all())
                .map_err(at)?;
        }
        // A crash can leave complete lines beyond the last published batch.
        // Adopt them (or upgrade an older log) only after syncing them.
        if head != START && segments.anchor != Some((last, head)) {
            file.sync_all().map_err(at)?;
            publish_last(dir, last, head).map_err(io)?;
            sync_dir(dir).map_err(io)?;
        }
        let journal = Self {
            dir: dir.into(),
            segment: last,
            head: Mutex::new(head),
            output: Mutex::new(Output { file, path, len }),
            group: GroupCommit::default(),
            broken: Mutex::new(None),
            _claim: claim,
        };
        Ok(Opened {
            journal,
            events,
            torn,
        })
    }

    /// Add an event. Its place is decided now, but it is only on the disk once
    /// [`Self::wait`] returns.
    pub fn enqueue<E: Serialize>(&self, event: &E) -> Result<Ticket> {
        self.enqueue_transaction(event, &[])
    }

    pub(crate) fn enqueue_transaction<E: Serialize>(
        &self,
        event: &E,
        rest: &[E],
    ) -> Result<Ticket> {
        if let Some(broken) = &*lock(&self.broken) {
            return Err(broken.clone());
        }
        let mut head = lock(&self.head);
        let (line, next) = encode_transaction(*head, event, rest)?;
        *head = next;
        // Still with the lock, so that the lines are in this order as well.
        Ok(self.group.enqueue((line, next)))
    }

    pub fn wait(&self, ticket: Ticket) -> Result<()> {
        self.group.wait(ticket, |batch| {
            // The enqueue head may already include a later, unwritten batch.
            let count = batch.len();
            let head = batch.last().expect("the ticket is in a batch").1;
            let lines: String = batch.into_iter().map(|(line, _)| line).collect();
            let result = self.write(&lines, head);
            vec![result; count]
        })
    }

    fn write(&self, lines: &str, head: LedgerHead) -> Result<()> {
        if let Some(broken) = &*lock(&self.broken) {
            return Err(broken.clone());
        }
        let mut output = lock(&self.output);
        if lines.is_empty() {
            return Ok(());
        }
        let written = output
            .file
            .write_all(lines.as_bytes())
            .and_then(|()| output.file.sync_all())
            .and_then(|()| publish_last(&self.dir, self.segment, head));
        match written {
            Ok(()) => {
                output.len += lines.len() as u64;
                sync_dir(&self.dir).map_err(|e| {
                    let broken = Unmeasurable::at(&self.dir, e);
                    *lock(&self.broken) = Some(broken.clone());
                    broken
                })
            }
            Err(e) => {
                // What others have decided since depends on these events, so there
                // is no way to go on, except from what is on the disk.
                let _ = output.file.set_len(output.len);
                let broken = Unmeasurable::at(&output.path, e);
                *lock(&self.broken) = Some(broken.clone());
                Err(broken)
            }
        }
    }

    /// Start a new segment with `state`, an event that leads to the state that all
    /// events so far have led to. Nobody else may use the journal meanwhile. If there are
    /// no events yet, `state` is the first one of the segment that there is.
    pub fn rotate<E: Serialize>(&mut self, state: &E) -> Result<()> {
        self.rotate_with(state, sync_dir)
    }

    fn rotate_with<E: Serialize>(
        &mut self,
        state: &E,
        sync: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<()> {
        if let Some(broken) = &*lock(&self.broken) {
            return Err(broken.clone());
        }
        // The new segment names the last record, so all have to be in the old one, also
        // those that nobody has waited for yet. This writes nothing itself.
        self.wait(self.group.enqueue((String::new(), self.head())))?;
        if self.is_empty() {
            // A segment without records cannot be followed by another.
            return self.wait(self.enqueue(state)?);
        }
        let head = *lock(&self.head);
        let (line, next) = encode(head, state)?;
        let path = segment_path(&self.dir, self.segment + 1);
        let at = |e: io::Error| Unmeasurable::at(&path, e);
        // Complete, or not there at all.
        let staged = self.dir.join("next");
        let _ = fs::remove_file(&staged);
        let file = create(&staged, &line).map_err(at)?;
        fs::rename(&staged, &path).map_err(at)?;
        if let Err(e) = sync(&self.dir) {
            // The new segment may be there or not after a crash. Whatever is added to the
            // old one now would contradict it.
            let broken = at(e);
            *lock(&self.broken) = Some(broken.clone());
            return Err(broken);
        }
        // Nothing may be added to the new one while its loss would go unnoticed.
        if let Err(e) =
            publish_last(&self.dir, self.segment + 1, next).and_then(|()| sync_dir(&self.dir))
        {
            let broken = Unmeasurable::at(&self.dir, e);
            *lock(&self.broken) = Some(broken.clone());
            return Err(broken);
        }
        *lock(&self.head) = next;
        *lock(&self.output) = Output {
            file,
            path,
            len: line.len() as u64,
        };
        self.segment += 1;
        Ok(())
    }

    /// Bytes in the current segment.
    pub fn len(&self) -> u64 {
        lock(&self.output).len
    }

    /// Whether the current segment contains no bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn head(&self) -> LedgerHead {
        *lock(&self.head)
    }

    /// Nothing gets to the disk until this is dropped.
    #[cfg(test)]
    pub(crate) fn stall(&self) -> impl Sized + '_ {
        lock(&self.output)
    }

    /// Have all writes fail from now on, like on a full disk.
    #[cfg(test)]
    pub(crate) fn break_output(&self) {
        let mut output = lock(&self.output);
        output.file = File::open(&output.path).unwrap();
    }

    pub fn stats(&self) -> GroupStats {
        self.group.stats()
    }
}

/// Make the directory of a log with its first segment: complete, or not there at all, so
/// that one without segments is always damaged.
fn start(dir: &Path) -> io::Result<()> {
    // After the whole name, since logs may differ in what follows the last dot only.
    let mut name = dir.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    let staged = dir.with_file_name(name);
    remove_unfinished(&staged)?;
    fs::create_dir(&staged)?;
    // Until it has its name, so that nobody else takes it for a leftover.
    let _claim = claim_staged(&staged)?;
    create(&segment_path(&staged, 1), "")?;
    fs::rename(&staged, dir)?;
    match dir.parent() {
        Some(parent) if parent != Path::new("") => sync_dir(parent),
        _ => sync_dir(Path::new(".")),
    }
}

fn claim_staged(staged: &Path) -> io::Result<Claim> {
    Claim::new(staged).map_err(|e| io::Error::new(io::ErrorKind::ResourceBusy, e.0))
}

/// Remove what a [`start`] has left that did not get to its end: a directory with nothing
/// but an empty first segment. Anything else there is somebody else's, and stays. So does
/// a log that somebody has open, which may be as empty.
fn remove_unfinished(staged: &Path) -> io::Result<()> {
    let foreign = || {
        let why = format!("{} is in the way, and of no log", staged.display());
        io::Error::new(io::ErrorKind::AlreadyExists, why)
    };
    match fs::symlink_metadata(staged) {
        Ok(found) if found.is_dir() => {}
        Ok(_) => return Err(foreign()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    let _claim = claim_staged(staged)?;
    let first = segment_path(staged, 1);
    let mut has_first = false;
    for entry in fs::read_dir(staged)? {
        let entry = entry?;
        let found = entry.metadata()?;
        if entry.path() != first || !found.is_file() || found.len() > 0 {
            return Err(foreign());
        }
        has_first = true;
    }
    if has_first {
        fs::remove_file(&first)?;
    }
    // Fails if somebody has put something there since.
    fs::remove_dir(staged)
}

fn create(path: &Path, contents: &str) -> io::Result<File> {
    let mut file = OpenOptions::new()
        .append(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    if let Some(dir) = path.parent() {
        sync_dir(dir)?;
    }
    Ok(file)
}

/// Verify all segments in `dir`, and how they are linked. Returns their events, for
/// audits. A log that [`Journal::open`] refuses is refused here too.
pub fn history<E: Serialize + DeserializeOwned>(dir: &Path) -> Result<Vec<E>> {
    let mut all = Vec::new();
    let (events, ..) = read_all(dir, &last_segment(dir)?, |events| all.extend(events))?;
    all.extend(events);
    Ok(all)
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use super::*;

    fn open(dir: &Path) -> Opened<u64> {
        Journal::open(dir).unwrap()
    }

    fn add(journal: &Journal, event: u64) {
        journal.wait(journal.enqueue(&event).unwrap()).unwrap();
    }

    #[test]
    fn branches_that_commit_at_the_same_time_share_flushes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let journal = open(&dir).journal;
        let start = Barrier::new(32);
        thread::scope(|scope| {
            for n in 0..32 {
                let (journal, start) = (&journal, &start);
                scope.spawn(move || {
                    start.wait();
                    for k in 0..8 {
                        add(journal, n * 8 + k);
                        // Acknowledged, so it is in the file. A line that is in the
                        // middle of being written is not complete, which is no error.
                        let events: Vec<u64> = history(journal.dir.as_path()).unwrap();
                        assert!(events.contains(&(n * 8 + k)));
                    }
                });
            }
        });
        let stats = journal.stats();
        assert_eq!(stats.items, 256);
        assert!(stats.batches <= 128, "{stats:?}");
        assert!(stats.largest_batch >= 4, "{stats:?}");
        let mut events = history::<u64>(&dir).unwrap();
        events.sort_unstable();
        assert_eq!(events, (0..256).collect::<Vec<_>>());
    }

    #[test]
    fn a_log_has_one_writer_at_a_time() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let mut first = open(&dir).journal;
        assert!(Journal::open::<u64>(&dir).is_err());
        add(&first, 1);
        // Nor when it has gone on to another segment.
        first.rotate(&2).unwrap();
        assert!(Journal::open::<u64>(&dir).is_err());
        add(&first, 3);
        // Whoever only reads is not kept out.
        assert_eq!(history::<u64>(&dir).unwrap(), [1, 2, 3]);
        drop(first);
        // Control: one after the other.
        let second = open(&dir);
        assert_eq!(second.events, [2, 3]);
        add(&second.journal, 4);
        drop(second);
        assert_eq!(open(&dir).events, [2, 3, 4]);
    }

    #[test]
    fn recovery_requires_the_acknowledged_signal_even_at_a_line_boundary() {
        use crate::model::Event;

        for segment in [1, 2] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("j");
            let mut journal = Journal::open::<Event>(&dir).unwrap().journal;
            let first = Event::Signal("first".into());
            journal.wait(journal.enqueue(&first).unwrap()).unwrap();
            if segment == 2 {
                journal.rotate(&first).unwrap();
            }
            let path = segment_path(&dir, segment);
            let prefix = fs::read(&path).unwrap();
            let head = journal.head();
            let signal = Event::Signal("go".into());
            journal.wait(journal.enqueue(&signal).unwrap()).unwrap();
            drop(journal);
            let good = fs::read(&path).unwrap();
            let other = encode(head, &Event::Signal("no".into())).unwrap().0;
            for damaged in [
                prefix.clone(),
                [prefix.as_slice(), other.as_bytes()].concat(),
            ] {
                fs::write(&path, &damaged).unwrap();
                assert!(history::<Event>(&dir).is_err());
                assert!(Journal::open::<Event>(&dir).is_err());
                assert_eq!(fs::read(&path).unwrap(), damaged);
            }
            fs::write(&path, good).unwrap();
            let opened = Journal::open::<Event>(&dir).unwrap();
            assert_eq!(opened.events, [first, signal]);
            assert_eq!(opened.torn, 0);
        }
    }

    #[test]
    fn a_complete_batch_after_the_marker_is_recovered_and_protected() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let journal = open(&dir).journal;
        add(&journal, 1);
        let path = segment_path(&dir, 1);
        let first = fs::read(&path).unwrap();
        let (line, head) = encode(journal.head(), &2u64).unwrap();
        drop(journal);
        fs::write(&path, [first.as_slice(), line.as_bytes()].concat()).unwrap();
        assert_eq!(history::<u64>(&dir).unwrap(), [1, 2]);
        assert_eq!(open(&dir).events, [1, 2]);
        assert_eq!(noted_last(&dir).unwrap(), (1, Some(head)));
        fs::write(&path, first).unwrap();
        assert!(Journal::open::<u64>(&dir).is_err());
    }

    #[test]
    fn a_failed_marker_write_stops_acknowledgements() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let journal = open(&dir).journal;
        add(&journal, 1);
        let staged = dir.join("last-next");
        fs::create_dir(&staged).unwrap();
        let ticket = journal.enqueue(&2u64).unwrap();
        assert!(journal.wait(ticket).is_err());
        fs::remove_dir(staged).unwrap();
        assert!(journal.enqueue(&3u64).is_err());
        drop(journal);
        assert_eq!(open(&dir).events, [1]);
    }

    #[test]
    fn a_torn_record_is_dropped_and_any_other_damage_is_unmeasurable() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let journal = open(&dir).journal;
        (1..=3).for_each(|n| add(&journal, n));
        drop(journal);
        let path = segment_path(&dir, 1);
        let good = fs::read(&path).unwrap();
        let marker = fs::read(dir.join(LAST)).unwrap();

        fs::write(&path, [&good[..], b"{\"seq\":4,"].concat()).unwrap();
        let opened = open(&dir);
        assert_eq!((opened.events, opened.torn), (vec![1, 2, 3], 9));
        add(&opened.journal, 4);
        drop(opened.journal);
        assert_eq!(open(&dir).events, [1, 2, 3, 4]);

        // Test the chain itself against the marker for the three original lines.
        fs::write(dir.join(LAST), marker).unwrap();
        let lines: Vec<&[u8]> = good.split_inclusive(|&b| b == b'\n').collect();
        let text = String::from_utf8(good.clone()).unwrap();
        let damaged: [(&str, Vec<u8>); 5] = [
            ("event", text.replace("\"event\":2", "\"event\":9").into()),
            ("removed", [lines[0], lines[2]].concat()),
            ("first removed", [lines[1], lines[2]].concat()),
            ("swapped", [lines[1], lines[0], lines[2]].concat()),
            ("spaces", text.replacen(',', ", ", 1).into()),
        ];
        for (what, bytes) in damaged {
            fs::write(&path, bytes).unwrap();
            assert!(Journal::open::<u64>(&dir).is_err(), "{what}");
        }
        fs::remove_file(&path).unwrap();
        assert!(Journal::open::<u64>(&dir).is_err(), "never started anew");
    }

    #[test]
    fn a_first_start_that_was_interrupted_is_made_again() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let staged = tmp.path().join("j.new");
        // The segment cannot be made, as on a full disk: there is no log then.
        fs::write(&staged, "").unwrap();
        assert!(Journal::open::<u64>(&dir).is_err());
        assert!(!dir.exists());
        fs::remove_file(&staged).unwrap();
        // It was killed before, or after it had made the segment.
        for has_segment in [false, true] {
            fs::create_dir(&staged).unwrap();
            if has_segment {
                fs::write(segment_path(&staged, 1), "").unwrap();
            }
            let opened = open(&dir);
            assert!(opened.events.is_empty() && !staged.exists());
            add(&opened.journal, 1);
            drop(opened);
            assert_eq!(open(&dir).events, [1]);
            fs::remove_dir_all(&dir).unwrap();
        }
        // Control: a log that has lost everything is not a new one.
        fs::create_dir(&dir).unwrap();
        assert!(Journal::open::<u64>(&dir).is_err());
    }

    #[test]
    fn a_first_start_removes_nothing_that_is_not_its_own() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("jobs.log");
        let other = tmp.path().join("jobs.log.new");
        fs::create_dir(&other).unwrap();
        for name in ["notes", "000001.jsonl"] {
            fs::write(other.join(name), "x").unwrap();
            assert!(Journal::open::<u64>(&dir).is_err(), "{name}");
            assert_eq!(fs::read(other.join(name)).unwrap(), b"x");
            assert!(!dir.exists());
            fs::remove_file(other.join(name)).unwrap();
        }
        // Control: without anything of others, it starts.
        add(&open(&dir).journal, 1);
        assert_eq!(open(&dir).events, [1]);
    }

    #[test]
    fn a_first_start_leaves_other_logs_alone_that_are_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("jobs.log");
        // It has the same name but for the extension.
        let sibling = tmp.path().join("jobs.new");
        let other = open(&sibling).journal;
        add(&open(&dir).journal, 1);
        add(&other, 2);
        drop(other);
        assert_eq!(open(&sibling).events, [2]);
        assert_eq!(open(&dir).events, [1]);

        // It is just where the first start would be prepared.
        fs::remove_dir_all(&dir).unwrap();
        let staged = tmp.path().join("jobs.log.new");
        let other = open(&staged).journal;
        assert!(Journal::open::<u64>(&dir).is_err());
        assert!(!dir.exists());
        add(&other, 3);
        drop(other);
        assert_eq!(open(&staged).events, [3]);
    }

    #[test]
    fn a_log_can_start_over_before_anything_or_not_all_is_written() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let mut journal = open(&dir).journal;
        assert!(journal.is_empty());
        journal.rotate(&1).unwrap();
        assert!(!journal.is_empty());
        assert_eq!(history::<u64>(&dir).unwrap(), [1]);
        // Nobody has waited for this one yet.
        let ticket = journal.enqueue(&2u64).unwrap();
        journal.rotate(&3).unwrap();
        journal.wait(ticket).unwrap();
        add(&journal, 4);
        drop(journal);
        assert_eq!(open(&dir).events, [3, 4]);
        assert_eq!(history::<u64>(&dir).unwrap(), [1, 2, 3, 4]);
    }

    #[test]
    fn nothing_is_added_if_it_is_not_known_which_segment_is_the_last() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let mut journal = open(&dir).journal;
        add(&journal, 1);
        let fails = |_: &Path| Err(io::Error::other("the disk is gone"));
        assert!(journal.rotate_with(&2, fails).is_err());
        assert!(journal.enqueue(&3u64).is_err());
        assert!(journal.rotate(&3).is_err());
        drop(journal);
        // What is on the disk is still a log.
        assert_eq!(open(&dir).events, [2]);
        assert_eq!(history::<u64>(&dir).unwrap(), [1, 2]);
    }

    #[test]
    fn segments_continue_each_other() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let mut journal = open(&dir).journal;
        (1..=3).for_each(|n| add(&journal, n));
        journal.rotate(&6).unwrap();
        add(&journal, 7);
        let head = journal.head();
        drop(journal);
        let opened = open(&dir);
        assert_eq!(opened.events, [6, 7]);
        assert_eq!(opened.journal.head(), head);
        assert_eq!(history::<u64>(&dir).unwrap(), [1, 2, 3, 6, 7]);
        // An end of the old segment that went missing is noticed.
        let path = segment_path(&dir, 1);
        let text = fs::read_to_string(&path).unwrap();
        let cut = text.lines().take(2).map(|l| format!("{l}\n"));
        fs::write(&path, cut.collect::<String>()).unwrap();
        assert!(history::<u64>(&dir).is_err());
        assert!(Journal::open::<u64>(&dir).is_err());
    }

    #[test]
    fn a_log_without_its_last_segment_is_unmeasurable() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let mut journal = open(&dir).journal;
        add(&journal, 1);
        journal.rotate(&10).unwrap();
        add(&journal, 2);
        drop(journal);
        let last = segment_path(&dir, 2);
        let good = fs::read(&last).unwrap();
        fs::remove_file(&last).unwrap();
        assert!(Journal::open::<u64>(&dir).is_err());
        assert!(history::<u64>(&dir).is_err());
        // Control: with it, nothing is missing.
        fs::write(&last, &good).unwrap();
        assert_eq!(open(&dir).events, [10, 2]);

        // A crash came before it was noted, or the log is older than that. From then on, it is.
        for noted in [None, Some("1\n")] {
            match noted {
                Some(text) => fs::write(dir.join(LAST), text).unwrap(),
                None => fs::remove_file(dir.join(LAST)).unwrap(),
            }
            assert_eq!(history::<u64>(&dir).unwrap(), [1, 10, 2]);
            assert_eq!(open(&dir).events, [10, 2]);
            fs::remove_file(&last).unwrap();
            assert!(Journal::open::<u64>(&dir).is_err());
            fs::write(&last, &good).unwrap();
        }
        // Nobody knows what this one says.
        fs::write(dir.join(LAST), "").unwrap();
        assert!(Journal::open::<u64>(&dir).is_err());
    }

    #[test]
    fn a_history_with_a_gap_or_a_torn_sealed_segment_is_no_history() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let mut journal = open(&dir).journal;
        for n in 1..=3 {
            add(&journal, n);
            if n < 3 {
                journal.rotate(&(n * 10)).unwrap();
            }
        }
        drop(journal);
        assert_eq!(history::<u64>(&dir).unwrap(), [1, 10, 2, 20, 3]);
        // Of the last segment, this is only a write that did not get to its end.
        let torn = |segment| {
            let path = segment_path(&dir, segment);
            let good = fs::read(&path).unwrap();
            fs::write(&path, [&good[..], b"{\"seq\""].concat()).unwrap();
            let read = history::<u64>(&dir);
            fs::write(&path, good).unwrap();
            read
        };
        assert_eq!(torn(3).unwrap().len(), 5);
        assert!(torn(2).is_err());
        fs::remove_file(segment_path(&dir, 2)).unwrap();
        assert!(history::<u64>(&dir).is_err());
        assert!(Journal::open::<u64>(&dir).is_err());
    }

    #[test]
    fn torn_transaction_never_replays_a_partial_transition() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let journal = open(&dir).journal;
        add(&journal, 1);
        let before = fs::read(dir.join(LAST)).unwrap();
        let ticket = journal.enqueue_transaction(&2u64, &[3, 4]).unwrap();
        journal.wait(ticket).unwrap();
        drop(journal);
        assert_eq!(open(&dir).events, [1, 2, 3, 4]);
        let path = segment_path(&dir, 1);
        let good = fs::read_to_string(&path).unwrap();
        fs::write(&path, good.replace("[3,4]", "[3,5]")).unwrap();
        assert!(Journal::open::<u64>(&dir).is_err());
        fs::write(&path, good.trim_end()).unwrap();
        assert!(Journal::open::<u64>(&dir).is_err(), "already acknowledged");
        assert!(history::<u64>(&dir).is_err());
        // A crash before publication leaves the preceding marker in place.
        fs::write(dir.join(LAST), before).unwrap();
        assert_eq!(open(&dir).events, [1]);
    }

    #[test]
    fn after_a_failed_write_nothing_is_acknowledged_any_more() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("j");
        let journal = open(&dir).journal;
        add(&journal, 1);
        // Opened for reading only, so writing fails, like on a full disk.
        let path = segment_path(&dir, 1);
        let working =
            std::mem::replace(&mut lock(&journal.output).file, File::open(&path).unwrap());
        assert!(journal.wait(journal.enqueue(&2u64).unwrap()).is_err());
        lock(&journal.output).file = working;
        assert!(journal.enqueue(&3u64).is_err(), "3 may depend on 2");
        drop(journal);
        assert_eq!(open(&dir).events, [1]);
    }
}
