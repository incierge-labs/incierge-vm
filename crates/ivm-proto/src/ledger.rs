// SPDX-License-Identifier: Apache-2.0
//! Append-only, file-locked WAG budget and grant-state ledger.
//!
//! The file holds one JSON record per line. Each record carries the SHA-256 of
//! its predecessor, and grant state is never stored: it is derived by replaying
//! every record through the same transition function that admitted it. Any
//! record that is torn, altered, reordered or not a legal transition makes the
//! whole ledger [`WagError::Unmeasurable`].
//!
//! Every operation opens the file and holds an advisory `flock(2)` lock (via
//! [`File::lock`]) for its whole read-decide-append sequence, so concurrent
//! processes cannot both spend the same budget. Threads of one process that use
//! clones of one [`WagLedger`] share locks and flushes, see
//! [`GroupCommit`]: what arrives during a flush is decided and written together,
//! one after the other but with one more flush for all of it.
//!
//! Whoever replaces the file by another has to hold the exclusive lock of the old one
//! until that is done. Those that wait for the lock then go on with the new file.
//! Without the lock, a change that is under way is reported as
//! [`WagError::Unmeasurable`] if the file was replaced before it was flushed.
//!
//! The chain is unkeyed. It detects corruption and partial edits, but not a
//! host process that rewrites the file with fresh hashes, nor removal of whole
//! trailing records. Compare [`WagLedger::head`] with a copy kept elsewhere to
//! detect those.
//!
//! For each grant, `spent + reserved <= cost_cap_micro_usd` always holds, where
//! `spent` is direct charges plus the final spend of settled children, and
//! `reserved` is the sum of the caps of unsettled children.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::group::{GroupCommit, GroupStats};
use crate::types::{Sha256Digest, try_random_hex};
use crate::wag::{Reversibility, WagError, WagGrant};

const SCHEMA: &str = "incierge-vm.wag-ledger.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Event {
    Genesis {
        schema: String,
    },
    Grant {
        grant: WagGrant,
        at_unix: u64,
    },
    Charge {
        jti: String,
        micro_usd: u64,
        at_unix: u64,
    },
    Settle {
        jti: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Record {
    seq: u64,
    prev: Sha256Digest,
    event: Event,
    hash: Sha256Digest,
}

impl Record {
    fn new(seq: u64, prev: Sha256Digest, event: Event) -> Result<Self, WagError> {
        let body = to_json(&(seq, prev, &event))?;
        Ok(Self {
            seq,
            prev,
            event,
            hash: Sha256Digest::of(body.as_bytes()),
        })
    }
}

fn to_json(value: &impl Serialize) -> Result<String, WagError> {
    serde_json::to_string(value).map_err(|e| WagError::unmeasurable(format!("encode record: {e}")))
}

/// Current state of one grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GrantStatus {
    pub grant: WagGrant,
    /// Direct charges plus the final spend of settled children.
    pub spent_micro_usd: u64,
    /// Sum of the caps of unsettled children.
    pub reserved_micro_usd: u64,
    pub settled: bool,
}

impl GrantStatus {
    /// Budget that can still be charged or allocated; zero once settled.
    pub fn available_micro_usd(&self) -> u64 {
        if self.settled { 0 } else { self.unused() }
    }

    // `spent + reserved <= cap` is the ledger's invariant, but this may have come from
    // elsewhere. Of a budget that is overdrawn nothing is left.
    fn unused(&self) -> u64 {
        let used = self.spent_micro_usd.saturating_add(self.reserved_micro_usd);
        self.grant.cost_cap_micro_usd.saturating_sub(used)
    }

    /// Fails if the grant is settled or expired.
    pub fn check_usable(&self, now_unix: u64) -> Result<(), WagError> {
        let jti = || self.grant.jti.clone();
        if self.settled {
            Err(WagError::AlreadySettled { jti: jti() })
        } else if now_unix >= self.grant.exp_unix {
            Err(WagError::Expired { jti: jti() })
        } else {
            Ok(())
        }
    }

    fn check_budget(&self, requested: u64) -> Result<(), WagError> {
        let available = self.available_micro_usd();
        if requested > available {
            return Err(WagError::BudgetExceeded {
                requested,
                available,
            });
        }
        Ok(())
    }
}

/// Result of [`WagLedger::settle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SettlementReceipt {
    pub jti: String,
    pub spent_micro_usd: u64,
    /// Unused budget the settlement returned to the parent. For a root grant
    /// this is the unused budget that was closed out.
    pub refunded_micro_usd: u64,
    /// `true` if the grant had been settled earlier. The amounts then describe
    /// that settlement; this call refunded nothing.
    pub already_settled: bool,
}

/// Position of the last record. See the module docs for its use as an anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LedgerHead {
    pub seq: u64,
    pub hash: Sha256Digest,
}

#[derive(Default)]
struct State {
    grants: BTreeMap<String, GrantStatus>,
}

impl State {
    fn get(&self, jti: &str) -> Result<&GrantStatus, WagError> {
        self.grants
            .get(jti)
            .ok_or_else(|| WagError::unmeasurable(format!("grant {jti:?} is not in the ledger")))
    }

    fn get_mut(&mut self, jti: &str) -> Result<&mut GrantStatus, WagError> {
        self.grants
            .get_mut(jti)
            .ok_or_else(|| WagError::unmeasurable(format!("grant {jti:?} is not in the ledger")))
    }

    fn receipt(&self, jti: &str, already_settled: bool) -> Result<SettlementReceipt, WagError> {
        let status = self.get(jti)?;
        Ok(SettlementReceipt {
            jti: jti.into(),
            spent_micro_usd: status.spent_micro_usd,
            refunded_micro_usd: status.unused(),
            already_settled,
        })
    }

    /// The only place where state changes, both for new events and on replay.
    /// All checks precede the first mutation.
    fn apply(&mut self, event: &Event) -> Result<(), WagError> {
        match event {
            Event::Genesis { .. } => {
                return Err(WagError::unmeasurable("genesis record after the start"));
            }
            Event::Grant { grant, at_unix } => {
                if grant.jti.is_empty() {
                    return Err(WagError::InvalidGrant {
                        detail: "empty jti".into(),
                    });
                }
                if self.grants.contains_key(&grant.jti) {
                    return Err(WagError::DuplicateGrant {
                        jti: grant.jti.clone(),
                    });
                }
                let status = GrantStatus {
                    grant: grant.clone(),
                    spent_micro_usd: 0,
                    reserved_micro_usd: 0,
                    settled: false,
                };
                if let Some(parent_jti) = &grant.parent_jti {
                    let parent = self.get_mut(parent_jti)?;
                    parent.check_usable(*at_unix)?;
                    grant.check_narrows(&parent.grant)?;
                    status.check_usable(*at_unix)?;
                    parent.check_budget(grant.cost_cap_micro_usd)?;
                    parent.reserved_micro_usd += grant.cost_cap_micro_usd;
                } else {
                    status.check_usable(*at_unix)?;
                }
                self.grants.insert(grant.jti.clone(), status);
            }
            Event::Charge {
                jti,
                micro_usd,
                at_unix,
            } => {
                let status = self.get_mut(jti)?;
                status.check_usable(*at_unix)?;
                status.check_budget(*micro_usd)?;
                status.spent_micro_usd += micro_usd;
            }
            Event::Settle { jti } => {
                let status = self.get(jti)?;
                if status.settled {
                    return Err(WagError::AlreadySettled { jti: jti.clone() });
                }
                let has_open_child = self
                    .grants
                    .values()
                    .any(|g| !g.settled && g.grant.parent_jti.as_ref() == Some(jti));
                if has_open_child {
                    return Err(WagError::UnsettledChildren { jti: jti.clone() });
                }
                let (cap, spent) = (status.grant.cost_cap_micro_usd, status.spent_micro_usd);
                if let Some(parent_jti) = status.grant.parent_jti.clone() {
                    let parent = self.get_mut(&parent_jti)?;
                    parent.reserved_micro_usd -= cap;
                    parent.spent_micro_usd += spent;
                }
                self.get_mut(jti)?.settled = true;
            }
        }
        Ok(())
    }
}

/// A change that somebody wants to make.
#[derive(Debug, Clone)]
struct Wanted {
    event: Event,
    /// What the grant must permit besides.
    action: Option<(String, Reversibility)>,
}

type Outcome = Result<Option<SettlementReceipt>, WagError>;

/// Handle to a ledger file. It holds no state or lock between calls, so it can
/// be cloned freely and used from several threads or processes.
#[derive(Debug, Clone)]
pub struct WagLedger {
    /// Absolute, so that it stays the same file if the working directory changes.
    path: PathBuf,
    group: Arc<GroupCommit<Wanted, Outcome>>,
    /// A change failed and could not be taken back, so nobody knows what the disk has.
    is_broken: Arc<AtomicBool>,
    /// How often a change found the lock taken, and went on to wait for it.
    #[cfg(test)]
    lock_waits: Arc<std::sync::atomic::AtomicU64>,
}

impl WagLedger {
    /// Create a new ledger. Fails if anything already exists at `path`, so an
    /// existing spend history can never be reset by accident.
    ///
    /// The file is written under a name of its own, and gets this one only once it is
    /// complete. So if that fails, there is nothing at `path` to remove, where somebody
    /// else may have put a file meanwhile, and this can be repeated. Only if the directory
    /// cannot be flushed after that does this fail and leave a ledger, which can be opened.
    pub fn create(path: impl Into<PathBuf>) -> Result<Self, WagError> {
        Self::create_through(path.into(), |file| file)
    }

    /// The start of the ledger is written to what `wrap` makes of the new file.
    fn create_through<T: Tail>(
        path: PathBuf,
        wrap: impl FnOnce(File) -> T,
    ) -> Result<Self, WagError> {
        Self::create_with_nonce(path, wrap, try_random_hex)
    }

    fn create_with_nonce<T: Tail>(
        path: PathBuf,
        wrap: impl FnOnce(File) -> T,
        nonce: impl FnOnce() -> std::io::Result<String>,
    ) -> Result<Self, WagError> {
        let path = absolute(path)?;
        let Some(parent) = path.parent() else {
            return Err(WagError::unmeasurable(format!(
                "create {}: it is not the path of a file",
                path.display()
            )));
        };
        // Before the ledger is there, so that this cannot fail afterwards.
        let dir = open_directory(parent)?;
        // A name that no other file has.
        let nonce = nonce().map_err(|e| io_error("generate random draft name for", &path, e))?;
        let draft = parent.join(format!(".wag-{nonce}.new"));
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(&draft)
            .map_err(|e| io_error("create", &path, e))?;
        let mut file = wrap(file);
        let genesis = Event::Genesis {
            schema: SCHEMA.into(),
        };
        let created = Record::new(0, Sha256Digest::ZERO, genesis)
            .and_then(|record| append(&mut file, &path, &[record], &AtomicBool::new(false)))
            // Unlike a rename, this never replaces anything.
            .and_then(|()| fs::hard_link(&draft, &path).map_err(|e| io_error("create", &path, e)));
        // Nobody else uses this name, so it is still the file from above.
        let removed = fs::remove_file(&draft);
        if let Err(e) = created {
            return Err(match removed {
                Ok(()) => e,
                Err(left) => WagError::unmeasurable(format!(
                    "{e}; {} could not be removed: {left}",
                    draft.display()
                )),
            });
        }
        // If it was not removed, the ledger has a second name, which does no harm.
        dir.sync_all().map_err(|e| io_error("sync", parent, e))?;
        Ok(Self::at(path))
    }

    /// Open an existing ledger, verifying it in full. A missing file is an
    /// error, never an empty ledger.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, WagError> {
        let ledger = Self::at(absolute(path.into())?);
        ledger.read()?;
        Ok(ledger)
    }

    fn at(path: PathBuf) -> Self {
        Self {
            path,
            group: Arc::default(),
            is_broken: Arc::default(),
            #[cfg(test)]
            lock_waits: Arc::default(),
        }
    }

    /// Changes that this handle and its clones have asked for, and the batches in which
    /// they were decided. A batch takes one flush, or none if it changes nothing.
    pub fn group_stats(&self) -> GroupStats {
        self.group.stats()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Register a grant that has no parent.
    pub fn issue_root(&self, grant: WagGrant, now_unix: u64) -> Result<(), WagError> {
        if grant.parent_jti.is_some() {
            return Err(WagError::InvalidGrant {
                detail: "a root grant cannot name a parent".into(),
            });
        }
        self.commit(Event::Grant {
            grant,
            at_unix: now_unix,
        })
    }

    /// Register a child grant, reserving its whole cap from its parent.
    pub fn allocate_child(&self, grant: WagGrant, now_unix: u64) -> Result<(), WagError> {
        if grant.parent_jti.is_none() {
            return Err(WagError::InvalidGrant {
                detail: "a child grant must name its parent".into(),
            });
        }
        self.commit(Event::Grant {
            grant,
            at_unix: now_unix,
        })
    }

    /// Record spend against a grant. Call this before performing the paid
    /// action, so that a denial prevents it.
    pub fn charge(&self, jti: &str, micro_usd: u64, now_unix: u64) -> Result<(), WagError> {
        self.commit(Event::Charge {
            jti: jti.into(),
            micro_usd,
            at_unix: now_unix,
        })
    }

    /// Check that a grant covers an action and charge for it. Like
    /// [`charge`](Self::charge), call this before performing the action.
    pub fn authorize(
        &self,
        jti: &str,
        tool: &str,
        action: Reversibility,
        micro_usd: u64,
        now_unix: u64,
    ) -> Result<(), WagError> {
        let charge = Event::Charge {
            jti: jti.into(),
            micro_usd,
            at_unix: now_unix,
        };
        let action = Some((tool.into(), action));
        self.submit(charge, action).map(drop)
    }

    /// Close a grant and return its unused budget to its parent.
    ///
    /// Idempotent: settling again appends nothing and refunds nothing. Expired
    /// grants can be settled, otherwise their reservation would leak.
    pub fn settle(&self, jti: &str) -> Result<SettlementReceipt, WagError> {
        let receipt = self.submit(Event::Settle { jti: jti.into() }, None)?;
        Ok(receipt.expect("settling results in a receipt"))
    }

    pub fn status(&self, jti: &str) -> Result<GrantStatus, WagError> {
        self.read()?.0.get(jti).cloned()
    }

    pub fn head(&self) -> Result<LedgerHead, WagError> {
        Ok(self.read()?.1)
    }

    /// All grants, by `jti`.
    pub fn grants(&self) -> Result<Vec<GrantStatus>, WagError> {
        Ok(self.read()?.0.grants.into_values().collect())
    }

    /// Check that this ledger still contains the record at `anchor`, which was
    /// its [`head`](Self::head) at an earlier time. If not, records were removed
    /// or replaced since, and with them what was spent.
    pub fn verify_extends(&self, anchor: &LedgerHead) -> Result<(), WagError> {
        let (text, _) = self.verified_text()?;
        let index = usize::try_from(anchor.seq).unwrap_or(usize::MAX);
        let found = text
            .lines()
            .nth(index)
            .and_then(|line| serde_json::from_str::<Record>(line).ok());
        if found.is_some_and(|record| record.hash == anchor.hash) {
            return Ok(());
        }
        Err(WagError::unmeasurable(format!(
            "{} no longer contains record {}, which it had before",
            self.path.display(),
            anchor.seq
        )))
    }

    /// The verified contents of the file, for a backup, and their head.
    pub fn export(&self) -> Result<(Vec<u8>, LedgerHead), WagError> {
        let (text, head) = self.verified_text()?;
        Ok((text.into_bytes(), head))
    }

    fn check_intact(&self) -> Result<(), WagError> {
        if self.is_broken.load(Ordering::Acquire) {
            return Err(WagError::unmeasurable(format!(
                "{}: a failed change could not be taken back",
                self.path.display()
            )));
        }
        Ok(())
    }

    fn verified_text(&self) -> Result<(String, LedgerHead), WagError> {
        let mut file = self.open_locked(OpenOptions::new().read(true), File::lock_shared)?;
        let text = read_text(&mut file, &self.path)?;
        let (_, head) = replay_text(&text, &self.path)?;
        Ok((text, head))
    }

    fn read(&self) -> Result<(State, LedgerHead), WagError> {
        let mut file = self.open_locked(OpenOptions::new().read(true), File::lock_shared)?;
        replay(&mut file, &self.path)
    }

    /// Open the file and lock it. It may be replaced before the lock is there, and what is
    /// at the path is the ledger, so then this starts again with that.
    fn open_locked(
        &self,
        options: &mut OpenOptions,
        lock: impl Fn(&File) -> std::io::Result<()>,
    ) -> Result<File, WagError> {
        for _ in 0..OPEN_TRIES {
            let file = open_regular(options, &self.path)?;
            lock(&file).map_err(|e| io_error("lock", &self.path, e))?;
            if is_at(&file, &self.path)? {
                self.check_intact()?;
                return Ok(file);
            }
        }
        Err(WagError::unmeasurable(format!(
            "{} is replaced again and again",
            self.path.display()
        )))
    }

    fn lock_exclusive(&self, file: &File) -> std::io::Result<()> {
        match file.try_lock() {
            Ok(()) => Ok(()),
            Err(TryLockError::WouldBlock) => {
                #[cfg(test)]
                self.lock_waits.fetch_add(1, Ordering::Release);
                file.lock()
            }
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    /// The exclusive lock is held until the returned file is dropped.
    fn lock_for_update(&self) -> Result<(File, State, LedgerHead), WagError> {
        let mut options = OpenOptions::new();
        let mut file = self.open_locked(options.read(true).append(true), |file| {
            self.lock_exclusive(file)
        })?;
        let (state, head) = replay(&mut file, &self.path)?;
        Ok((file, state, head))
    }

    fn commit(&self, event: Event) -> Result<(), WagError> {
        self.submit(event, None).map(drop)
    }

    fn submit(&self, event: Event, action: Option<(String, Reversibility)>) -> Outcome {
        let ticket = self.group.enqueue(Wanted { event, action });
        self.group.wait(ticket, |wanted| self.commit_all(&wanted))
    }

    /// Decide about each change on the state that those before it have led to, and
    /// append all that are possible with one flush.
    fn commit_all(&self, wanted: &[Wanted]) -> Vec<Outcome> {
        let (mut file, mut state, mut head) = match self.lock_for_update() {
            Ok(locked) => locked,
            Err(e) => return vec![Err(e); wanted.len()],
        };
        let mut records = Vec::new();
        let mut decide = |wanted: &Wanted| -> Outcome {
            if let (Event::Charge { jti, .. }, Some((tool, action))) =
                (&wanted.event, &wanted.action)
            {
                state.get(jti)?.grant.check_permits(tool, *action)?;
            }
            let settles = match &wanted.event {
                Event::Settle { jti } => Some(jti),
                _ => None,
            };
            if let Some(jti) = settles
                && state.get(jti)?.settled
            {
                return Ok(Some(state.receipt(jti, true)?));
            }
            let record = Record::new(head.seq + 1, head.hash, wanted.event.clone())?;
            state.apply(&wanted.event)?;
            head = LedgerHead {
                seq: record.seq,
                hash: record.hash,
            };
            records.push(record);
            settles.map(|jti| state.receipt(jti, false)).transpose()
        };
        let outcomes: Vec<Outcome> = wanted.iter().map(&mut decide).collect();
        if records.is_empty() {
            return outcomes;
        }
        let appended = append(&mut file, &self.path, &records, &self.is_broken);
        // Somebody who does not care for the lock may have replaced the file since.
        let kept = appended.and_then(|()| match is_at(&file, &self.path)? {
            true => Ok(()),
            false => Err(WagError::unmeasurable(format!(
                "{} was replaced during a change",
                self.path.display()
            ))),
        });
        match kept {
            Ok(()) => outcomes,
            // Even refusals may be due to a change that was not made after all.
            Err(e) => vec![Err(e); wanted.len()],
        }
    }
}

fn absolute(path: PathBuf) -> Result<PathBuf, WagError> {
    // This would be dropped below, but says that the path is that of a directory, which no
    // ledger is. A slash at the end says so too, but stays, and the system refuses it.
    if path.as_os_str().as_bytes().ends_with(b"/.") {
        return Err(WagError::unmeasurable(format!(
            "resolve {}: it is not the path of a file",
            path.display()
        )));
    }
    std::path::absolute(&path).map_err(|e| io_error("resolve", &path, e))
}

/// Whether `path` still leads to `file`, and not to another that has replaced it.
fn is_at(file: &File, path: &Path) -> Result<bool, WagError> {
    let stat = |e| io_error("stat", path, e);
    let ours = file.metadata().map_err(stat)?;
    let found = fs::metadata(path).map_err(stat)?;
    // The number is not given to another file as long as this one is open.
    Ok((found.dev(), found.ino()) == (ours.dev(), ours.ino()))
}

/// How often the file may be replaced while one operation waits for its lock.
const OPEN_TRIES: u32 = 100;

/// `O_NONBLOCK` of `open(2)`.
const O_NONBLOCK: i32 = if cfg!(any(target_os = "linux", target_os = "android")) {
    0o4000
} else {
    0x4
};

/// Open whatever is at the path, and say what it is. To open a FIFO would otherwise wait for
/// its other end, and to read from it for its contents. The flag has no effect on regular
/// files and directories.
fn open_at_once(options: &mut OpenOptions, path: &Path) -> Result<(File, fs::Metadata), WagError> {
    let file = options
        .custom_flags(O_NONBLOCK)
        .open(path)
        .map_err(|e| io_error("open", path, e))?;
    // Of what was opened, as the path may name something else by now.
    let meta = file.metadata().map_err(|e| io_error("stat", path, e))?;
    Ok((file, meta))
}

/// Open what has to be a directory, to flush it.
fn open_directory(path: &Path) -> Result<File, WagError> {
    let (dir, meta) = open_at_once(OpenOptions::new().read(true), path)?;
    if !meta.is_dir() {
        return Err(WagError::unmeasurable(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    Ok(dir)
}

/// Open what has to be a regular file.
fn open_regular(options: &mut OpenOptions, path: &Path) -> Result<File, WagError> {
    let (file, meta) = open_at_once(options, path)?;
    if !meta.is_file() {
        return Err(WagError::unmeasurable(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

fn io_error(action: &str, path: &Path, e: std::io::Error) -> WagError {
    WagError::unmeasurable(format!("{action} {}: {e}", path.display()))
}

/// A file that is only appended to, or cut off where it ended before.
trait Tail: Write {
    fn len(&self) -> std::io::Result<u64>;
    fn cut(&mut self, len: u64) -> std::io::Result<()>;
    fn sync(&mut self) -> std::io::Result<()>;
}

impl Tail for File {
    fn len(&self) -> std::io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    fn cut(&mut self, len: u64) -> std::io::Result<()> {
        self.set_len(len)
    }

    fn sync(&mut self) -> std::io::Result<()> {
        #[cfg(test)]
        tests::FLUSHES.set(tests::FLUSHES.get() + 1);
        self.sync_all()
    }
}

/// Not the start of any record, and without an end, so no replay gets past it.
const TORN: &[u8] = b"\0";

fn append(
    file: &mut impl Tail,
    path: &Path,
    records: &[Record],
    is_broken: &AtomicBool,
) -> Result<(), WagError> {
    let mut lines = String::new();
    for record in records {
        lines += &to_json(record)?;
        lines.push('\n');
    }
    let old_len = file.len().map_err(|e| io_error("stat", path, e))?;
    let written = file.write_all(lines.as_bytes()).and_then(|()| file.sync());
    let Err(e) = written else {
        return Ok(());
    };
    // The caller will be told this failed, so remove what may have landed, for good.
    let Err(undo) = file.cut(old_len).and_then(|()| file.sync()) else {
        return Err(io_error("append to", path, e));
    };
    // Complete records may be there after all, or come back after a crash. Nobody may go on
    // from either, neither with this handle nor, as far as that can still be written, with
    // another.
    is_broken.store(true, Ordering::Release);
    let marked = file.write_all(TORN).and_then(|()| file.sync());
    let marked = marked.map_or_else(|e| format!(", nor marked: {e}"), |()| String::new());
    Err(WagError::unmeasurable(format!(
        "append to {}: {e}; it could not be taken back: {undo}{marked}",
        path.display()
    )))
}

fn read_text(file: &mut File, path: &Path) -> Result<String, WagError> {
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| io_error("read", path, e))?;
    Ok(text)
}

fn replay(file: &mut File, path: &Path) -> Result<(State, LedgerHead), WagError> {
    replay_text(&read_text(file, path)?, path)
}

fn replay_text(text: &str, path: &Path) -> Result<(State, LedgerHead), WagError> {
    let bad = |seq: u64, why: &str| {
        WagError::unmeasurable(format!("{} record {seq}: {why}", path.display()))
    };
    let Some(body) = text.strip_suffix('\n') else {
        return Err(WagError::unmeasurable(format!(
            "{} is empty or ends in a torn record",
            path.display()
        )));
    };

    let mut state = State::default();
    let mut prev = Sha256Digest::ZERO;
    let mut last_seq = 0;
    for (seq, line) in (0u64..).zip(body.split('\n')) {
        let parsed: Record =
            serde_json::from_str(line).map_err(|e| bad(seq, &format!("malformed: {e}")))?;
        // Rebuild the record from its event and require identical bytes. This
        // covers seq, prev, hash and any unknown or reformatted field at once.
        let expected = Record::new(seq, prev, parsed.event)?;
        if to_json(&expected)? != line {
            return Err(bad(seq, "hash chain mismatch"));
        }
        match &expected.event {
            Event::Genesis { schema } if seq == 0 && schema == SCHEMA => {}
            _ if seq == 0 => return Err(bad(seq, "not a supported genesis record")),
            event => state
                .apply(event)
                .map_err(|e| bad(seq, &format!("illegal transition: {e}")))?,
        }
        prev = expected.hash;
        last_seq = seq;
    }
    Ok((
        state,
        LedgerHead {
            seq: last_seq,
            hash: prev,
        },
    ))
}

#[cfg(test)]
mod tests;
