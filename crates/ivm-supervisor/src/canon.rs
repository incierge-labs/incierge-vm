// SPDX-License-Identifier: Apache-2.0
//! What the supervisor must not forget, whatever becomes of any machine: the canonical
//! journal.
//!
//! It is a [`Journal`], so each record is sealed by the host and on the disk before it
//! counts. No machine can reach the file, and no snapshot of a machine contains anything
//! of it. The Done Gates of the tasks and the ledger have files of their own; what is
//! noted here about them shows if one of those was put back.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use ivm_devices::gate::GateError;
use ivm_devices::gate::journal::Journal;
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{BranchIdentity, Epoch, LedgerHead, Sealer, Sha256Digest, TypedBlobRef};
use serde::{Deserialize, Serialize};

use crate::task::{HoldReason, TaskSpec};

const TAG: [u8; 4] = *b"IVMC";
/// Of all of it. The journal does not take, and does not read, anything longer.
const MAX_RECORD: usize = 1 << 20;
/// Of the output of a call. As text it takes twice that, and there is room for the rest of the
/// record besides. A machine never gets as much of it as this.
pub(crate) const MAX_OUTPUT: usize = 448 << 10;
const _: () = assert!(2 * MAX_OUTPUT + (64 << 10) <= MAX_RECORD);
const _: () = assert!(MAX_OUTPUT >= ivm_proto::bus::MAX_DATA);

/// What is known about a call of something outside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// It was about to be made. If this is the last record, nobody knows.
    Firing,
    Performed(#[serde(with = "hex")] Vec<u8>),
    /// The same, with an output that is too long for a record.
    PerformedLong {
        /// How it starts.
        #[serde(with = "hex")]
        start: Vec<u8>,
        /// Of all of it.
        len: u64,
        digest: Sha256Digest,
    },
    /// It has certainly not happened, so it can be made again.
    NotPerformed(String),
    /// It may or may not have happened.
    Unknown(String),
}

impl Outcome {
    /// It has happened, and has returned `output`. However long that is, this can be noted: a
    /// call that has happened must never look like one of which nobody knows.
    pub fn performed(mut output: Vec<u8>) -> Self {
        if output.len() <= MAX_OUTPUT {
            return Self::Performed(output);
        }
        let (len, digest) = (output.len() as u64, Sha256Digest::of(&output));
        output.truncate(MAX_OUTPUT);
        output.shrink_to_fit();
        Self::PerformedLong {
            start: output,
            len,
            digest,
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self, Self::Firing | Self::Unknown(_))
    }

    /// If it has happened, how long the output was, and as much of its start as was noted.
    pub fn output(&self) -> Option<(u64, &[u8])> {
        match self {
            Self::Performed(output) => Some((output.len() as u64, output)),
            Self::PerformedLong { start, len, .. } => Some((*len, start)),
            Self::Firing | Self::NotPerformed(_) | Self::Unknown(_) => None,
        }
    }
}

/// Bytes as text, which takes half as much room as a list of numbers does.
mod hex {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], to: S) -> Result<S::Ok, S::Error> {
        let digit = |n: u8| char::from(b"0123456789abcdef"[usize::from(n)]);
        let digits = bytes.iter().flat_map(|b| [digit(b >> 4), digit(b & 15)]);
        to.serialize_str(&digits.collect::<String>())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<u8>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Bytes {
            Text(String),
            /// As they were written before.
            List(Vec<u8>),
        }
        let text = match Bytes::deserialize(from)? {
            Bytes::Text(text) => text,
            Bytes::List(list) => return Ok(list),
        };
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let (pairs, rest) = text.as_bytes().as_chunks::<2>();
        let bytes = pairs.iter().map(|&[a, b]| Some(digit(a)? << 4 | digit(b)?));
        let bytes = bytes.collect::<Option<_>>().filter(|_| rest.is_empty());
        bytes.ok_or_else(|| D::Error::custom("these are no hexadecimal digits"))
    }
}

/// A call of something outside. It is named by what it does and for which task, and not by
/// who makes it or when: that is what makes the same call by another attempt, or by an
/// earlier state of the same machine, the same call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub task: String,
    /// In which it was first made, and in which the outcome matters.
    pub epoch: Epoch,
    pub tool: String,
    pub payload: Sha256Digest,
    /// That it was charged to.
    pub grant: String,
    pub outcome: Outcome,
}

/// The name of an operation.
pub fn operation_id(task: &str, tool: &str, payload: &[u8]) -> Sha256Digest {
    let digest = Sha256Digest::of(payload);
    let all = Writer::new().raw(b"ivm-op1").text(task).text(tool);
    Sha256Digest::of(&all.digest(&digest).finish())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Record {
    Begin,
    /// A task is about to be submitted, with a grant that has its own name.
    Task(TaskSpec),
    /// The same, with a grant that is named `jti`.
    Submission {
        spec: TaskSpec,
        jti: String,
    },
    /// A submission has ended before the first epoch of its task. Whatever was made of its
    /// grant is returned, and who takes that name from here on is somebody else.
    Withdrawn {
        jti: String,
    },
    /// The task is in this epoch now, and these are the heads of its Done Gate and of the
    /// ledger.
    Epoch {
        task: String,
        epoch: Epoch,
        gate: LedgerHead,
        ledger: LedgerHead,
    },
    /// This is how far the Done Gate of the task is.
    Gate {
        task: String,
        gate: LedgerHead,
    },
    /// With the head of the ledger, so that what a call has cost is noted no later than that
    /// it is about to happen.
    Operation {
        id: Sha256Digest,
        operation: Operation,
        ledger: LedgerHead,
    },
    /// This is how far the ledger is.
    Ledger(LedgerHead),
    Hold {
        task: String,
        epoch: Epoch,
        reason: HoldReason,
    },
    /// The task has this grant, and not the one with its own name. This is how it was noted
    /// before there was [`Record::Submission`].
    Grant {
        task: String,
        jti: String,
    },
    /// A worker of a task that is parked is about to go on, with this grant. The task is still
    /// parked: only [`Record::Parking`] ends that, and also says so if nothing came of this.
    Resuming {
        task: String,
        grant: String,
    },
    /// Whether nobody may start before the operator says so, and at which label workers
    /// are parked.
    Parking {
        task: String,
        is_parked: bool,
        park_at: Option<String>,
    },
    /// A candidate is about to be judged in the current epoch.
    Judging {
        task: String,
        ticket: Sha256Digest,
    },
    /// An execution of a worker hands something in, or has ended after it did.
    Attempt {
        task: String,
        execution: String,
        attempt: Attempt,
    },
    /// A worker of the task was saved.
    Saved {
        task: String,
        snapshot: Box<Saved>,
        /// Whether that was at the label at which workers are parked, so that the task is
        /// parked from here on. There is no moment at which only one of the two is so.
        #[serde(default)]
        is_parked: bool,
    },
    /// The operator has settled what the task was held for.
    Released {
        task: String,
    },
    /// Why nothing may run, if so.
    Killed(Option<String>),
    /// The only management machine that counts.
    Instance {
        number: u64,
        gate: LedgerHead,
    },
}

/// What an execution that has handed something in has used. What was spent is in the
/// ledger, under its grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    pub grant: String,
    /// All of its time or, if the supervisor has crashed before it ended, the time until it
    /// first handed something in.
    pub duration_us: u64,
}

/// Everything about a [`Snapshot`](crate::Snapshot) but the machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    pub label: String,
    /// In the directory of the snapshots.
    pub file: String,
    pub id: Sha256Digest,
    pub epoch: Epoch,
    pub identity: BranchIdentity,
    pub grant: String,
    pub purpose_version: u64,
    pub shelf: Vec<TypedBlobRef>,
}

/// What all records together say about a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskBook {
    pub spec: TaskSpec,
    pub epoch: Epoch,
    pub gate: Option<LedgerHead>,
    pub hold: Option<(Epoch, HoldReason)>,
    /// The name of its grant.
    pub grant: String,
    pub is_parked: bool,
    pub park_at: Option<String>,
    /// The grant of a worker that was about to go on, if it is not noted what came of that.
    pub resuming: Option<String>,
    /// How often each candidate of this epoch was judged, or was about to be.
    pub judgments: BTreeMap<Sha256Digest, u32>,
    /// By their executions, those of this epoch that have handed something in.
    pub attempts: BTreeMap<String, Attempt>,
    pub snapshots: Vec<Saved>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct State {
    pub tasks: BTreeMap<String, TaskBook>,
    /// By the names of their grants, the submissions that have neither got to the first epoch
    /// of their task nor were withdrawn. The grants of these, and no others, are to be
    /// returned after a crash.
    pub unfinished: BTreeMap<String, TaskSpec>,
    pub operations: BTreeMap<Sha256Digest, Operation>,
    pub killed: Option<String>,
    pub instance: u64,
    pub management: Option<LedgerHead>,
    pub ledger: Option<LedgerHead>,
}

pub struct Canon {
    journal: Journal,
    state: State,
}

fn unreadable(why: impl std::fmt::Display) -> GateError {
    GateError::Unreadable(why.to_string())
}

/// Journals only get longer. So `head` is a later one than was `noted`, or the same.
fn check_head(noted: Option<&LedgerHead>, head: &LedgerHead, what: &str) -> Result<(), GateError> {
    match noted {
        Some(noted) if head.seq < noted.seq || (head.seq == noted.seq && head != noted) => {
            Err(unreadable(format!("{what} was longer before")))
        }
        _ => Ok(()),
    }
}

impl Canon {
    pub fn create(path: &Path, sealer: Arc<dyn Sealer>) -> Result<Self, GateError> {
        Ok(Self {
            journal: Journal::create(path, sealer, &encode(&Record::Begin)?)?,
            state: State::default(),
        })
    }

    /// Go on with an existing journal, which must end at `anchor`. Whoever has noted that
    /// elsewhere notices if the whole file was put back.
    pub fn open(
        path: &Path,
        sealer: Arc<dyn Sealer>,
        anchor: LedgerHead,
    ) -> Result<Self, GateError> {
        let (journal, bodies) = Journal::open(path, sealer, Some(anchor))?;
        let mut state = State::default();
        for (n, body) in bodies.iter().enumerate() {
            let record = decode(body)?;
            if (n == 0) != (record == Record::Begin) {
                return Err(unreadable("this is the journal of something else"));
            }
            state.apply(record)?;
        }
        Ok(Self { journal, state })
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn head(&self) -> LedgerHead {
        self.journal.head()
    }

    /// Make it last, and only then so.
    pub fn write(&mut self, record: Record) -> Result<(), GateError> {
        // What could not be replayed must not be written.
        if record == Record::Begin {
            return Err(unreadable("the journal has begun already"));
        }
        let body = encode(&record)?;
        let mut next = self.state.clone();
        next.apply(record)?;
        self.journal.append(&body)?;
        self.state = next;
        Ok(())
    }
}

fn encode(record: &Record) -> Result<Vec<u8>, GateError> {
    let body = serde_json::to_vec(record).map_err(unreadable)?;
    let bytes = Writer::new().raw(&TAG).bytes(&body).finish();
    match bytes.len() <= MAX_RECORD {
        true => Ok(bytes),
        false => Err(unreadable("the record is too long to be read again")),
    }
}

fn decode(bytes: &[u8]) -> Result<Record, GateError> {
    let mut from = Reader::new(bytes);
    if from.array().map_err(unreadable)? != TAG {
        return Err(unreadable("this is the journal of something else"));
    }
    let body = from.bytes(MAX_RECORD).map_err(unreadable)?;
    from.finish().map_err(unreadable)?;
    serde_json::from_slice(body).map_err(unreadable)
}

impl State {
    fn task(&mut self, name: &str) -> Result<&mut TaskBook, GateError> {
        let missing = || unreadable(format!("there is no task {name:?}"));
        self.tasks.get_mut(name).ok_or_else(missing)
    }

    /// What was spent stays spent, so the ledger only gets longer.
    fn check_ledger(&self, head: &LedgerHead) -> Result<(), GateError> {
        check_head(self.ledger.as_ref(), head, "the ledger")
    }

    /// A task is about to be submitted, whose grant will be `jti`.
    fn submit(&mut self, spec: TaskSpec, jti: String) -> Result<(), GateError> {
        // One that has never got to its first epoch was never there.
        let earlier = self.tasks.get(&spec.name);
        if earlier.is_some_and(|book| book.gate.is_some()) {
            return Err(unreadable("there are two tasks of the same name"));
        }
        self.unfinished.insert(jti.clone(), spec.clone());
        let book = TaskBook {
            epoch: Epoch(0),
            gate: None,
            hold: None,
            grant: jti,
            is_parked: false,
            park_at: None,
            resuming: None,
            judgments: BTreeMap::new(),
            attempts: BTreeMap::new(),
            snapshots: Vec::new(),
            spec,
        };
        self.tasks.insert(book.spec.name.clone(), book);
        Ok(())
    }

    /// Checks first, and then changes. Nothing that only grows ever gets smaller.
    fn apply(&mut self, record: Record) -> Result<(), GateError> {
        match record {
            Record::Begin => {}
            Record::Task(spec) => {
                let jti = spec.name.clone();
                self.submit(spec, jti)?;
            }
            Record::Submission { spec, jti } => self.submit(spec, jti)?,
            Record::Withdrawn { jti } => {
                if self.unfinished.remove(&jti).is_none() {
                    return Err(unreadable("there is no such submission"));
                }
                let is_of_it = |book: &TaskBook| book.gate.is_none() && book.grant == jti;
                self.tasks.retain(|_, book| !is_of_it(book));
            }
            Record::Epoch {
                task,
                epoch,
                gate,
                ledger,
            } => {
                self.check_ledger(&ledger)?;
                let book = self.task(&task)?;
                if epoch <= book.epoch {
                    return Err(unreadable("an epoch comes after a later one"));
                }
                check_head(book.gate.as_ref(), &gate, "the gate of the task")?;
                book.epoch = epoch;
                book.gate = Some(gate);
                book.resuming = None;
                book.judgments.clear();
                book.attempts.clear();
                // From here on, the grant is that of the task.
                let jti = book.grant.clone();
                self.unfinished.remove(&jti);
                self.ledger = Some(ledger);
            }
            Record::Gate { task, gate } => {
                let book = self.task(&task)?;
                check_head(book.gate.as_ref(), &gate, "the gate of the task")?;
                book.gate = Some(gate);
            }
            Record::Ledger(ledger) => {
                self.check_ledger(&ledger)?;
                self.ledger = Some(ledger);
            }
            Record::Operation {
                id,
                operation,
                ledger,
            } => {
                self.check_ledger(&ledger)?;
                self.task(&operation.task)?;
                let earlier = self.operations.get(&id).map(|o| &o.outcome);
                // What has happened cannot be undone by forgetting it.
                if earlier.and_then(Outcome::output).is_some() {
                    return Err(unreadable("this has happened already"));
                }
                if operation.outcome == Outcome::Firing && earlier.is_some_and(Outcome::is_open) {
                    return Err(unreadable("this may have happened already"));
                }
                self.operations.insert(id, operation);
                self.ledger = Some(ledger);
            }
            Record::Hold {
                task,
                epoch,
                reason,
            } => self.task(&task)?.hold = Some((epoch, reason)),
            Record::Grant { task, jti } => {
                let book = self.task(&task)?;
                if book.gate.is_some() {
                    return Err(unreadable("the task has another grant already"));
                }
                let spec = book.spec.clone();
                let named = std::mem::replace(&mut book.grant, jti.clone());
                // Somebody else has the one with the name of the task.
                self.unfinished.remove(&named);
                self.unfinished.insert(jti, spec);
            }
            Record::Resuming { task, grant } => self.task(&task)?.resuming = Some(grant),
            Record::Parking {
                task,
                is_parked,
                park_at,
            } => {
                let book = self.task(&task)?;
                (book.is_parked, book.park_at) = (is_parked, park_at);
                book.resuming = None;
            }
            Record::Judging { task, ticket } => {
                *self.task(&task)?.judgments.entry(ticket).or_default() += 1;
            }
            Record::Attempt {
                task,
                execution,
                attempt,
            } => {
                let attempts = &mut self.task(&task)?.attempts;
                let is_other = |earlier: &Attempt| {
                    earlier.grant != attempt.grant || earlier.duration_us > attempt.duration_us
                };
                if attempts.get(&execution).is_some_and(is_other) {
                    return Err(unreadable("an attempt has another grant, or got shorter"));
                }
                attempts.insert(execution, attempt);
            }
            Record::Saved {
                task,
                snapshot,
                is_parked,
            } => {
                let book = self.task(&task)?;
                book.snapshots.push(*snapshot);
                book.is_parked |= is_parked;
            }
            Record::Released { task } => self.task(&task)?.hold = None,
            Record::Killed(why) => self.killed = why,
            Record::Instance { number, gate } => {
                if number <= self.instance {
                    return Err(unreadable("an instance comes after a later one"));
                }
                check_head(
                    self.management.as_ref(),
                    &gate,
                    "the gate of the management",
                )?;
                self.instance = number;
                self.management = Some(gate);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: LedgerHead = LedgerHead {
        seq: 1,
        hash: Sha256Digest::ZERO,
    };

    fn operation(outcome: Outcome) -> Record {
        Record::Operation {
            id: operation_id("t", "tool", b"payload"),
            operation: Operation {
                task: "t".into(),
                epoch: Epoch(1),
                tool: "tool".into(),
                payload: Sha256Digest::of(b"payload"),
                grant: "g".into(),
                outcome,
            },
            ledger: HEAD,
        }
    }

    fn state() -> State {
        let mut state = State::default();
        state.apply(Record::Task(TaskSpec::named("t"))).unwrap();
        state
    }

    #[test]
    fn what_has_happened_or_may_have_is_never_made_again() {
        let unknown = || Outcome::Unknown("no answer".into());
        let done = || Outcome::Performed(b"ok".to_vec());
        let long = || Outcome::performed(vec![7; MAX_OUTPUT + 1]);
        let not = || Outcome::NotPerformed("refused".into());
        // Whether the second may follow the first.
        for (first, second, is_fine) in [
            (Outcome::Firing, done(), true),
            (Outcome::Firing, unknown(), true),
            (Outcome::Firing, not(), true),
            (Outcome::Firing, Outcome::Firing, false),
            (unknown(), Outcome::Firing, false),
            (unknown(), done(), true),
            (unknown(), not(), true),
            (not(), Outcome::Firing, true),
            (done(), Outcome::Firing, false),
            (done(), not(), false),
            (done(), unknown(), false),
            (Outcome::Firing, long(), true),
            (unknown(), long(), true),
            (long(), Outcome::Firing, false),
            (long(), not(), false),
            (long(), unknown(), false),
        ] {
            let mut state = state();
            state.apply(operation(first.clone())).unwrap();
            let before = state.clone();
            let applied = state.apply(operation(second.clone()));
            assert_eq!(applied.is_ok(), is_fine, "{second:?} after {first:?}");
            assert_eq!(state == before, !is_fine);
        }
    }

    #[test]
    fn what_has_happened_can_be_noted_however_long_its_output_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("canon");
        let (attestor, _) = ivm_attest::Attestor::create().unwrap();
        let sealer: Arc<dyn Sealer> = Arc::new(attestor);
        let mut canon = Canon::create(&path, sealer.clone()).unwrap();
        canon.write(Record::Task(TaskSpec::named("t"))).unwrap();
        let bytes = |len: usize| (0..len).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        // Controls: up to the limit, all of it is there.
        for len in [0, 1, MAX_OUTPUT] {
            let outcome = Outcome::performed(bytes(len));
            assert_eq!(outcome, Outcome::Performed(bytes(len)));
            assert_eq!(outcome.output(), Some((len as u64, &bytes(len)[..])));
        }
        for len in [MAX_OUTPUT + 1, 3 << 20] {
            let outcome = Outcome::performed(bytes(len));
            let expected = Outcome::PerformedLong {
                start: bytes(MAX_OUTPUT),
                len: len as u64,
                digest: Sha256Digest::of(&bytes(len)),
            };
            assert_eq!(outcome, expected);
            assert!(!outcome.is_open());
        }
        for outcome in [Outcome::Firing, Outcome::Unknown("?".into())] {
            assert_eq!(outcome.output(), None);
        }

        // With names that are as long as they can be. A record of all of it would be refused.
        let mut long = operation(Outcome::performed(bytes(3 << 20)));
        if let Record::Operation { operation, .. } = &mut long {
            operation.tool = "\0".repeat(ivm_devices::wag::MAX_TOOL_NAME as usize);
            operation.grant = "g".repeat(200);
        }
        let whole = operation(Outcome::Performed(bytes(3 << 20)));
        assert!(canon.write(whole).is_err());
        canon.write(long).unwrap();
        let (head, state) = (canon.head(), canon.state().clone());
        drop(canon);
        assert_eq!(*Canon::open(&path, sealer, head).unwrap().state(), state);
    }

    #[test]
    fn a_submission_is_unfinished_until_its_first_epoch_or_until_it_is_withdrawn() {
        let submission = |jti: &str| Record::Submission {
            spec: TaskSpec::named("t"),
            jti: jti.into(),
        };
        let withdrawn = |jti: &str| Record::Withdrawn { jti: jti.into() };
        let epoch = |n| Record::Epoch {
            task: "t".into(),
            epoch: Epoch(n),
            gate: HEAD,
            ledger: HEAD,
        };
        let open = |state: &State| state.unfinished.keys().cloned().collect::<Vec<_>>();
        let mut state = State::default();
        state.apply(submission("t")).unwrap();
        // The next one has another grant, and the first one is not forgotten for that.
        state.apply(submission("t~2")).unwrap();
        assert_eq!(open(&state), ["t", "t~2"]);
        assert_eq!(state.tasks["t"].grant, "t~2");
        state.apply(withdrawn("t")).unwrap();
        assert_eq!(open(&state), ["t~2"]);
        assert!(state.tasks.contains_key("t"));
        let mut other = state.clone();
        // Neither is there twice.
        for (state, end) in [(&mut state, epoch(1)), (&mut other, withdrawn("t~2"))] {
            state.apply(end).unwrap();
            assert!(state.unfinished.is_empty());
            let before = state.clone();
            assert!(state.apply(withdrawn("t~2")).is_err());
            assert_eq!(*state, before);
        }
        assert_eq!(state.tasks["t"].epoch, Epoch(1));
        assert!(state.apply(submission("t~3")).is_err());
        assert!(other.tasks.is_empty());
        other.apply(submission("t~3")).unwrap();

        // As it was written before.
        let mut old = State::default();
        old.apply(Record::Task(TaskSpec::named("t"))).unwrap();
        assert_eq!(open(&old), ["t"]);
        let grant = Record::Grant {
            task: "t".into(),
            jti: "t~2".into(),
        };
        old.apply(grant).unwrap();
        assert_eq!(open(&old), ["t~2"]);
        for record in [submission("t~2"), withdrawn("t~2")] {
            assert_eq!(decode(&encode(&record).unwrap()).unwrap(), record);
        }
    }

    #[test]
    fn a_task_stays_parked_while_its_worker_is_about_to_go_on() {
        let parking = |is_parked, park_at: Option<&str>| Record::Parking {
            task: "t".into(),
            is_parked,
            park_at: park_at.map(Into::into),
        };
        let resuming = || Record::Resuming {
            task: "t".into(),
            grant: "t/1/1".into(),
        };
        let seen = |state: &State| {
            let book = &state.tasks["t"];
            (book.is_parked, book.park_at.clone(), book.resuming.clone())
        };
        let mut state = state();
        state.apply(parking(true, Some("l"))).unwrap();
        state.apply(resuming()).unwrap();
        let label = || Some("l".to_owned());
        assert_eq!(seen(&state), (true, label(), Some("t/1/1".into())));
        // Whatever comes of it ends that.
        let mut other = state.clone();
        state.apply(parking(false, None)).unwrap();
        assert_eq!(seen(&state), (false, None, None));
        other.apply(parking(true, Some("l"))).unwrap();
        assert_eq!(seen(&other), (true, label(), None));
        assert_eq!(decode(&encode(&resuming()).unwrap()).unwrap(), resuming());
    }

    #[test]
    fn epochs_and_instances_only_grow() {
        let mut state = state();
        let epoch = |n| Record::Epoch {
            task: "t".into(),
            epoch: Epoch(n),
            gate: HEAD,
            ledger: HEAD,
        };
        state.apply(epoch(2)).unwrap();
        assert!(state.apply(epoch(2)).is_err());
        assert!(state.apply(epoch(1)).is_err());
        state.apply(epoch(3)).unwrap();
        let instance = |number| Record::Instance { number, gate: HEAD };
        state.apply(instance(5)).unwrap();
        assert!(state.apply(instance(5)).is_err());
        state.apply(instance(6)).unwrap();
        assert_eq!((state.instance, state.tasks["t"].epoch), (6, Epoch(3)));
    }

    #[test]
    fn an_attempt_keeps_its_grant_and_only_gets_longer_until_the_epoch_ends() {
        let mut state = state();
        let attempt = |task: &str, grant: &str, duration_us| Record::Attempt {
            task: task.into(),
            execution: "e".into(),
            attempt: Attempt {
                grant: grant.into(),
                duration_us,
            },
        };
        state.apply(attempt("t", "t/1/1", 5)).unwrap();
        state.apply(attempt("t", "t/1/1", 7)).unwrap();
        let before = state.clone();
        for wrong in [
            attempt("t", "t/1/1", 6),
            attempt("t", "t/1/2", 8),
            attempt("u", "t/1/1", 8),
        ] {
            assert!(state.apply(wrong).is_err());
            assert_eq!(state, before);
        }
        assert_eq!(state.tasks["t"].attempts["e"].duration_us, 7);
        let record = attempt("t", "t/1/1", 7);
        assert_eq!(decode(&encode(&record).unwrap()).unwrap(), record);
        let next = Record::Epoch {
            task: "t".into(),
            epoch: Epoch(1),
            gate: HEAD,
            ledger: HEAD,
        };
        state.apply(next).unwrap();
        assert!(state.tasks["t"].attempts.is_empty());
    }

    #[test]
    fn a_worker_is_saved_and_its_task_parked_by_one_record() {
        let saved = |is_parked| Record::Saved {
            task: "t".into(),
            snapshot: Box::new(Saved {
                label: "l".into(),
                file: "f".into(),
                id: Sha256Digest::ZERO,
                epoch: Epoch(1),
                identity: BranchIdentity::root(ivm_proto::VmId::new("vm").unwrap()),
                grant: "t/1/1".into(),
                purpose_version: 1,
                shelf: Vec::new(),
            }),
            is_parked,
        };
        let mut state = state();
        state.apply(saved(false)).unwrap();
        assert!(!state.tasks["t"].is_parked);
        state.apply(saved(true)).unwrap();
        // One that is saved elsewhere does not end that.
        state.apply(saved(false)).unwrap();
        let book = &state.tasks["t"];
        assert_eq!((book.is_parked, book.snapshots.len()), (true, 3));
        let record = saved(true);
        assert_eq!(decode(&encode(&record).unwrap()).unwrap(), record);

        // As it was written before.
        let record = saved(false);
        let mut old = serde_json::to_value(&record).unwrap();
        old["Saved"].as_object_mut().unwrap().remove("is_parked");
        assert_eq!(serde_json::from_value::<Record>(old).unwrap(), record);
    }

    #[test]
    fn the_ledger_never_gets_shorter() {
        let mut state = state();
        let head = |seq, fill| LedgerHead {
            seq,
            hash: Sha256Digest([fill; 32]),
        };
        state.apply(Record::Ledger(head(5, 1))).unwrap();
        state.apply(Record::Ledger(head(5, 1))).unwrap();
        for other in [head(4, 1), head(5, 2)] {
            assert!(state.apply(Record::Ledger(other)).is_err());
            let Record::Operation { id, operation, .. } = operation(Outcome::Firing) else {
                unreachable!()
            };
            let ledger = other;
            let call = Record::Operation {
                id,
                operation,
                ledger,
            };
            assert!(state.apply(call).is_err());
        }
        assert!(state.operations.is_empty());
        state.apply(Record::Ledger(head(6, 2))).unwrap();
        assert_eq!(state.ledger, Some(head(6, 2)));
    }

    #[test]
    fn gates_never_get_shorter() {
        let head = |seq, fill| LedgerHead {
            seq,
            hash: Sha256Digest([fill; 32]),
        };
        let gate = |gate| Record::Gate {
            task: "t".into(),
            gate,
        };
        let epoch = |n, gate| Record::Epoch {
            task: "t".into(),
            epoch: Epoch(n),
            gate,
            ledger: HEAD,
        };
        let instance = |number, gate| Record::Instance { number, gate };
        let mut state = state();
        state.apply(epoch(1, head(3, 1))).unwrap();
        state.apply(gate(head(10, 1))).unwrap();
        state.apply(instance(1, head(10, 1))).unwrap();
        let before = state.clone();
        for earlier in [head(5, 1), head(10, 2)] {
            for record in [gate(earlier), epoch(2, earlier), instance(2, earlier)] {
                assert!(state.apply(record.clone()).is_err(), "{record:?}");
                assert_eq!(state, before);
            }
        }
        // Controls: the same one again, and later ones.
        state.apply(gate(head(10, 1))).unwrap();
        state.apply(gate(head(11, 2))).unwrap();
        state.apply(epoch(2, head(12, 3))).unwrap();
        state.apply(instance(2, head(11, 2))).unwrap();
        assert_eq!(state.tasks["t"].gate, Some(head(12, 3)));
        assert_eq!(state.management, Some(head(11, 2)));
    }

    #[test]
    fn what_cannot_be_opened_again_is_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("canon");
        let (attestor, _) = ivm_attest::Attestor::create().unwrap();
        let sealer: Arc<dyn Sealer> = Arc::new(attestor);
        let mut canon = Canon::create(&path, sealer.clone()).unwrap();
        canon.write(Record::Task(TaskSpec::named("t"))).unwrap();
        // As numbers, these would be longer than a record can be.
        canon
            .write(operation(Outcome::Performed(vec![255; 300_000])))
            .unwrap();
        let (head, state) = (canon.head(), canon.state().clone());
        assert!(canon.write(Record::Begin).is_err());
        let long = Record::Killed(Some("x".repeat(MAX_RECORD)));
        assert!(canon.write(long).is_err());
        assert_eq!((canon.head(), canon.state()), (head, &state));
        drop(canon);
        assert_eq!(*Canon::open(&path, sealer, head).unwrap().state(), state);

        let old = br#"{"Performed":[0,255]}"#;
        let old: Outcome = serde_json::from_slice(old).unwrap();
        assert_eq!(old, Outcome::Performed(vec![0, 255]));
        for bad in ["0", "0g", "\u{e9}"] {
            let bad = format!("{{\"Performed\":\"{bad}\"}}");
            assert!(serde_json::from_str::<Outcome>(&bad).is_err());
        }
    }

    #[test]
    fn records_survive_the_journal_and_others_are_refused() {
        let record = operation(Outcome::Performed(vec![0, 255]));
        assert_eq!(decode(&encode(&record).unwrap()).unwrap(), record);
        assert!(decode(b"IVMJ").is_err());
        let mut longer = encode(&record).unwrap();
        longer.push(0);
        assert!(decode(&longer).is_err());
        // The same payload is something else for another task or another tool.
        let id = operation_id("t", "tool", b"payload");
        assert_ne!(id, operation_id("u", "tool", b"payload"));
        assert_ne!(id, operation_id("t", "tools", b"payload"));
        assert_ne!(id, operation_id("t", "tool", b"payloads"));
    }
}
