// SPDX-License-Identifier: Apache-2.0
//! The Done Gate: what makes the result of a task final, and what keeps the state of the
//! task that all machines work on.
//!
//! A machine that claims to be done only submits a [`Candidate`]. The host has it judged,
//! by oracles that the machine cannot reach, and by a verifier that has no way to the
//! outside. Only a candidate that has passed can be made final, and only
//!
//! * for the current epoch: a verdict is about a purpose, and does not outlive it;
//! * once: whatever comes later is refused, however often and in whatever order copies of
//!   the same or of other candidates arrive;
//! * if its artifact is still there, and still the same.
//!
//! What cannot be found out is held, as [`Verdict::Unmeasurable`]: if the verifier crashes,
//! is stopped or says nothing, that is not a verdict, and the candidate can be judged
//! again. It never passes.
//!
//! Each decision is written to a [journal](self::journal) before it counts, sealed by the
//! host. Every verdict becomes a sealed [`ExperienceAtom`], also a failure, and the one
//! commit a sealed [`Receipt`].

mod devices;
pub mod journal;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use ivm_proto::bus::Finding;
use ivm_proto::experience::{
    Decision, ExecutionRecord, Experience, MAX_TEXT, Reuse, StateChange, Verification,
};
use ivm_proto::intent::InvalidFrame;
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{
    ActionableRefusal, AgentId, Epoch, ExecutionId, ExperienceAtom, IntentOp, LedgerHead, Receipt,
    RefusalCode, Seal, Sealed, Sealer, Sha256Digest, TaskId, TypedBlobRef, Verdict,
};

use crate::blobs::{BlobStore, MAX_BLOB};
use crate::bus::{Refusable, refuse};
use journal::Journal;

pub use devices::{
    BudgetView, Capabilities, CheckpointRequest, Checkpoints, Evidence, EvidenceLog, GatePort,
    MAX_CHECKPOINTS, PurposeView, StateView, VerificationView,
};

const POLICY: &str = "incierge-vm.done-gate.v1";
/// How many different refusals are written down, and counted.
const MAX_REFUSALS: usize = 1024;
/// How many candidates one task can have.
const MAX_CANDIDATES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GateError {
    /// Nothing can be concluded from the journal. Whoever needs it has to stop.
    #[error("the journal of the Done Gate cannot be trusted: {0}")]
    Unreadable(String),
    #[error("the Done Gate cannot sign: {0}")]
    Seal(String),
    /// Nothing was written.
    #[error("a record of {0} bytes is too long for the journal")]
    TooLong(usize),
    /// Epochs of different tasks have nothing to do with each other.
    #[error("the Done Gate is not that of the task {0}")]
    OtherTask(TaskId),
    /// Starting over would revive old rights.
    #[error("there is no epoch after {0}")]
    NoLaterEpoch(Epoch),
}

impl From<GateError> for ActionableRefusal {
    fn from(e: GateError) -> Self {
        match e {
            GateError::OtherTask(_) => Self::new(RefusalCode::IdentityMismatch, e.to_string()),
            _ => Self::unmeasurable(e.to_string()),
        }
    }
}

/// What a task is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Purpose {
    pub task: TaskId,
    pub objective: TypedBlobRef,
    pub constraints: TypedBlobRef,
}

impl Purpose {
    pub fn id(&self) -> Sha256Digest {
        Sha256Digest::of(&self.write(Writer::new()).finish())
    }

    fn write(&self, to: Writer) -> Writer {
        let to = to.text(self.task.as_str());
        self.constraints.write(self.objective.write(to))
    }

    fn read(from: &mut Reader<'_>) -> Result<Self, InvalidFrame> {
        Ok(Self {
            task: TaskId::new(from.text(128)?).map_err(|_| InvalidFrame("an id is malformed"))?,
            objective: TypedBlobRef::read(from)?,
            constraints: TypedBlobRef::read(from)?,
        })
    }
}

/// The state of a task, which only the host can change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub purpose: Purpose,
    /// Counts the purposes, starting with 1.
    pub purpose_version: u64,
    pub epoch: Epoch,
    /// Why nobody may do anything, if so.
    pub stopped: Option<String>,
    /// The artifact that was made final for this purpose.
    pub accepted: Option<Sha256Digest>,
}

impl State {
    pub fn check_epoch(&self, epoch: Epoch) -> Refusable<()> {
        if epoch != self.epoch {
            let why = format!("the epoch is {}, and not {epoch}", self.epoch);
            let refusal = ActionableRefusal::new(RefusalCode::StaleEpoch, why);
            return Err(refusal.at(self.epoch));
        }
        Ok(())
    }

    pub fn check_running(&self) -> Refusable<()> {
        match &self.stopped {
            Some(why) => refuse(RefusalCode::KillSwitchEngaged, why.clone()),
            None => Ok(()),
        }
    }
}

/// What a machine hands in, claiming to be done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub task: TaskId,
    /// The execution that has made it.
    pub attempt: ExecutionId,
    pub epoch: Epoch,
    pub artifact: TypedBlobRef,
    /// What the machine says it has done, for the oracles to compare.
    pub claims: TypedBlobRef,
}

impl Candidate {
    /// Names the candidate. Handing in the same again gives the same ticket.
    pub fn ticket(&self) -> Sha256Digest {
        Sha256Digest::of(&self.encode())
    }

    pub fn encode(&self) -> Vec<u8> {
        let to = Writer::new()
            .text(self.task.as_str())
            .text(self.attempt.as_str())
            .u64(self.epoch.0);
        self.claims.write(self.artifact.write(to)).finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        let candidate = Self::read(&mut from)?;
        from.finish()?;
        Ok(candidate)
    }

    fn read(from: &mut Reader<'_>) -> Result<Self, InvalidFrame> {
        let id = |_| InvalidFrame("an id is malformed");
        Ok(Self {
            task: TaskId::new(from.text(128)?).map_err(id)?,
            attempt: ExecutionId::new(from.text(128)?).map_err(id)?,
            epoch: Epoch(from.u64()?),
            artifact: TypedBlobRef::read(from)?,
            claims: TypedBlobRef::read(from)?,
        })
    }
}

/// A candidate that is being judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub ticket: Sha256Digest,
    pub candidate: Candidate,
    /// What the verifier has to repeat, so that no other finding counts.
    pub nonce: [u8; 16],
    /// Digest of the oracle that is to be used.
    pub oracle: Sha256Digest,
}

/// What the oracles of the host say, and what else there is to remember.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgment {
    pub verdict: Verdict,
    pub reason: String,
    /// Of everything that the verdict is based on.
    pub evidence: Vec<u8>,
    pub agent: AgentId,
    pub parent: Option<Sha256Digest>,
    /// Of the machine.
    pub before: Sha256Digest,
    pub after: Sha256Digest,
    pub duration_us: u64,
    pub cost_micro_usd: u64,
}

#[derive(Debug, Clone)]
struct Entry {
    candidate: Candidate,
    /// Somebody wants it judged.
    is_wanted: bool,
    judged: Option<Sealed<ExperienceAtom>>,
}

struct Open {
    case: Case,
    finding: Option<Finding>,
    terminated: bool,
}

struct Inner {
    state: State,
    candidates: BTreeMap<Sha256Digest, Entry>,
    /// Which ones were refused, and why.
    refusals: BTreeSet<(Sha256Digest, u8)>,
    /// In the order of the judgments.
    experiences: Vec<Sealed<ExperienceAtom>>,
    receipts: Vec<Sealed<Receipt>>,
    /// At most one at a time. It does not outlive the process.
    open: Option<Open>,
    journal: Journal,
    store: BlobStore,
    sealer: Arc<dyn Sealer>,
}

/// One thing that has happened, as in the journal.
enum Record {
    Purpose(Purpose, Epoch),
    Epoch(Epoch),
    Stopped(Option<String>),
    Submitted(Candidate),
    Refused(Sha256Digest, u8),
    Judged(Sha256Digest, Box<Sealed<ExperienceAtom>>),
    Committed(Box<Sealed<Receipt>>),
    /// Somebody wants the candidate judged.
    Wanted(Sha256Digest),
}

/// The longest value in a record, and the longest seal of one.
const MAX_SEALED: usize = 512 << 10;

impl Record {
    /// Whether [`Self::decode`] would accept the lengths of what is in this.
    fn check(&self) -> Result<(), GateError> {
        let (value, seal) = match self {
            Self::Judged(_, atom) => (atom.value.encode(), &atom.seal),
            Self::Committed(receipt) => (receipt.value.encode(), &receipt.seal),
            _ => return Ok(()),
        };
        let longest = value.len().max(seal.0.len());
        if longest > MAX_SEALED {
            return Err(GateError::TooLong(longest));
        }
        Ok(())
    }

    fn encode(&self) -> Vec<u8> {
        let to = Writer::new();
        match self {
            Self::Purpose(purpose, epoch) => purpose.write(to.u8(1)).u64(epoch.0),
            Self::Epoch(epoch) => to.u8(2).u64(epoch.0),
            Self::Stopped(None) => to.u8(3).u8(0),
            Self::Stopped(Some(why)) => to.u8(3).u8(1).text(why),
            Self::Submitted(candidate) => to.u8(4).raw(&candidate.encode()),
            Self::Refused(ticket, code) => to.u8(5).digest(ticket).u8(*code),
            Self::Judged(ticket, atom) => to
                .u8(6)
                .digest(ticket)
                .bytes(&atom.value.encode())
                .bytes(&atom.seal.0),
            Self::Committed(receipt) => to
                .u8(7)
                .bytes(&receipt.value.encode())
                .bytes(&receipt.seal.0),
            Self::Wanted(ticket) => to.u8(8).digest(ticket),
        }
        .finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        let record = match from.u8()? {
            1 => Self::Purpose(Purpose::read(&mut from)?, Epoch(from.u64()?)),
            2 => Self::Epoch(Epoch(from.u64()?)),
            3 => Self::Stopped(match from.flag()? {
                true => Some(from.text(MAX_TEXT)?.into()),
                false => None,
            }),
            4 => Self::Submitted(Candidate::read(&mut from)?),
            5 => Self::Refused(from.digest()?, from.u8()?),
            6 => Self::Judged(
                from.digest()?,
                Box::new(Sealed {
                    value: ExperienceAtom::decode(from.bytes(MAX_SEALED)?)?,
                    seal: Seal(from.bytes(MAX_SEALED)?.to_vec()),
                }),
            ),
            7 => Self::Committed(Box::new(Sealed {
                value: Receipt::decode(from.bytes(MAX_SEALED)?)?,
                seal: Seal(from.bytes(MAX_SEALED)?.to_vec()),
            })),
            8 => Self::Wanted(from.digest()?),
            _ => return Err(InvalidFrame("there is no such record")),
        };
        from.finish()?;
        Ok(record)
    }
}

/// The gate of one task. Clones are the same gate, so that several machines and the host
/// can use it.
#[derive(Clone)]
pub struct DoneGate(Arc<Mutex<Inner>>);

fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |t| t.as_millis() as u64)
}

fn shortened(text: &str) -> String {
    let is_end = |&at: &usize| text.is_char_boundary(at);
    let end = (0..=text.len().min(MAX_TEXT)).rev().find(is_end);
    text[..end.unwrap_or(0)].into()
}

impl DoneGate {
    /// Start a gate for a new task, with its journal in the new file `path`. Artifacts are
    /// in `store`.
    pub fn create(
        path: &Path,
        sealer: Arc<dyn Sealer>,
        store: BlobStore,
        purpose: Purpose,
    ) -> Result<Self, GateError> {
        Self::create_at(path, sealer, store, purpose, Epoch::FIRST)
    }

    /// A fresh journal for a lease whose epoch the supervisor has assigned.
    pub fn create_at(
        path: &Path,
        sealer: Arc<dyn Sealer>,
        store: BlobStore,
        purpose: Purpose,
        epoch: Epoch,
    ) -> Result<Self, GateError> {
        let first = Record::Purpose(purpose.clone(), epoch);
        let journal = Journal::create(path, sealer.clone(), &first.encode())?;
        Ok(Self::new(purpose, epoch, journal, store, sealer))
    }

    fn new(
        purpose: Purpose,
        epoch: Epoch,
        journal: Journal,
        store: BlobStore,
        sealer: Arc<dyn Sealer>,
    ) -> Self {
        Self(Arc::new(Mutex::new(Inner {
            state: State {
                purpose,
                purpose_version: 1,
                epoch,
                stopped: None,
                accepted: None,
            },
            candidates: BTreeMap::new(),
            refusals: BTreeSet::new(),
            experiences: Vec::new(),
            receipts: Vec::new(),
            open: None,
            journal,
            store,
            sealer,
        })))
    }

    /// Go on where an earlier process has stopped. Every signature is checked, and that the
    /// journal ends at the mandatory externally retained head.
    pub fn open(
        path: &Path,
        sealer: Arc<dyn Sealer>,
        store: BlobStore,
        anchor: Option<LedgerHead>,
    ) -> Result<Self, GateError> {
        let (journal, bodies) = Journal::prepare_open(path, sealer.clone(), anchor)?;
        let malformed = |e: InvalidFrame| GateError::Unreadable(e.to_string());
        let mut records = bodies.iter().map(|body| Record::decode(body));
        let first = records.next().transpose().map_err(malformed)?;
        let Some(Record::Purpose(purpose, epoch)) = first else {
            let why = "it does not start with a purpose";
            return Err(GateError::Unreadable(why.into()));
        };
        let task = purpose.task.clone();
        let gate = Self::new(purpose, epoch, journal, store, sealer.clone());
        for record in records {
            let record = record.map_err(malformed)?;
            let broken = |e: ivm_proto::SealError| GateError::Unreadable(e.to_string());
            match &record {
                Record::Judged(_, atom) => drop(atom.verified(&*sealer).map_err(broken)?),
                Record::Committed(receipt) => drop(receipt.verified(&*sealer).map_err(broken)?),
                Record::Purpose(next, _) if next.task != task => {
                    let why = "it is about more than one task";
                    return Err(GateError::Unreadable(why.into()));
                }
                _ => {}
            }
            let mut inner = gate.lock();
            // Whoever was fenced off stays so.
            if let Record::Purpose(_, next) | Record::Epoch(next) = &record
                && *next <= inner.state.epoch
            {
                let why = format!("epoch {next} comes after {}", inner.state.epoch);
                return Err(GateError::Unreadable(why));
            }
            inner.check_replay(&record)?;
            inner.apply(record);
        }
        gate.lock().journal.finish_open()?;
        Ok(gate)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Nothing panics between writing a record and applying it.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Keep the caller and frame checks under the lock through the journal update.
    fn lock_for(&self, epochs: Option<(Epoch, Epoch)>) -> Refusable<MutexGuard<'_, Inner>> {
        let inner = self.lock();
        if let Some((assigned, frame)) = epochs {
            inner.state.check_epoch(assigned)?;
            inner.state.check_epoch(frame)?;
            inner.state.check_running()?;
        }
        Ok(inner)
    }

    pub fn state(&self) -> State {
        self.lock().state.clone()
    }

    /// The last record of the journal. Note it elsewhere to find out if records get lost.
    pub fn head(&self) -> LedgerHead {
        self.lock().journal.head()
    }

    /// The state, and the record that has made it what it is.
    pub fn state_at_head(&self) -> (State, LedgerHead) {
        let inner = self.lock();
        (inner.state.clone(), inner.journal.head())
    }

    /// Whether the journal goes on from where it was at `earlier`.
    pub fn extends(&self, earlier: &LedgerHead) -> bool {
        self.lock().journal.extends(earlier)
    }

    /// All candidates for the current epoch, with what is known about them, by ticket.
    pub fn candidates(&self) -> Vec<(Sha256Digest, Candidate, Verdict)> {
        let inner = self.lock();
        let current = inner
            .candidates
            .iter()
            .filter(|(_, e)| e.candidate.epoch == inner.state.epoch);
        let verdict = |e: &Entry| e.judged.as_ref().map(|atom| atom.value.verdict());
        current
            .map(|(&ticket, e)| {
                let verdict = verdict(e).unwrap_or(Verdict::NotRun);
                (ticket, e.candidate.clone(), verdict)
            })
            .collect()
    }

    /// Give the task another purpose. Whatever was submitted for the last one is stale. It
    /// has to be one of the same task, as everything that the gate remembers is about that.
    pub fn change_purpose(&self, purpose: Purpose) -> Result<Epoch, GateError> {
        let mut inner = self.lock();
        if purpose.task != inner.state.purpose.task {
            return Err(GateError::OtherTask(purpose.task));
        }
        let epoch = inner.next_epoch()?;
        inner.write(Record::Purpose(purpose, epoch))?;
        Ok(epoch)
    }

    /// Fence off everybody who does not know yet that something has changed. Only who works
    /// for `task`, which has to be that of the gate, can cause this.
    pub(crate) fn fence(&self, task: &TaskId, epoch: Epoch) -> Result<(), GateError> {
        let mut inner = self.lock();
        if *task != inner.state.purpose.task {
            return Err(GateError::OtherTask(task.clone()));
        }
        if epoch < inner.state.epoch {
            return Err(GateError::Unreadable("stale supervisor epoch".into()));
        }
        if epoch != inner.state.epoch {
            inner.write(Record::Epoch(epoch))?;
        }
        Ok(())
    }

    pub fn advance_epoch(&self) -> Result<Epoch, GateError> {
        let mut inner = self.lock();
        let epoch = inner.next_epoch()?;
        inner.write(Record::Epoch(epoch))?;
        Ok(epoch)
    }

    /// Stop all machines of the task.
    pub fn stop(&self, reason: &str) -> Result<(), GateError> {
        let why = shortened(reason);
        self.lock().write(Record::Stopped(Some(why)))
    }

    pub fn release(&self) -> Result<(), GateError> {
        self.lock().write(Record::Stopped(None))
    }

    /// Hand in a candidate. Returns its ticket, and whether it was there already.
    pub fn submit(&self, candidate: &Candidate) -> Refusable<(Sha256Digest, bool)> {
        self.submit_from(candidate, None)
    }

    /// The same for a machine that the host has put in the epoch `assigned`, if it has. That
    /// is compared with the epoch of the gate at the very moment that the candidate is.
    pub(crate) fn submit_from(
        &self,
        candidate: &Candidate,
        assigned: Option<Epoch>,
    ) -> Refusable<(Sha256Digest, bool)> {
        let mut inner = self.lock();
        if let Some(assigned) = assigned {
            inner.state.check_epoch(assigned)?;
        }
        let ticket = candidate.ticket();
        if inner.candidates.contains_key(&ticket) && candidate.epoch == inner.state.epoch {
            return Ok((ticket, true));
        }
        let checked = inner.check_candidate(candidate);
        inner.note_refusal(ticket, checked)?;
        inner.write(Record::Submitted(candidate.clone()))?;
        Ok((ticket, false))
    }

    /// Have a candidate judged, some time. Once this returns, no crash makes the gate forget.
    /// One of an earlier epoch is refused, as nobody would ever judge it. While the task is
    /// stopped, nothing is asked for that was not before.
    pub fn request_verdict(&self, ticket: &Sha256Digest) -> Refusable<()> {
        self.request_verdict_from(ticket, None)
    }

    fn request_verdict_from(
        &self,
        ticket: &Sha256Digest,
        epochs: Option<(Epoch, Epoch)>,
    ) -> Refusable<()> {
        let mut inner = self.lock_for(epochs)?;
        let entry = inner.entry(ticket)?;
        let (epoch, is_wanted) = (entry.candidate.epoch, entry.is_wanted);
        inner.state.check_epoch(epoch)?;
        if !is_wanted {
            inner.state.check_running()?;
            inner.write(Record::Wanted(*ticket))?;
        }
        Ok(())
    }

    /// Candidates of the current epoch that somebody wants to have judged.
    pub fn wanted(&self) -> Vec<Sha256Digest> {
        let inner = self.lock();
        let is_wanted =
            |e: &Entry| e.is_wanted && !e.is_final() && e.candidate.epoch == inner.state.epoch;
        let wanted = inner.candidates.iter().filter(|(_, e)| is_wanted(e));
        wanted.map(|(ticket, _)| *ticket).collect()
    }

    /// The verdict on a candidate, and the reason.
    pub fn verdict(&self, ticket: &Sha256Digest) -> Refusable<(Verdict, String)> {
        let (verdict, reason, _) = self.verdict_in_epoch(ticket)?;
        Ok((verdict, reason))
    }

    /// The ticket identifies a possibly historical judgment. The epoch is the gate's
    /// at the time of observation.
    fn verdict_in_epoch(&self, ticket: &Sha256Digest) -> Refusable<(Verdict, String, Epoch)> {
        let mut inner = self.lock();
        let epoch = inner.state.epoch;
        let entry = inner.entry(ticket)?;
        debug_assert!(entry.candidate.epoch <= epoch);
        Ok(match &entry.judged {
            None => (Verdict::NotRun, "nobody has judged it yet".into(), epoch),
            Some(atom) => {
                let verification = &atom.value.experience().verification;
                (verification.verdict, verification.reason.clone(), epoch)
            }
        })
    }

    /// Everything that was learned, with failures.
    pub fn experiences(&self) -> Vec<Sealed<ExperienceAtom>> {
        self.lock().experiences.clone()
    }

    pub fn receipts(&self) -> Vec<Sealed<Receipt>> {
        self.lock().receipts.clone()
    }

    /// How many different submissions were refused, by candidate and reason. All that are
    /// counted are in the journal, and there are no more than 1024 of them.
    pub fn refusals(&self) -> u64 {
        self.lock().refusals.len() as u64
    }

    /// Begin to judge a candidate with `oracle`. This gives up any other case, whose
    /// findings do not count any more.
    pub fn begin(&self, ticket: &Sha256Digest, oracle: Sha256Digest) -> Refusable<Case> {
        let mut inner = self.lock();
        let state = inner.state.clone();
        state.check_running()?;
        let entry = inner.entry(ticket)?;
        state.check_epoch(entry.candidate.epoch)?;
        if entry.is_final() {
            return refuse(RefusalCode::WrongState, "it was judged already");
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|e| ActionableRefusal::unmeasurable(format!("no random numbers: {e}")))?;
        let case = Case {
            ticket: *ticket,
            candidate: entry.candidate.clone(),
            nonce,
            oracle,
        };
        inner.open = Some(Open {
            case: case.clone(),
            finding: None,
            terminated: false,
        });
        Ok(case)
    }

    /// Take what a verifier has found out. It has to be about the open case, and there can
    /// be only one.
    pub fn report(&self, finding: Finding) -> Refusable<()> {
        self.report_from(finding, None)
    }

    fn report_from(&self, finding: Finding, epochs: Option<(Epoch, Epoch)>) -> Refusable<()> {
        let mut inner = self.lock_for(epochs)?;
        inner.state.check_running()?;
        let Some(open) = &mut inner.open else {
            return refuse(RefusalCode::WrongState, "nothing is being judged");
        };
        let case = &open.case;
        if (finding.nonce, finding.artifact, finding.oracle)
            != (case.nonce, case.candidate.artifact.sha256, case.oracle)
        {
            return refuse(RefusalCode::IdentityMismatch, "this is about another case");
        }
        if open.terminated {
            return refuse(RefusalCode::WrongState, "verifier already exited");
        }
        if open.finding.is_some_and(|earlier| earlier != finding) {
            return refuse(RefusalCode::SequenceConflict, "there is another finding");
        }
        open.finding = Some(finding);
        Ok(())
    }

    /// Host-only completion. A guest report alone is provisional.
    pub fn powered_off(&self, case: &Case) -> Refusable<()> {
        let mut inner = self.lock();
        match inner.open.as_mut() {
            Some(open) if &open.case == case && open.finding.is_some() && !open.terminated => {
                open.terminated = true;
                Ok(())
            }
            _ => refuse(RefusalCode::WrongState, "no pending finding for this case"),
        }
    }

    /// Conclude a case. It passes only if the oracles of the host and the verifier both say
    /// so. If the verifier has said nothing, for whatever reason, nothing is known. Evidence
    /// that is too long to be stored is refused, and the case stays open.
    pub fn conclude(&self, case: &Case, judgment: Judgment) -> Refusable<Sealed<ExperienceAtom>> {
        let mut inner = self.lock();
        let finding = match &inner.open {
            Some(open) if open.case == *case => open.finding.filter(|_| open.terminated),
            _ => return refuse(RefusalCode::WrongState, "this case is not open any more"),
        };
        let found = finding.map(|f| f.encode()).unwrap_or_default();
        // Each of the two comes after its length.
        let framing = 2 * size_of::<u32>() + found.len();
        if judgment.evidence.len().saturating_add(framing) as u64 > MAX_BLOB {
            return refuse(RefusalCode::ResourceLimit, "the evidence is too long");
        }
        inner.open = None;
        inner.state.check_epoch(case.candidate.epoch)?;
        let (isolated, note) = match finding {
            None => (
                Verdict::Unmeasurable,
                "the verifier has said nothing".to_owned(),
            ),
            Some(f) => (
                f.verdict(),
                format!(
                    "the verifier says {}, structure {}, rule {}, observation {}",
                    f.verdict(),
                    f.structure,
                    f.rule,
                    f.observation
                ),
            ),
        };
        let verdict = match (judgment.verdict, isolated) {
            (Verdict::Pass, Verdict::Pass) => Verdict::Pass,
            (Verdict::Fail, Verdict::Pass | Verdict::Fail) | (Verdict::Pass, Verdict::Fail) => {
                Verdict::Fail
            }
            _ => Verdict::Unmeasurable,
        };
        let evidence = Writer::new()
            .bytes(&judgment.evidence)
            .bytes(&found)
            .finish();
        let evidence_blob = inner
            .store
            .put(&evidence, ivm_proto::MediaType::octets())
            .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        let is_known = verdict != Verdict::Unmeasurable;
        let atom = ExperienceAtom::new(Experience {
            parent_id: judgment.parent,
            purpose_id: inner.state.purpose.id(),
            state: StateChange {
                before_digest: judgment.before,
                after_digest: judgment.after,
                delta_digest: case.candidate.artifact.sha256,
            },
            decision: Decision {
                intent_op: IntentOp::Submit,
                assumptions_digest: case.candidate.claims.sha256,
                policy_version: POLICY.into(),
            },
            execution: ExecutionRecord {
                agent_id: judgment.agent,
                branch_id: case.candidate.attempt.clone(),
                epoch: case.candidate.epoch,
                duration_us: judgment.duration_us,
                cost_micro_usd: judgment.cost_micro_usd,
            },
            verification: Verification {
                verdict,
                oracle_digest: case.oracle,
                evidence_digest: evidence_blob.sha256,
                reason: shortened(&format!("{}; {note}", judgment.reason)),
            },
            reuse: Reuse {
                eligible: is_known,
                scope: if is_known { "this purpose" } else { "none" }.into(),
                invalidation_conditions: vec![
                    "the oracle changes".into(),
                    "the purpose changes".into(),
                ],
            },
        });
        let sealed = atom
            .map_err(ActionableRefusal::from)?
            .seal(&*inner.sealer)
            .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        inner.write(Record::Judged(case.ticket, Box::new(sealed.clone())))?;
        Ok(sealed)
    }

    /// Make a candidate final. Doing so again with the same one returns the same receipt.
    pub fn commit(&self, ticket: &Sha256Digest) -> Refusable<Sealed<Receipt>> {
        self.commit_from(ticket, None)
    }

    fn commit_from(
        &self,
        ticket: &Sha256Digest,
        caller: Option<(&ExecutionId, Epoch, Epoch)>,
    ) -> Refusable<Sealed<Receipt>> {
        let epochs = caller.map(|(_, assigned, frame)| (assigned, frame));
        let mut inner = self.lock_for(epochs)?;
        let entry = inner.entry(ticket)?.clone();
        if let Some((attempt, _, _)) = caller
            && entry.candidate.attempt != *attempt
        {
            return refuse(
                RefusalCode::IdentityMismatch,
                "the candidate is of another attempt",
            );
        }
        let epoch_check = inner.state.check_epoch(entry.candidate.epoch);
        inner.note_refusal(*ticket, epoch_check)?;
        let earlier = inner
            .receipts
            .iter()
            .find(|r| entry.matches_receipt(&r.value));
        if let Some(earlier) = earlier {
            return Ok(earlier.clone());
        }
        let checked = inner.check_commit(&entry);
        let experience_id = inner.note_refusal(*ticket, checked)?;
        let receipt = Receipt {
            task: entry.candidate.task,
            branch: entry.candidate.attempt,
            epoch: entry.candidate.epoch,
            artifact: entry.candidate.artifact.sha256,
            experience_id,
            at_unix_ms: now_ms(),
        };
        let sealed = receipt
            .seal(&*inner.sealer)
            .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        inner.write(Record::Committed(Box::new(sealed.clone())))?;
        Ok(sealed)
    }
}

impl Entry {
    fn matches_receipt(&self, receipt: &Receipt) -> bool {
        receipt.task == self.candidate.task
            && receipt.branch == self.candidate.attempt
            && receipt.epoch == self.candidate.epoch
            && receipt.artifact == self.candidate.artifact.sha256
            && self
                .judged
                .as_ref()
                .is_some_and(|atom| atom.value.id() == receipt.experience_id)
    }

    /// Only the lack of a verdict can be made up for.
    fn is_final(&self) -> bool {
        let verdict = self.judged.as_ref().map(|atom| atom.value.verdict());
        matches!(verdict, Some(Verdict::Pass | Verdict::Fail))
    }
}

impl Inner {
    fn next_epoch(&self) -> Result<Epoch, GateError> {
        let now = self.state.epoch;
        let next = now.0.checked_add(1).map(Epoch);
        next.ok_or(GateError::NoLaterEpoch(now))
    }

    /// Make it last, and only then so.
    fn write(&mut self, record: Record) -> Result<(), GateError> {
        // It could be written, but the journal could never be opened again.
        record.check()?;
        self.journal.append(&record.encode())?;
        self.apply(record);
        Ok(())
    }

    // A seal authenticates a value. Its place in this history must also be valid.
    fn check_replay(&self, record: &Record) -> Result<(), GateError> {
        let current = |candidate: &Candidate| {
            candidate.task == self.state.purpose.task && candidate.epoch == self.state.epoch
        };
        let running = self.state.stopped.is_none();
        let valid = match record {
            Record::Submitted(candidate) => {
                running
                    && current(candidate)
                    && self.state.accepted.is_none()
                    && self.candidates.len() < MAX_CANDIDATES
                    && !self.candidates.contains_key(&candidate.ticket())
            }
            Record::Wanted(ticket) => {
                running
                    && self
                        .candidates
                        .get(ticket)
                        .is_some_and(|e| current(&e.candidate) && !e.is_wanted)
            }
            Record::Judged(ticket, atom) => {
                running
                    && self.candidates.get(ticket).is_some_and(|e| {
                        current(&e.candidate)
                            && !e.is_final()
                            && self.matches_judgment(e, &atom.value)
                    })
            }
            Record::Committed(sealed) => {
                let receipt = &sealed.value;
                receipt.task == self.state.purpose.task
                    && receipt.epoch == self.state.epoch
                    && self.candidates.values().any(|entry| {
                        entry.matches_receipt(receipt)
                            && self
                                .check_commit(entry)
                                .is_ok_and(|id| id == receipt.experience_id)
                    })
            }
            Record::Refused(ticket, code) => self.can_note_refusal(*ticket, *code),
            Record::Purpose(..) | Record::Epoch(_) | Record::Stopped(_) => true,
        };
        if !valid {
            return Err(GateError::Unreadable(
                "record does not follow from the gate state".into(),
            ));
        }
        Ok(())
    }

    fn apply(&mut self, record: Record) {
        match record {
            Record::Purpose(purpose, epoch) => {
                self.state.purpose = purpose;
                self.state.purpose_version += 1;
                self.state.epoch = epoch;
                self.state.accepted = None;
                self.open = None;
            }
            Record::Epoch(epoch) => {
                self.state.epoch = epoch;
                self.open = None;
            }
            Record::Stopped(stopped) => {
                self.open = None;
                self.state.stopped = stopped;
            }
            Record::Submitted(candidate) => {
                let entry = Entry {
                    candidate: candidate.clone(),
                    is_wanted: false,
                    judged: None,
                };
                self.candidates.insert(candidate.ticket(), entry);
            }
            Record::Refused(ticket, code) => {
                self.refusals.insert((ticket, code));
            }
            Record::Judged(ticket, atom) => {
                self.experiences.push((*atom).clone());
                if let Some(entry) = self.candidates.get_mut(&ticket) {
                    entry.judged = Some(*atom);
                }
            }
            Record::Committed(receipt) => {
                self.state.accepted = Some(receipt.value.artifact);
                self.receipts.push(*receipt);
            }
            Record::Wanted(ticket) => {
                if let Some(entry) = self.candidates.get_mut(&ticket) {
                    entry.is_wanted = true;
                }
            }
        }
    }

    fn entry(&mut self, ticket: &Sha256Digest) -> Refusable<&mut Entry> {
        self.candidates.get_mut(ticket).ok_or_else(|| {
            ActionableRefusal::new(RefusalCode::NotFound, "nobody has submitted this")
        })
    }

    fn can_note_refusal(&self, ticket: Sha256Digest, code: u8) -> bool {
        self.refusals.len() < MAX_REFUSALS
            && RefusalCode::from_code(code).is_some()
            && !self.refusals.contains(&(ticket, code))
    }

    /// Write down that a candidate was refused, once for each reason, however often it is
    /// tried again. The refusal stands even if that fails.
    fn note_refusal<T>(&mut self, ticket: Sha256Digest, checked: Refusable<T>) -> Refusable<T> {
        if let Err(refusal) = &checked {
            let code = refusal.refusal_code.code();
            if self.can_note_refusal(ticket, code) {
                let _ = self.write(Record::Refused(ticket, code));
            }
        }
        checked
    }

    fn check_candidate(&self, candidate: &Candidate) -> Refusable<()> {
        self.state.check_running()?;
        if candidate.task != self.state.purpose.task {
            return refuse(RefusalCode::IdentityMismatch, "this is of another task");
        }
        self.state.check_epoch(candidate.epoch)?;
        self.check_not_accepted()?;
        if self.candidates.len() >= MAX_CANDIDATES {
            return refuse(RefusalCode::ResourceLimit, "there are too many candidates");
        }
        for blob in [&candidate.artifact, &candidate.claims] {
            self.store
                .get(blob)
                .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        }
        Ok(())
    }

    fn check_not_accepted(&self) -> Refusable<()> {
        match self.state.accepted {
            Some(earlier) => refuse(
                RefusalCode::AlreadyCommitted,
                format!("{earlier} was accepted already"),
            ),
            None => Ok(()),
        }
    }

    fn matches_judgment(&self, entry: &Entry, atom: &ExperienceAtom) -> bool {
        let experience = atom.experience();
        experience.state.delta_digest == entry.candidate.artifact.sha256
            && experience.decision.assumptions_digest == entry.candidate.claims.sha256
            && experience.decision.intent_op == IntentOp::Submit
            && experience.decision.policy_version == POLICY
            && experience.execution.branch_id == entry.candidate.attempt
            && experience.execution.epoch == entry.candidate.epoch
            && experience.purpose_id == self.state.purpose.id()
    }

    /// Returns the id of the atom that permits it.
    fn check_commit(&self, entry: &Entry) -> Refusable<Sha256Digest> {
        self.state.check_running()?;
        self.state.check_epoch(entry.candidate.epoch)?;
        self.check_not_accepted()?;
        let Some(sealed) = &entry.judged else {
            return refuse(RefusalCode::NotVerified, "nobody has judged it yet");
        };
        let atom = sealed
            .verified(&*self.sealer)
            .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        let experience = atom.experience();
        if atom.verdict() != Verdict::Pass {
            let reason = &experience.verification.reason;
            let why = format!("the verdict is {}: {reason}", atom.verdict());
            return refuse(RefusalCode::NotVerified, why);
        }
        if !self.matches_judgment(entry, atom) {
            return refuse(RefusalCode::NotVerified, "the verdict is about another one");
        }
        // It covers these exact bytes, wherever they have been since.
        self.store
            .get(&entry.candidate.artifact)
            .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        self.store
            .get(&entry.candidate.claims)
            .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        let digest = experience.verification.evidence_digest;
        self.store
            .get_by_digest(&digest)
            .map_err(|e| ActionableRefusal::unmeasurable(format!("evidence: {e}")))?;
        Ok(atom.id())
    }
}

#[cfg(test)]
mod tests;
