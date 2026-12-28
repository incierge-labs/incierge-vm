// SPDX-License-Identifier: Apache-2.0
//! Compares what a machine claims to have done with what the host has seen it do.
//!
//! The host runs each command of a machine through a [`Witness`], which notes every access
//! to a device and every hypercall as it is trapped, and then writes a [`Record`] into the
//! log of the machine as an event that only the host can write. A guest can log that it has
//! executed something, too, but that is just another claim, and is ignored here.
//!
//! What the witness cannot see is what a command does without leaving the machine. The exit
//! code is what the kernel of the guest has reported at the time, before there was a claim
//! to match.

use ivm_devices::{VirtioTap, Workspace};
use ivm_proto::intent::InvalidFrame;
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{ExecutionId, Sha256Digest, TapEvent, TapEventKind, Verdict, verify_tap_events};
use ivm_vmm::{Handler, RunLimit, Stop};
use sha2::{Digest, Sha256};
use std::io::{self, Read};

const RECORD_MAGIC: [u8; 4] = *b"IVMW";
const CLAIMS_MAGIC: [u8; 4] = *b"IVMK";
const MAX_CLAIMS: usize = 1024;
const MAX_TEXT: usize = 1024;

/// What the host has seen of one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Of the name of the execution, so that no other machine can take credit for it.
    pub execution: Sha256Digest,
    /// Of the command, as it was in the mailbox.
    pub command: Sha256Digest,
    /// `None` if the machine did not get to the end of the command.
    pub exit: Option<i32>,
    /// How often the guest has asked the host for something.
    pub traps: u64,
    /// Of all of these, in their order.
    pub trace: Sha256Digest,
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new()
            .raw(&RECORD_MAGIC)
            .u8(self.exit.is_some().into())
            .u32(self.exit.unwrap_or(0) as u32)
            .u64(self.traps)
            .digest(&self.execution)
            .digest(&self.command)
            .digest(&self.trace)
            .finish()
    }

    /// The record in an event, if it has one and the host has written it.
    pub fn of(event: &TapEvent) -> Option<Self> {
        if event.kind != TapEventKind::Lifecycle {
            return None;
        }
        Self::decode(&event.payload).ok()
    }

    fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        if from.array()? != RECORD_MAGIC {
            return Err(InvalidFrame("this is no record of a command"));
        }
        let (has_ended, exit) = (from.flag()?, from.u32()? as i32);
        let record = Self {
            exit: has_ended.then_some(exit),
            traps: from.u64()?,
            execution: from.digest()?,
            command: from.digest()?,
            trace: from.digest()?,
        };
        from.finish()?;
        Ok(record)
    }
}

/// Notes everything that a guest asks `inner` for.
pub struct Witness<H> {
    pub(crate) inner: H,
    trace: Sha256,
    traps: u64,
}

impl<H: Handler> Witness<H> {
    pub fn new(inner: H) -> Self {
        Self {
            inner,
            trace: Sha256::new(),
            traps: 0,
        }
    }

    fn note(&mut self, words: &[u64]) {
        self.traps += 1;
        for word in words {
            self.trace.update(word.to_le_bytes());
        }
    }

    /// The command has ended, with `exit` if at all.
    pub fn finish(self, execution: &ExecutionId, command: &[u8], exit: Option<i32>) -> Record {
        Record {
            execution: Sha256Digest::of(execution.as_str().as_bytes()),
            command: Sha256Digest::of(command),
            exit,
            traps: self.traps,
            trace: Sha256Digest(self.trace.finalize().into()),
        }
    }
}

impl<H: Handler> Handler for Witness<H> {
    fn starting(&mut self, limit: &RunLimit) {
        self.inner.starting(limit);
    }

    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        let result = self.inner.hypercall(imm, args);
        let [x0, x1, x2, x3, x4, x5, x6, x7] = *args;
        self.note(&[1, imm.into(), x0, x1, x2, x3, x4, x5, x6, x7, result]);
        result
    }

    fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        let value = self.inner.mmio_read(ipa, size);
        self.note(&[2, ipa, size.into(), value.unwrap_or(0)]);
        value
    }

    fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        self.note(&[3, ipa, size.into(), value]);
        self.inner.mmio_write(ipa, size, value)
    }

    fn sent(&mut self, output: &[u8]) {
        self.inner.sent(output);
    }

    fn stopped(&mut self, stop: &Stop) {
        self.inner.stopped(stop);
    }
}

/// Something that a machine says it has done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// It has run the command with this digest, last with this exit code.
    Ran { command: Sha256Digest, exit: i32 },
    /// There is a file with these contents.
    Wrote { path: String, sha256: Sha256Digest },
    /// A tool has answered this often.
    Called { tool: String, count: u32 },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claims(pub Vec<Claim>);

impl Claims {
    pub fn encode(&self) -> Vec<u8> {
        let to = Writer::new().raw(&CLAIMS_MAGIC).u16(1);
        let to = to.u32(self.0.len() as u32);
        let all = self.0.iter().fold(to, |to, claim| match claim {
            Claim::Ran { command, exit } => to.u8(1).digest(command).u32(*exit as u32),
            Claim::Wrote { path, sha256 } => to.u8(2).text(path).digest(sha256),
            Claim::Called { tool, count } => to.u8(3).text(tool).u32(*count),
        });
        all.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        if from.array()? != CLAIMS_MAGIC || from.u16()? != 1 {
            return Err(InvalidFrame("these are no claims"));
        }
        let count = from.u32()? as usize;
        if count > MAX_CLAIMS {
            return Err(InvalidFrame("there are too many claims"));
        }
        let mut claims = Vec::new();
        for _ in 0..count {
            claims.push(match from.u8()? {
                1 => Claim::Ran {
                    command: from.digest()?,
                    exit: from.u32()? as i32,
                },
                2 => Claim::Wrote {
                    path: from.text(MAX_TEXT)?.into(),
                    sha256: from.digest()?,
                },
                3 => Claim::Called {
                    tool: from.text(MAX_TEXT)?.into(),
                    count: from.u32()?,
                },
                _ => return Err(InvalidFrame("there is no such claim")),
            });
        }
        from.finish()?;
        Ok(Self(claims))
    }
}

/// All that the log of a machine has had so far.
#[derive(Debug, Clone)]
pub struct Log {
    events: Vec<TapEvent>,
    head: Sha256Digest,
    lost: u64,
}

impl Default for Log {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            head: Sha256Digest::ZERO,
            lost: 0,
        }
    }
}

impl Log {
    /// Events that somebody else has taken out of a tap, all of them and in their order, with
    /// the head of the tap after the last one, and how many were lost.
    pub fn of(events: Vec<TapEvent>, head: Sha256Digest, lost: u64) -> Self {
        Self { events, head, lost }
    }

    /// Take what is new in `tap`. This has to happen before anybody else does.
    pub fn collect(&mut self, tap: &mut VirtioTap) {
        let loss = tap.loss();
        // Once anything was lost, no further loss may make it look as if nothing was.
        self.lost = self
            .lost
            .saturating_add(loss.guest)
            .saturating_add(loss.host);
        self.events.extend(tap.drain());
        // If something was lost, the event that says so is still in there.
        self.events.extend(tap.drain());
        self.head = tap.head();
    }

    pub fn events(&self) -> &[TapEvent] {
        &self.events
    }

    pub fn head(&self) -> Sha256Digest {
        self.head
    }

    /// Fails unless this is everything, from the start of the machine on.
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        let ends = (
            self.events.first().map(|e| e.seq),
            self.events.last().map(|e| e.hash),
        );
        if self.lost > 0 {
            Err("events were lost")
        } else if ends != (Some(0), Some(self.head)) {
            Err("the log is incomplete")
        } else if verify_tap_events(&self.events).is_err() {
            Err("the log was changed")
        } else {
            Ok(())
        }
    }
}

/// What the host knows about a machine.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub execution: &'a ExecutionId,
    pub log: &'a Log,
    /// The files, as the host sees them.
    pub workspace: Option<&'a Workspace>,
}

/// Compare claims with host evidence. Each mandatory trial must match the
/// independent replay of the candidate, including the final trap trace, and each of
/// them another run: the last one for the last trial of a command, and so on.
///
/// If the host cannot check one of the claims or trials, nobody knows how all of them are,
/// whatever is known about the others and whichever comes first.
pub fn judge(claims: &Claims, required: &[Record], evidence: Evidence<'_>) -> (Verdict, String) {
    if let Err(why) = evidence.log.check() {
        return (Verdict::Unmeasurable, why.into());
    }
    let execution = Sha256Digest::of(evidence.execution.as_str().as_bytes());
    let records = evidence.log.events.iter().filter_map(Record::of);
    let records: Vec<_> = records.filter(|r| r.execution == execution).collect();
    let last = |command: &Sha256Digest| records.iter().rfind(|r| r.command == *command);
    let (mut unknown, mut wrong) = (None, None);
    for (at, replay) in required.iter().enumerate() {
        let command = replay.command;
        let later = required[at + 1..].iter().filter(|r| r.command == command);
        let mut runs = records.iter().rev().filter(|r| r.command == command);
        if replay.execution != execution || replay.exit != Some(0) || replay.traps == 0 {
            unknown.get_or_insert_with(|| "candidate replay incomplete".to_owned());
            continue;
        }
        let why = match runs.nth(later.count()) {
            Some(record) if record == replay => continue,
            Some(_) => "candidate execution trace differs from replay".to_owned(),
            None if last(&command).is_some() => {
                format!("{command} was not run once for each trial")
            }
            None => format!("{command} was never run"),
        };
        wrong.get_or_insert(why);
    }
    if claims.0.is_empty() && required.is_empty() {
        return (Verdict::Unmeasurable, "it claims nothing".into());
    }
    for claim in &claims.0 {
        let checked = match claim {
            Claim::Ran { command, exit } => match last(command) {
                None => Err(format!("{command} was never run")),
                Some(r) if r.traps == 0 || r.exit != Some(*exit) => Err(format!(
                    "{command} did not end with {exit}, but {:?}",
                    r.exit
                )),
                Some(_) => Ok(()),
            },
            Claim::Wrote { path, sha256 } => {
                let Some(workspace) = evidence.workspace else {
                    unknown.get_or_insert_with(|| format!("nobody can look for {path}"));
                    continue;
                };
                match workspace.file(path) {
                    Err(e) if is_no_file(&e) => Err(format!("{path} is no file: {e}")),
                    file => match file.and_then(digest_of) {
                        Ok(digest) if digest == *sha256 => Ok(()),
                        Ok(_) => Err(format!("{path} has other contents")),
                        // The host has failed here, and that says nothing about the claim.
                        Err(e) => {
                            unknown.get_or_insert_with(|| format!("{path} cannot be read: {e}"));
                            continue;
                        }
                    },
                }
            }
            Claim::Called { tool, count } => {
                let (n, open) = answers(&evidence.log.events, &execution, tool);
                let count = *count as usize;
                if open > 0 && (n..=n + open).contains(&count) {
                    let why = || format!("nobody knows yet for whom {tool} has answered last");
                    unknown.get_or_insert_with(why);
                    continue;
                }
                match n == count {
                    true => Ok(()),
                    false => Err(format!("{tool} has answered {n} times, and not {count}")),
                }
            }
        };
        if let Err(why) = checked {
            wrong.get_or_insert_with(|| format!("a claim is false: {why}"));
        }
    }
    match (unknown, wrong) {
        (Some(unknown), Some(wrong)) => (Verdict::Unmeasurable, format!("{unknown}; {wrong}")),
        (Some(unknown), None) => (Verdict::Unmeasurable, unknown),
        (None, Some(wrong)) => (Verdict::Fail, wrong),
        (None, None) => (Verdict::Pass, "all claims are true".into()),
    }
}

/// Whether there is certainly no regular file at a path of a [`Workspace`], and not only a
/// host that could not look: it is missing, or the workspace itself has refused the path.
fn is_no_file(error: &io::Error) -> bool {
    match error.kind() {
        io::ErrorKind::NotFound => true,
        io::ErrorKind::PermissionDenied => error.raw_os_error().is_none(),
        _ => false,
    }
}

fn digest_of(mut from: impl Read) -> io::Result<Sha256Digest> {
    let mut contents = Vec::new();
    from.read_to_end(&mut contents)?;
    Ok(Sha256Digest::of(&contents))
}

/// How often `tool` has returned something to `execution`, by what the host has logged, and
/// how often to a command that has not ended yet.
///
/// Calls do not say who has made them. But a machine runs one command at a time, and the
/// host logs its [`Record`] at its end, so a call is of the execution in the next record.
fn answers(events: &[TapEvent], execution: &Sha256Digest, tool: &str) -> (usize, usize) {
    let (mut own, mut open) = (0, 0);
    for event in events {
        if let Some(record) = Record::of(event) {
            if record.execution == *execution {
                own += open;
            }
            open = 0;
        } else if event.kind == TapEventKind::Wag {
            let returned = ivm_devices::wag::ToolReturn::decode(&event.payload);
            open += usize::from(returned.is_some_and(|r| r.name == tool));
        }
    }
    (own, open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ivm_devices::wag::ToolReturn;
    use ivm_proto::VmId;

    struct Machine {
        tap: VirtioTap,
        log: Log,
        execution: ExecutionId,
    }

    impl Machine {
        fn new() -> Self {
            Self {
                tap: VirtioTap::new(VmId::new("vm").unwrap(), 8),
                log: Log::default(),
                execution: ExecutionId::new("exec-1").unwrap(),
            }
        }

        fn record(&self, command: &[u8], exit: Option<i32>) -> Record {
            struct Nothing;
            impl Handler for Nothing {}
            let mut witness = Witness::new(Nothing);
            witness.hypercall(1, &[0; 8]);
            witness.finish(&self.execution, command, exit)
        }

        fn ran(&mut self, command: &[u8], exit: Option<i32>) {
            let record = self.record(command, exit).encode();
            self.tap.record(TapEventKind::Lifecycle, record).unwrap();
            self.log.collect(&mut self.tap);
        }

        fn judge(&self, claims: &[Claim], required: &[&[u8]]) -> Verdict {
            let required: Vec<_> = required.iter().map(|c| self.record(c, Some(0))).collect();
            let evidence = Evidence {
                execution: &self.execution,
                log: &self.log,
                workspace: None,
            };
            judge(&Claims(claims.to_vec()), &required, evidence).0
        }
    }

    fn ran(command: &[u8], exit: i32) -> Claim {
        let command = Sha256Digest::of(command);
        Claim::Ran { command, exit }
    }

    /// What the host logs when a tool has returned something.
    fn returned(name: &str) -> Vec<u8> {
        let result = ToolReturn {
            name,
            len: 1,
            copied: 1,
            digest: Sha256Digest::of(b"x"),
        };
        result.encode()
    }

    #[test]
    fn every_argument_of_a_hypercall_is_in_the_trace() {
        struct Nothing;
        impl Handler for Nothing {}
        let trace = |args: [u64; 8]| {
            let mut witness = Witness::new(Nothing);
            witness.hypercall(1, &args);
            let execution = ExecutionId::new("exec-1").unwrap();
            witness.finish(&execution, b"test", Some(0)).trace
        };
        assert_eq!(trace([0; 8]), trace([0; 8]));
        for n in 0..8 {
            let mut args = [0; 8];
            args[n] = 1;
            assert_ne!(trace(args), trace([0; 8]), "x{n}");
        }
    }

    #[test]
    fn what_the_host_has_not_seen_did_not_happen() {
        let mut m = Machine::new();
        m.ran(b"test", Some(1));
        assert_eq!(m.judge(&[ran(b"test", 1)], &[]), Verdict::Pass);
        assert_eq!(m.judge(&[ran(b"test", 0)], &[]), Verdict::Fail);
        assert_eq!(m.judge(&[ran(b"lint", 0)], &[]), Verdict::Fail);
        // The last time counts.
        m.ran(b"test", Some(0));
        assert_eq!(m.judge(&[ran(b"test", 0)], &[b"test"]), Verdict::Pass);
        m.ran(b"hang", None);
        assert_eq!(m.judge(&[ran(b"hang", 0)], &[]), Verdict::Fail);
        // It does not have to admit it.
        assert_eq!(m.judge(&[ran(b"test", 0)], &[b"lint"]), Verdict::Fail);
        assert_eq!(m.judge(&[ran(b"test", 0)], &[b"hang"]), Verdict::Fail);
        assert_eq!(m.judge(&[], &[]), Verdict::Unmeasurable);
        let wrote = Claim::Wrote {
            path: "a".into(),
            sha256: Sha256Digest::ZERO,
        };
        assert_eq!(m.judge(&[wrote], &[]), Verdict::Unmeasurable);
    }

    #[test]
    fn a_false_claim_does_not_hide_that_evidence_is_missing() {
        let mut m = Machine::new();
        m.ran(b"test", Some(0));
        // There is no workspace, so nobody can check this one.
        let wrote = Claim::Wrote {
            path: "a".into(),
            sha256: Sha256Digest::ZERO,
        };
        let absent = ran(b"lint", 0);
        for claims in [
            [wrote.clone(), absent.clone()],
            [absent.clone(), wrote.clone()],
            [wrote.clone(), ran(b"test", 0)],
        ] {
            let verdict = m.judge(&claims, &[b"test"]);
            assert_eq!(verdict, Verdict::Unmeasurable, "{claims:?}");
        }
        // Controls: with evidence for all of them, each is true or false.
        let known = [ran(b"test", 0), absent];
        assert_eq!(m.judge(&known, &[b"test"]), Verdict::Fail);
        assert_eq!(m.judge(&known[..1], &[b"test"]), Verdict::Pass);
    }

    #[test]
    fn a_replay_that_differs_does_not_hide_that_evidence_is_missing() {
        let mut m = Machine::new();
        m.ran(b"test", Some(0));
        // There is no workspace, so nobody can check this one.
        let wrote = Claim::Wrote {
            path: "a".into(),
            sha256: Sha256Digest::ZERO,
        };
        let verdict = m.judge(&[wrote], &[b"lint"]);
        assert_eq!(verdict, Verdict::Unmeasurable);
        // Control: without that claim, the trial that is missing is a failure.
        assert_eq!(m.judge(&[ran(b"test", 0)], &[b"lint"]), Verdict::Fail);

        let judge = |required: &[Record]| {
            let evidence = Evidence {
                execution: &m.execution,
                log: &m.log,
                workspace: None,
            };
            super::judge(&Claims::default(), required, evidence).0
        };
        let present = m.record(b"test", Some(0));
        let absent = m.record(b"lint", Some(0));
        let incomplete = m.record(b"test", None);
        for required in [
            [absent.clone(), incomplete.clone()],
            [incomplete, absent.clone()],
        ] {
            assert_eq!(judge(&required), Verdict::Unmeasurable, "{required:?}");
        }
        // Controls: replays that are complete are met, or are not.
        assert_eq!(judge(std::slice::from_ref(&present)), Verdict::Pass);
        assert_eq!(judge(&[present, absent]), Verdict::Fail);
    }

    #[test]
    fn a_record_counts_only_from_the_host_and_for_the_same_execution() {
        let mut m = Machine::new();
        let forged = m.record(b"test", Some(0)).encode();
        // A guest can only log this kind.
        m.tap.record(TapEventKind::Exec, forged).unwrap();
        m.log.collect(&mut m.tap);
        assert_eq!(m.judge(&[ran(b"test", 0)], &[]), Verdict::Fail);
        m.ran(b"test", Some(0));
        assert_eq!(m.judge(&[ran(b"test", 0)], &[]), Verdict::Pass);
        m.execution = ExecutionId::new("exec-2").unwrap();
        assert_eq!(m.judge(&[ran(b"test", 0)], &[]), Verdict::Fail);
    }

    #[test]
    fn nothing_is_known_from_a_log_with_gaps() {
        let mut m = Machine::new();
        m.ran(b"test", Some(0));
        m.ran(b"test", Some(0));
        let claim = [ran(b"test", 0)];
        assert_eq!(m.judge(&claim, &[]), Verdict::Pass);
        let whole = m.log.clone();
        m.log.events.remove(0);
        assert_eq!(m.judge(&claim, &[]), Verdict::Unmeasurable);
        m.log = whole.clone();
        m.log.events.pop();
        assert_eq!(m.judge(&claim, &[]), Verdict::Unmeasurable);
        m.log = whole;
        m.log.events[0].payload[40] ^= 1;
        assert_eq!(m.judge(&claim, &[]), Verdict::Unmeasurable);

        let mut full = Machine::new();
        for _ in 0..9 {
            full.tap.record(TapEventKind::Lifecycle, vec![]);
        }
        full.log.collect(&mut full.tap);
        full.ran(b"test", Some(0));
        assert_eq!(full.judge(&claim, &[]), Verdict::Unmeasurable);
    }

    #[test]
    fn a_loss_that_cannot_be_counted_any_more_is_not_forgotten() {
        for (before, records, expected) in [
            // Control: nothing was lost, and nothing is.
            (0, 1, 0),
            (0, 9, 1),
            (u64::MAX, 1, u64::MAX),
            (u64::MAX, 9, u64::MAX),
        ] {
            let mut m = Machine::new();
            m.log = Log::of(Vec::new(), Sha256Digest::ZERO, before);
            // There is room for 8.
            for _ in 0..records {
                m.tap.record(TapEventKind::Lifecycle, vec![]);
            }
            m.log.collect(&mut m.tap);
            assert_eq!(m.log.lost, expected, "{before} and {records}");
            assert_eq!(m.log.check().is_ok(), expected == 0);
        }
    }

    #[test]
    fn calls_are_counted_by_what_the_host_has_returned() {
        let mut m = Machine::new();
        let called = |count| {
            let tool = "mail".into();
            [Claim::Called { tool, count }]
        };
        let result = returned("mail");
        for payload in [result[..result.len() - 1].to_vec(), result] {
            m.tap.record(TapEventKind::Wag, payload).unwrap();
        }
        m.log.collect(&mut m.tap);
        // Whose call that was is known once its command has ended.
        assert_eq!(m.judge(&called(1), &[]), Verdict::Unmeasurable);
        assert_eq!(m.judge(&called(2), &[]), Verdict::Fail);
        m.ran(b"mail", Some(0));
        assert_eq!(m.judge(&called(1), &[]), Verdict::Pass);
        assert_eq!(m.judge(&called(2), &[]), Verdict::Fail);
        assert_eq!(m.judge(&called(0), &[]), Verdict::Fail);
    }

    #[test]
    fn calls_of_another_execution_of_the_machine_do_not_count() {
        let mut m = Machine::new();
        let called = |count| {
            let tool = "mail".into();
            [Claim::Called { tool, count }]
        };
        m.tap.record(TapEventKind::Wag, returned("mail")).unwrap();
        m.ran(b"mail", Some(0));
        // Control: whoever has made the call gets credit for it.
        assert_eq!(m.judge(&called(1), &[]), Verdict::Pass);

        // The same machine goes on as another execution, which calls nobody.
        m.execution = ExecutionId::new("exec-2").unwrap();
        m.ran(b"test", Some(0));
        assert_eq!(m.judge(&called(1), &[]), Verdict::Fail);
        assert_eq!(m.judge(&called(0), &[]), Verdict::Pass);
        // Then it does, and only that counts.
        m.tap.record(TapEventKind::Wag, returned("mail")).unwrap();
        m.ran(b"mail", Some(0));
        assert_eq!(m.judge(&called(1), &[]), Verdict::Pass);
        assert_eq!(m.judge(&called(2), &[]), Verdict::Fail);
    }

    #[test]
    fn each_required_trial_needs_a_run_of_its_own() {
        let mut m = Machine::new();
        let claim = [ran(b"test", 0)];
        m.ran(b"test", Some(0));
        assert_eq!(m.judge(&claim, &[b"test"]), Verdict::Pass);
        assert_eq!(m.judge(&claim, &[b"test", b"test"]), Verdict::Fail);
        // A run of something else is none of this.
        m.ran(b"lint", Some(0));
        assert_eq!(m.judge(&claim, &[b"test", b"test"]), Verdict::Fail);
        m.ran(b"test", Some(0));
        let all: [&[u8]; 3] = [b"test", b"lint", b"test"];
        assert_eq!(m.judge(&claim, &all), Verdict::Pass);
        // Both of the last two have to be right, and not only the last one.
        m.ran(b"test", Some(1));
        m.ran(b"test", Some(0));
        assert_eq!(m.judge(&claim, &[b"test"]), Verdict::Pass);
        assert_eq!(m.judge(&claim, &[b"test", b"test"]), Verdict::Fail);
    }

    #[test]
    fn a_file_that_the_host_cannot_read_is_not_a_false_claim() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), "x").unwrap();
        std::fs::create_dir(dir.path().join("directory")).unwrap();
        let workspace = Workspace::open(dir.path()).unwrap();
        let mut m = Machine::new();
        m.ran(b"test", Some(0));
        let judge = |path: &str, contents: &[u8]| {
            let claim = Claim::Wrote {
                path: path.into(),
                sha256: Sha256Digest::of(contents),
            };
            let evidence = Evidence {
                execution: &m.execution,
                log: &m.log,
                workspace: Some(&workspace),
            };
            super::judge(&Claims(vec![claim]), &[], evidence).0
        };
        // Controls: what the host can see is so, or is not.
        assert_eq!(judge("a", b"x"), Verdict::Pass);
        assert_eq!(judge("a", b"y"), Verdict::Fail);
        for path in ["missing", "directory", "../a"] {
            assert_eq!(judge(path, b"x"), Verdict::Fail, "{path}");
        }
        // The file is there, but this host may not open it.
        use std::os::unix::fs::PermissionsExt;
        let closed = std::fs::Permissions::from_mode(0o000);
        std::fs::set_permissions(dir.path().join("a"), closed).unwrap();
        if std::fs::File::open(dir.path().join("a")).is_err() {
            assert_eq!(judge("a", b"x"), Verdict::Unmeasurable);
        }

        /// Fails in the middle of its contents.
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(5))
            }
        }
        assert!(!is_no_file(&digest_of(Broken).unwrap_err()));
    }

    #[test]
    fn claims_survive_the_wire() {
        let claims = Claims(vec![
            ran(b"test", -1),
            Claim::Wrote {
                path: "a/b".into(),
                sha256: Sha256Digest([3; 32]),
            },
            Claim::Called {
                tool: "mail".into(),
                count: 2,
            },
        ]);
        let bytes = claims.encode();
        assert_eq!(Claims::decode(&bytes), Ok(claims));
        for len in 0..bytes.len() {
            assert!(Claims::decode(&bytes[..len]).is_err());
        }
    }
}
