// SPDX-License-Identifier: Apache-2.0
//! System B: an agent that is a process of the host, in a sandbox and without any VM.
//!
//! macOS cannot save a process. Like other platforms for agents, this one records what the
//! agent was told, and gets an earlier state back by running it again with the same
//! answers. That is right only because the agent is deterministic, and if it asks for
//! something else than before, that is noticed.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::mem;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::Instant;

use ivm_guest_core::line::{Line, MAX_LINE, Wire};
use ivm_proto::{BranchIdentity, Epoch, Sha256Digest};
use serde::{Deserialize, Serialize};

use super::{BOOT_TIMEOUT, Machine, checked, failed, seal, unseal};

#[derive(Default, Clone, Serialize, Deserialize)]
struct Record {
    task: String,
    strategy: u32,
    /// Everything that the agent has said, and what it was told.
    said: Vec<Vec<u8>>,
    told: Vec<Vec<u8>>,
}

pub struct Process {
    record: Record,
    agent: Option<BufReader<UnixStream>>,
    /// What the agent has said since its last line that was read. This stays until the rest of
    /// the line is there, however often that is waited for.
    heard: Vec<u8>,
    /// The agent has only a part of a line, and would take the next one for the rest of it.
    is_cut_off: bool,
}

struct Socket(UnixStream);

impl Wire for Socket {
    fn send(&mut self, bytes: &[u8]) -> Result<(), i64> {
        self.0.write_all(bytes).map_err(|_| -1)
    }

    fn receive(&mut self, into: &mut [u8]) -> Result<usize, i64> {
        self.0.read(into).map_err(|_| -1)
    }
}

impl Process {
    pub fn new() -> io::Result<Self> {
        Ok(Self::of(Record::default()))
    }

    /// Without an agent yet.
    fn of(record: Record) -> Self {
        Self {
            record,
            agent: None,
            heard: Vec::new(),
            is_cut_off: false,
        }
    }

    /// Have the agent do and be told all that is in the record.
    fn replay(&mut self) -> io::Result<()> {
        self.start()?;
        let end = Instant::now() + BOOT_TIMEOUT;
        let Record { said, told, .. } = self.record.clone();
        let mut told = told.iter();
        for before in &said {
            let now = self.read(end)?;
            let now = now.ok_or_else(|| failed("the agent does not go on as before"))?;
            if now != *before {
                return Err(failed("the agent does something else than before"));
            }
            // The last question is the one that is still open.
            if is_question(before)
                && let Some(answer) = told.next()
            {
                self.write(answer, end)?;
            }
        }
        Ok(())
    }

    fn start(&mut self) -> io::Result<()> {
        let (ours, theirs) = UnixStream::pair()?;
        let (task, strategy) = (self.record.task.clone(), self.record.strategy);
        thread::spawn(move || {
            let mut line = Line::new(Socket(theirs));
            if line.open().is_ok() {
                let is_done = ivm_guest_core::agent::run(&mut line, task.as_bytes(), strategy);
                let _ = line.close(u8::from(!is_done));
            }
        });
        self.agent = Some(BufReader::new(ours));
        Ok(())
    }

    fn agent(&mut self) -> io::Result<&mut BufReader<UnixStream>> {
        self.agent.as_mut().ok_or_else(|| failed("no agent runs"))
    }

    /// Give the agent all of `bytes` before `end`, or fail with [`io::ErrorKind::TimedOut`].
    /// It may have only a part of them then, and gets nothing more.
    fn write(&mut self, bytes: &[u8], end: Instant) -> io::Result<()> {
        if self.is_cut_off {
            return Err(failed("the agent did not take all of an earlier line"));
        }
        let mut rest = bytes;
        let written = Self::write_rest(self.agent()?.get_mut(), &mut rest, end);
        self.is_cut_off = written.is_err() && rest.len() < bytes.len();
        written
    }

    /// The same, and `rest` is what the agent does not have yet.
    fn write_rest(agent: &mut UnixStream, rest: &mut &[u8], end: Instant) -> io::Result<()> {
        while !rest.is_empty() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // Each time anew, so it does not matter that this stays.
            match agent.set_write_timeout(Some(left)) {
                // The other end is closed, and to write says so.
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
                result => result?,
            }
            match agent.write(rest) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(len) => *rest = &rest[len..],
                Err(e) => match e.kind() {
                    io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::Interrupted => {}
                    _ => return Err(e),
                },
            }
        }
        Ok(())
    }

    /// The next line, or `None` if it is not complete before `end`.
    fn read(&mut self, end: Instant) -> io::Result<Option<Vec<u8>>> {
        let agent = self.agent.as_mut().ok_or_else(|| failed("no agent runs"))?;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            if self.heard.ends_with(b"\n") {
                return Ok(Some(mem::take(&mut self.heard)));
            }
            match agent.get_ref().set_read_timeout(Some(left)) {
                // The other end is closed, and what it has sent can still be read.
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
                result => result?,
            }
            // This waits once at most, unlike reading until the end of the line.
            let new = match agent.fill_buf() {
                Ok([]) => return Err(failed("the agent has crashed")),
                Ok(new) => new,
                Err(e) => match e.kind() {
                    io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::Interrupted => continue,
                    _ => return Err(e),
                },
            };
            let len = new
                .iter()
                .position(|&b| b == b'\n')
                .map_or(new.len(), |at| at + 1);
            self.heard.extend_from_slice(&new[..len]);
            agent.consume(len);
        }
    }
}

/// Whether the agent waits for an answer to this.
fn is_question(line: &[u8]) -> bool {
    matches!(line.first(), Some(b'?' | b'!'))
}

/// Whether the agent waits to be told who it is. There is no reply to that, and it takes none.
fn is_about_identity(line: &[u8]) -> bool {
    line.first() == Some(&b'?')
}

/// Whether this can have been an answer: one line that the agent has room for.
fn is_answer(line: &[u8]) -> bool {
    let text = line.strip_prefix(b"=").and_then(|l| l.strip_suffix(b"\n"));
    text.is_some_and(|text| !text.contains(&b'\n')) && line.len() <= MAX_LINE + 1
}

impl Machine for Process {
    fn begin(&mut self, task: &str, strategy: &str, _: Instant) -> io::Result<()> {
        // Until there is another agent, this stays what it is.
        let mut begun = Self::of(Record {
            task: task.into(),
            strategy: strategy.parse().map_err(failed)?,
            ..Record::default()
        });
        begun.start()?;
        *self = begun;
        Ok(())
    }

    fn line(&mut self, end: Instant) -> io::Result<Option<Vec<u8>>> {
        let line = self.read(end)?;
        self.record.said.extend(line.clone());
        Ok(line)
    }

    fn send(&mut self, line: &[u8], end: Instant) -> io::Result<()> {
        self.write(line, end)?;
        // Only now was it told that. Otherwise the question would still be open.
        self.record.told.push(line.into());
        Ok(())
    }

    fn assume(&mut self, _: &BranchIdentity, _: Epoch) -> io::Result<()> {
        Ok(())
    }

    fn save(&mut self, path: &Path, pending: &[u8]) -> io::Result<Sha256Digest> {
        let record = rmp_serde::to_vec(&self.record).map_err(failed)?;
        // Sealing adds to what the machine has written, which is nothing here. If there is
        // something already, that is another checkpoint, and stays what it is.
        File::create_new(path)?;
        let sealed = seal(path, &[&record, pending]);
        if sealed.is_err() {
            let _ = fs::remove_file(path);
        }
        sealed
    }

    fn load(
        &mut self,
        path: &Path,
        id: Sha256Digest,
        _: &BranchIdentity,
        _: Epoch,
    ) -> io::Result<Vec<u8>> {
        let (rest, [record, pending]) = unseal::<2>(path, id)?;
        if rest.metadata()?.len() != 0 {
            return Err(failed("unexpected data before the process record"));
        }
        drop(rest);
        let pending = checked(pending)?;
        let record: Record = rmp_serde::from_slice(&record).map_err(failed)?;
        // It was saved while it waited for the answer to its last question, and only that.
        let questions = record.said.iter().filter(|line| is_question(line)).count();
        let is_open = record.said.last().is_some_and(|line| is_question(line));
        if !is_open || questions != record.told.len() + 1 {
            return Err(failed(
                "the record does not have an answer to each question",
            ));
        }
        if !pending.is_empty()
            && record
                .said
                .last()
                .is_some_and(|line| is_about_identity(line))
        {
            return Err(failed(
                "the agent has not made the call that this is the answer to",
            ));
        }
        if !record.told.iter().all(|line| is_answer(line)) {
            return Err(failed(
                "the record has an answer that the agent cannot have had",
            ));
        }
        // Until all of that is right, this stays what it is.
        let mut loaded = Self::of(record);
        loaded.replay()?;
        *self = loaded;
        Ok(pending)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ivm_devices::VmRole;
    use ivm_supervisor::machine::new_vm;

    use super::super::REPLY_CAPACITY;
    use super::*;

    /// With an agent that has made its first call, and waits for the reply.
    fn calling() -> Process {
        let mut process = Process::new().unwrap();
        let end = Instant::now() + BOOT_TIMEOUT;
        process.begin("t", "1", end).unwrap();
        assert_eq!(process.line(end).unwrap().unwrap(), b"?\n");
        process.send(b"=1 e\n", end).unwrap();
        while !process.line(end).unwrap().unwrap().starts_with(b"!") {}
        process
    }

    #[test]
    fn a_process_checkpoint_has_no_machine_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("saved");
        let identity = BranchIdentity::root(new_vm(VmRole::Worker));
        let id = calling().save(&path, b"reply").unwrap();
        let mut process = Process::new().unwrap();
        let extra = dir.path().join("extra");
        let saved = fs::read(&path).unwrap();
        fs::write(&extra, [&b"prefix"[..], &saved].concat()).unwrap();
        let other = super::super::digest_of(&extra).unwrap();
        assert!(
            process
                .load(&extra, other, &identity, Epoch::FIRST)
                .is_err()
        );
        assert!(process.agent.is_none());
        assert_eq!(
            process.load(&path, id, &identity, Epoch::FIRST).unwrap(),
            b"reply"
        );
    }

    #[test]
    fn a_failed_load_leaves_the_agent_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let identity = BranchIdentity::root(new_vm(VmRole::Worker));
        let mut process = Process::new().unwrap();
        let end = Instant::now() + BOOT_TIMEOUT;
        process.begin("t", "1", end).unwrap();
        assert_eq!(process.line(end).unwrap().unwrap(), b"?\n");

        // It has an open question, which is not the one that the agent asks.
        let load = |process: &mut Process, name: &str, question: &[u8]| {
            let record = Record {
                task: "other".into(),
                strategy: 1,
                said: vec![question.into()],
                told: Vec::new(),
            };
            let path = dir.path().join(name);
            let id = seal(&path, &[&rmp_serde::to_vec(&record).unwrap(), b""]).unwrap();
            process.load(&path, id, &identity, Epoch::FIRST)
        };
        assert!(load(&mut process, "wrong", b"!00\n").is_err());
        assert_eq!(process.record.task, "t");
        // It still waits for its answer, and goes on with it.
        process.send(b"=1 e\n", end).unwrap();
        assert!(process.line(end).unwrap().is_some());

        // Control: the right one does replace it.
        assert_eq!(load(&mut process, "right", b"?\n").unwrap(), b"");
        assert_eq!(process.record.task, "other");
    }

    #[test]
    fn an_answer_that_was_not_sent_is_not_in_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let identity = BranchIdentity::root(new_vm(VmRole::Worker));
        let mut process = Process::new().unwrap();
        let end = Instant::now() + BOOT_TIMEOUT;
        process.begin("t", "1", end).unwrap();
        assert_eq!(process.line(end).unwrap().unwrap(), b"?\n");

        // Nobody is at the other end any more.
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        let agent = process.agent.replace(BufReader::new(ours));
        assert!(process.send(b"=1 e\n", end).is_err());
        assert!(process.record.told.is_empty());
        let path = dir.path().join("saved");
        let id = process.save(&path, b"").unwrap();
        let loaded = Process::new()
            .unwrap()
            .load(&path, id, &identity, Epoch::FIRST);
        assert_eq!(loaded.unwrap(), b"");
        // Control: one that was sent is.
        process.agent = agent;
        process.send(b"=1 e\n", end).unwrap();
        assert_eq!(process.record.told, [b"=1 e\n"]);
    }

    #[test]
    fn a_pending_answer_that_no_call_could_have_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let identity = BranchIdentity::root(new_vm(VmRole::Worker));
        let mut saved = calling();
        let mut process = Process::new().unwrap();
        let mut load = |len: usize| {
            let path = dir.path().join(len.to_string());
            let id = saved.save(&path, &vec![7; len]).unwrap();
            let loaded = process.load(&path, id, &identity, Epoch::FIRST);
            (
                loaded.map(|pending| pending.len()).ok(),
                process.agent.is_some(),
            )
        };
        // The agent stays what it is, which is none.
        assert_eq!(load(REPLY_CAPACITY + 1), (None, false));
        // Control: one byte less is what a call can have.
        assert_eq!(load(REPLY_CAPACITY), (Some(REPLY_CAPACITY), true));
    }

    #[test]
    fn a_reply_to_the_question_who_it_is_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let identity = BranchIdentity::root(new_vm(VmRole::Worker));
        let mut asking = Process::new().unwrap();
        let end = Instant::now() + BOOT_TIMEOUT;
        asking.begin("t", "1", end).unwrap();
        assert_eq!(asking.line(end).unwrap().unwrap(), b"?\n");
        let load = |saved: &mut Process, name: &str, pending: &[u8]| {
            let path = dir.path().join(name);
            let id = saved.save(&path, pending).unwrap();
            let mut process = Process::new().unwrap();
            let loaded = process.load(&path, id, &identity, Epoch::FIRST);
            (loaded.ok(), process.agent.is_some())
        };
        assert_eq!(load(&mut asking, "reply", b"pending"), (None, false));
        // Control: without one it is what the agent waits for, and a call has a reply.
        assert_eq!(load(&mut asking, "none", b""), (Some(Vec::new()), true));
        let reply = (Some(b"pending".to_vec()), true);
        assert_eq!(load(&mut calling(), "call", b"pending"), reply);
    }

    #[test]
    fn a_line_that_comes_in_parts_is_neither_late_nor_cut_off() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let mut process = Process::new().unwrap();
        process.agent = Some(BufReader::new(ours));
        theirs.write_all(b"#one\n#t").unwrap();
        let soon = || Instant::now() + BOOT_TIMEOUT;
        assert_eq!(process.line(soon()).unwrap().unwrap(), b"#one\n");
        // There is always a little more before long, but never the end of the line.
        let feeder = thread::spawn(move || {
            for _ in 0..20 {
                thread::sleep(Duration::from_millis(20));
                theirs.write_all(b"x").unwrap();
            }
            theirs
        });
        let started = Instant::now();
        let late = process.line(started + Duration::from_millis(100)).unwrap();
        assert_eq!(late, None);
        assert!(started.elapsed() < BOOT_TIMEOUT / 2);
        let mut theirs = feeder.join().unwrap();
        theirs.write_all(b"\n#three\n").unwrap();
        // Nothing of it is lost, and what was not a whole line is not in the record.
        let whole = [&b"#t"[..], &[b'x'; 20], b"\n"].concat();
        assert_eq!(process.line(soon()).unwrap().unwrap(), whole);
        assert_eq!(process.line(soon()).unwrap().unwrap(), b"#three\n");
        assert_eq!(process.record.said.len(), 3);
        // Control: an agent that is gone does not end its line any more.
        theirs.write_all(b"#four").unwrap();
        drop(theirs);
        assert!(process.line(soon()).is_err());
    }

    #[test]
    fn an_agent_that_does_not_take_its_answers_is_not_waited_for() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let mut process = Process::new().unwrap();
        process.agent = Some(BufReader::new(ours));
        // Control: one that fits arrives.
        let soon = Instant::now() + BOOT_TIMEOUT;
        process.write(b"=1 e\n", soon).unwrap();
        let mut line = [0; 5];
        theirs.read_exact(&mut line).unwrap();
        assert_eq!(&line, b"=1 e\n");

        // Longer than any socket has room for.
        let started = Instant::now();
        let stuck = process.write(&vec![b'x'; 16 << 20], started + Duration::from_millis(50));
        assert_eq!(stuck.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < BOOT_TIMEOUT / 2);
    }

    #[test]
    fn an_answer_that_is_too_late_is_neither_delivered_nor_recorded() {
        let mut process = Process::new().unwrap();
        let end = Instant::now() + BOOT_TIMEOUT;
        process.begin("t", "1", end).unwrap();
        assert_eq!(process.line(end).unwrap().unwrap(), b"?\n");
        let late = process.send(b"=1 e\n", Instant::now()).unwrap_err();
        assert_eq!(late.kind(), io::ErrorKind::TimedOut);
        assert!(process.record.told.is_empty());
        // Control: the agent still waits for it, and goes on once it is in time.
        process.send(b"=1 e\n", end).unwrap();
        assert_eq!(process.record.told, [b"=1 e\n"]);
        assert!(process.line(end).unwrap().is_some());
    }

    #[test]
    fn an_agent_with_a_part_of_an_answer_gets_no_other_one() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let mut process = Process::new().unwrap();
        process.agent = Some(BufReader::new(ours));
        let started = Instant::now();
        let long = vec![b'x'; 16 << 20];
        let stuck = process.send(&long, started + Duration::from_millis(50));
        assert_eq!(stuck.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < BOOT_TIMEOUT / 2);
        // It would be taken for the rest of that.
        let next = process
            .send(b"=1 e\n", Instant::now() + BOOT_TIMEOUT)
            .unwrap_err();
        assert!(next.to_string().contains("an earlier line"), "{next}");
        assert!(process.record.told.is_empty());
    }

    #[test]
    fn answers_that_are_no_lines_are_refused_before_anything_is_replayed() {
        let dir = tempfile::tempdir().unwrap();
        let identity = BranchIdentity::root(new_vm(VmRole::Worker));
        let load = |name: &str, answer: Vec<u8>| {
            let record = Record {
                task: "t".into(),
                strategy: 1,
                // Whatever it was told, the agent does not go on with this.
                said: vec![b"?\n".to_vec(), b"!00\n".to_vec()],
                told: vec![answer],
            };
            let path = dir.path().join(name);
            let record = rmp_serde::to_vec(&record).unwrap();
            let id = seal(&path, &[&record, b"pending"]).unwrap();
            let loaded = Process::new()
                .unwrap()
                .load(&path, id, &identity, Epoch::FIRST);
            loaded.unwrap_err().to_string()
        };
        let long = |len: usize| [&b"="[..], &vec![b'x'; len - 2], b"\n"].concat();
        for (name, answer) in [
            ("long", long(MAX_LINE + 2)),
            ("open", b"=1 e".to_vec()),
            ("two", b"=1 e\n=1 e\n".to_vec()),
            ("other", b"1 e\n".to_vec()),
            ("empty", Vec::new()),
        ] {
            let refused = load(name, answer);
            assert!(refused.contains("cannot have had"), "{name}: {refused}");
        }
        // Control: this one is an answer, so it is replayed, and only then is it noticed.
        let refused = load("right", b"=1 e\n".to_vec());
        assert!(!refused.contains("cannot have had"), "{refused}");
        assert!(is_answer(&long(MAX_LINE + 1)));
    }

    #[test]
    fn a_checkpoint_is_not_changed_by_another_one_at_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("saved");
        let identity = BranchIdentity::root(new_vm(VmRole::Worker));
        let mut process = calling();

        let id = process.save(&path, b"first").unwrap();
        let again = process.save(&path, b"second").unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        let loaded = process.load(&path, id, &identity, Epoch::FIRST);
        assert_eq!(loaded.unwrap(), b"first");
        // Control: there is room for it somewhere else.
        let other = dir.path().join("other");
        let id = process.save(&other, b"second").unwrap();
        let loaded = process.load(&other, id, &identity, Epoch::FIRST);
        assert_eq!(loaded.unwrap(), b"second");
    }

    #[test]
    fn records_without_all_answers_are_refused_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let identity = BranchIdentity::root(new_vm(VmRole::Worker));
        let load = |name: &str, said: &[&[u8]], told: &[&[u8]]| {
            let list = |all: &[&[u8]]| all.iter().map(|line| line.to_vec()).collect();
            let record = Record {
                task: "t".into(),
                strategy: 1,
                said: list(said),
                told: list(told),
            };
            let path = dir.path().join(name);
            let record = rmp_serde::to_vec(&record).unwrap();
            let id = seal(&path, &[&record, b""]).unwrap();
            let mut process = Process::new().unwrap();
            process.load(&path, id, &identity, Epoch::FIRST)
        };
        // Control: the agent asks this first, and waits for the answer.
        assert_eq!(load("whole", &[b"?\n"], &[]).unwrap(), b"");
        let started = Instant::now();
        assert!(load("cut", &[b"?\n", b"!00\n"], &[]).is_err());
        assert!(load("more", &[b"?\n"], &[b"=\n"]).is_err());
        assert!(load("ended", &[b"?\n", b"#x\n"], &[b"=\n"]).is_err());
        assert!(load("empty", &[], &[]).is_err());
        assert!(started.elapsed() < BOOT_TIMEOUT / 2);
    }
}
