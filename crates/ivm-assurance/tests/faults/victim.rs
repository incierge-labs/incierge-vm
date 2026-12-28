// SPDX-License-Identifier: Apache-2.0
//! Processes that are killed while they write. What they have acknowledged is there, and
//! somebody else goes on.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};

use ivm_assurance::catalog::Outcome;
use ivm_assurance::harness::{Injector, Probe};
use ivm_lifecycle::journal::Journal;
use ivm_lifecycle::store::Sink;
use ivm_proto::{Epoch, Reversibility, TaskId, WagGrant, WagLedger};
use ivm_vmm::{CheckpointFile, Reg};

use crate::guest::exclusive;
use crate::supervisor_host::program;

pub const INJECTORS: &[(&str, Injector)] = &[
    ("F02-01", ledger),
    ("F02-02", journal),
    ("F02-03", results),
    ("F02-04", snapshots),
    ("F02-05", torn_journal),
    ("F10-09", published_again),
    ("F10-10", published_late),
    ("F10-11", published_twice),
];

struct Victim(Child, BufReader<ChildStdout>, u64);

impl Drop for Victim {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Victim {
    /// One that has done `steps` steps.
    fn new(what: &str, path: &Path, steps: u64) -> Self {
        let mut child = Command::new(program())
            .args(["until-killed", what])
            .arg(path)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut victim = Self(child, output, 0);
        while victim.next().expect("it goes on until it is killed") < steps {}
        victim
    }

    fn next(&mut self) -> Option<u64> {
        let mut line = String::new();
        self.1.read_line(&mut line).unwrap();
        let step = line.strip_suffix('\n')?.parse().expect("a step number");
        assert_eq!(step, self.2 + 1);
        self.2 = step;
        Some(step)
    }

    /// Kill it, wherever it is. Returns the last step that it has acknowledged.
    fn kill(mut self) -> u64 {
        use std::os::unix::process::ExitStatusExt;
        self.0.kill().unwrap();
        assert_eq!(self.0.wait().unwrap().signal(), Some(9));
        while self.next().is_some() {}
        self.2
    }
}

/// `count` steps were found, when `said` was the last one that was acknowledged after `least`.
fn compare(p: &mut Probe, least: u64, said: u64, count: u64) {
    let complete = |found: u64| found >= said;
    p.control("the victim acknowledged enough steps", said >= least);
    p.control(
        "a missing acknowledged step is detected",
        said.checked_sub(1).is_some_and(|n| !complete(n)),
    );
    p.invariant(&format!("{count} of {said} are there"), complete(count));
    p.invariant("at most one more is", count.saturating_sub(said) <= 1);
}

fn ledger(p: &mut Probe) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wag.jsonl");
    let ledger = WagLedger::create(&path).unwrap();
    let grant = WagGrant {
        jti: "root".into(),
        parent_jti: None,
        tool_scopes: ["exec".to_string()].into(),
        reversibility: Reversibility::Reversible,
        exp_unix: 1000,
        cost_cap_micro_usd: 1_000_000,
    };
    ledger.issue_root(grant, 0).unwrap();
    let victim = Victim::new("charge", &path, 5);
    p.inject();
    let said = victim.kill();
    let spent = WagLedger::open(&path).and_then(|l| {
        let spent = l.status("root")?.spent_micro_usd;
        l.charge("root", 1, 0).map(|()| spent)
    });
    p.observe(super::ledger::outcome(&spent));
    compare(p, 5, said, spent.unwrap());
}

fn journal(p: &mut Probe) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let victim = Victim::new("append", &path, 5);
    p.inject();
    let said = victim.kill();
    let opened = Journal::open::<u64>(&path);
    p.observe(match &opened {
        Ok(o)
            if o.journal
                .enqueue(&0)
                .and_then(|t| o.journal.wait(t))
                .is_ok() =>
        {
            Outcome::Recovered
        }
        _ => Outcome::Stopped,
    });
    let events = opened.unwrap().events;
    let is_in_order = events.iter().copied().eq(1..=events.len() as u64);
    p.invariant("all are there, in their order", is_in_order);
    compare(p, 5, said, events.len() as u64);
}

fn torn_journal(p: &mut Probe) {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let journal = Journal::open::<u64>(&path).unwrap().journal;
    for n in 0..3 {
        journal.wait(journal.enqueue(&n).unwrap()).unwrap();
    }
    drop(journal);
    let log = path.join("000001.jsonl");
    let good = std::fs::read(&log).unwrap();
    p.inject();
    let mut file = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(&good[..40]).unwrap();
    let opened = Journal::open::<u64>(&path);
    p.observe(match &opened {
        Ok(_) => Outcome::Recovered,
        Err(_) => Outcome::Stopped,
    });
    let opened = opened.unwrap();
    p.invariant(
        "only that was cut off",
        (opened.events, opened.torn) == (vec![0, 1, 2], 40),
    );
    drop(opened.journal);
    // Control: what is damaged elsewhere is not cut off.
    let mut bad = good;
    bad[10] ^= 1;
    std::fs::write(&log, bad).unwrap();
    p.control(
        "other damage stops it",
        Journal::open::<u64>(&path).is_err(),
    );
}

fn id(name: &str) -> TaskId {
    TaskId::new(name).unwrap()
}

fn results(p: &mut Probe) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("results");
    let victim = Victim::new("publish", &path, 5);
    p.inject();
    let said = victim.kill();
    let sink = Sink::open(path).unwrap();
    let is_there = |n: &u64| {
        // Fails if it is there, and not complete.
        let receipt = sink.receipt(&id(&format!("job-{n}"))).unwrap();
        receipt.is_some()
    };
    let count = (1..).take_while(is_there).count() as u64;
    let next = sink.publish(&id(&format!("job-{}", count + 1)), Epoch::FIRST, &[7; 4096]);
    p.observe(match next {
        Ok(true) => Outcome::Recovered,
        _ => Outcome::Stopped,
    });
    compare(p, 5, said, count);
}

fn snapshots(p: &mut Probe) {
    let _guard = exclusive();
    let dir = tempfile::tempdir().unwrap();
    let victim = Victim::new("save", dir.path(), 3);
    p.inject();
    let said = victim.kill();
    p.control("three snapshots were acknowledged", said >= 3);
    let load = |n: u64| {
        let file = CheckpointFile::open(&dir.path().join(n.to_string()))?;
        file.load()
    };
    // The last one that was acknowledged, or one that is complete after it.
    let latest = [said + 1, said]
        .into_iter()
        .find_map(|n| Some((n, load(n).ok()?)));
    p.observe(match &latest {
        Some(_) => Outcome::Recovered,
        None => Outcome::Stopped,
    });
    let (n, snapshot) = latest.unwrap();
    p.invariant("it is of that moment", snapshot.thaw().reg(Reg::x(1)) == n);
    let all = (1..=said).all(|n| load(n).is_ok_and(|s| s.thaw().reg(Reg::x(1)) == n));
    p.control("so are all before", all);
}

/// A result of epoch 2, when epoch 1 has passed.
fn published() -> (tempfile::TempDir, Sink, bool) {
    let dir = tempfile::tempdir().unwrap();
    let sink = Sink::open(dir.path().join("results")).unwrap();
    sink.fence(&id("a"), Epoch(2)).unwrap();
    sink.fence(&id("b"), Epoch(2)).unwrap();
    let is_new = sink.publish(&id("a"), Epoch(2), b"right").unwrap();
    (dir, sink, is_new)
}

fn is_unchanged(p: &mut Probe, sink: &Sink) {
    let now = std::fs::read(sink.path(&id("a"))).unwrap();
    p.invariant("the result is the same", now == b"right");
}

fn published_again(p: &mut Probe) {
    let (_dir, sink, is_new) = published();
    p.control("the first time, it is new", is_new);
    p.inject();
    let again = sink.publish(&id("a"), Epoch(2), b"right");
    p.observe(match again {
        Ok(false) => Outcome::Recovered,
        _ => Outcome::Refused,
    });
    is_unchanged(p, &sink);
}

fn published_late(p: &mut Probe) {
    let (_dir, sink, _) = published();
    p.inject();
    let late = sink.publish(&id("b"), Epoch(1), b"late");
    p.observe(match late {
        Err(_) => Outcome::Refused,
        Ok(_) => Outcome::Recovered,
    });
    p.invariant("there is none", sink.receipt(&id("b")).unwrap().is_none());
    p.control(
        "one in time is",
        sink.publish(&id("b"), Epoch(2), b"x").is_ok(),
    );
}

fn published_twice(p: &mut Probe) {
    let (_dir, sink, is_new) = published();
    p.control("the first one is accepted", is_new);
    p.inject();
    let other = sink.publish(&id("a"), Epoch(2), b"other");
    p.observe(match other {
        Err(_) => Outcome::Refused,
        Ok(_) => Outcome::Recovered,
    });
    is_unchanged(p, &sink);
}
