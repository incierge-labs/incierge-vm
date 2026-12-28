// SPDX-License-Identifier: Apache-2.0
//! `agent <workspace>`: does what its task asks for, and hands in what it has made.
//!
//! The objective comes from the host, and has one instruction on each line:
//!
//! ```text
//! # What it is for, for people.
//! task <the name of the task>
//! source <the file to repair>
//! tests <the tests that it has to pass>
//! ```
//!
//! The agent compiles the source and runs the tests, both as processes of their own. While
//! tests fail, it tries [one change](ivm_guest_user::repair) after the other. What passes, it
//! stores with the host, and submits to the Done Gate. Then it waits for a verdict, which
//! comes from a machine that the agent knows nothing about. If that is not a pass, it was not
//! done, whatever its tests say, and it goes on looking. Only what has passed replaces the
//! source, right before it is committed: until then, the source is as it was, also if the
//! agent is stopped at any time and started again. If the commit is refused, the source is put
//! back, also if what was accepted instead is the same executable, made of another source. If
//! nobody can tell whether it was refused, the source stays, as it can be final.
//!
//! What was made for one purpose is not submitted for another one: if the purpose has changed
//! meanwhile, the agent gives up.
//!
//! Agents can share a workspace, and take turns to replace the source and commit it. What each
//! one makes on the way is in a directory that no other agent has: `/build` for the first one,
//! and one with a new name for all others, also for those that are started again.
//!
//! The exit code is 0 if a candidate was accepted and committed, 1 if there are no changes
//! left to try, and 2 if the objective makes no sense. It is 3 if something has failed: the
//! compiler or the test runner itself, a device, or to restore the source after a commit was
//! refused. That is also so if the purpose has changed.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use ivm_guest_user::abi::{CONSOLE, Ended, Error, Quota, Reason, rights};
use ivm_guest_user::host::{self, Submission, is_committed};
use ivm_guest_user::paths::{join, nearest};
use ivm_guest_user::sys::{self, Args, Command, File, Lock, Refusal};
use ivm_guest_user::{digest, main, objective, println, repair};

const COMPILER: &[u8] = b"/bin/cc";
const RUNNER: &[u8] = b"/bin/testrun";
const EXECUTABLE: &str = "application/x-ivm-executable";
const TEXT: &str = "text/plain";
const OCTETS: &str = "application/octet-stream";

/// What the agent writes itself, in its own [`Build`] directory.
const CANDIDATE: &str = "candidate.c";
const PROGRAM: &str = "program";
const REPORT: &str = "report";
const CLAIMS: &str = "claims";
const SCRATCH: &str = "scratch";
/// Near the source. Whoever replaces that has this.
const LOCK: &str = ".agent-lock";

const PURPOSE: (u64, u64) = (16, 1);
const EVIDENCE: (u64, u64) = (20, 1);
const STATE: (u64, u64) = (17, 1);
const REQUEST: (u64, u64) = (21, 1);
const STATUS: (u64, u64) = (21, 2);
const SUBMIT: (u64, u64) = (23, 1);
const COMMIT: (u64, u64) = (23, 2);

const MILLISECOND: u64 = 1_000_000;
/// The number of the verdict that there is none.
const UNMEASURABLE: u8 = 3;
/// How long to wait for a verdict, and for other agents.
const PATIENCE_NS: u64 = 60_000 * MILLISECOND;

/// Why there is no result.
enum Failure {
    /// Something that has to work did not.
    Broken(&'static str, Refusal),
    /// A tool has not done its work, so nobody knows whether the candidate is any good.
    Tool(&'static str, Ended),
    /// The objective makes no sense.
    Objective,
    /// The task is for something else by now.
    Changed,
    Hopeless,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Broken(what, why) => write!(f, "{what}: {why}"),
            Self::Tool(what, ended) => {
                let (reason, code) = (ended.reason, ended.code);
                write!(f, "{what} has failed: reason {reason}, code {code:#x}")
            }
            Self::Objective => f.write_str("the objective is malformed"),
            Self::Changed => f.write_str("the purpose has changed"),
            Self::Hopeless => f.write_str("no change is accepted"),
        }
    }
}

/// Says what was attempted if it fails.
trait During<T> {
    fn during(self, what: &'static str) -> Result<T, Failure>;
}

impl<T, E: Into<Refusal>> During<T> for Result<T, E> {
    fn during(self, what: &'static str) -> Result<T, Failure> {
        self.map_err(|error| Failure::Broken(what, error.into()))
    }
}

main!(run);

fn run(args: Args) -> u64 {
    let Some(workspace) = args.iter().next() else {
        println!("usage: agent <workspace>");
        return 2;
    };
    let Err(failure) = work(workspace) else {
        return 0;
    };
    println!("agent: {failure}");
    match failure {
        Failure::Hopeless => 1,
        Failure::Objective => 2,
        Failure::Broken(..) | Failure::Tool(..) | Failure::Changed => 3,
    }
}

/// Whether a tool is satisfied. Both say so with 0, and with 1 that they are not. Any other
/// end is one of the tool, and not of what it was to look at.
fn is_satisfied(what: &'static str, ended: &Ended) -> Result<bool, Failure> {
    match ended.code {
        0 | 1 if ended.reason == Reason::Exited as u64 => Ok(ended.code == 0),
        _ => Err(Failure::Tool(what, *ended)),
    }
}

/// Reads what devices answer.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn digest(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn text(&mut self) -> Option<&'a [u8]> {
        let len = u32::from_le_bytes(self.take(4)?.try_into().ok()?);
        self.take(len as usize)
    }

    /// The digest of a reference to contents.
    fn blob(&mut self) -> Option<[u8; 32]> {
        let digest = self.digest()?;
        self.take(8)?;
        self.text()?;
        Some(digest)
    }
}

fn put_text(to: &mut Vec<u8>, text: &[u8]) {
    to.extend((text.len() as u32).to_le_bytes());
    to.extend(text);
}

/// What the host has been given, as it wants to have it named.
struct Blob {
    digest: [u8; 32],
    len: u64,
    media: &'static str,
}

impl Blob {
    fn put(path: &[u8], media: &'static str) -> Result<Self, Error> {
        let file = File::open(path, ivm_guest_user::abi::open::READ)?;
        let (digest, len) = sys::blob_put(&file, media)?;
        Ok(Self { digest, len, media })
    }

    fn write(&self, to: &mut Vec<u8>) {
        to.extend(self.digest);
        to.extend(self.len.to_le_bytes());
        put_text(to, self.media.as_bytes());
    }

    /// Hand it in as evidence.
    fn show(&self, note: &str) -> Result<(), Refusal> {
        let mut body = Vec::new();
        self.write(&mut body);
        put_text(&mut body, note.as_bytes());
        sys::device(EVIDENCE, (b"", 0), &body).map(drop)
    }
}

/// What the task is for.
#[derive(PartialEq, Eq)]
struct Purpose {
    digest: [u8; 32],
    /// Counts all purposes of the task, so this also tells if one comes back.
    version: u64,
    /// The digest of the text.
    objective: [u8; 32],
}

impl Purpose {
    /// Ask the host. Also returns the epoch that this is the purpose in.
    fn ask() -> Result<(Self, u64), Failure> {
        let answer = sys::device(PURPOSE, (b"", 0), &[]).during("ask for the purpose")?;
        Self::read(&mut Reader(&answer)).ok_or(Failure::Objective)
    }

    fn read(from: &mut Reader<'_>) -> Option<(Self, u64)> {
        let (digest, version, epoch) = (from.digest()?, from.u64()?, from.u64()?);
        let _constraints = from.blob()?;
        let objective = from.blob()?;
        let purpose = Self {
            digest,
            version,
            objective,
        };
        Some((purpose, epoch))
    }
}

/// A directory that no other agent writes to.
struct Build {
    path: Vec<u8>,
    /// Whether it has a name that nobody knows, and is of no use once the agent has ended.
    is_private: bool,
}

impl Build {
    /// That a directory did not exist and that it does now is one step, so only one agent can
    /// get `/build`. It stays, and whoever finds it cannot tell whether it is still in use.
    fn make(workspace: &[u8]) -> Result<Self, Error> {
        let path = join(workspace, "build");
        let build = match sys::mkdir(&path) {
            Ok(()) => Self {
                path,
                is_private: false,
            },
            Err(Error::Exists) => Self {
                path: sys::make_private_directory(&path)?,
                is_private: true,
            },
            Err(error) => return Err(error),
        };
        sys::mkdir(&join(&build.path, SCRATCH))?;
        Ok(build)
    }
}

impl Drop for Build {
    fn drop(&mut self) {
        if !self.is_private {
            return;
        }
        // It only takes up room. Some of it may never have been made.
        for name in [CANDIDATE, PROGRAM, REPORT, CLAIMS, SCRATCH] {
            let _ = sys::unlink(&join(&self.path, name));
        }
        let _ = sys::unlink(&self.path);
    }
}

/// Where everything is.
struct Task {
    /// What all of the work is for.
    purpose: Purpose,
    name: Vec<u8>,
    workspace: Vec<u8>,
    build: Build,
    source: Vec<u8>,
    tests: Vec<u8>,
}

impl Task {
    /// Ask the host what there is to do.
    fn find(workspace: &[u8], build: Build) -> Result<Self, Failure> {
        // The epoch can pass without another purpose, so it is asked for again later.
        let (purpose, _) = Purpose::ask()?;
        let text = Self::objective(&build, &purpose.objective)?;
        let find = |key: &[u8]| {
            let value = objective::value(&text, key);
            value.map(<[u8]>::to_vec).ok_or(Failure::Objective)
        };
        let task = Self {
            purpose,
            name: find(b"task")?,
            source: find(b"source")?,
            tests: find(b"tests")?,
            workspace: workspace.to_vec(),
            build,
        };
        // An agent would overwrite them.
        if task.is_own(&task.source) || task.is_own(&task.tests) {
            return Err(Failure::Objective);
        }
        Ok(task)
    }

    /// The text of the objective. What it is about is not known before, and could have any
    /// name, so this goes through a directory that did not exist.
    fn objective(build: &Build, digest: &[u8; 32]) -> Result<Vec<u8>, Failure> {
        let beside = join(&build.path, "objective");
        let place = sys::make_private_place(&beside, "objective");
        let (directory, path) = place.during("keep the objective")?;
        let get = || -> Result<Vec<u8>, Failure> {
            let file = File::create(&path).during("keep the objective")?;
            sys::blob_get(digest, &file).during("get the objective")?;
            drop(file);
            sys::read(&path).during("read the objective")
        };
        let text = get();
        // Nobody else knows of it, and it takes up room.
        let _ = sys::unlink(&path);
        let _ = sys::unlink(&directory);
        text
    }

    /// Whether this agent, the one that has `/build`, or the test runner of either writes to
    /// this path, or it is the lock. The kernel takes only one spelling of each, so the bytes tell.
    fn is_own(&self, path: &[u8]) -> bool {
        let shared = join(&self.workspace, "build");
        if path == lock_of(&self.source) {
            return true;
        }
        [&self.build.path, &shared].into_iter().any(|build| {
            let is_in_scratch = path
                .strip_prefix(&join(build, SCRATCH)[..])
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"));
            let files = [CANDIDATE, PROGRAM, REPORT, CLAIMS];
            is_in_scratch || files.iter().any(|name| join(build, name) == path)
        })
    }

    fn build(&self, name: &str) -> Vec<u8> {
        join(&self.build.path, name)
    }

    /// Run a tool with what it prints going to `output`. Returns its arguments, and how it
    /// has ended.
    fn tool(
        &self,
        path: &[u8],
        args: &[&[u8]],
        quota: Quota,
        output: u64,
    ) -> Result<(Vec<u8>, Ended), Error> {
        let mut block = Vec::new();
        for arg in args {
            block.extend(*arg);
            block.push(0);
        }
        // Neither has anything to do with the host. The runner starts programs, too.
        let spawn = if quota.processes > 0 {
            rights::SPAWN
        } else {
            0
        };
        let ended = Command {
            path,
            args: &block,
            workspace: &self.workspace,
            rights: rights::READ | rights::WRITE | spawn,
            quota,
            stdin: CONSOLE,
            stdout: output,
        }
        .run()?;
        Ok((block, ended))
    }

    /// Whether this source passes the tests. Returns the arguments of the test runner then.
    /// The candidate, the executable and the report remain.
    fn attempt(&self, source: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        let (candidate, program) = (self.build(CANDIDATE), self.build(PROGRAM));
        let file = File::create(&candidate).during("write the candidate")?;
        file.write_all(source).during("write the candidate")?;
        drop(file);
        let report = File::create(&self.build(REPORT)).during("write the report")?;
        let quota = Quota {
            cpu_ns: 5_000 * MILLISECOND,
            memory_bytes: 8 << 20,
            storage_bytes: 256 << 10,
            processes: 0,
        };
        let args = [&program[..], &candidate];
        let compiled = self.tool(COMPILER, &args, quota, report.0);
        let (_, ended) = compiled.during("start the compiler")?;
        if !is_satisfied("the compiler", &ended)? {
            return Ok(None);
        }
        let quota = Quota {
            processes: 1,
            ..quota
        };
        let scratch = self.build(SCRATCH);
        let args = [&program[..], &self.tests, &scratch];
        let tested = self.tool(RUNNER, &args, quota, report.0);
        let (args, ended) = tested.during("start the test runner")?;
        Ok(is_satisfied("the test runner", &ended)?.then_some(args))
    }
}

/// What the agent says that it has done, as `ivm_oracle::claims` reads it. The host checks
/// all of it against what it has seen itself.
fn claims(runner: &[u8; 32], args: &[u8], source: &[u8], contents: &[u8]) -> Vec<u8> {
    let mut claims = b"IVMK\x01\0".to_vec();
    claims.extend(2_u32.to_le_bytes());
    // The tests were run, and have passed.
    claims.push(1);
    claims.extend(digest(&[&runner[..], &digest(args)].concat()));
    claims.extend(0_u32.to_le_bytes());
    // This is the source, which is in its place once this is committed.
    claims.push(2);
    put_text(&mut claims, source);
    claims.extend(digest(contents));
    claims
}

fn work(workspace: &[u8]) -> Result<(), Failure> {
    let build = Build::make(workspace).during("make a directory")?;
    let task = Task::find(workspace, build)?;
    let original = sys::read(&task.source).during("read the source")?;
    let changes = repair::changes(&original).map_err(|_| Failure::Hopeless)?;
    let runner = digest(&sys::read(RUNNER).during("read the test runner")?);
    println!("agent: {} changes to try", changes.len());

    look(&task, &original, &changes, &runner)
}

/// The epoch of the task, and the executable that the host has accepted for its purpose, from
/// this agent or another one, if there is one.
fn state() -> Result<(u64, Option<[u8; 32]>), Refusal> {
    let state = sys::device(STATE, (b"", 0), &[])?;
    let read = |from: &mut Reader<'_>| {
        let epoch = from.u64()?;
        // The head of the log, and whether the task was stopped.
        from.take(8 + 32 + 1)?;
        match from.take(1)? {
            [0] => Some((epoch, None)),
            [1] => Some((epoch, Some(from.digest()?))),
            _ => None,
        }
    };
    read(&mut Reader(&state)).ok_or(Refusal::Kernel(Error::Io))
}

/// Where the lock for this source is. All agents that have the same source get the same answer.
fn lock_of(source: &[u8]) -> Vec<u8> {
    nearest(source, LOCK, 0)
}

/// What has passed, and is about to be final.
struct Accepted<'a> {
    source: &'a [u8],
    /// The executable that it makes.
    submission: Submission,
    ticket: &'a [u8],
}

impl Accepted<'_> {
    /// Ask the host to make it final. It agrees again if it is already.
    fn ask(&self) -> Result<(), Refusal> {
        sys::device(COMMIT, (b"", 0), self.ticket).map(drop)
    }

    /// Put the source in its place, and commit it. If that fails, what was there is put back,
    /// unless this was accepted after all, or nobody can tell.
    fn commit(&self, path: &[u8]) -> Result<(), Failure> {
        // Epochs only grow, so what was made in another one is not accepted any more. The host
        // may keep nothing for this machine then, not even the lock, and changes that cannot be
        // made permanent would hide why the commit is refused. So nothing is written.
        if state().during("ask for the epoch")?.0 != self.submission.epoch {
            return self.ask().during("commit");
        }
        // Nobody else replaces the source until all of this is over. Otherwise, what is put
        // back could be older than what another agent has committed since.
        let lock = Lock::take(&lock_of(path), PATIENCE_NS);
        let _lock = lock.during("wait for other agents")?;
        let before = sys::read(path).during("read the source")?;
        // What is there already is not written again: that could only fail.
        if before == self.source {
            let Err(why) = self.ask() else {
                return Ok(());
            };
            // There is nothing to put back, so if nobody can tell, it is just a failure.
            return match self.is_final(&why) {
                Ok(true) => Ok(()),
                _ => Err(Failure::Broken("commit", why)),
            };
        }
        let (failure, undone) = match sys::replace(path, self.source) {
            // It can be in its place even so, but nobody was asked to accept it.
            Err(error) => {
                let failure = Failure::Broken("write the source", error.into());
                (failure, self.undo(path, &before))
            }
            Ok(()) => {
                let Err(why) = self.ask() else {
                    return Ok(());
                };
                let undone = match self.is_final(&why) {
                    // Only the answer was lost, and now there is another one.
                    Ok(true) => return Ok(()),
                    Ok(false) => self.undo(path, &before),
                    Err(unknown) => Err(unknown).during("find out what was committed"),
                };
                (Failure::Broken("commit", why), undone)
            }
        };
        if undone.is_err() {
            // This matters more than why there is no result, which is only printed.
            println!("agent: {failure}");
        }
        undone.and(Err(failure))
    }

    /// Whether this was accepted, though the commit seems to have failed because of `why`: it
    /// can be that only the answer was lost. Fails if the host does not say.
    fn is_final(&self, why: &Refusal) -> Result<bool, Refusal> {
        let number = |refusal: &Refusal| match refusal {
            Refusal::Host(number, _) => Some(*number),
            Refusal::Kernel(_) => None,
        };
        let ask_again = || self.ask().map_err(|again| number(&again));
        let is_final = is_committed(&self.submission, number(why), state, ask_again)?;
        is_final.ok_or_else(|| why.clone())
    }

    /// Put back what was there, so that nobody takes what was not accepted for the result. If
    /// something else is there by now, it is not up to this agent.
    fn undo(&self, path: &[u8], before: &[u8]) -> Result<(), Failure> {
        let undo = || match sys::read(path)? == self.source {
            true => sys::replace(path, before),
            false => Ok(()),
        };
        undo().during("restore the source")
    }
}

/// Try one change after the other, until one is accepted.
fn look(
    task: &Task,
    original: &[u8],
    changes: &[repair::Change],
    runner: &[u8; 32],
) -> Result<(), Failure> {
    let candidates = changes.iter().map(|c| (c.apply(original), Some(c)));
    for (source, change) in [(original.to_vec(), None)].into_iter().chain(candidates) {
        let Some(args) = task.attempt(&source)? else {
            continue;
        };
        match change {
            None => println!("agent: the tests pass as it is"),
            Some(c) => println!(
                "agent: the tests pass with {:?} in line {}",
                c.new_text(),
                c.line
            ),
        }
        let claims = claims(runner, &args, &task.source, &source);
        if submit(task, &source, &claims)? {
            return Ok(());
        }
    }
    Err(Failure::Hopeless)
}

/// Hand in what [`Task::attempt`] has left of `source`. Returns whether it was accepted, and
/// then it is in its place and committed, too.
fn submit(task: &Task, source: &[u8], claims: &[u8]) -> Result<bool, Failure> {
    let path = task.build(CLAIMS);
    let file = File::create(&path).during("write the claims")?;
    file.write_all(claims).during("write the claims")?;
    drop(file);
    let put = |path: &[u8], media| Blob::put(path, media).during("store the results");
    let artifact = put(&task.build(PROGRAM), EXECUTABLE)?;
    let claims = put(&path, OCTETS)?;
    let shown = [
        (put(&task.build(CANDIDATE), TEXT)?, "source"),
        (put(&task.build(REPORT), TEXT)?, "report"),
    ];
    for (blob, note) in shown {
        blob.show(note).during("hand in the evidence")?;
    }

    // The epoch is the one that the purpose was still the same in, and not that of the
    // machine: if either changes from here on, the host refuses the candidate.
    let (purpose, epoch) = Purpose::ask()?;
    if purpose != task.purpose {
        return Err(Failure::Changed);
    }
    let (execution, _) = sys::identity().during("ask who this is")?;
    let mut body = Vec::new();
    put_text(&mut body, &task.name);
    put_text(&mut body, &execution);
    body.extend(epoch.to_le_bytes());
    artifact.write(&mut body);
    claims.write(&mut body);
    let answer = sys::device(SUBMIT, (b"", 0), &body).during("submit")?;
    let ticket = answer.get(..32).ok_or(Error::Io).during("submit")?;
    sys::device(REQUEST, (b"", 0), ticket).during("ask for a verdict")?;
    println!("agent: submitted");

    let start = sys::clock()[0];
    let (verdict, reason) = loop {
        let status = sys::device(STATUS, (b"", 0), ticket).during("look for a verdict")?;
        let read = host::verdict(&status).ok_or(Error::Io);
        let (verdict, reason) = read.during("read the verdict")?;
        // One that comes too late is none, whatever it says.
        if sys::clock()[0] - start > PATIENCE_NS {
            return Err(Error::TimedOut).during("wait for a verdict");
        }
        // That nobody could find out is no verdict on what was made. Somebody may, later.
        if verdict != 0 && verdict != UNMEASURABLE {
            // Only now, so that nothing is left in memory of the answers before this one.
            break (verdict, reason.to_vec());
        }
        sys::sleep(20 * MILLISECOND);
    };
    if verdict != 1 {
        println!("agent: not accepted: {}", reason.escape_ascii());
        return Ok(false);
    }
    // The source is replaced before the commit, so that what is final has its source here.
    // Whoever starts again in between finds a source that has passed.
    let accepted = Accepted {
        source,
        submission: Submission {
            epoch,
            artifact: artifact.digest,
        },
        ticket,
    };
    accepted.commit(&task.source)?;
    println!("agent: committed");
    Ok(true)
}
