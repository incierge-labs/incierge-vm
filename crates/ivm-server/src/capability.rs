// SPDX-License-Identifier: Apache-2.0
//! What the host can do outside of the VMs, and who judges results. Protocols
//! are not known here: [`adapter`](crate::adapter)s provide implementations.

use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ivm_proto::intent::CapabilityInfo;
use ivm_proto::{Sha256Digest, Verdict};

use crate::process::{Ended, kill_group, wait_for_exit};

/// Admission for external actions. A release permits fresh calls only.
#[derive(Default)]
pub(crate) struct CallGate {
    generation: u64,
    halted: bool,
}

impl CallGate {
    pub(crate) fn halt(&mut self) {
        self.halted = true;
        self.generation = self
            .generation
            .checked_add(1)
            .expect("stop generation exhausted");
    }

    pub(crate) fn release(&mut self) {
        if self.halted {
            self.generation = self
                .generation
                .checked_add(1)
                .expect("stop generation exhausted");
            self.halted = false;
        }
    }

    pub(crate) fn halted(&self) -> bool {
        self.halted
    }
}

// Take the stop lock before leaving the authority check. Engine changes
// take the same lock under the spine before deciding on a transition.
// Whoever has a deadline must not wait for the spine any longer than that.
type Admission = dyn for<'a> Fn(
        &'a Mutex<CallGate>,
        Option<Instant>,
    ) -> Result<MutexGuard<'a, CallGate>, PerformError>
    + Send
    + Sync;

/// Permission for a single external call, including any time it spends waiting.
#[derive(Clone)]
pub struct CallPermit {
    gate: Arc<Mutex<CallGate>>,
    generation: u64,
    deadline: Option<u64>,
    authority: Option<Arc<Admission>>,
}

impl CallPermit {
    pub(crate) fn new(gate: &Arc<Mutex<CallGate>>, deadline: Option<u64>) -> Self {
        let generation = gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .generation;
        Self {
            gate: Arc::clone(gate),
            generation,
            deadline,
            authority: None,
        }
    }

    pub(crate) fn with_authority(
        mut self,
        check: impl for<'a> Fn(
            &'a Mutex<CallGate>,
            Option<Instant>,
        ) -> Result<MutexGuard<'a, CallGate>, PerformError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.authority = Some(Arc::new(check));
        self
    }

    pub(crate) fn direct() -> Self {
        Self::new(&Arc::default(), None)
    }

    /// Queued implementations must check this after waiting for their transport.
    pub fn check(&self) -> Result<(), PerformError> {
        self.admit().map(drop)
    }

    /// The same, but refused if it cannot be decided until `end`.
    pub(crate) fn check_by(&self, end: Instant) -> Result<(), PerformError> {
        self.admit_by(Some(end)).map(drop)
    }

    /// Held across one nonblocking write only. A stop cannot overtake that write.
    pub(crate) fn admit(&self) -> Result<MutexGuard<'_, CallGate>, PerformError> {
        self.admit_by(None)
    }

    /// The same, but refused if it cannot be decided until `end`, if there is one.
    pub(crate) fn admit_by(
        &self,
        end: Option<Instant>,
    ) -> Result<MutexGuard<'_, CallGate>, PerformError> {
        let gate = match &self.authority {
            Some(check) => check(&self.gate, end)?,
            None => self.gate.lock().unwrap_or_else(PoisonError::into_inner),
        };
        if gate.halted || gate.generation != self.generation {
            return Err(PerformError::Refused(
                "the kill switch canceled the call".into(),
            ));
        }
        if self.deadline.is_some_and(|d| crate::state::now_unix() >= d) {
            return Err(PerformError::Refused("the task deadline has passed".into()));
        }
        Ok(gate)
    }

    pub(crate) fn limit(&self, timeout: Duration) -> Duration {
        self.deadline.map_or(timeout, |d| {
            timeout.min(Duration::from_secs(d).saturating_sub(crate::state::since_epoch()))
        })
    }
}

/// A call of a [`Capability`].
#[derive(Debug, Clone, Copy)]
pub struct ExternalCall<'a> {
    /// The same for each repetition of the same call. Services that can tell
    /// repetitions apart should be sent this.
    pub op_id: &'a str,
    pub payload: &'a [u8],
    /// For delegations: messages about this one must contain it.
    pub callback_token: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Performed {
    Output(Vec<u8>),
    /// Another agent has taken the work, and calls it `external_ref`.
    Accepted {
        external_ref: String,
        /// What it has to say about it already.
        news: Option<News>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PerformError {
    /// It has certainly had no effect.
    #[error("refused: {0}")]
    Refused(String),
    /// It may or may not have had an effect, for instance because the response
    /// was lost.
    #[error("the outcome is unknown: {0}")]
    Unknown(String),
}

/// What another agent says about work that it was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum News {
    Progress(String),
    /// It claims to be done, and has sent this. Whether it is any good is for
    /// the verifier to say.
    Artifact(Vec<u8>),
    NeedsInput(String),
    Failed(String),
}

/// What has become of a call whose outcome is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Performed(Vec<u8>),
    NotPerformed,
    /// The service cannot tell.
    Unknown,
}

/// Something outside that the host can use on behalf of agents. It has the
/// credentials, if there are any; agents do not.
///
/// Implementations have to limit the time that a call takes.
pub trait Capability: Send + Sync {
    fn info(&self) -> CapabilityInfo;

    fn perform(&self, call: &ExternalCall<'_>) -> Result<Performed, PerformError>;

    /// Implementations that queue work must pass the permit to the actual sender.
    fn perform_permitted(
        &self,
        call: &ExternalCall<'_>,
        permit: &CallPermit,
    ) -> Result<Performed, PerformError> {
        permit.check()?;
        self.perform(call)
    }

    /// Find out about an earlier call. Must not have an effect itself.
    fn lookup(&self, _op_id: &str) -> Lookup {
        Lookup::Unknown
    }

    /// Ask the other agent about work that it has accepted.
    fn poll(&self, _external_ref: &str) -> Option<News> {
        None
    }

    /// Remove credentials from what the other agent has sent on its own, as
    /// [`Self::perform`] and [`Self::poll`] do with what it answers.
    fn redact(&self, news: News) -> News {
        news
    }

    /// Tell the other agent that nobody waits for the result any more. It may
    /// not listen; whatever it sends is refused either way.
    fn cancel(&self, _external_ref: &str) {}
}

/// Judges artifacts. It must not depend on anything that the VM that has made
/// the artifact can change.
pub trait Verifier: Send + Sync {
    /// The verdict, and what it is based on.
    fn judge(&self, objective: &str, artifact: &[u8]) -> (Verdict, String);

    /// Identifies what judges, so that later nobody has to wonder which version it was.
    /// Fails if that cannot be found out, and then its verdicts do not count.
    fn digest(&self) -> io::Result<Sha256Digest>;
}

/// Has a program of the host judge artifacts. It gets the artifact on its
/// standard input and the objective in `IVM_OBJECTIVE`.
///
/// Exit code 0 is a pass, and 1 a fail. Everything else, including not getting
/// to exit in time, says nothing about the artifact.
#[derive(Debug, Clone)]
pub struct CommandVerifier {
    pub argv: Vec<String>,
    pub timeout: Duration,
}

impl CommandVerifier {
    fn run(&self, objective: &str, artifact: &[u8]) -> io::Result<(Verdict, String)> {
        let (program, args) = self
            .argv
            .split_first()
            .ok_or_else(|| io::Error::other("no verifier is named"))?;
        // It cannot be told, and must not judge by something else instead.
        if objective.contains('\0') {
            return Err(io::Error::other("the objective contains a NUL"));
        }
        // A file, as the program need not read all of it.
        let mut input = tempfile::tempfile()?;
        io::Write::write_all(&mut input, artifact)?;
        io::Seek::rewind(&mut input)?;
        let mut output = tempfile::tempfile()?;
        let start = Instant::now();
        let mut child = Command::new(found_in_path(program)?)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("IVM_OBJECTIVE", objective)
            .stdin(input)
            .stdout(output.try_clone()?)
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let ended = wait_for_exit(&child, start, self.timeout, || false);
        // With all that it has started, and before the number of the group can be used again.
        kill_group(&child);
        if ended.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        if ended? != Ended::Exited {
            return Ok((Verdict::Unmeasurable, "the verifier took too long".into()));
        }
        io::Seek::rewind(&mut output)?;
        let mut text = Vec::new();
        // A prefix can omit a later test count. Never offer partial stdout
        // to the Court as evidence of how many tests actually ran.
        const MAX_STDOUT: u64 = 256 * 1024;
        io::Read::read_to_end(&mut io::Read::take(&mut output, MAX_STDOUT + 1), &mut text)?;
        let text = if text.len() as u64 > MAX_STDOUT {
            "verifier stdout exceeded 256 KiB".into()
        } else {
            String::from_utf8_lossy(&text)
        };
        let verdict = match status.code() {
            Some(0) => Verdict::Pass,
            Some(1) => Verdict::Fail,
            _ => Verdict::Unmeasurable,
        };
        Ok((verdict, format!("{status}; {text}")))
    }
}

impl Verifier for CommandVerifier {
    fn judge(&self, objective: &str, artifact: &[u8]) -> (Verdict, String) {
        self.run(objective, artifact)
            .unwrap_or_else(|e| (Verdict::Unmeasurable, format!("the verifier failed: {e}")))
    }

    /// Of the program, and of every argument that is a file, as scripts are.
    fn digest(&self) -> io::Result<Sha256Digest> {
        let mut all = ivm_proto::wire::Writer::new().u64(self.timeout.as_millis() as u64);
        for (n, arg) in self.argv.iter().enumerate() {
            all = all.text(arg);
            if n == 0 || Path::new(arg).is_file() {
                let path = match n {
                    0 => found_in_path(arg)?,
                    _ => arg.into(),
                };
                all = all.digest(&Sha256Digest::of(&std::fs::read(path)?));
            }
        }
        Ok(Sha256Digest::of(&all.finish()))
    }
}

/// What starting `program` would run.
fn found_in_path(program: &str) -> io::Result<PathBuf> {
    if program.contains('/') {
        return std::path::absolute(program);
    }
    ["/usr/bin", "/bin"]
        .into_iter()
        .map(|dir| Path::new(dir).join(program))
        .find(|p| p.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no verifier on fixed PATH"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_deadline_never_accepts_a_success() {
        let mut v = CommandVerifier {
            argv: vec!["true".into()],
            timeout: Duration::ZERO,
        };
        assert_eq!(v.judge("", b"").0, Verdict::Unmeasurable);
        v.timeout = Duration::from_secs(2);
        assert_eq!(v.judge("", b"").0, Verdict::Pass);
    }

    #[test]
    fn verifiers_get_the_whole_objective_or_do_not_judge() {
        let v = CommandVerifier {
            argv: ["/bin/sh", "-c", "[ \"$IVM_OBJECTIVE\" = ab ]"]
                .map(String::from)
                .into(),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(v.judge("ab", b"").0, Verdict::Pass);
        assert_eq!(v.judge("a\0b", b"").0, Verdict::Unmeasurable);
    }

    #[test]
    fn nothing_that_a_verifier_has_started_outlives_its_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("mark");
        let script = format!("(sleep 1; echo x > '{}') & wait", mark.display());
        let mut v = CommandVerifier {
            argv: ["/bin/sh".into(), "-c".into(), script].into(),
            timeout: Duration::from_millis(100),
        };
        assert_eq!(v.judge("", b"").0, Verdict::Unmeasurable);
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!mark.exists());
        // Control: with enough time, it does get there.
        v.timeout = Duration::from_secs(20);
        assert_eq!(v.judge("", b"").0, Verdict::Pass);
        assert!(mark.exists());
    }

    #[test]
    fn verifier_resolution_is_restricted_to_child_path() {
        assert_eq!(found_in_path("sh").unwrap(), Path::new("/bin/sh"));
        assert!(found_in_path("cargo").is_err());
    }

    #[test]
    fn only_exit_codes_0_and_1_are_judgments() {
        let judge = |script: &str| {
            let verifier = CommandVerifier {
                argv: ["/bin/sh", "-c", script].map(String::from).into(),
                timeout: Duration::from_millis(500),
            };
            verifier.judge("say hello", b"hello").0
        };
        assert_eq!(judge("grep -q hello"), Verdict::Pass);
        assert_eq!(judge("grep -q goodbye"), Verdict::Fail);
        assert_eq!(
            judge("test \"$IVM_OBJECTIVE\" = 'say hello'"),
            Verdict::Pass
        );
        assert_eq!(judge("test -z \"$HOME\""), Verdict::Pass);
        for broken in ["exit 2", "kill -9 $$", "sleep 5", "/no/such/verifier"] {
            assert_eq!(judge(broken), Verdict::Unmeasurable, "{broken}");
        }
        let missing = CommandVerifier {
            argv: vec!["/no/such/verifier".into()],
            timeout: Duration::from_secs(1),
        };
        assert_eq!(missing.judge("", b"").0, Verdict::Unmeasurable);
        assert!(missing.digest().is_err());
    }

    #[test]
    fn a_verifier_that_was_changed_is_another_one() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("verify.sh");
        std::fs::write(&script, "exit 0").unwrap();
        let verifier = CommandVerifier {
            argv: vec!["sh".into(), script.to_str().unwrap().into()],
            timeout: Duration::from_secs(1),
        };
        let digest = verifier.digest().unwrap();
        assert_eq!(verifier.digest().unwrap(), digest);
        std::fs::write(&script, "exit 1").unwrap();
        assert_ne!(verifier.digest().unwrap(), digest);
    }
}
