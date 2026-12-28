// SPDX-License-Identifier: Apache-2.0
//! What a job consists of.
//!
//! The commands of a job run in up to five places:
//!
//! 1. `setup` and `work`, in the root machine. What `setup` results in can be reused.
//! 2. `after`, there too, once the event `wait_for` has arrived. Until then the
//!    machine is on the disk and uses neither RAM nor CPU.
//! 3. `branches`, each in a copy of the root machine, or in a new one if it is
//!    `fresh`, followed by `check`.
//! 4. `check` again, in the machines in which earlier jobs with the same `subject`
//!    have failed it.
//! 5. `verify`, in a new machine that is given nothing but the artifact.
//!
//! The artifact of the first branch that passes, or of the root machine if there are
//! no branches, becomes the result.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use ivm_devices::agent;
use ivm_proto::TaskId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::reuse::ReusePolicy;
use crate::rules::{Knob, Range};
use crate::worker::fits_verifier;

/// A command that the guest kernel has built in, and its arguments.
pub type Argv = Vec<String>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub argv: Argv,
    /// It depends on nothing but files, and changes nothing else. It runs in a
    /// machine of its own, and is skipped if its result is known.
    #[serde(default)]
    pub pure: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Branch {
    pub steps: Vec<Step>,
    /// Start from nothing but `source` and `setup`, and reuse nothing.
    #[serde(default)]
    pub fresh: bool,
    /// Rules to try out, which are valid in this branch only.
    #[serde(default)]
    pub rules: BTreeMap<Knob, Range>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Verify {
    pub argv: Argv,
    /// What it has to print, besides exiting with zero.
    pub output: String,
}

fn default_timeout() -> u64 {
    30_000
}

fn default_attempts() -> u32 {
    5
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobSpec {
    pub id: TaskId,
    /// Higher ones go first.
    #[serde(default)]
    pub priority: u8,
    /// RAM for the guest's own use, in each machine. A multiple of 16 KiB.
    #[serde(default)]
    pub heap_bytes: u64,
    /// For all attempts together. It is reserved before the job starts.
    pub cost_cap_micro_usd: u64,
    /// What each command costs.
    #[serde(default)]
    pub step_cost_micro_usd: u64,
    #[serde(default = "default_timeout")]
    pub step_timeout_ms: u64,
    /// A directory whose contents the workspace starts with.
    #[serde(default)]
    pub source: Option<PathBuf>,
    /// The file in `source` that pins the dependencies.
    #[serde(default)]
    pub lockfile: Option<String>,
    #[serde(default)]
    pub setup: Vec<Argv>,
    #[serde(default)]
    pub work: Vec<Step>,
    #[serde(default)]
    pub wait_for: Option<String>,
    #[serde(default)]
    pub after: Vec<Step>,
    #[serde(default)]
    pub branches: Vec<Branch>,
    /// What a result has to pass. Commands that exit with zero if it does.
    #[serde(default)]
    pub check: Vec<Argv>,
    /// The file in the workspace that is the result.
    pub artifact: String,
    pub verify: Verify,
    /// For commands, by name. Not for secrets, since it is part of the log.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Host-side files for output scrubbing. The guest sees a redacted
    /// variable for each name. Credentials never enter the command mailbox.
    #[serde(default)]
    pub secrets: BTreeMap<String, PathBuf>,
    /// Jobs with the same subject learn from each other's failures.
    #[serde(default)]
    pub subject: Option<String>,
    /// What the outcome depends on besides the files, such as versions of services.
    #[serde(default)]
    pub premises: BTreeMap<String, String>,
    /// Start from the machine of this node of an earlier job, instead of `source` and
    /// `setup`.
    #[serde(default)]
    pub from: Option<String>,
    /// Models that may work on this, by name. Empty for all.
    #[serde(default)]
    pub models: Vec<String>,
    /// Of the model, to be reserved before the job starts.
    #[serde(default)]
    pub tokens: u64,
    #[serde(default)]
    pub reuse: ReusePolicy,
    #[serde(default = "default_attempts")]
    pub max_attempts: u32,
}

/// Whether `path` stays below the directory it is relative to, in the only form that
/// the guest can use as well.
fn is_inside(path: &str) -> bool {
    let is_name = |name: &str| !matches!(name, "" | "." | "..") && !name.contains('\0');
    path.split('/').all(is_name)
}

impl JobSpec {
    /// The least that a job can be. For everything else, change it.
    pub fn new(id: TaskId, artifact: &str, verify: Verify) -> Self {
        Self {
            id,
            priority: 0,
            heap_bytes: 0,
            cost_cap_micro_usd: 0,
            step_cost_micro_usd: 0,
            step_timeout_ms: default_timeout(),
            source: None,
            lockfile: None,
            setup: Vec::new(),
            work: Vec::new(),
            wait_for: None,
            after: Vec::new(),
            branches: Vec::new(),
            check: Vec::new(),
            artifact: artifact.into(),
            verify,
            env: BTreeMap::new(),
            secrets: BTreeMap::new(),
            subject: None,
            premises: BTreeMap::new(),
            from: None,
            models: Vec::new(),
            tokens: 0,
            reuse: ReusePolicy::default(),
            max_attempts: default_attempts(),
        }
    }

    fn steps(&self) -> impl Iterator<Item = &Step> {
        let branches = self.branches.iter().flat_map(|b| &b.steps);
        self.work.iter().chain(&self.after).chain(branches)
    }

    /// Whether any step runs in a machine of its own.
    pub fn has_pure_steps(&self) -> bool {
        self.steps().any(|s| s.pure)
    }

    /// Say what is wrong with it, if anything is that no log can have.
    pub(crate) fn check_legal(&self) -> Result<(), String> {
        let page = ivm_vmm::PAGE_SIZE as u64;
        if !self.heap_bytes.is_multiple_of(page) || self.heap_bytes > agent::MAX_HEAP {
            return Err(format!("the heap cannot have {} bytes", self.heap_bytes));
        }
        let files = [Some(&self.artifact), self.lockfile.as_ref()];
        if let Some(bad) = files.into_iter().flatten().find(|p| !is_inside(p)) {
            return Err(format!("{bad:?} is not a file in the workspace"));
        }
        if self.max_attempts == 0 || self.step_timeout_ms == 0 {
            return Err("it could never run".into());
        }
        if self.from.is_some() && self.reuse == ReusePolicy::NoReuse {
            return Err("a clean room cannot start from a retained checkpoint".into());
        }
        if self.from.is_some() && (self.source.is_some() || !self.setup.is_empty()) {
            return Err("it starts either from a node or from a source".into());
        }
        if self.from.is_some() && self.branches.iter().any(|b| b.fresh) {
            return Err("a fresh branch cannot start from a node".into());
        }
        if !self.after.is_empty() && self.wait_for.is_none() {
            return Err("there is nothing for `after` to come after".into());
        }
        let names: BTreeSet<_> = self.env.keys().chain(self.secrets.keys()).collect();
        let bad = |n: &&&String| n.is_empty() || n.contains(['=', '\0']);
        if let Some(bad) = names.iter().find(bad) {
            return Err(format!("{bad:?} is not the name of a variable"));
        }
        if names.len() != self.env.len() + self.secrets.len() {
            return Err("a variable is both a secret and not".into());
        }
        let plain: Vec<_> = self.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let commands = self.steps().map(|s| &s.argv).chain(&self.setup);
        for argv in commands.chain(&self.check).chain([&self.verify.argv]) {
            if argv.is_empty() || agent::encode(argv, &plain).is_none() {
                return Err(format!("{argv:?} is empty or too long"));
            }
        }
        Ok(())
    }

    /// Say what is wrong with it, if anything is. This is for jobs that are new to a host:
    /// a log may have some from when less was known to be wrong.
    pub fn check_valid(&self) -> Result<(), String> {
        self.check_legal()?;
        // The verifier is frozen: it compares the artifact, and runs nothing else.
        if self.verify.argv != ["cat", self.artifact.as_str()] {
            let argv = &self.verify.argv;
            return Err(format!(
                "the verifier has to be `cat` of the artifact, not {argv:?}"
            ));
        }
        // Together with an artifact that is right.
        let output = self.verify.output.as_bytes();
        if !fits_verifier(output, output) {
            let len = output.len();
            return Err(format!(
                "the verifier has no room for {len} bytes of output"
            ));
        }
        // As they are when they run. Only then is it known which model it is, but one that
        // is named here has to fit.
        let mut variables = self.env.clone();
        if let Some(model) = self.models.iter().max_by_key(|m| m.len()) {
            variables.insert("IVM_MODEL".into(), model.clone());
        }
        let plain: Vec<_> = variables.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let hidden = self.secrets.keys().map(|k| format!("{k}=[REDACTED]"));
        let all: Vec<_> = plain.iter().cloned().chain(hidden).collect();
        let steps = self.steps().map(|s| (&s.argv, !s.pure));
        let others = self
            .setup
            .iter()
            .chain(&self.check)
            .map(|argv| (argv, false));
        for (argv, with_secrets) in steps.chain(others) {
            let env = if with_secrets { &all } else { &plain };
            if agent::encode(argv, env).is_none() {
                return Err(format!("{argv:?} is too long with all its variables"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_that_make_no_sense_are_refused() {
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let good = JobSpec::new(TaskId::new("j").unwrap(), "out", verify);
        good.check_valid().unwrap();
        type Change = (&'static str, fn(&mut JobSpec));
        let changes: [Change; 12] = [
            ("part of a page", |j| j.heap_bytes = 1),
            ("too much RAM", |j| j.heap_bytes = 1 << 40),
            ("escape", |j| j.artifact = "../out".into()),
            ("not plain", |j| j.artifact = "d//out".into()),
            ("a directory", |j| j.artifact = "out/".into()),
            ("absolute", |j| j.lockfile = Some("/etc/passwd".into())),
            ("no attempts", |j| j.max_attempts = 0),
            ("empty command", |j| j.setup = vec![vec![]]),
            ("two starts", |j| {
                j.from = Some("n".into());
                j.source = Some("/tmp".into());
            }),
            ("after nothing", |j| {
                j.after = vec![Step {
                    argv: vec!["recall".into()],
                    pure: false,
                }];
            }),
            ("no such verifier", |j| j.verify.argv[1] = "other".into()),
            ("secret in the log", |j| {
                j.env.insert("A".into(), "b".into());
                j.secrets.insert("A".into(), "/a".into());
            }),
        ];
        for (what, change) in changes {
            let mut bad = good.clone();
            change(&mut bad);
            assert!(bad.check_valid().is_err(), "{what}");
        }
    }

    #[test]
    fn what_has_to_come_out_has_to_fit_the_verifier() {
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".repeat(600 << 10),
        };
        let mut spec = JobSpec::new(TaskId::new("j").unwrap(), "out", verify);
        assert!(spec.check_valid().is_err());
        spec.check_legal().unwrap();
        spec.verify.output = "x".repeat(500 << 10);
        spec.check_valid().unwrap();
    }

    #[test]
    fn commands_have_to_fit_with_all_that_is_added_to_them() {
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let mut full = JobSpec::new(TaskId::new("j").unwrap(), "out", verify);
        // Two numbers, and the lengths of two strings.
        let rest = agent::MAILBOX_SIZE - 16 - "echo".len();
        let argv = vec!["echo".into(), "x".repeat(rest)];
        full.work = vec![Step { argv, pure: false }];
        full.check_valid().unwrap();
        let mut with_secret = full.clone();
        with_secret.secrets.insert("S".into(), "/s".into());
        assert!(with_secret.check_valid().is_err());
        // Control: this one is not given any.
        with_secret.work[0].pure = true;
        with_secret.check_valid().unwrap();
        full.models = vec!["m".into()];
        assert!(full.check_valid().is_err());
    }
}
