// SPDX-License-Identifier: Apache-2.0
//! What happens to a job while it runs.
//!
//! Every command goes through [`Run::exec`], which checks the claim before and after,
//! renews the lease, and charges for it. So whatever a machine of an epoch that has
//! passed still does, nothing comes of it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread::{self, ScopedJoinHandle};
use std::time::Instant;

use ivm_devices::{Secret, Workspace, agent, redact};
use ivm_driver::{clone_tree, tree};
use ivm_proto::{BranchIdentity, Sha256Digest, TaskId, random_hex, verify_tap_events};
use ivm_vmm::CheckpointFile;

use crate::fleet::{Error, ForkReport, Result, Shared, now_unix_ms};
use crate::journal::sync_dir;
use crate::model::{
    CheckRecord, Claim, Counters, Event, Image, Memo, Node, Prefix, ReuseKind, State, Verdict,
    argv_digest,
};
use crate::reuse::{
    Costs, Decision, Purpose, Rerun, ReusePolicy, Validity, decide, is_worth_recording,
    net_saved_us,
};
use crate::rules::{Adaptive, Expiry, Knob};
use crate::spec::{Argv, Branch, JobSpec, Step};
use crate::store::{private_dir, read_inside, read_secret, write_new};
use crate::sys;
use crate::worker::{Lease, OVERHEAD_BYTES, Ran, Request, Worker, WorkerError, fits_verifier};

/// Failures of earlier jobs that a result is tried on, the latest ones.
const MAX_ORACLES: usize = 8;

/// A command that has succeeded, or why it has not.
fn succeeded(argv: &Argv, ran: Ran) -> Result<Ran> {
    match (ran.exit_code, &ran.failure) {
        (Some(0), _) => Ok(ran),
        (Some(code), _) => {
            let output = String::from_utf8_lossy(&ran.output).into_owned();
            Err(Error::Final(format!(
                "{argv:?} has exited with {code}: {output}"
            )))
        }
        (None, why) => Err(Error::Transient(format!("{argv:?} has stopped: {why:?}"))),
    }
}

fn micros(since: Instant) -> u64 {
    since.elapsed().as_micros() as u64
}

/// A worker with a machine that works on a job.
struct Machine<'a> {
    shared: &'a Shared,
    key: (TaskId, ivm_proto::Epoch),
    /// `None` only while dropping.
    worker: Option<Worker>,
    workspace: PathBuf,
    /// The workspace belongs to another machine if this is false.
    owns_workspace: bool,
    identity: BranchIdentity,
    /// The original boot stack of a restored setup, including partial setups.
    restored_stack: Option<Vec<u8>>,
}

impl Machine<'_> {
    fn worker(&mut self) -> &mut Worker {
        self.worker.as_mut().expect("it is there until the end")
    }
}

impl Drop for Machine<'_> {
    fn drop(&mut self) {
        let worker = self.worker.take();
        let process = worker.as_ref().map(|w| w.process().clone());
        // Waits for its end, so that it is really gone when it is not counted.
        drop(worker);
        if self.owns_workspace {
            // What cannot be removed now is when the manager starts again.
            let _ = tree::remove(&self.workspace);
        }
        let mut core = self.shared.lock();
        if let Some(holding) = core.holdings.get_mut(&self.key) {
            holding.workers.retain(|w| Some(w) != process.as_ref());
        }
        if self.owns_workspace {
            core.workspaces.remove(&self.workspace);
        }
    }
}

/// Keeps an image from being removed.
struct Pin<'a> {
    shared: &'a Shared,
    name: String,
}

impl Drop for Pin<'_> {
    fn drop(&mut self) {
        let mut core = self.shared.lock();
        if let Some(count) = core.pinned_images.get_mut(&self.name) {
            *count -= 1;
            if *count == 0 {
                core.pinned_images.remove(&self.name);
            }
        }
    }
}

/// Which images a job may use.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fit {
    /// A setup must also have a verified baseline for the canary.
    Prefix,
    /// It goes on from there, so the machine has to be the one it has declared.
    Continue,
    /// It only tries something there, in the RAM that is reserved for it.
    Within,
}

/// The same for artifacts.
struct BlobPins<'a> {
    shared: &'a Shared,
    digests: Vec<Sha256Digest>,
}

impl BlobPins<'_> {
    fn put(&mut self, bytes: &[u8]) -> io::Result<Sha256Digest> {
        let digest = Sha256Digest::of(bytes);
        let mut core = self.shared.lock();
        *core.pinned_blobs.entry(digest).or_default() += 1;
        drop(core);
        self.digests.push(digest);
        self.shared.blobs.put(bytes)
    }
}

impl Drop for BlobPins<'_> {
    fn drop(&mut self) {
        let mut core = self.shared.lock();
        for digest in &self.digests {
            if let Some(count) = core.pinned_blobs.get_mut(digest) {
                *count -= 1;
                if *count == 0 {
                    core.pinned_blobs.remove(digest);
                }
            }
        }
    }
}

/// What came of a branch.
struct Outcome {
    index: usize,
    verdict: Verdict,
    why: String,
    artifact: Option<Vec<u8>>,
    checks: BTreeMap<Sha256Digest, CheckRecord>,
}

struct Run<'a> {
    shared: &'a Shared,
    spec: &'a JobSpec,
    claim: &'a Claim,
    root: &'a BranchIdentity,
    jti: String,
    env: BTreeMap<String, String>,

    fanout: usize,
}

impl Shared {
    /// Get a job as far as it goes: to the end, or to where it has to wait.
    pub(crate) fn drive(&self, claim: &Claim, root: &BranchIdentity) -> Result<()> {
        let (job, host, fanout) = {
            let core = self.lock();
            let holding = core.holdings.get(&(claim.job.clone(), claim.epoch));
            let fanout = holding.map_or(1, |h| h.fanout);
            (
                core.state.job(&claim.job)?.clone(),
                core.state.host.clone(),
                fanout,
            )
        };
        let mut env = job.spec.env.clone();
        if let Some(model) = &job.model {
            env.insert("IVM_MODEL".into(), model.clone());
        }
        let run = Run {
            shared: self,
            spec: &job.spec,
            claim,
            root,
            jti: self.grant_jti(&host, &claim.job, claim.epoch),
            env,

            fanout,
        };
        let machine = match &job.image {
            Some(name) => run.restore(name, root.clone(), Fit::Continue)?,
            None => {
                let mut machine = match &job.spec.from {
                    Some(node) => run.branch_from(node)?,
                    None => run.prepare(root.clone(), Purpose::Work)?,
                };
                run.steps(&mut machine, &job.spec.work, Purpose::Work)?;
                machine
            }
        };
        let is_waiting = job.image.is_none() && job.spec.wait_for.is_some();
        if is_waiting {
            return run.suspend(machine);
        }
        run.finish(machine)?;
        self.commit(&claim.job)
    }
}

impl<'a> Run<'a> {
    // A worker can finish after a lease expires, even when its last command
    // was valid. Fence cache, provenance and adaptive updates under the same
    // lock as the transition, just like artifact acceptance.
    fn change<T>(&self, decide: impl FnOnce(&State) -> Result<(Vec<Event>, T)>) -> Result<T> {
        self.shared.change(|state| {
            state.check(self.claim, now_unix_ms())?;
            decide(state)
        })
    }

    fn record(&self, event: Event) -> Result<()> {
        self.change(|_| Ok((vec![event], ())))
    }

    fn policy(&self, purpose: Purpose) -> ReusePolicy {
        self.spec.reuse.applied_to(purpose)
    }

    fn state<T>(&self, read: impl FnOnce(&State) -> T) -> T {
        read(&self.shared.lock().state)
    }

    /// Check that `identity` may still work on the job, and give it more time.
    fn fence(&self, identity: &BranchIdentity) -> Result<()> {
        let claim = Claim {
            execution: identity.execution().clone(),
            ..self.claim.clone()
        };
        self.shared.fence(&claim)?;
        let lease = self.shared.config.lease_ms;
        let expires = |state: &State| {
            let job = state.jobs.get(&claim.job);
            job.and_then(|j| j.tenure.as_ref())
                .map_or(0, |t| t.expires_unix_ms)
        };
        let is_due = |state: &State, now: u64| expires(state) < now.saturating_add(lease / 2);
        // Not every time, since this has to wait for the disk. A renewal that is not there
        // yet does not count: below, whoever finds one waits for it.
        if !is_due(&self.shared.lock().durable, now_unix_ms()) {
            return Ok(());
        }
        self.change(|state| {
            let now = now_unix_ms();
            state.check(&claim, now)?;
            let renewed = is_due(state, now).then(|| Event::Renewed {
                job: claim.job.clone(),
                epoch: claim.epoch,
                expires_unix_ms: now.saturating_add(lease).min(self.shared.grant_deadline_ms),
            });
            Ok((renewed.into_iter().collect(), ()))
        })
    }

    /// Let more executions work on the job.
    fn admit(&self, branches: Vec<BranchIdentity>) -> Result<()> {
        self.change(|state| {
            state.check(self.claim, now_unix_ms())?;
            let event = Event::Branched {
                job: self.claim.job.clone(),
                epoch: self.claim.epoch,
                branches,
            };
            Ok((vec![event], ()))
        })
    }

    /// Count a worker as one of this job, unless that is over.
    fn hold(
        &self,
        worker: Worker,
        workspace: PathBuf,
        owns_workspace: bool,
        identity: BranchIdentity,
    ) -> Result<Machine<'a>> {
        let key = (self.claim.job.clone(), self.claim.epoch);
        let process = worker.process().clone();
        let machine = Machine {
            shared: self.shared,
            key: key.clone(),
            worker: Some(worker),
            workspace,
            owns_workspace,
            identity,
            restored_stack: None,
        };
        let mut core = self.shared.lock();
        // From here on, whoever ends the epoch also ends the worker.
        if let Some(holding) = core.holdings.get_mut(&key) {
            holding.workers.push(process);
        }
        drop(core);
        self.shared.fence(self.claim)?;
        Ok(machine)
    }

    /// What a worker is told. It acts on that outside of this process, so it gets no more
    /// time than a crash would leave in the log.
    fn lease(&self, identity: &BranchIdentity) -> Result<Lease> {
        let core = self.shared.lock();
        let claim = Claim {
            execution: identity.execution().clone(),
            ..self.claim.clone()
        };
        let now = now_unix_ms();
        // Whatever has ended the epoch counts from when it was decided.
        core.state.check(&claim, now)?;
        core.durable.check(&claim, now)?;
        let tenure = core
            .durable
            .job(&claim.job)?
            .tenure
            .as_ref()
            .ok_or(crate::model::Fenced::Execution)?;
        Ok(Lease {
            expires_unix_ms: tenure.expires_unix_ms,
            job: self.claim.job.clone(),
            epoch: self.claim.epoch,
            identity: identity.clone(),
        })
    }

    /// A machine that was never used, with a workspace that is a copy of `source`.
    fn boot(&self, identity: BranchIdentity, source: Option<&Path>) -> Result<Machine<'a>> {
        let taken = self.take(Some(self.spec.heap_bytes))?;
        let workspace = self.shared.new_workspace();
        let mut machine = self.hold(taken, workspace, true, identity)?;
        match source {
            Some(source) => clone_tree(source, &machine.workspace)?,
            None => private_dir(&machine.workspace)?,
        }
        let bind = Request::Bind(self.lease(&machine.identity)?);
        machine.worker().bind(&bind)?;
        Ok(machine)
    }

    /// Get a worker, and note whether it was good to have it ready. Without `heap`, its
    /// machine is going to be replaced, and only has to fit into what the job has reserved.
    fn take(&self, heap: Option<u64>) -> Result<Worker> {
        let start = Instant::now();
        let pool = &self.shared.pool;
        let taken = match heap {
            Some(_) => pool.take(heap)?,
            None => pool.take_within(self.spec.heap_bytes)?,
        };
        if taken.was_warm {
            let saved = taken.worker.start_us as i64 - micros(start) as i64;
            self.observe(Knob::WarmPool, saved)?;
            return Ok(taken.worker);
        }
        let (rule, is_learned) = self.state(|s| {
            let rule = s.rules.resolve(Knob::WarmPool, None).value;
            (rule, s.rules.adaptive(Knob::WarmPool).is_some())
        });
        // Another rule is of no use if there was no room for as many as this one says.
        if !is_learned && self.shared.pool.stats().target as u32 >= rule {
            // There would have been use for one more.
            let most = std::thread::available_parallelism().map_or(1, |n| n.get()) as u32;
            let rule = Adaptive {
                value: (rule + 1).min(most),
                premise: self.shared.kernel,
                benefit_us: taken.worker.start_us as i64,
                samples: 0,
            };
            let knob = Knob::WarmPool;
            self.record(Event::Adapted { knob, rule })?;
        }
        Ok(taken.worker)
    }

    fn observe(&self, knob: Knob, saved_us: i64) -> Result<()> {
        self.change(|state| {
            let premise = self.shared.kernel;
            let observed = Event::Observed {
                knob,
                premise,
                saved_us,
            };
            let is_ruled = state.rules.adaptive(knob).is_some();
            Ok((is_ruled.then_some(observed).into_iter().collect(), ()))
        })
    }

    /// Variables for a command. The values of secrets are only read now.
    fn env(&self, with_secrets: bool) -> Result<(Vec<String>, Vec<Secret>)> {
        let plain = self.env.iter().map(|(k, v)| format!("{k}={v}"));
        let mut env: Vec<_> = plain.collect();
        let mut secrets = Vec::new();
        if with_secrets {
            for (name, path) in &self.spec.secrets {
                let value = read_secret(path)
                    .map_err(|e| Error::Final(format!("the secret {name} is not readable: {e}")))?;
                let value = value.trim_end_matches('\n');
                let secret = Secret::new(value)
                    .map_err(|e| Error::Final(format!("the secret {name}: {e}")))?;
                // Keep credential bytes host-side even in the live command
                // mailbox. Only the name is available to guest code.
                env.push(format!("{name}=[REDACTED]"));
                secrets.push(secret);
            }
        }
        Ok((env, secrets))
    }

    /// Run a command, whatever comes of it.
    fn exec(&self, machine: &mut Machine, argv: &Argv, with_secrets: bool) -> Result<Ran> {
        let identity = machine.identity.clone();
        self.fence(&identity)?;
        let (env, secrets) = self.env(with_secrets)?;
        // The model is only known now. What cannot be sent is not charged either.
        if agent::encode(argv, &env).is_none() {
            return Err(Error::Final(format!(
                "{argv:?} and its variables are too long"
            )));
        }
        let timeout_ms = self.shared.charge_step(&self.jti, self.spec)?;
        let request = Request::Exec {
            ledger: self.shared.config.ledger.path().to_owned(),
            grant_jti: self.jti.clone(),
            lease: self.lease(&identity)?,
            workspace: machine.workspace.clone(),
            argv: argv.clone(),
            env,
            timeout_ms,
        };
        let mut ran = machine.worker().exec(&request)?;
        self.fence(&identity)?;
        redact(&mut ran.output, secrets.iter());
        verify_tap_events(&ran.events).map_err(|e| Error::Transient(e.to_string()))?;
        if ran.events.iter().any(|e| e.vm != *identity.vm()) {
            return Err(Error::Transient("the log is of another machine".into()));
        }
        self.keep_log(&ran.events)?;
        Ok(ran)
    }

    fn keep_log(&self, events: &[ivm_proto::TapEvent]) -> io::Result<()> {
        let mut text = Vec::new();
        for event in events {
            serde_json::to_writer(&mut text, event)?;
            text.push(b'\n');
        }
        let mut options = OpenOptions::new();
        let options = options.create(true).append(true).mode(0o600);
        options.open(self.log_path())?.write_all(&text)
    }

    fn log_path(&self) -> PathBuf {
        let dir = self.shared.dir("taps");
        dir.join(format!("{}-{}.jsonl", self.claim.job, self.claim.epoch))
    }

    /// Run a command that has to succeed.
    fn must(&self, machine: &mut Machine, argv: &Argv, with_secrets: bool) -> Result<Ran> {
        succeeded(argv, self.exec(machine, argv, with_secrets)?)
    }

    fn steps(&self, machine: &mut Machine, steps: &[Step], purpose: Purpose) -> Result<()> {
        for step in steps {
            if step.pure {
                self.compute(machine, &step.argv, purpose)?;
            } else {
                self.must(machine, &step.argv, true)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReuseAction {
    Recompute,
    Use,
    Check,
}

fn canary_due(counters: &Counters, every: u32) -> bool {
    let counts = [
        counters.state_reuses,
        counters.state_partial,
        counters.computations_reused,
    ];
    // Once a counter saturates, the next ordinal is no longer reliable.
    counts.contains(&u64::MAX)
        || (counts.into_iter().map(u128::from).sum::<u128>() + 1).is_multiple_of(u128::from(every))
}

/// A. What setups have led to.
impl<'a> Run<'a> {
    /// A digest for the state after each step of the setup, the first for that before
    /// all of them. Each covers those before it.
    fn prefix_keys(&self, workspace: &Path) -> Result<Vec<Sha256Digest>> {
        let files = tree::Manifest::scan(workspace)?.digest();
        let lockfile = match &self.spec.lockfile {
            Some(path) => Sha256Digest::of(&read_inside(workspace, path)?),
            None => Sha256Digest::ZERO,
        };
        let start = (
            self.shared.kernel,
            self.spec.heap_bytes,
            files,
            lockfile,
            &self.spec.subject,
            &self.spec.premises,
            // Setup steps can read these.
            &self.env,
        );
        let digest = |bytes: serde_json::Result<Vec<u8>>| {
            bytes
                .map(|b| Sha256Digest::of(&b))
                .map_err(|e| Error::Transient(e.to_string()))
        };
        let mut keys = vec![digest(serde_json::to_vec(&start))?];
        for argv in &self.spec.setup {
            let last = keys[keys.len() - 1];
            keys.push(digest(serde_json::to_vec(&(last, argv)))?);
        }
        Ok(keys)
    }

    fn prepare_clean(
        &self,
        identity: BranchIdentity,
        source: Option<&Path>,
    ) -> Result<Machine<'a>> {
        let mut machine = self.boot(identity, source)?;
        for argv in &self.spec.setup {
            self.must(&mut machine, argv, false)?;
        }
        Ok(machine)
    }

    /// A machine after the setup, from the longest part of it that is known if that
    /// is worth it.
    fn prepare(&self, identity: BranchIdentity, purpose: Purpose) -> Result<Machine<'a>> {
        let source = self.spec.source.as_deref();
        let total = self.spec.setup.len();
        let is_on = self.state(|s| s.rules.may_reuse(Knob::ReusePrefix, None));
        let policy = match is_on {
            true => self.policy(purpose),
            false => ReusePolicy::NoReuse,
        };
        if total == 0 || policy == ReusePolicy::NoReuse {
            return self.prepare_clean(identity, source);
        }
        let start = Instant::now();
        // Of a copy, which cannot change between looking and using it.
        let scratch = Scratch::new(self.shared, source)?;
        let keys = self.prefix_keys(&scratch.0)?;
        let (found, expected) = self.state(|state| {
            let known = |n: &usize| state.prefixes.get(&keys[*n]).cloned();
            let found = (1..=total).rev().find_map(|n| Some((n, known(&n)?)));
            let costs = state.costs.get(&ReuseKind::Prefix);
            (found, costs.copied().unwrap_or_default())
        });
        let lookup_us = micros(start);
        let (valid, rerun, uses) = match &found {
            Some((n, prefix)) => {
                let price = self.spec.step_cost_micro_usd;
                (*n, prefix.rerun.at_price(*n, price), prefix.uses)
            }
            None => (0, Rerun::default(), 0),
        };
        let costs = Costs {
            lookup_us,
            ..expected.amortized(uses)
        };
        let validity = Validity { valid, total };
        let decision = decide(policy, purpose, validity, &costs, rerun);
        let mut machine = None;
        let mut check = None;
        if let (Some((_, prefix)), true) = (&found, decision != Decision::FullRecompute) {
            let key = keys[valid];
            let start = Instant::now();
            match self.restore(&prefix.image, identity.clone(), Fit::Prefix) {
                Ok(restored) => {
                    let measured = Costs {
                        lookup_us,
                        // Restoring includes the validation.
                        validate_us: 0,
                        restore_us: micros(start),
                        record_us: 0,
                    };
                    let at_unix_ms = now_unix_ms();
                    let reused = |state: &State| Event::Reused {
                        kind: ReuseKind::Prefix,
                        used: state.prefix_entry(&key, prefix),
                        decision,
                        measured: Some(measured),
                        saved_us: net_saved_us(rerun, measured.total()),
                        at_unix_ms,
                    };
                    match self.record_reuse(Knob::ReusePrefix, reused, None)? {
                        ReuseAction::Recompute => {
                            drop(restored);
                            return self.prepare_clean(identity, Some(&scratch.0));
                        }
                        ReuseAction::Check => check = Some((key, prefix)),
                        ReuseAction::Use => {}
                    }
                    machine = Some(restored);
                }
                Err(e @ (Error::Unmeasurable(_) | Error::Stopping | Error::Fenced(_))) => {
                    return Err(e);
                }
                // The image may already have been replaced during the restore.
                Err(_) => {
                    self.change(|state| {
                        let purge = state.drop_prefix_if_current(key, prefix);
                        Ok((purge.into_iter().collect(), ()))
                    })?;
                }
            }
        }
        let first = if machine.is_some() { valid } else { 0 };
        let mut machine = match machine {
            Some(machine) => machine,
            None => self.boot(identity, Some(&scratch.0))?,
        };
        let boot = match machine.restored_stack.take() {
            Some(stack) => stack,
            None => {
                let lease = self.lease(&machine.identity)?;
                machine.worker().boot_stack(lease)?
            }
        };
        if first == 0 {
            self.record(Event::Reused {
                kind: ReuseKind::Prefix,
                used: None,
                decision: Decision::FullRecompute,
                measured: None,
                saved_us: 0,
                at_unix_ms: now_unix_ms(),
            })?;
        }
        if let Some((key, prefix)) = check {
            // The suffix may overwrite both RAM and files left by the prefix.
            let agrees = self.check_prefix(&mut machine, &boot, &scratch.0, first)?;
            self.canary(ReuseKind::Prefix, agrees, |state| {
                state.drop_prefix_if_current(key, prefix)
            })?;
        }
        let mut spent = if first > 0 { rerun } else { Rerun::default() };
        for argv in &self.spec.setup[first..] {
            let start = Instant::now();
            self.must(&mut machine, argv, false)?;
            spent = spent.and(Rerun {
                time_us: micros(start),
                micro_usd: self.spec.step_cost_micro_usd,
            });
        }
        if first < total && is_worth_recording(policy, &expected, spent) {
            let previous = found.as_ref().filter(|(n, _)| *n == total).map(|(_, p)| p);
            self.record_prefix(&mut machine, &boot, keys[total], previous, spent)?;
        }
        Ok(machine)
    }

    fn record_prefix(
        &self,
        machine: &mut Machine,
        boot: &[u8],
        key: Sha256Digest,
        previous: Option<&Prefix>,
        rerun: Rerun,
    ) -> Result<()> {
        let can_store = |state: &State| {
            state.rules.may_reuse(Knob::ReusePrefix, None) && state.can_store_prefix(&key, previous)
        };
        if !self.state(can_store) {
            return Ok(());
        }
        let start = Instant::now();
        let (name, image, _pin) = self.save(machine, Some(boot))?;
        let prefix = Prefix {
            image: name,
            steps: self.spec.setup.len(),
            rerun,
            used_unix_ms: now_unix_ms(),
            uses: 0,
        };
        let record_us = micros(start);
        self.change(|state| {
            // A replacement can also arrive while the image is being saved.
            if !can_store(state) {
                return Ok((vec![], ()));
            }
            let known = state.costs.get(&ReuseKind::Prefix).copied();
            let measured = Costs {
                record_us,
                ..known.unwrap_or_default()
            };
            let stored = Event::PrefixStored { key, prefix, image };
            let cost = Event::Costed {
                kind: ReuseKind::Prefix,
                measured,
            };
            Ok((vec![stored, cost], ()))
        })
    }

    /// A concurrent canary can invalidate a candidate during restore or replay.
    /// Decide eligibility and the check ordinal under the same lock as the hit.
    fn record_reuse(
        &self,
        knob: Knob,
        reused: impl FnOnce(&State) -> Event,
        branch: Option<&BranchIdentity>,
    ) -> Result<ReuseAction> {
        self.change(|state| {
            let branch = branch.map(BranchIdentity::execution);
            if !state.rules.may_reuse(knob, branch) {
                return Ok((vec![], ReuseAction::Recompute));
            }
            let every = state.rules.resolve(Knob::CanaryEvery, branch).value;
            let action = if canary_due(&state.counters, every) {
                ReuseAction::Check
            } else {
                ReuseAction::Use
            };
            Ok((vec![reused(state)], action))
        })
    }

    /// Do from scratch what was reused, and compare.
    fn check_prefix(
        &self,
        reused: &mut Machine,
        boot: &[u8],
        source: &Path,
        steps: usize,
    ) -> Result<bool> {
        let identity = reused.identity.fork();
        self.admit(vec![identity.clone()])?;
        let mut machine = self.boot(identity, Some(source))?;
        let lease = self.lease(&machine.identity)?;
        let fresh_boot = machine.worker().boot_stack(lease)?;
        for argv in &self.spec.setup[..steps] {
            let ran = self.exec(&mut machine, argv, false)?;
            // It has succeeded before it was stored, so that is an answer as well.
            if ran.exit_code.is_some_and(|code| code != 0) {
                return Ok(false);
            }
            succeeded(argv, ran)?;
        }
        let memory = |machine: &mut Machine| -> Result<_> {
            self.fence(&machine.identity)?;
            let lease = self.lease(&machine.identity)?;
            Ok(machine.worker().prefix_state(lease)?)
        };
        let (stack, ram) = memory(reused)?;
        let (fresh_stack, fresh_ram) = memory(&mut machine)?;
        let agrees = ram == fresh_ram
            && stacks_agree(boot, &stack, &fresh_boot, &fresh_stack)
            && tree::Manifest::scan(&machine.workspace)?.digest()
                == tree::Manifest::scan(&reused.workspace)?.digest();
        Ok(agrees)
    }

    /// Note what a check has found. If reuse was wrong, it ends: this entry is gone,
    /// and nothing of its kind is used until there is another kernel.
    fn canary(
        &self,
        kind: ReuseKind,
        agrees: bool,
        purge: impl FnOnce(&State) -> Option<Event>,
    ) -> Result<()> {
        let result = Event::Canary { kind, agrees };
        if agrees {
            return self.record(result);
        }
        self.change(|state| {
            let mut events = vec![result];
            events.extend(purge(state));
            let knob = match kind {
                ReuseKind::Prefix => Knob::ReusePrefix,
                ReuseKind::Memo => Knob::ReuseMemo,
            };
            let rule = Adaptive {
                value: 0,
                premise: self.shared.kernel,
                benefit_us: 0,
                samples: 0,
            };
            let why = Expiry::Invalid;
            events.extend([Event::Expired { knob, why }, Event::Adapted { knob, rule }]);
            Ok((events, ()))
        })?;
        // This job has used it.
        Err(Error::Transient("it has reused something invalid".into()))
    }
}

/// Only differences already present at both boots may survive the comparison.
fn stacks_agree(boot: &[u8], stack: &[u8], fresh_boot: &[u8], fresh: &[u8]) -> bool {
    [boot, stack, fresh_boot, fresh]
        .iter()
        .all(|s| s.len() == ivm_vmm::PAGE_SIZE)
        && (0..stack.len())
            .all(|i| stack[i] == fresh[i] || (stack[i] == boot[i] && fresh[i] == fresh_boot[i]))
}

/// A copy of the source, until it is not needed any more.
struct Scratch<'a>(PathBuf, &'a Shared);

impl<'a> Scratch<'a> {
    fn new(shared: &'a Shared, source: Option<&Path>) -> Result<Self> {
        let scratch = Self(shared.new_workspace(), shared);
        match source {
            Some(source) => clone_tree(source, &scratch.0)?,
            None => private_dir(&scratch.0)?,
        }
        Ok(scratch)
    }
}

impl Drop for Scratch<'_> {
    fn drop(&mut self) {
        let _ = tree::remove(&self.0);
        self.1.lock().workspaces.remove(&self.0);
    }
}

/// Machines on the disk.
impl<'a> Run<'a> {
    /// Write a machine and its files to a new image. It stays as long as the pin.
    fn save(&self, machine: &mut Machine, boot: Option<&[u8]>) -> Result<(String, Image, Pin<'a>)> {
        self.fence(&machine.identity)?;
        // The journal binds the baseline digest through the image name.
        let mut name = format!("img-{}", random_hex());
        if let Some(bytes) = boot {
            name.push_str(&format!("-{}", Sha256Digest::of(bytes)));
        }
        self.shared.lock().pinned_images.insert(name.clone(), 1);
        let pin = Pin {
            shared: self.shared,
            name: name.clone(),
        };
        let images = self.shared.dir("images");
        let dir = images.join(&name);
        private_dir(&dir)?;
        if let Some(bytes) = boot {
            write_new(&dir.join("boot-stack"), bytes)?;
        }
        let lease = self.lease(&machine.identity)?;
        let ram = machine.worker().save(lease, &dir.join("ram"))?;
        clone_tree(&machine.workspace, &dir.join("tree"))?;
        let bytes = sync_tree(&dir)?;
        sync_dir(&images)?;
        let image = Image {
            ram,
            tree: tree::Manifest::scan(&dir.join("tree"))?.digest(),
            heap_bytes: self.spec.heap_bytes,
            bytes,
            kernel: self.shared.kernel,
        };
        Ok((name, image, pin))
    }

    /// A machine from an image. All of it is read and compared before it runs: the files
    /// here, and the RAM by the worker that is to use it.
    fn restore(&self, name: &str, identity: BranchIdentity, fit: Fit) -> Result<Machine<'a>> {
        self.fence(&identity)?;
        let image = {
            let mut core = self.shared.lock();
            let image = core.state.images.get(name).cloned();
            let gone = || Error::Final(format!("there is no image {name}"));
            let image = image.ok_or_else(gone)?;
            let (kernel, heap) = (self.shared.kernel, self.spec.heap_bytes);
            let fits = match fit {
                Fit::Prefix | Fit::Continue => image.check_continues(kernel, heap),
                Fit::Within => image.check_runs(kernel, heap),
            };
            fits.map_err(|why| Error::Final(format!("image {name} does not fit: {why}")))?;
            *core.pinned_images.entry(name.into()).or_default() += 1;
            image
        };
        let _pin = Pin {
            shared: self.shared,
            name: name.into(),
        };
        let dir = self.shared.dir("images").join(name);
        let damaged = |what: &str| Error::Final(format!("the {what} of image {name} is damaged"));
        let file = CheckpointFile::open(&dir.join("ram")).map_err(|_| damaged("header"))?;
        if file.id() != image.ram {
            return Err(damaged("RAM"));
        }
        // What was reserved relies on what is said about the image.
        if file.ram_bytes() > image.heap_bytes + OVERHEAD_BYTES {
            return Err(damaged("size"));
        }
        let worker = self.take(None)?;
        let workspace = self.shared.new_workspace();
        let mut machine = self.hold(worker, workspace, true, identity)?;
        clone_tree(&dir.join("tree"), &machine.workspace)?;
        if tree::Manifest::scan(&machine.workspace)?.digest() != image.tree {
            return Err(damaged("tree"));
        }
        if fit == Fit::Prefix {
            let boot = read_inside(&dir, "boot-stack").map_err(|_| damaged("boot stack"))?;
            if boot.len() != ivm_vmm::PAGE_SIZE
                || !name.ends_with(&format!("-{}", Sha256Digest::of(&boot)))
            {
                return Err(damaged("boot stack"));
            }
            machine.restored_stack = Some(boot);
        }
        let load = Request::Load {
            lease: self.lease(&machine.identity)?,
            path: dir.join("ram"),
            id: image.ram,
        };
        machine.worker().bind(&load).map_err(|e| match e {
            WorkerError::Damaged(_) => damaged("RAM"),
            e => e.into(),
        })?;
        Ok(machine)
    }

    /// Put the job on the disk, and free all it holds.
    fn suspend(&self, mut machine: Machine) -> Result<()> {
        let process = machine.worker().process().clone();
        // The kernel does not count RAM that only the guest has used as that of the
        // process, and reading it to save it changes that.
        let lease = self.lease(&machine.identity)?;
        let guest = machine.worker().resident_bytes(lease)?;
        let reclaimed_bytes = guest.max(sys::footprint(process.pid)?);
        let (name, image, _pin) = self.save(&mut machine, None)?;
        drop(machine);
        if process.is_alive() {
            return Err(Error::Transient("a worker did not end".into()));
        }
        // Nothing is spent any more until the job goes on.
        self.change(|state| {
            let seen = self.shared.ledger_event(state)?;
            state.check(self.claim, now_unix_ms())?;
            let done = self.shared.model_done(state.job(&self.claim.job)?, None);
            let suspended = Event::Suspended {
                job: self.claim.job.clone(),
                epoch: self.claim.epoch,
                name,
                image,
                reclaimed_bytes,
            };
            Ok((
                done.into_iter().chain([suspended]).chain(seen).collect(),
                (),
            ))
        })
    }
}

/// Wait until everything below `dir` is on the disk. Returns how much space it takes.
pub(crate) fn sync_tree(dir: &Path) -> io::Result<u64> {
    let mut bytes = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let metadata = entry.metadata()?;
        bytes += metadata.blocks() * 512;
        if metadata.is_dir() {
            bytes += sync_tree(&entry.path())?;
        } else if metadata.is_file() {
            fs::File::open(entry.path())?.sync_all()?;
        }
    }
    sync_dir(dir)?;
    Ok(bytes)
}

/// C. What computations have resulted in.
impl Run<'_> {
    /// Have a command run that depends on nothing but files, or apply what it has
    /// resulted in before.
    fn compute(&self, machine: &Machine, argv: &Argv, purpose: Purpose) -> Result<()> {
        let branch = Some(&machine.identity).filter(|i| !i.may_commit());
        let is_on = self.state(|s| {
            let branch = branch.map(BranchIdentity::execution);
            s.rules.may_reuse(Knob::ReuseMemo, branch)
        });
        let mut policy = match is_on {
            true => self.policy(purpose),
            false => ReusePolicy::NoReuse,
        };
        let key = {
            let command = (
                self.shared.kernel,
                self.spec.heap_bytes,
                argv,
                &self.env,
                &self.spec.subject,
                &self.spec.premises,
            );
            let text = serde_json::to_vec(&command).map_err(io::Error::from)?;
            Sha256Digest::of(&text)
        };
        let start = Instant::now();
        let (memos, expected) = self.state(|state| {
            let costs = state.costs.get(&ReuseKind::Memo).copied();
            let memos = match policy {
                ReusePolicy::NoReuse => None,
                ReusePolicy::CostGated => state.memos.get(&key).cloned(),
            };
            (memos.unwrap_or_default(), costs.unwrap_or_default())
        });
        let lookup_us = micros(start);
        let start = Instant::now();
        let current = |path: &String| digest_inside(&machine.workspace, path);
        let files = Workspace::open(&machine.workspace)?;
        let is_valid = |memo: &Memo| {
            let mut reads = memo.reads.iter();
            // What the command writes blindly is not among its reads, but whether it
            // can depends on what is there. If not, it has to fail by itself.
            reads.all(|(path, digest)| current(path).is_ok_and(|now| now == *digest))
                && (memo.writes.keys()).all(|path| files.check_replaceable(path).is_ok())
        };
        let memo = match policy {
            ReusePolicy::CostGated => memos.iter().find(|m| is_valid(m)),
            ReusePolicy::NoReuse => None,
        };
        let uses = memo.map_or(0, |m| m.uses);
        let validate_us = micros(start);
        let costs = Costs {
            lookup_us,
            validate_us,
            ..expected.amortized(uses)
        };
        let validity = Validity {
            valid: usize::from(memo.is_some()),
            total: 1,
        };
        let rerun = memo.map_or(Rerun::default(), |m| {
            m.rerun.at_price(1, self.spec.step_cost_micro_usd)
        });
        let decision = decide(policy, purpose, validity, &costs, rerun);
        if let (Some(memo), Decision::Reuse) = (memo, decision) {
            self.fence(&machine.identity)?;
            let start = Instant::now();
            // What it is compared with has to start from the same files. Each reuse needs
            // this copy, so it is part of what that costs.
            let before = Scratch::new(self.shared, Some(&machine.workspace))?;
            let replayed = self.replay(memo, &machine.workspace).is_ok();
            if replayed {
                let measured = Costs {
                    lookup_us,
                    validate_us,
                    restore_us: micros(start),
                    record_us: 0,
                };
                let at_unix_ms = now_unix_ms();
                let reused = |state: &State| Event::Reused {
                    kind: ReuseKind::Memo,
                    // Others may have moved or replaced it since it was looked up.
                    used: state.memo_entry(&key, memo),
                    decision,
                    measured: Some(measured),
                    saved_us: net_saved_us(rerun, measured.total()),
                    at_unix_ms,
                };
                match self.record_reuse(Knob::ReuseMemo, reused, branch)? {
                    ReuseAction::Use => return Ok(()),
                    ReuseAction::Check => {
                        let ran = self.run_alone(machine, &before.0, argv)?;
                        // Only successful computations are stored, so failure disagrees.
                        let agrees = if ran.exit_code.is_some_and(|code| code != 0) {
                            false
                        } else {
                            let ran = succeeded(argv, ran)?;
                            Sha256Digest::of(&ran.output) == memo.output
                                && self.writes(&ran, &before.0)? == memo.writes
                        };
                        return self.canary(ReuseKind::Memo, agrees, |state| {
                            state
                                .memo_entry(&key, memo)
                                .map(|_| Event::MemoDropped(key))
                        });
                    }
                    ReuseAction::Recompute => policy = ReusePolicy::NoReuse,
                }
            }
            // Undo even a complete replay if a concurrent canary invalidated it.
            tree::remove(&machine.workspace)?;
            clone_tree(&before.0, &machine.workspace)?;
            if !replayed {
                self.record(Event::MemoDropped(key))?;
            }
        }
        let start = Instant::now();
        let ran = succeeded(argv, self.run_alone(machine, &machine.workspace, argv)?)?;
        let rerun = Rerun {
            time_us: micros(start),
            micro_usd: self.spec.step_cost_micro_usd,
        };
        let mut events = vec![Event::Reused {
            kind: ReuseKind::Memo,
            used: None,
            decision: Decision::FullRecompute,
            measured: None,
            saved_us: 0,
            at_unix_ms: now_unix_ms(),
        }];
        let mut pins = BlobPins {
            shared: self.shared,
            digests: Vec::new(),
        };
        if !ran.irregular && is_worth_recording(policy, &costs, rerun) {
            let start = Instant::now();
            let mut writes = BTreeMap::new();
            for path in &ran.writes {
                let digest = match read_inside(&machine.workspace, path) {
                    Ok(bytes) => Some(pins.put(&bytes)?),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.into()),
                };
                writes.insert(path.clone(), digest);
            }
            let memo = Memo {
                reads: ran.reads.iter().cloned().collect(),
                writes,
                output: pins.put(&ran.output)?,
                rerun,
                used_unix_ms: now_unix_ms(),
                uses: 0,
            };
            events.push(Event::MemoStored { key, memo });
            events.push(Event::Costed {
                kind: ReuseKind::Memo,
                measured: Costs {
                    record_us: micros(start),
                    ..expected
                },
            });
        }
        self.change(|_| Ok((events, ())))
    }

    /// Run a command in a machine that knows nothing of the job but the files in
    /// `workspace`, whatever comes of it.
    fn run_alone(&self, beside: &Machine, workspace: &Path, argv: &Argv) -> Result<Ran> {
        let identity = beside.identity.fork();
        self.admit(vec![identity.clone()])?;
        let worker = self.take(Some(self.spec.heap_bytes))?;
        let mut machine = self.hold(worker, workspace.into(), false, identity)?;
        let bind = Request::Bind(self.lease(&machine.identity)?);
        machine.worker().bind(&bind)?;
        self.exec(&mut machine, argv, false)
    }

    /// Digests of the files that a command has written.
    fn writes(&self, ran: &Ran, dir: &Path) -> Result<BTreeMap<String, Option<Sha256Digest>>> {
        let files = ran.writes.iter();
        let digests = files.map(|path| Ok((path.clone(), digest_inside(dir, path)?)));
        digests.collect()
    }

    /// Do to the files what a command has done before.
    fn replay(&self, memo: &Memo, workspace: &Path) -> io::Result<()> {
        let mut contents = Vec::new();
        for (path, digest) in &memo.writes {
            let bytes = digest.map(|d| self.shared.blobs.get(&d)).transpose()?;
            contents.push((path, bytes));
        }
        // The output is part of the result, even if nobody has asked for it here.
        self.shared.blobs.get(&memo.output)?;
        // The source of this job may have links where that of the other had files.
        let files = Workspace::open(workspace)?;
        for (path, bytes) in contents {
            match bytes {
                Some(bytes) => files.replace(path, &bytes)?,
                None => match files.unlink(path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                },
            }
        }
        Ok(())
    }
}

fn digest_inside(dir: &Path, path: &str) -> io::Result<Option<Sha256Digest>> {
    match read_inside(dir, path) {
        Ok(bytes) => Ok(Some(Sha256Digest::of(&bytes))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// B. What was tried before.
impl<'a> Run<'a> {
    /// A machine from where an attempt of an earlier job has started.
    fn branch_from(&self, id: &str) -> Result<Machine<'a>> {
        let image = self.state(|s| s.nodes.get(id).and_then(|n| n.image.clone()));
        let gone = || Error::Final(format!("the machine of node {id} was not kept"));
        self.restore(&image.ok_or_else(gone)?, self.root.clone(), Fit::Continue)
    }

    /// Commands that a result has to pass, which are run until one fails. Returns
    /// whether all have passed, or why it cannot be told. What the machine is for decides
    /// whether their order goes by what others have measured.
    fn check(
        &self,
        machine: &mut Machine,
        checks: &[Argv],
        purpose: Purpose,
        records: &mut BTreeMap<Sha256Digest, CheckRecord>,
    ) -> Result<(Verdict, String)> {
        for argv in self.state(|s| s.check_order(self.policy(purpose), checks)) {
            let ran = self.exec(machine, &argv, false)?;
            let record = records.entry(argv_digest(&argv)).or_default();
            record.runs = record.runs.saturating_add(1);
            record.total_us = record.total_us.saturating_add(ran.duration_us);
            match ran.exit_code {
                Some(0) => {}
                Some(code) => {
                    record.failures = record.failures.saturating_add(1);
                    let why = format!("{argv:?} has exited with {code}");
                    return Ok((Verdict::Failed, why));
                }
                None => {
                    let why = format!("{argv:?} has stopped: {:?}", ran.failure);
                    return Ok((Verdict::Undecided, why));
                }
            }
        }
        Ok((Verdict::Passed, String::new()))
    }

    /// Note how checks have gone, which decides their order for others. A clean room leaves
    /// nothing for them.
    fn record_checks(&self, records: BTreeMap<Sha256Digest, CheckRecord>) -> Result<()> {
        match self.spec.reuse {
            ReusePolicy::NoReuse => Ok(()),
            ReusePolicy::CostGated => self.record(Event::Checked(records)),
        }
    }

    /// Whether an artifact survives where earlier ones have failed. Returns why not. It is
    /// an error that may pass if that cannot be told.
    fn falsify(&self, artifact: &[u8]) -> Result<Option<String>> {
        if self.spec.reuse == ReusePolicy::NoReuse {
            return Ok(None);
        }
        let Some(subject) = &self.spec.subject else {
            return Ok(None);
        };
        // A machine of another kernel says nothing about this one, and must not run.
        let is_current = |state: &State, image: &String| {
            let image = state.images.get(image);
            image.is_some_and(|i| i.kernel == self.shared.kernel)
        };
        let oracles = self.state(|state| {
            let nodes = state.nodes.iter().filter(|(_, n)| {
                n.subject.as_ref() == Some(subject)
                    && n.premises == self.spec.premises
                    && n.verdict == Verdict::Failed
                    && state.is_shared(n)
                    && !n.check.is_empty()
            });
            let nodes = nodes.filter(|(_, n)| {
                let image = n.image.as_ref();
                image.is_some_and(|image| is_current(state, image))
            });
            let mut oracles: Vec<_> = nodes
                .filter_map(|(id, n)| Some((n.at_unix_ms, id.clone(), n.image.clone()?, n.clone())))
                .collect();
            for (.., node) in &mut oracles {
                // Older records do not have it, but perhaps their job is still known.
                let job = state.jobs.get(&node.job);
                let known = node.artifact.take();
                node.artifact = known.or_else(|| Some(job?.spec.artifact.clone()));
            }
            oracles.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
            // Several attempts can have started, and failed, at the same point.
            let mut seen = BTreeSet::new();
            oracles.retain(|(_, _, image, n)| {
                seen.insert((image.clone(), n.check.clone(), n.artifact.clone()))
            });
            oracles.truncate(MAX_ORACLES);
            oracles
        });
        for (_, id, image, node) in oracles {
            let identity = self.root.fork();
            self.admit(vec![identity.clone()])?;
            // If it takes more RAM than there is for it, this fails: it is not known
            // whether the artifact would, so it is not accepted.
            let mut machine = self.restore(&image, identity, Fit::Within)?;
            // Where the checks of that job look for it, whatever it is called here.
            let path = node.artifact.as_ref().unwrap_or(&self.spec.artifact);
            let placed = Workspace::open(&machine.workspace)?.place(path, artifact);
            placed.map_err(|e| match e.kind() {
                // Such as a link in its way. It is not known whether the artifact
                // would have failed, so it is not accepted.
                io::ErrorKind::PermissionDenied => Error::Final(format!(
                    "the artifact cannot be tried where node {id} has failed: {e}"
                )),
                _ => e.into(),
            })?;
            let mut records = BTreeMap::new();
            let (verdict, why) =
                self.check(&mut machine, &node.check, Purpose::Work, &mut records)?;
            match verdict {
                Verdict::Accepted | Verdict::Passed => {}
                Verdict::Failed => {
                    return Ok(Some(format!("it fails where node {id} has: {why}")));
                }
                // Nobody has seen it fail, so it is neither refused for good nor accepted.
                Verdict::Undecided => {
                    let why = format!("it cannot be told where node {id} has failed: {why}");
                    return Err(Error::Transient(why));
                }
            }
        }
        Ok(None)
    }

    /// Judge an artifact in a machine that knows nothing else. Returns why it is
    /// refused, if it is.
    fn verify(&self, artifact: &[u8]) -> Result<Option<String>> {
        debug_assert_eq!(self.policy(Purpose::Verifier), ReusePolicy::NoReuse);
        // The frozen byte comparison has the semantics of reading the named artifact.
        // Other harnesses need their own isolated implementation.
        if self.spec.verify.argv != ["cat", self.spec.artifact.as_str()] {
            // Such a job can only be from an older log. Another attempt would not help.
            return Err(Error::Final("no isolated harness for this verifier".into()));
        }
        // Before anything is spent on what cannot be shown to the verifier anyway.
        let expected = self.spec.verify.output.as_bytes();
        if !fits_verifier(artifact, expected) {
            // What is expected fits together with a copy of itself, so this is not one. Only
            // an older log can have a job for which that is not so.
            return match artifact == expected {
                true => Err(Error::Final("the verifier has no room for this job".into())),
                false => Ok(Some(format!(
                    "the artifact has {} bytes, for which the verifier has no room",
                    artifact.len()
                ))),
            };
        }
        let identity = self.root.fork();
        self.admit(vec![identity.clone()])?;
        let worker = self.take(Some(self.spec.heap_bytes))?;
        let mut machine = self.hold(worker, PathBuf::new(), false, identity.clone())?;
        self.fence(&identity)?;
        let timeout_ms = self.shared.charge_step(&self.jti, self.spec)?;
        let request = Request::Verify {
            lease: self.lease(&identity)?,
            artifact: artifact.into(),
            expected: expected.into(),
            timeout_ms,
            kernel: self.shared.kernel,
            directory: self
                .shared
                .dir("taps")
                .join(format!("verifier-{}", random_hex())),
        };
        let result = machine.worker().call(&request)?;
        self.fence(&identity)?;
        match result {
            crate::worker::Response::Verified {
                passed,
                digest,
                events,
            } if digest == Sha256Digest::of(artifact) && !events.is_empty() => {
                verify_tap_events(&events).map_err(|e| Error::Transient(e.to_string()))?;
                self.keep_log(&events)?;
                Ok((!passed).then(|| "the verifier got another output".into()))
            }
            _ => Err(Error::Transient(
                "missing or mismatched verifier evidence".into(),
            )),
        }
    }

    /// From the event that the job has waited for to a result.
    fn finish(&self, mut root: Machine<'a>) -> Result<()> {
        self.steps(&mut root, &self.spec.after, Purpose::Work)?;
        let artifact = if self.spec.branches.is_empty() {
            let mut records = BTreeMap::new();
            let checks = &self.spec.check;
            let checked = self.check(&mut root, checks, Purpose::Work, &mut records);
            self.record_checks(records)?;
            match checked? {
                (Verdict::Passed, _) => {}
                (Verdict::Undecided, why) => return Err(Error::Transient(why)),
                (_, why) => return Err(Error::Final(why)),
            }
            let artifact = self.artifact_of(&root)?;
            // The root is not needed any more, and there is room for others.
            drop(root);
            if let Some(why) = self.judge(&artifact)? {
                return Err(Error::Final(why));
            }
            artifact
        } else {
            self.explore(root)?
        };
        let mut pins = BlobPins {
            shared: self.shared,
            digests: Vec::new(),
        };
        let digest = pins.put(&artifact)?;
        // The evidence is on the disk before the result can be.
        fs::File::open(self.log_path())?.sync_all()?;
        // It has all that the job was charged for. A ledger that has less is not settled.
        self.change(|state| {
            let seen = self.shared.ledger_event(state)?;
            state.check(self.claim, now_unix_ms())?;
            let accepted = Event::Accepted {
                job: self.claim.job.clone(),
                epoch: self.claim.epoch,
                execution: self.claim.execution.clone(),
                artifact: digest,
            };
            Ok(([accepted].into_iter().chain(seen).collect(), ()))
        })
    }

    fn artifact_of(&self, machine: &Machine) -> Result<Vec<u8>> {
        let read = read_inside(&machine.workspace, &self.spec.artifact);
        read.map_err(|e| Error::Final(format!("there is no artifact: {e}")))
    }

    fn judge(&self, artifact: &[u8]) -> Result<Option<String>> {
        match self.falsify(artifact)? {
            Some(why) => Ok(Some(why)),
            None => self.verify(artifact),
        }
    }

    /// Try all branches, some at a time, until one leads to a result.
    fn explore(&self, mut root: Machine<'a>) -> Result<Vec<u8>> {
        // What has failed before under the same premises goes last.
        let has_failed = |branch: &Branch| {
            if branch.fresh || self.spec.reuse == ReusePolicy::NoReuse {
                return false;
            }
            let steps: Vec<Argv> = branch.steps.iter().map(|s| s.argv.clone()).collect();
            self.state(|state| {
                state.nodes.values().any(|n| {
                    n.verdict == Verdict::Failed
                        && state.is_shared(n)
                        && n.subject.is_some()
                        && n.subject == self.spec.subject
                        && n.premises == self.spec.premises
                        && n.steps == steps
                })
            })
        };
        let mut order: Vec<(bool, usize)> = (self.spec.branches.iter().enumerate())
            .map(|(n, branch)| (has_failed(branch), n))
            .collect();
        order.sort();
        let mut outcomes = Vec::new();
        let mut winner = None;
        for group in order.chunks(self.fanout) {
            let group: Vec<usize> = group.iter().map(|(_, n)| *n).collect();
            let mut tried = self.fork(&mut root, &group)?;
            for outcome in &mut tried {
                let Some(artifact) = &outcome.artifact else {
                    continue;
                };
                if let Some(accepted) = &winner {
                    // The verifier compares bytes, so what it says of the one that it has
                    // accepted holds for a copy, and nothing else can pass.
                    if artifact != accepted {
                        outcome.verdict = Verdict::Failed;
                        outcome.why = "the artifact is not the one that was accepted".into();
                    }
                    continue;
                }
                match self.judge(artifact) {
                    Ok(None) => {
                        outcome.verdict = Verdict::Accepted;
                        winner = outcome.artifact.clone();
                    }
                    Ok(Some(why)) => {
                        outcome.verdict = Verdict::Failed;
                        outcome.why = why;
                    }
                    Err(Error::Transient(why)) => {
                        outcome.verdict = Verdict::Undecided;
                        outcome.why = why;
                    }
                    Err(e) => return Err(e),
                }
            }
            outcomes.extend(tried);
            if winner.is_some() {
                break;
            }
        }
        let known: BTreeSet<_> = order.iter().filter(|(k, _)| *k).map(|(_, n)| *n).collect();
        self.remember(root, &outcomes, &known)?;
        winner.ok_or_else(|| {
            let whys = outcomes.iter().map(|o| format!("{}: {}", o.index, o.why));
            let whys: Vec<_> = whys.collect();
            let why = format!("no branch has led to a result: {}", whys.join("; "));
            match outcomes.iter().any(|o| o.verdict == Verdict::Undecided) {
                true => Error::Transient(why),
                false => Error::Final(why),
            }
        })
    }

    /// Run some branches at the same time, each in a process of its own.
    fn fork(&self, root: &mut Machine<'a>, group: &[usize]) -> Result<Vec<Outcome>> {
        let identities: Vec<_> = group.iter().map(|_| root.identity.fork()).collect();
        self.admit(identities.clone())?;
        // Of branches that share the RAM of the root.
        let mut workers = BTreeMap::new();
        for &n in group.iter().filter(|n| !self.spec.branches[**n].fresh) {
            workers.insert(n, self.take(None)?);
        }
        let pids: Vec<u32> = workers.values().map(|w| w.process().pid).collect();
        self.fence(&root.identity)?;
        let lease = self.lease(&root.identity)?;
        let ticket = match pids.is_empty() {
            true => None,
            false => Some(root.worker().offer(lease, pids)?),
        };
        let mut machines = Vec::new();
        let mut private = 0;
        for (&n, identity) in group.iter().zip(&identities) {
            let rules = &self.spec.branches[n].rules;
            if !rules.is_empty() {
                self.record(Event::Experiment {
                    execution: identity.execution().clone(),
                    rules: rules.clone(),
                })?;
            }
            let machine = match (workers.remove(&n), &ticket) {
                (Some(worker), Some(ticket)) => {
                    let workspace = self.shared.new_workspace();
                    let mut machine = self.hold(worker, workspace, true, identity.clone())?;
                    clone_tree(&root.workspace, &machine.workspace)?;
                    let adopt = Request::Adopt {
                        lease: self.lease(identity)?,
                        ticket: ticket.clone(),
                    };
                    private += machine.worker().bind(&adopt)?;
                    Some(machine)
                }
                // It starts in its own thread, since that takes longer.
                _ => None,
            };
            machines.push((n, identity, machine));
        }
        if ticket.is_some() {
            let lease = self.lease(&root.identity)?;
            root.worker().call(&Request::Withdraw { lease })?;
            self.shared.lock().last_fork = Some(ForkReport {
                branches: machines.iter().filter(|(.., m)| m.is_some()).count(),
                private_bytes: private,
            });
        }
        let outcomes: Vec<Result<Outcome>> = thread::scope(|scope| {
            let threads: Vec<_> = machines
                .into_iter()
                .map(|(n, identity, machine)| {
                    // `Scope::spawn` panics if the host has no thread left. A branch that
                    // cannot start gives its machine back, and those that run are waited for.
                    thread::Builder::new()
                        .spawn_scoped(scope, move || self.try_branch(n, identity, machine))
                })
                .collect();
            let joined = threads.into_iter().map(|thread| {
                let missing =
                    |e: io::Error| Error::Transient(format!("a branch did not start: {e}"));
                let panicked = |_| Err(Error::Transient("a branch has panicked".into()));
                let joined = |t: ScopedJoinHandle<'_, _>| t.join().unwrap_or_else(panicked);
                thread.map_err(missing).and_then(joined)
            });
            joined.collect()
        });
        let outcomes = outcomes.into_iter().collect::<Result<Vec<_>>>()?;
        let mut checks = BTreeMap::<Sha256Digest, CheckRecord>::new();
        for (key, new) in outcomes.iter().flat_map(|o| &o.checks) {
            checks.entry(*key).or_default().merge(new);
        }
        self.record_checks(checks)?;
        Ok(outcomes)
    }

    fn try_branch(
        &self,
        index: usize,
        identity: &BranchIdentity,
        machine: Option<Machine<'a>>,
    ) -> Result<Outcome> {
        let branch = &self.spec.branches[index];
        let purpose = match branch.fresh {
            true => Purpose::FreshHypothesis,
            false => Purpose::Work,
        };
        let mut checks = BTreeMap::new();
        let attempt = || {
            let mut machine = match machine {
                Some(machine) => machine,
                None => self.prepare(identity.clone(), purpose)?,
            };
            self.steps(&mut machine, &branch.steps, purpose)?;
            let (verdict, why) =
                self.check(&mut machine, &self.spec.check, purpose, &mut checks)?;
            let artifact = match verdict {
                Verdict::Passed => Some(self.artifact_of(&machine)?),
                _ => None,
            };
            Ok((verdict, why, artifact))
        };
        let result = attempt();
        let (verdict, why, artifact) = match result {
            Ok(result) => result,
            // What a command does wrong is the fault of the branch.
            Err(Error::Final(why)) => (Verdict::Failed, why, None),
            Err(Error::Transient(why)) => (Verdict::Undecided, why, None),
            // A machine that has crashed says nothing about the branch either.
            Err(Error::Worker(e @ WorkerError::Gone(_))) => {
                self.shared.fence(self.claim)?;
                (Verdict::Undecided, e.to_string(), None)
            }
            Err(e) => return Err(e),
        };
        Ok(Outcome {
            index,
            verdict,
            why,
            artifact,
            checks,
        })
    }

    /// Record what was tried, and keep the machine that it was tried from if somebody
    /// may want to go on from there.
    fn remember(
        &self,
        mut root: Machine,
        outcomes: &[Outcome],
        known: &BTreeSet<usize>,
    ) -> Result<()> {
        let is_open = |o: &&Outcome| {
            matches!(o.verdict, Verdict::Failed | Verdict::Undecided)
                && !self.spec.branches[o.index].fresh
        };
        let keeps = self.policy(Purpose::Work) == ReusePolicy::CostGated;
        let saved = match outcomes.iter().any(|o| is_open(&o)) && keeps {
            true => Some(self.save(&mut root, None)?),
            false => None,
        };
        drop(root);
        let (images, _pin) = match saved {
            Some((name, image, pin)) => (BTreeMap::from([(name, image)]), Some(pin)),
            None => (BTreeMap::new(), None),
        };
        self.change(|state| {
            let job = state.job(&self.claim.job)?;
            // Only what was seen to fail is evidence for others. A branch may have failed
            // before its checks, and those that have passed say nothing.
            let has_failed = |outcome: &Outcome, argv: &Argv| {
                let record = outcome.checks.get(&argv_digest(argv));
                record.is_some_and(|r| r.failures > 0)
            };
            let node = |outcome: &Outcome| {
                let image = images.iter().next().filter(|_| is_open(&outcome));
                Node {
                    job: self.claim.job.clone(),
                    epoch: self.claim.epoch,
                    parent: self.spec.from.clone(),
                    model: job.model.clone(),
                    subject: self.spec.subject.clone(),
                    premises: self.spec.premises.clone(),
                    steps: (self.spec.branches[outcome.index].steps.iter())
                        .map(|s| s.argv.clone())
                        .collect(),
                    check: (self.spec.check.iter())
                        .filter(|argv| has_failed(outcome, argv))
                        .cloned()
                        .collect(),
                    verdict: outcome.verdict,
                    why: outcome.why.clone(),
                    image: image.map(|(name, _)| name.clone()),
                    checkpoint: image.map(|(_, image)| image.ram),
                    at_unix_ms: now_unix_ms(),
                    artifact: Some(self.spec.artifact.clone()),
                }
            };
            let id = |o: &Outcome| format!("{}-{}-{}", self.claim.job, self.claim.epoch, o.index);
            let repeated = outcomes
                .iter()
                .filter(|o| o.verdict == Verdict::Failed && known.contains(&o.index));
            let event = Event::Nodes {
                nodes: outcomes.iter().map(|o| (id(o), node(o))).collect(),
                images: images.clone(),
                repeated: repeated.count() as u64,
            };
            Ok((vec![event], ()))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ivm_proto::VmId;

    use super::*;
    use crate::fleet::tests::{config, idle};
    use crate::rules::Range;
    use crate::spec::Verify;

    #[test]
    fn invalidation_between_lookup_and_recording_does_not_count_a_hit() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = config(tmp.path());
        let on = Range::exactly(1);
        config.rules = [(Knob::ReuseMemo, on), (Knob::ReusePrefix, on)].into();
        let fleet = idle(config);
        let shared = fleet.shared();
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let spec = JobSpec::new(TaskId::new("a").unwrap(), "out", verify);
        fleet.submit(spec.clone()).unwrap();
        let root = BranchIdentity::root(VmId::mint());
        let claim = Claim {
            job: spec.id.clone(),
            epoch: ivm_proto::Epoch::FIRST,
            execution: root.execution().clone(),
        };
        shared
            .record(Event::Started {
                job: claim.job.clone(),
                epoch: claim.epoch,
                root: root.clone(),
                expires_unix_ms: u64::MAX,
                model: None,
                verifier: None,
            })
            .unwrap();
        let run = Run {
            shared,
            spec: &spec,
            claim: &claim,
            root: &root,
            jti: String::new(),
            env: BTreeMap::new(),
            fanout: 1,
        };
        for (kind, knob) in [
            (ReuseKind::Prefix, Knob::ReusePrefix),
            (ReuseKind::Memo, Knob::ReuseMemo),
        ] {
            let hit = |_: &State| Event::Reused {
                kind,
                used: None,
                decision: Decision::Reuse,
                measured: None,
                saved_us: 1,
                at_unix_ms: now_unix_ms(),
            };
            assert_eq!(run.record_reuse(knob, hit, None).unwrap(), ReuseAction::Use);
            assert!(fleet.state().rules.may_reuse(knob, None));
            let failed = run.canary(kind, false, |_| None);
            assert!(matches!(failed, Err(Error::Transient(_))));
            let before = fleet.state().counters;
            assert_eq!(
                run.record_reuse(knob, hit, None).unwrap(),
                ReuseAction::Recompute
            );
            assert_eq!(fleet.state().counters, before);
        }
    }

    #[test]
    fn a_saturated_reuse_counter_requires_a_canary_on_every_hit() {
        for every in [2, 16] {
            for before in 0..64 {
                let counters = Counters {
                    state_reuses: before / 3,
                    state_partial: before / 3,
                    computations_reused: before - 2 * (before / 3),
                    ..Counters::default()
                };
                let expected = before % u64::from(every) == u64::from(every - 1);
                assert_eq!(
                    canary_due(&counters, every),
                    expected,
                    "{before} of {every}"
                );
            }
        }
        let max = u64::MAX;
        for (state_reuses, state_partial, computations_reused) in
            [(1, 0, max), (max, 0, 1), (0, max, 1)]
        {
            let mut counters = Counters {
                state_reuses,
                state_partial,
                computations_reused,
                ..Counters::default()
            };
            for _ in 0..32 {
                assert!(canary_due(&counters, 16));
                counters.computations_reused = counters.computations_reused.saturating_add(1);
            }
        }
    }

    #[test]
    fn boot_diagnostics_do_not_mask_setup_writes_on_the_stack() {
        let boot = vec![0; ivm_vmm::PAGE_SIZE];
        let mut fresh_boot = boot.clone();
        fresh_boot[42] = 1;
        let mut stored = boot.clone();
        let mut fresh = fresh_boot.clone();
        assert!(stacks_agree(&boot, &stored, &fresh_boot, &fresh));
        stored[42] = 2;
        assert!(!stacks_agree(&boot, &stored, &fresh_boot, &fresh));
        fresh[42] = 2;
        assert!(stacks_agree(&boot, &stored, &fresh_boot, &fresh));
        fresh[43] = 3;
        assert!(!stacks_agree(&boot, &stored, &fresh_boot, &fresh));
        assert!(!stacks_agree(&boot, &stored, &fresh_boot, &stored[1..]));
    }

    #[test]
    fn a_renewal_counts_only_once_it_is_on_the_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let fleet = idle(config(tmp.path()));
        let shared = fleet.shared();
        let id = TaskId::new("a").unwrap();
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let spec = JobSpec::new(id.clone(), "out", verify);
        let root = BranchIdentity::root(VmId::mint());
        let epoch = ivm_proto::Epoch::FIRST;
        // More than a third of the time is left, and less than half of it.
        let first = now_unix_ms() + shared.config.lease_ms / 5 * 2;
        let started = Event::Started {
            job: id.clone(),
            epoch,
            root: root.clone(),
            expires_unix_ms: first,
            model: None,
            verifier: None,
        };
        for event in [Event::Submitted(Box::new(spec.clone())), started] {
            shared.record(event).unwrap();
        }
        let claim = Claim {
            job: id.clone(),
            epoch,
            execution: root.execution().clone(),
        };
        let run = Run {
            shared,
            spec: &spec,
            claim: &claim,
            root: &root,
            jti: String::new(),
            env: BTreeMap::new(),
            fanout: 1,
        };
        let decided = || {
            let core = shared.lock();
            let tenure = core.state.jobs[&id].tenure.as_ref();
            tenure.unwrap().expires_unix_ms
        };
        thread::scope(|scope| {
            let stalled = shared.journal.stall();
            let renews = scope.spawn(|| run.fence(&root));
            let deadline = Instant::now() + Duration::from_secs(10);
            while decided() == first && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
            let is_decided = decided() > first;
            // Somebody else who finds it has to wait for it as well.
            let other = scope.spawn(|| run.fence(&root));
            thread::sleep(Duration::from_millis(100));
            let waits = !renews.is_finished() && !other.is_finished();
            let lease = run.lease(&root).map(|l| l.expires_unix_ms);
            drop(stalled);
            renews.join().unwrap().unwrap();
            other.join().unwrap().unwrap();
            assert!(is_decided && waits);
            assert_eq!(lease.unwrap(), first);
        });
        // Control: now it is there, and workers are told.
        assert_eq!(run.lease(&root).unwrap().expires_unix_ms, decided());
        assert!(decided() > first);
    }
}
