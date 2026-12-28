// SPDX-License-Identifier: Apache-2.0
//! Runs workers and verifiers, each in a domain of its own.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use ivm_devices::blobs::Blobs;
use ivm_devices::bus::Refusable;
use ivm_devices::gate::{
    BudgetView, Capabilities, Checkpoints, EvidenceLog, GatePort, Judgment, PurposeView, StateView,
    VerificationView,
};
use ivm_devices::{Bus, DoneGate, GuestMemoryMut, Shelf, VirtioTap, VirtioWag, VmRole};
use ivm_proto::wire::Writer;
use ivm_proto::{
    ActionableRefusal, AgentId, BranchIdentity, Epoch, ExecutionIdentity, Sha256Digest, TapEvent,
    TapEventKind, TaskId, Verdict, random_hex,
};

use crate::channel::{Command, Ending, deadline, millis};
use crate::domain::{self, Domain};
use crate::machine::{encode, new_vm};
use crate::ports::{EffectPort, SubmitPort};
use crate::snapshot::Snapshot;
use crate::supervisor::{Core, Listed};
use crate::task;

const LOG_SIZE: usize = 256;

pub(crate) enum Start {
    Fresh { strategy: u32 },
    Saved(Box<Snapshot>, BranchIdentity),
}

/// What a worker is to do, and as whom.
pub(crate) struct Job {
    pub(crate) task: String,
    pub(crate) epoch: Epoch,
    pub(crate) grant: String,
    pub(crate) purpose_version: u64,
    pub(crate) start: Start,
    pub(crate) may_park: bool,
    /// How often the kill switch had been pulled when this was ordered. If it is pulled once
    /// more, nothing of this happens any more.
    pub(crate) kills: u64,
}

/// How a worker went.
#[derive(Debug, Clone)]
pub struct Report {
    pub epoch: Epoch,
    pub grant: String,
    pub execution: String,
    /// Why it does not run any more.
    pub ending: Ending,
    /// What the guest has printed.
    pub output: String,
    /// What the host has seen it do, in a chain.
    pub events: Vec<TapEvent>,
    pub duration: Duration,
    /// The checkpoint that it went on from, if it did not start from nothing.
    pub from: Option<Sha256Digest>,
    /// Later checkpoints of it that could not be verified, and why. No machine was made of
    /// any of them.
    pub refused: Vec<(Sha256Digest, String)>,
}

/// The bus of one machine, its log, and its tools.
pub(crate) struct Host {
    pub(crate) bus: Bus,
    pub(crate) tap: VirtioTap,
    wag: Option<VirtioWag>,
    pub(crate) events: Vec<TapEvent>,
}

impl Host {
    pub(crate) fn new(bus: Bus, wag: Option<VirtioWag>) -> Self {
        let tap = VirtioTap::new(bus.identity().branch.vm().clone(), LOG_SIZE);
        Self {
            bus,
            tap,
            wag,
            events: Vec::new(),
        }
    }

    pub(crate) fn serve(
        &mut self,
        memory: &dyn GuestMemoryMut,
        frame: &[u8],
        capacity: usize,
    ) -> Result<Vec<u8>, u64> {
        let wag = self.wag.as_mut();
        let reply = self.bus.answer(memory, &mut self.tap, wag, frame, capacity);
        self.events.extend(self.tap.drain());
        reply
    }
}

fn identity(agent: &str, task: &str, epoch: Epoch, branch: BranchIdentity) -> ExecutionIdentity {
    ExecutionIdentity {
        agent: AgentId::new(agent).expect("it is well-formed"),
        task: TaskId::new(task).expect("names of tasks were checked"),
        epoch,
        branch,
    }
}

impl Core {
    /// Run a worker to its end, and say how it went.
    pub(crate) fn work(self: Arc<Self>, job: Job) -> Report {
        let started = Instant::now();
        let mut report = Report {
            epoch: job.epoch,
            grant: job.grant.clone(),
            execution: String::new(),
            ending: Ending::Failed(String::new()),
            output: String::new(),
            events: Vec::new(),
            duration: Duration::ZERO,
            from: None,
            refused: Vec::new(),
        };
        let task = job.task.clone();
        if let Err(error) = self.clone().try_work(job, started, &mut report) {
            report.ending = Ending::Failed(error.to_string());
        }
        report.duration = started.elapsed();
        self.note_ended(&task, &report);
        report
    }

    fn try_work(
        self: Arc<Self>,
        job: Job,
        started: Instant,
        report: &mut Report,
    ) -> io::Result<()> {
        // The limit is for all that it does, and its machine has to start in that time, too.
        let end = deadline(self.config.limits.worker);
        let branch = match &job.start {
            Start::Fresh { .. } => BranchIdentity::root(new_vm(VmRole::Worker)),
            Start::Saved(_, branch) => branch.clone(),
        };
        report.execution = branch.execution().as_str().into();
        // Dropped after the domain, so whoever is not in the list any more has no process.
        let _alive = self.alive(&report.execution);
        let (_listed, mut domain, shelf) = match self.initialize(&job, &branch, end, report) {
            Err(e) if e.kind() == io::ErrorKind::TimedOut && Instant::now() >= end => {
                report.ending = Ending::TimedOut;
                return Ok(());
            }
            initialized => initialized?,
        };
        let gate = self
            .books()
            .task(&job.task)
            .map_err(io::Error::other)?
            .gate
            .clone();
        self.provide_objective(&gate, &shelf)
            .map_err(io::Error::other)?;
        let pause = Arc::new(AtomicBool::new(false));
        let (checkpoints, mut host) = self
            .worker_host(&job, (started, end), branch.clone(), &gate, &shelf, &pause)
            .map_err(io::Error::other)?;

        // The domain counts in whole milliseconds, so less than one is nothing.
        let timeout_ms = millis(end.saturating_duration_since(Instant::now()));
        if timeout_ms == 0 {
            report.ending = Ending::TimedOut;
            return Ok(());
        }
        let mut command = match &job.start {
            Start::Fresh { strategy } => Command::Run {
                command: encode(&["work", &job.task, &strategy.to_string()])?,
                timeout_ms,
            },
            Start::Saved(..) => Command::Continue { timeout_ms },
        };
        let result = loop {
            let left = end.saturating_duration_since(Instant::now());
            let ran = domain.run(&command, left, &mut |memory, frame, capacity| {
                let reply = host.serve(memory, frame, capacity);
                (reply, pause.swap(false, SeqCst))
            });
            let stopped = match ran {
                Ok(stopped) => stopped,
                Err(error) => break Err(error),
            };
            report.output += &String::from_utf8_lossy(&stopped.output);
            report.ending = stopped.ending;
            let request = checkpoints
                .take()
                .filter(|_| report.ending == Ending::Paused);
            let Some(request) = request else {
                break Ok(());
            };
            let snapshots = self.dir.join("snapshots");
            let path = snapshots.join(random_hex());
            let left = end.saturating_duration_since(Instant::now());
            let id = match domain.save_within(&path, left) {
                Ok(id) => id,
                Err(_) if Instant::now() >= end => {
                    report.ending = Ending::TimedOut;
                    break Ok(());
                }
                Err(error) => break Err(error),
            };
            let label = Writer::new().text(&request.label).digest(&id).finish();
            host.tap.record(TapEventKind::Lifecycle, label);
            let snapshot = Snapshot {
                task: job.task.clone(),
                label: request.label,
                path,
                id,
                epoch: job.epoch,
                identity: branch.clone(),
                grant: job.grant.clone(),
                purpose_version: job.purpose_version,
                shelf: shelf.fork(),
            };
            // One that is too late can still be put back, but its worker has not paused: it
            // has run out of time, as is found below.
            match self.saved(snapshot, job.may_park.then_some(end), job.kills) {
                Ok(true) => break Ok(()),
                Ok(false) => {}
                Err(error) => break Err(error),
            }
            let left = end.saturating_duration_since(Instant::now());
            let timeout_ms = left.as_millis() as u64;
            // To save it has taken all the time that there was. The domain counts in whole
            // milliseconds, so less than one is nothing, too.
            if timeout_ms == 0 {
                report.ending = Ending::TimedOut;
                break Ok(());
            }
            command = Command::Continue { timeout_ms };
        };
        host.events.extend(host.tap.drain());
        report.events = host.events;
        result
    }

    /// Start a domain, and have its machine be what the job says. If that is not done by
    /// `end`, this fails because the time is over.
    fn initialize(
        self: &Arc<Self>,
        job: &Job,
        branch: &BranchIdentity,
        end: Instant,
        report: &mut Report,
    ) -> io::Result<(Listed, Domain, Shelf)> {
        let started = self.start_by(VmRole::Worker, Some(&job.task), job.kills, end);
        let (listed, mut domain) = started?;
        if job.may_park {
            // If the epoch has changed before it had a process, nobody has stopped it.
            self.check_current(&job.task, job.epoch)
                .map_err(io::Error::other)?;
        }
        let shelf = match &job.start {
            Start::Fresh { .. } => {
                domain.assume_by(branch.clone(), job.epoch, end)?;
                Shelf::new(self.store.clone())
            }
            // What it had on its shelf belongs to the state that it is in now.
            Start::Saved(snapshot, _) => self
                .load_verified(&mut domain, job, snapshot, branch, end, report)?
                .shelf
                .fork(),
        };
        Ok((listed, domain, shelf))
    }

    /// Load the machine that was asked for or, if its checkpoint is damaged or gone, the
    /// latest one before it that can be verified. Returns the one that was loaded.
    ///
    /// Each is verified here, all of it, before the domain gets it: a domain that says that
    /// it has loaded something may not have looked, or may be lying. If it cannot load what
    /// was intact, the file is looked at again: only if there is something wrong with that is
    /// an earlier one used. Whoever is gone for another reason stays so. No checkpoint is
    /// tried twice, so this has an end, and none is tried after `end`.
    fn load_verified(
        &self,
        domain: &mut Domain,
        job: &Job,
        requested: &Snapshot,
        branch: &BranchIdentity,
        end: Instant,
        report: &mut Report,
    ) -> io::Result<Snapshot> {
        let mut snapshot = requested.clone();
        loop {
            if Instant::now() >= end {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let verify = || domain::verify(self.launcher.format(), &snapshot.path, snapshot.id);
            let damage = match verify() {
                Err(damage) => damage,
                Ok(()) => {
                    let (path, id) = (&snapshot.path, snapshot.id);
                    let loaded = domain.load_by(path, id, branch.clone(), job.epoch, end);
                    let Err(error) = loaded else {
                        report.from = Some(id);
                        return Ok(snapshot);
                    };
                    match verify() {
                        Err(damage) => damage,
                        Ok(()) => return Err(error),
                    }
                }
            };
            report.refused.push((snapshot.id, damage.to_string()));
            let earlier = self.earlier(&snapshot, job.may_park);
            snapshot = earlier.map_err(io::Error::other)?.ok_or_else(|| {
                io::Error::other(format!("no checkpoint is left that is intact: {damage}"))
            })?;
        }
    }

    /// Let a worker have the objective, which is the only thing that it gets from others. It
    /// must not run without that, or with anything else instead.
    pub(crate) fn provide_objective(&self, gate: &DoneGate, shelf: &Shelf) -> Refusable<()> {
        let objective = gate.state().purpose.objective;
        let unreadable = |why: String| {
            ActionableRefusal::unmeasurable(format!("the objective cannot be read: {why}"))
        };
        let contents = self.store.get(&objective);
        let contents = contents.map_err(|e| unreadable(e.to_string()))?;
        let provided = shelf.put(&contents, objective.media_type.clone())?;
        match provided == objective {
            true => Ok(()),
            false => Err(unreadable(format!("it is {}", provided.sha256))),
        }
    }

    /// For a worker that has `started`, and whose time is over at `end`.
    fn worker_host(
        self: &Arc<Self>,
        job: &Job,
        (started, end): (Instant, Instant),
        branch: BranchIdentity,
        gate: &DoneGate,
        shelf: &Shelf,
        pause: &Arc<AtomicBool>,
    ) -> Result<(Checkpoints, Host), ivm_devices::TopologyViolation> {
        let mut wag = VirtioWag::new(self.ledger.clone(), &job.grant);
        for service in &self.config.services {
            let (core, service) = (self.clone(), service.clone());
            let (task, epoch, grant) = (job.task.clone(), job.epoch, job.grant.clone());
            let (kills, name) = (job.kills, service.name().to_owned());
            wag.register(&name, service.policy(), move |payload| {
                core.perform(&*service, (&task, epoch, &grant), kills, end, payload)
            });
            // What missions have in them are bytes that the operator has chosen.
            wag.accept(&name, ivm_proto::MediaType::octets(), |_| Ok(()));
        }
        let me = identity("worker", &job.task, job.epoch, branch);
        let mut bus = Bus::new(VmRole::Worker, me, gate.clone());
        let checkpoints = {
            let pause = pause.clone();
            Checkpoints::pausing(move || pause.store(true, SeqCst))
        };
        bus.insert(Blobs(shelf.clone()))?;
        bus.insert(PurposeView(gate.clone()))?;
        bus.insert(StateView(gate.clone()))?;
        bus.insert(BudgetView)?;
        bus.insert(EvidenceLog::new(shelf.clone()))?;
        bus.insert(VerificationView(gate.clone()))?;
        bus.insert(checkpoints.clone())?;
        bus.insert(EffectPort {
            core: self.clone(),
            task: job.task.clone(),
            purpose_version: job.purpose_version,
            shelf: shelf.clone(),
            tools: Capabilities(shelf.clone()),
            end,
        })?;
        bus.insert(SubmitPort {
            core: self.clone(),
            task: job.task.clone(),
            gate: gate.clone(),
            port: GatePort::submitting(gate.clone(), shelf.clone()),
            grant: job.grant.clone(),
            started,
            kills: job.kills,
            end,
        })?;
        Ok((checkpoints, Host::new(bus, Some(wag))))
    }

    /// Have a verifier look at a candidate. Whatever goes wrong, the verdict is then that
    /// nobody knows. If the kill switch was pulled since there were `kills`, nobody looks.
    ///
    /// [`Limits::verifier`](crate::Limits::verifier) is for all of it: for what the host has
    /// to compute first, for the start of the machine, and for what that does.
    pub(crate) fn judge(
        self: &Arc<Self>,
        name: &str,
        gate: &DoneGate,
        ticket: &Sha256Digest,
        kills: u64,
    ) {
        // If there is no verdict at all, the gate has refused, for instance because the
        // epoch has changed meanwhile, or everything was stopped.
        let _ = self.try_judge(name, gate, ticket, kills);
    }

    fn try_judge(
        self: &Arc<Self>,
        name: &str,
        gate: &DoneGate,
        ticket: &Sha256Digest,
        kills: u64,
    ) -> Refusable<()> {
        let end = deadline(self.config.limits.verifier);
        self.check_since(kills)?;
        let oracle = task::oracle();
        let opened = gate.begin(ticket, oracle.digest())?;
        let candidate = &opened.candidate;
        // An experience says what the attempt has cost, and is sealed. If that cannot be
        // found out, there is none, and not one that says that it was free.
        let attempt = self.attempt_of(name, candidate.attempt.as_str())?;
        let cost_micro_usd = self.cost_of(&attempt.grant)?;
        let artifact = self.store.get(&candidate.artifact);
        let artifact = artifact.map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
        let purpose = gate.state().purpose;
        let solution = self.mission(&purpose)?.solution_while(&purpose, || {
            Instant::now() < end && self.check_since(kills).is_ok()
        });
        // If it was given up because everything was stopped, nobody looks.
        self.check_since(kills)?;
        let case = solution.map(|solution| task::case(opened.nonce, &artifact, &solution));
        let encoded = case.as_ref().map(|case| case.encode());
        let examined = match &encoded {
            Some(Some(encoded)) => {
                let oracle = oracle.encode();
                self.examine(name, gate, &opened, &oracle, encoded, (kills, end))
            }
            // One that is too long is not examined, rather than another one instead.
            Some(None) => Err(io::Error::other("the case is too long for a verifier")),
            None => Ok((Ending::TimedOut, Vec::new())),
        };
        // Neither does anything count of which the evidence cannot be kept.
        let examined = examined.and_then(|(ending, events)| -> io::Result<_> {
            Ok((ending, serde_json::to_vec(&events)?))
        });
        let (ending, events) = match examined {
            Ok(done) => done,
            Err(error) => (Ending::Failed(error.to_string()), b"[]".to_vec()),
        };
        let verdict = match (&ending, &case) {
            // Without a finding, this attempt says nothing, and that is noted, too.
            (Ending::PoweredOff, Some(case)) if gate.powered_off(&opened).is_ok() => {
                oracle.judge(case).verdict()
            }
            _ => Verdict::Unmeasurable,
        };
        let evidence = Writer::new()
            .digest(&self.kernel)
            .bytes(&oracle.encode())
            .bytes(encoded.flatten().as_deref().unwrap_or_default())
            .bytes(&events)
            .finish();
        gate.conclude(
            &opened,
            Judgment {
                verdict,
                reason: format!("compared in an isolated machine, {ending:?}"),
                evidence,
                agent: AgentId::new("worker").expect("it is well-formed"),
                parent: None,
                before: self.kernel,
                after: candidate.artifact.sha256,
                duration_us: attempt.duration_us,
                cost_micro_usd,
            },
        )?;
        Ok(())
    }

    /// Nothing of this happens if the kill switch was pulled since there were `kills`, and
    /// all of it has to be done by `end`.
    fn examine(
        self: &Arc<Self>,
        name: &str,
        gate: &DoneGate,
        case: &ivm_devices::gate::Case,
        oracle: &[u8],
        encoded: &[u8],
        (kills, end): (u64, Instant),
    ) -> io::Result<(Ending, Vec<TapEvent>)> {
        let started = self.start_by(VmRole::Verifier, Some(name), kills, end);
        let (_listed, mut domain) = match started {
            Err(e) if e.kind() == io::ErrorKind::TimedOut && Instant::now() >= end => {
                return Ok((Ending::TimedOut, Vec::new()));
            }
            started => started?,
        };
        let branch = BranchIdentity::root(new_vm(VmRole::Verifier));
        let epoch = case.candidate.epoch;
        let me = identity("verifier", name, epoch, branch.clone());
        let mut bus = Bus::new(VmRole::Verifier, me, gate.clone());
        bus.insert(GatePort::judging(gate.clone()))
            .map_err(io::Error::other)?;
        let mut host = Host::new(bus, None);
        let (oracle, encoded) = (oracle.to_vec(), encoded.to_vec());
        // Only now, when all that takes time is done: what is left of it is all that there is.
        let timeout = end.saturating_duration_since(Instant::now());
        // The domain counts in whole milliseconds, so less than one is nothing.
        let timeout_ms = millis(timeout);
        if timeout_ms == 0 {
            return Ok((Ending::TimedOut, Vec::new()));
        }
        let command = Command::Judge {
            identity: branch,
            epoch,
            oracle,
            case: encoded,
            timeout_ms,
        };
        let stopped = domain.run(&command, timeout, &mut |memory, frame, capacity| {
            (host.serve(memory, frame, capacity), false)
        })?;
        // The domain has counted from when it got the command, which is later.
        let ending = domain::ended_by(stopped.ending, Instant::now(), end);
        let mut events = host.events;
        events.extend(stopped.events);
        Ok((ending, events))
    }
}
