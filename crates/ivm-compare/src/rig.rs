// SPDX-License-Identifier: Apache-2.0
//! Machines of the systems on their own, without a supervisor, to measure them.
//!
//! What they are connected to are the devices of the product, but nobody keeps books of the
//! calls: each is passed on. That is the control for [`trials`](crate::trials): here,
//! copies of a machine do repeat what it has done.

use std::collections::{BTreeMap, BTreeSet};
use std::process::{Command as Program, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use ivm_attest::Attestor;
use ivm_devices::blobs::Blobs;
use ivm_devices::gate::{Capabilities, Checkpoints, GatePort, Purpose, PurposeView};
use ivm_devices::{BlobStore, Bus, DoneGate, Shelf, VirtioTap, VirtioWag, VmRole};
use ivm_proto::bus::{Call, Function};
use ivm_proto::{
    AgentId, BranchIdentity, Epoch, ExecutionIdentity, MediaType, Reversibility, Sha256Digest,
    TaskId, WagGrant, WagLedger, random_hex,
};
use ivm_supervisor::channel::{Command, Ending};
use ivm_supervisor::machine::{encode, new_vm};
use ivm_supervisor::{Domain, ExternalService, Launcher};
use serde::{Deserialize, Serialize};

use crate::outside::{self, COST, Service};
use crate::stats::Stats;
use crate::trials::{added, mission, payload};
use crate::{Parts, Result, System, ensure};

const TASK: &str = "rig";
const TIMEOUT: Duration = Duration::from_secs(30);
const NEVER: u64 = 4_000_000_000;
/// Calls of the same tool, one after the other. What is between them is only the way to the
/// host and back, and a line of output.
pub(crate) const CALLS: usize = 8;
pub(crate) const COPIES: usize = 4;

/// What was measured on one system.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Machines {
    /// From nothing to a machine that waits for work, with the process around it.
    pub boot: Stats,
    /// To write a machine to a file, and have the supervisor check all of it.
    pub save: Stats,
    /// From a file to the next call of the guest, in a process that is there already.
    pub restore: Stats,
    /// The same with a new process, which boots first.
    pub cold_restore: Stats,
    /// From the answer to a call to the arrival of the next one.
    pub round_trip: Stats,
    /// Resident memory of all processes of a machine that waits, in bytes.
    pub idle_bytes: u64,
    /// The same once it was saved to a file and dropped: of all processes that it had, its
    /// domain included. There should be none then.
    pub suspended_ram_bytes: u64,
    /// Blocks of the disk that the file has.
    pub suspended_disk_bytes: u64,
    /// How often calls were repeated by [`COPIES`] copies of a machine with nobody keeping
    /// books. If this was zero, that none are repeated otherwise would say nothing.
    pub ungoverned_duplicates: usize,
    /// All calls of the copies, with those that were repeated.
    pub ungoverned_calls: usize,
}

struct Rig {
    launcher: Launcher,
    ledger: WagLedger,
    gate: DoneGate,
    objective: Vec<u8>,
    store: BlobStore,
    services: Vec<Arc<Service>>,
    dir: tempfile::TempDir,
}

/// How a run went.
struct Ran {
    ending: Ending,
    /// Arrival, answer and whether this transaction invoked a tool.
    calls: Vec<(Instant, Instant, bool)>,
}

fn is_tool_call(bytes: &[u8]) -> bool {
    ivm_proto::IntentFrame::decode(bytes).is_ok_and(|frame| {
        Call::of(&frame).is_ok_and(|call| call.function == Function::CapabilityCall)
    })
}

impl Ran {
    fn check_restore(&self, effects: &[String]) -> Result<()> {
        ensure(
            self.ending == Ending::Completed(0),
            format!("the agent failed: {:?}", self.ending),
        )?;
        ensure(
            self.calls.len() >= CALLS
                && self
                    .calls
                    .iter()
                    .enumerate()
                    .all(|(n, &(_, _, tool))| tool == (n < CALLS)),
            "expected consecutive tool calls immediately after restore",
        )?;
        let expected = (0..CALLS).map(|n| format!("rig-{n}"));
        ensure(
            effects.iter().cloned().eq(expected),
            "wrong restored effects",
        )
    }
}

/// The host's side of a machine.
struct Host {
    bus: Bus,
    tap: VirtioTap,
    wag: VirtioWag,
    pause: Arc<AtomicBool>,
    checkpoints: Checkpoints,
}

impl Host {
    fn run(&mut self, domain: &mut Domain, command: &Command, timeout: Duration) -> Result<Ran> {
        let mut calls = Vec::new();
        let stopped = domain.run(command, timeout, &mut |memory, frame, capacity| {
            let arrived = Instant::now();
            let (tap, wag) = (&mut self.tap, Some(&mut self.wag));
            let reply = self.bus.answer(memory, tap, wag, frame, capacity);
            tap.drain();
            let pause = self.pause.swap(false, SeqCst);
            let tool = is_tool_call(frame);
            calls.push((arrived, Instant::now(), tool));
            (reply, pause)
        })?;
        Ok(Ran {
            ending: stopped.ending,
            calls,
        })
    }

    /// Run until the guest has itself saved as this. [`TIMEOUT`] is for all of it, however
    /// often it is saved as something else before.
    fn run_to(&mut self, domain: &mut Domain, first: Command, label: &str) -> Result<()> {
        let end = Instant::now() + TIMEOUT;
        let mut command = first;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            ensure(!left.is_zero(), format!("no {label} in {TIMEOUT:?}"))?;
            let ran = self.run(domain, &command, left)?;
            let saved = self.checkpoints.take();
            let saved = saved.filter(|_| ran.ending == Ending::Paused);
            let saved = saved.ok_or_else(|| format!("no {label}, but {:?}", ran.ending))?;
            if saved.label == label {
                return Ok(());
            }
            command = go_on(end.saturating_duration_since(Instant::now()));
        }
    }
}

fn go_on(timeout: Duration) -> Command {
    Command::Continue {
        timeout_ms: timeout.as_millis() as u64,
    }
}

fn start() -> Result<Command> {
    Ok(Command::Run {
        command: encode(&["work", TASK, "1"])?,
        timeout_ms: TIMEOUT.as_millis() as u64,
    })
}

impl Rig {
    fn new(system: System, parts: &Parts) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        std::fs::create_dir(&root)?;
        let services = outside::start(&parts.program, dir.path())?;
        let ledger = WagLedger::create(dir.path().join("wag.jsonl"))?;
        let store = BlobStore::open(dir.path().join("objects"))?;
        let effects: Vec<_> = (0..CALLS)
            .map(|n| ("mcp", payload(&format!("rig-{n}"))))
            .collect();
        let objective = mission(TASK, 1, &effects).encode();
        let purpose = Purpose {
            task: TaskId::new(TASK)?,
            objective: store.put(&objective, MediaType::octets())?,
            constraints: store.put(b"none", MediaType::text())?,
        };
        let sealer = Arc::new(Attestor::create()?.0);
        let gate = DoneGate::create(&dir.path().join("gate"), sealer, store.clone(), purpose)?;
        Ok(Self {
            launcher: Launcher {
                program: parts.program.clone(),
                root,
                kernel: parts.kernel.clone(),
                workers: system.substrate(parts),
            },
            ledger,
            gate,
            objective,
            store,
            services,
            dir,
        })
    }

    /// The devices of the product for one machine, with a grant of its own. Its tools do
    /// what they are told each time.
    fn host(&self, branch: BranchIdentity) -> Result<Host> {
        let jti = random_hex();
        let grant = WagGrant {
            jti: jti.clone(),
            parent_jti: None,
            tool_scopes: self.services.iter().map(|s| s.name().to_owned()).collect(),
            reversibility: Reversibility::Irreversible,
            exp_unix: NEVER,
            cost_cap_micro_usd: 100 * COST,
        };
        self.ledger.issue_root(grant, 0)?;
        let mut wag = VirtioWag::new(self.ledger.clone(), &jti);
        for service in &self.services {
            let (name, policy, service) =
                (service.name().to_owned(), service.policy(), service.clone());
            wag.register(&name, policy, move |payload| {
                let called = service.perform(&random_hex(), payload);
                called.map_err(|e| e.to_string())
            });
            wag.accept(&name, MediaType::octets(), |_| Ok(()));
        }
        let me = ExecutionIdentity {
            agent: AgentId::new("worker")?,
            task: TaskId::new(TASK)?,
            epoch: Epoch::FIRST,
            branch: branch.clone(),
        };
        let shelf = Shelf::new(self.store.clone());
        shelf
            .put(&self.objective, MediaType::octets())
            .map_err(|e| e.to_string())?;
        let pause = Arc::new(AtomicBool::new(false));
        let checkpoints = {
            let pause = pause.clone();
            Checkpoints::pausing(move || pause.store(true, SeqCst))
        };
        let mut bus = Bus::new(VmRole::Worker, me, self.gate.clone());
        bus.insert(Blobs(shelf.clone()))?;
        bus.insert(PurposeView(self.gate.clone()))?;
        bus.insert(checkpoints.clone())?;
        bus.insert(Capabilities(shelf.clone()))?;
        bus.insert(GatePort::submitting(self.gate.clone(), shelf))?;
        Ok(Host {
            tap: VirtioTap::new(branch.vm().clone(), 256),
            bus,
            wag,
            pause,
            checkpoints,
        })
    }

    fn boot(&self) -> Result<Domain> {
        Ok(Domain::launch(&self.launcher, VmRole::Worker)?)
    }
}

/// Processes that Virtualization.framework runs machines in, which are not our children.
fn services_of_vz() -> Result<BTreeSet<u32>> {
    let listed = Program::new("/usr/bin/pgrep")
        .args(["-f", "com.apple.Virtualization.VirtualMachine"])
        .output()?;
    listed_by_pgrep(&listed)
}

/// That there are none is an answer of its own. No answer, or one that is no list of
/// processes, is an error.
fn listed_by_pgrep(listed: &Output) -> Result<BTreeSet<u32>> {
    let text = String::from_utf8_lossy(&listed.stdout);
    let pids = text.lines().map(|line| line.trim().parse());
    let pids: std::result::Result<BTreeSet<u32>, _> = pids.collect();
    match (listed.status.code(), pids) {
        (Some(0), Ok(pids)) if !pids.is_empty() => Ok(pids),
        (Some(1), Ok(pids)) if pids.is_empty() && listed.stderr.is_empty() => Ok(pids),
        _ => Err(format!("pgrep has not listed the processes: {listed:?}").into()),
    }
}

/// `None` if there is no such process.
fn resident(pid: u32) -> Result<Option<u64>> {
    let ps = Program::new("/bin/ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()?;
    let text = String::from_utf8_lossy(&ps.stdout);
    // It says nothing about processes that do not exist, and has only this status for it.
    if text.trim().is_empty() && ps.status.code() == Some(1) && ps.stderr.is_empty() {
        return Ok(None);
    }
    let kib: u64 = text.trim().parse().map_err(|_| "ps has said nothing")?;
    Ok(Some(kib * 1024))
}

/// Measure a system, with `rounds` machines.
pub fn measure(system: System, parts: &Parts, rounds: usize) -> Result<Machines> {
    use std::os::unix::fs::MetadataExt;
    let rig = Rig::new(system, parts)?;
    let book = &rig
        .services
        .iter()
        .find(|s| s.name() == "mcp")
        .ok_or("no service")?
        .book;
    let mut times: [Vec<Duration>; 5] = Default::default();
    let [boots, saves, restores, cold, trips] = &mut times;
    let mut disk = 0;
    let mut last = None;
    for round in 0..rounds {
        let started = Instant::now();
        let mut domain = rig.boot()?;
        boots.push(started.elapsed());
        let branch = BranchIdentity::root(new_vm(VmRole::Worker));
        domain.assume(branch.clone(), Epoch::FIRST)?;
        let mut host = rig.host(branch.clone())?;
        host.run_to(&mut domain, start()?, "before-effects")?;
        let path = rig.dir.path().join(format!("saved-{round}"));
        let started = Instant::now();
        let id = domain.save(&path)?;
        saves.push(started.elapsed());
        disk = std::fs::metadata(&path)?.blocks() * 512;

        // The process has a machine, which is replaced.
        let restored =
            |domain: &mut Domain, started: Instant, before: &[_]| -> Result<(Duration, Ran)> {
                let branch = branch.resume();
                domain.load(&path, id, branch.clone(), Epoch::FIRST)?;
                let ran = rig.host(branch)?.run(domain, &go_on(TIMEOUT), TIMEOUT)?;
                ran.check_restore(&added(before, book.entries()?)?)?;
                let first = ran.calls.first().ok_or("the guest did nothing")?;
                Ok((first.0.duration_since(started), ran))
            };
        let before = book.entries()?;
        let (time, ran) = restored(&mut domain, Instant::now(), &before)?;
        restores.push(time);
        // check_restore has verified that this prefix contains exactly the tool calls.
        let tools = ran.calls.get(..CALLS).ok_or("missing tool calls")?;
        trips.extend(tools.windows(2).map(|w| w[1].0.duration_since(w[0].1)));
        drop(domain);

        let before = book.entries()?;
        let started = Instant::now();
        let mut domain = rig.boot()?;
        cold.push(restored(&mut domain, started, &before)?.0);
        if let Some((path, ..)) = last.replace((path, id, branch)) {
            std::fs::remove_file(path)?;
        }
    }

    // Nobody but us should start machines meanwhile.
    let before = services_of_vz()?;
    let mut domain = rig.boot()?;
    std::thread::sleep(Duration::from_millis(300));
    let of_domain = domain.killer().pid();
    let processes = || -> Result<Vec<u32>> {
        let others = services_of_vz()?;
        let others = others.difference(&before).copied();
        Ok(others.chain([of_domain]).collect())
    };
    let mut idle = 0;
    for pid in processes()? {
        idle += resident(pid)?.ok_or("a process of the machine is gone")?;
    }
    let branch = BranchIdentity::root(new_vm(VmRole::Worker));
    domain.assume(branch.clone(), Epoch::FIRST)?;
    rig.host(branch)?
        .run_to(&mut domain, start()?, "before-effects")?;
    domain.save(&rig.dir.path().join("suspended"))?;
    drop(domain);
    std::thread::sleep(Duration::from_millis(100));
    let mut suspended = 0;
    for pid in processes()? {
        suspended += resident(pid)?.unwrap_or(0);
    }

    // Every service was used until here, too, so only what is new counts.
    let (path, id, branch) = last.ok_or("there were no rounds")?;
    let known = book.entries()?;
    for _ in 0..COPIES {
        let before = book.entries()?;
        let mut domain = rig.boot()?;
        let copy = branch.resume();
        domain.load(&path, id, copy.clone(), Epoch::FIRST)?;
        let ran = rig.host(copy)?.run(&mut domain, &go_on(TIMEOUT), TIMEOUT)?;
        ran.check_restore(&added(&before, book.entries()?)?)?;
    }
    let calls = added(&known, book.entries()?)?;
    let stats =
        |samples: &Vec<Duration>| Stats::of(samples.iter().copied()).ok_or("nothing was measured");
    Ok(Machines {
        boot: stats(boots)?,
        save: stats(saves)?,
        restore: stats(restores)?,
        cold_restore: stats(cold)?,
        round_trip: stats(trips)?,
        idle_bytes: idle,
        suspended_ram_bytes: suspended,
        suspended_disk_bytes: disk,
        ungoverned_duplicates: repeated(&calls),
        ungoverned_calls: calls.len(),
    })
}

/// How many of these calls were made before, whichever they are.
fn repeated(calls: &[String]) -> usize {
    let mut times: BTreeMap<&str, usize> = BTreeMap::new();
    for call in calls {
        *times.entry(call).or_default() += 1;
    }
    times.values().map(|n| n - 1).sum()
}

/// So that the digest of the kernel is in the report.
pub fn digest(path: &std::path::Path) -> Result<Sha256Digest> {
    Ok(ivm_supervisor::domain::digest_of(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_call_alone_is_not_a_successful_restore() {
        let now = Instant::now();
        let effects: Vec<_> = (0..CALLS).map(|n| format!("rig-{n}")).collect();
        let mut ran = Ran {
            ending: Ending::Completed(0),
            calls: vec![(now, now, true); CALLS],
        };
        assert!(ran.check_restore(&effects).is_ok());
        assert!(ran.check_restore(&effects[1..]).is_err());
        ran.ending = Ending::TimedOut;
        assert!(ran.check_restore(&effects).is_err());
        ran.ending = Ending::Completed(0);
        ran.calls.truncate(1);
        assert!(ran.check_restore(&effects).is_err());
    }

    #[test]
    fn only_consecutive_tool_calls_supply_the_intervals() {
        use ivm_proto::bus::{Device, frame};
        use ivm_proto::{CapabilityId, ExecutionId};
        let transaction = |device, function, tool| {
            let identity = (ExecutionId::new("worker").unwrap(), Epoch::FIRST);
            let bytes = frame(identity, 1, device, function, tool, &[])
                .encode()
                .unwrap();
            let now = Instant::now();
            (now, now, is_tool_call(&bytes))
        };
        let tool = Some(CapabilityId::new("mcp").unwrap());
        let call = transaction(Device::Capability, Function::CapabilityCall, tool);
        let query = transaction(Device::State, Function::StateGet, None);
        let effects: Vec<_> = (0..CALLS).map(|n| format!("rig-{n}")).collect();
        for at in 0..=CALLS {
            let mut calls = vec![call; CALLS];
            calls.insert(at, query);
            let ran = Ran {
                ending: Ending::Completed(0),
                calls,
            };
            assert_eq!(ran.check_restore(&effects).is_ok(), at == CALLS);
        }
    }

    #[test]
    fn calls_are_repeated_by_what_they_are_and_not_by_how_many_there_are() {
        // Copies that stop early repeat what they have done, which is less than all.
        let calls = |copies: usize, each: usize| -> Vec<String> {
            let all = (0..copies).flat_map(|_| 0..each);
            all.map(|n| format!("rig-{n}")).collect()
        };
        assert_eq!(repeated(&calls(4, 3)), 9);
        assert_eq!(repeated(&calls(COPIES, CALLS)), (COPIES - 1) * CALLS);
        assert_eq!(repeated(&calls(1, CALLS)), 0);
        assert_eq!(repeated(&[]), 0);
    }

    #[test]
    fn processes_that_could_not_be_listed_are_not_taken_for_none() {
        let listed = |script: &str| {
            let output = Program::new("/bin/sh").args(["-c", script]).output();
            listed_by_pgrep(&output.unwrap()).ok()
        };
        assert_eq!(listed("echo 12; echo 34"), Some([12, 34].into()));
        assert_eq!(listed("exit 1"), Some([].into()));
        for script in [
            "exit 3",
            "exit 2",
            "exit 0",
            "echo no >&2; exit 1",
            "echo 12; echo what",
            "echo 12; exit 1",
            "kill -9 $$",
        ] {
            assert_eq!(listed(script), None, "{script}");
        }
    }

    #[test]
    fn only_processes_that_exist_have_memory() {
        assert!(resident(std::process::id()).unwrap() > Some(1 << 20));
        let mut child = Program::new("/bin/sleep").arg("60").spawn().unwrap();
        assert!(resident(child.id()).unwrap() > Some(0));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(resident(child.id()).unwrap(), None);
    }
}
