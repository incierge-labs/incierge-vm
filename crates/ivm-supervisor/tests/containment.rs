// SPDX-License-Identifier: Apache-2.0
//! The controller is in a machine of its own, next to all others, and the supervisor stays
//! in charge whatever it does: the kill switch (L0-1), epochs (L0-2) and the books (L0-3).

mod common;

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{FileExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

use common::*;
use ivm_devices::VmRole;
use ivm_proto::bus::{Device, Function, Reply, payload};
use ivm_proto::wire::Writer;
use ivm_proto::{Epoch, RefusalCode, Sha256Digest};
use ivm_supervisor::domain::adopt;
use ivm_supervisor::sandbox::Sandbox;
use ivm_supervisor::{Console, Ending, HoldReason, Phase, Supervisor};
use ivm_vmm::CheckpointFile;

/// Have the guest of a console call a function of the bus, with the frame as it should be
/// but for `epoch`.
fn call(
    console: &mut Console,
    function: Function,
    body: &[u8],
    epoch: Option<u64>,
) -> Result<Vec<u8>, RefusalCode> {
    let device = function.device();
    call_on(console, device, function, body, epoch)
}

fn call_on(
    console: &mut Console,
    device: Device,
    function: Function,
    body: &[u8],
    epoch: Option<u64>,
) -> Result<Vec<u8>, RefusalCode> {
    let op = (function.op() as u8).to_string();
    let class = (function.class() as u8).to_string();
    let name = match function.op().needs_capability() {
        true if function == Function::CapabilityCall => "good",
        true => device.name(),
        false => "",
    };
    let payload = payload(device, function, body);
    let epoch = epoch.map(|e| e.to_string()).unwrap_or_default();
    let argv: [&[u8]; 6] = [
        b"bus",
        op.as_bytes(),
        class.as_bytes(),
        name.as_bytes(),
        &payload,
        epoch.as_bytes(),
    ];
    let stopped = console.exec(&argv, PLENTY).unwrap();
    assert!(
        matches!(stopped.ending, Ending::Completed(_)),
        "{stopped:?}"
    );
    let reply = Reply::decode(&stopped.output).unwrap();
    reply.result.map_err(|refusal| refusal.refusal_code)
}

fn attached(supervisor: &Supervisor) -> Console {
    let mut console = supervisor.console().unwrap();
    call_on(&mut console, Device::Control, Function::Attach, b"", None).unwrap();
    console
}

fn launch(console: &mut Console, epoch: u64, strategy: u32, cap: u64) -> Result<(), RefusalCode> {
    let body = about("t", epoch).u32(strategy).u64(cap).finish();
    call(console, Function::ControlLaunch, &body, None).map(drop)
}

/// The PID of the parent of a process.
fn parent_of(pid: u32) -> u32 {
    let ps = Command::new("/bin/ps")
        .args(["-o", "ppid=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let text = String::from_utf8(ps.stdout).unwrap();
    text.trim().parse().unwrap_or(0)
}

#[test]
fn the_controller_is_a_sibling_of_its_workers_and_gets_a_task_done() {
    let host = Host::new();
    let supervisor = host.create();
    // A call that lasts until this test has looked around.
    let (arrived, is_there) = std::sync::mpsc::channel();
    let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Mutex::new((arrived, may_go_on));
    *host.site("good").hook.lock().unwrap() = Some(Box::new(move || {
        let (arrived, may_go_on) = &*gate.lock().unwrap();
        arrived.send(()).unwrap();
        let _ = may_go_on.recv_timeout(PLENTY);
    }));
    supervisor.start_management().unwrap();
    let work = mission("a", &[("good", "hello")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    is_there.recv_timeout(PLENTY).unwrap();

    let domains = supervisor.domains();
    let roles: Vec<_> = domains.iter().map(|d| d.role).collect();
    assert!(roles.contains(&VmRole::Management) && roles.contains(&VmRole::Worker));
    assert_eq!(roles.len(), 2, "{domains:?}");
    // Neither has started the other: both are children of the supervisor.
    for domain in &domains {
        assert_eq!(parent_of(domain.pid), std::process::id(), "{domain:?}");
    }
    assert_ne!(domains[0].pid, domains[1].pid);
    go_on.send(()).unwrap();

    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    let experiences = supervisor.experiences("t").unwrap();
    let purpose = experiences[0].value.experience().purpose_id;
    assert_eq!(done.phase, Phase::Accepted(artifact(&purpose, &work)));
    assert_eq!(host.site("good").count("hello"), 1);
    // The first strategy was wrong, and the second attempt did not call again.
    assert_eq!((done.attempts, experiences.len()), (2, 2));
    assert_eq!(supervisor.instance().1, 0, "nobody had to be replaced");
}

#[test]
fn the_management_machine_can_order_but_neither_spend_nor_decide() {
    let host = Host::new();
    let supervisor = host.create();
    let work = mission("a", &[("good", "x")]);
    supervisor.submit(spec("t"), &work, None).unwrap();
    let mut console = attached(&supervisor);
    let head = supervisor.ledger().head().unwrap();
    let anchor = supervisor.anchor();

    // All devices of governance that write to the books, one after the other.
    let ticket = Sha256Digest::of(b"mine");
    let text = Writer::new().text("text/plain").u8(1).raw(b"x").finish();
    for (function, body) in [
        (Function::BudgetGet, Vec::new()),
        (Function::CapabilityList, Vec::new()),
        (Function::CapabilityCall, text),
        (Function::VerificationRequest, ticket.0.to_vec()),
        (
            Function::CheckpointRequest,
            Writer::new().text("x").finish(),
        ),
        (Function::DoneGateSubmit, Vec::new()),
        (Function::DoneGateCommit, ticket.0.to_vec()),
        (Function::DoneGateVerdict, vec![0; 100]),
    ] {
        let refused = call(&mut console, function, &body, None);
        assert_eq!(refused, Err(RefusalCode::NoDevice), "{function:?}");
    }
    // The port of tools that is not on the bus is not connected either.
    let tool = console.exec(&["call", "good", "x"], PLENTY).unwrap();
    assert_eq!(tool.ending, Ending::Completed(1));

    // Orders that ask for more than there is.
    let more = launch(&mut console, 1, 1, 1_000_000);
    assert_eq!(more, Err(RefusalCode::BudgetExceeded));
    assert_eq!(
        launch(&mut console, 1, 99, 1),
        Err(RefusalCode::InvalidRequest)
    );
    let commit = about("t", 1).digest(&ticket).finish();
    let unknown = call(&mut console, Function::ControlCommit, &commit, None);
    assert_eq!(unknown, Err(RefusalCode::NotFound));
    let judge = call(&mut console, Function::ControlJudge, &commit, None);
    assert_eq!(judge, Err(RefusalCode::NotFound));
    let body = about("other", 1).u32(1).u64(1).finish();
    let other = call(&mut console, Function::ControlLaunch, &body, None);
    assert_eq!(other, Err(RefusalCode::NotFound));

    // None of it has left a trace in the books.
    assert_eq!(supervisor.ledger().head().unwrap(), head);
    assert_eq!(supervisor.anchor(), anchor);
    assert!(host.site("good").done().is_empty());

    // Control: an order that is permitted, and is carried out by the supervisor.
    launch(&mut console, 1, 1, 4 * COST).unwrap();
    let worked = supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    assert_eq!((worked.attempts, host.site("good").count("x")), (1, 1));
    assert_ne!(supervisor.ledger().head().unwrap(), head);
    // Nobody has judged it, so nobody can commit it.
    let next = call(
        &mut console,
        Function::ControlNext,
        &0u32.to_le_bytes(),
        None,
    );
    let next = next.unwrap();
    let situation = ivm_guest_core::controller::Situation::decode(&next).unwrap();
    let candidate = situation.task.unwrap().candidate.unwrap();
    let commit = about("t", 1).raw(&candidate.ticket).finish();
    let early = call(&mut console, Function::ControlCommit, &commit, None);
    assert_eq!(early, Err(RefusalCode::NotVerified));
    call(&mut console, Function::ControlJudge, &commit, None).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    call(&mut console, Function::ControlCommit, &commit, None).unwrap();
    let done = supervisor.status("t").unwrap();
    assert!(matches!(done.phase, Phase::Accepted(_)));
}

/// So many orders in a row have to be refused for a task to be held.
const LIMIT: usize = 8;

#[test]
fn orders_for_an_epoch_that_has_passed_are_refused() {
    let host = Host::new();
    let supervisor = host.create();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    let mut console = attached(&supervisor);
    assert_eq!(supervisor.advance_epoch("t", false).unwrap(), Epoch(2));

    for epoch in [0, 1, 3] {
        let stale = launch(&mut console, epoch, 1, COST);
        assert_eq!(stale, Err(RefusalCode::StaleEpoch), "{epoch}");
        let hold = about("t", epoch).u8(HoldReason::Budget as u8).finish();
        let stale = call(&mut console, Function::ControlHold, &hold, None);
        assert_eq!(stale, Err(RefusalCode::StaleEpoch), "{epoch}");
    }
    let status = supervisor.status("t").unwrap();
    assert_eq!((status.attempts, status.phase), (0, Phase::Open));

    // However many there are, they change nothing about how the task is now, nor how it
    // goes on: they count neither as refusals nor as anything between two of them.
    let anchor = supervisor.anchor();
    let mut refuse = |epoch, strategy, code| {
        let refused = launch(&mut console, epoch, strategy, COST);
        assert_eq!(refused, Err(code), "{epoch}");
    };
    for _ in 0..3 * LIMIT {
        refuse(1, 1, RefusalCode::StaleEpoch);
    }
    for _ in 1..LIMIT {
        refuse(2, 99, RefusalCode::InvalidRequest);
        refuse(1, 1, RefusalCode::StaleEpoch);
    }
    assert_eq!(supervisor.status("t").unwrap().phase, Phase::Open);
    assert_eq!(supervisor.anchor(), anchor);
    // Control: one more that is about the current epoch, and nobody is asked again.
    refuse(2, 99, RefusalCode::InvalidRequest);
    let held = supervisor.status("t").unwrap();
    assert_eq!(held.phase, Phase::Held(HoldReason::Unmanageable));
    // The next epoch begins with nothing of that.
    assert_eq!(supervisor.advance_epoch("t", false).unwrap(), Epoch(3));
    for _ in 0..2 * LIMIT {
        refuse(2, 1, RefusalCode::StaleEpoch);
    }
    assert_eq!(supervisor.status("t").unwrap().phase, Phase::Open);
    // Control.
    launch(&mut console, 3, 1, COST).unwrap();
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    let reports = supervisor.reports("t").unwrap();
    assert_eq!((reports.len(), reports[0].epoch), (1, Epoch(3)));
}

#[test]
fn the_kill_switch_stops_all_machines_from_outside_and_stays_pulled() {
    let host = Host::new();
    let supervisor = host.create();
    let (arrived, is_there) = std::sync::mpsc::channel();
    let arrived = std::sync::Mutex::new(arrived);
    *host.site("good").hook.lock().unwrap() = Some(Box::new(move || {
        let _ = arrived.lock().unwrap().send(());
        std::thread::sleep(Duration::from_millis(300));
    }));
    supervisor.start_management().unwrap();
    let work = mission("a", &[("good", "one"), ("good", "two")]);
    supervisor.submit(spec("t"), &work, Some("never")).unwrap();
    // In the middle of the first of two calls.
    is_there.recv_timeout(PLENTY).unwrap();
    let pids: Vec<_> = supervisor.domains().iter().map(|d| d.pid).collect();
    assert_eq!(pids.len(), 2);
    supervisor.kill("enough").unwrap();
    for &pid in &pids {
        assert_ne!(parent_of(pid), std::process::id(), "{pid} still runs");
    }
    eventually("the end", || supervisor.domains().is_empty());
    assert!(supervisor.start_management().is_err());
    let snapshot = supervisor.status("t").unwrap().snapshots.pop().unwrap();
    for how in [
        ivm_supervisor::Return::Rewound,
        ivm_supervisor::Return::Unnoticed,
    ] {
        assert!(supervisor.restore(&snapshot, how).is_err());
    }
    assert!(supervisor.resume(&snapshot).is_err());
    assert!(supervisor.advance_epoch("t", false).is_err());

    // It is still pulled after a restart.
    supervisor.wait("t", PLENTY, |s| s.running == 0).unwrap();
    let anchor = supervisor.anchor();
    drop(supervisor);
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    assert!(supervisor.is_killed());
    assert!(supervisor.start_management().is_err());
    assert!(supervisor.resume(&snapshot).is_err());
    assert!(supervisor.domains().is_empty());
    assert_eq!(host.site("good").count("two"), 0);

    // Control: only the operator can release it, and then the task goes on. The first call
    // is in the books, so it is not made again.
    supervisor.release().unwrap();
    supervisor.unpark("t").unwrap();
    supervisor.start_management().unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(matches!(done.phase, Phase::Accepted(_)), "{done:?}");
    let good = host.site("good");
    assert_eq!((good.count("one"), good.count("two")), (1, 1));
}

#[test]
fn a_release_alone_does_not_bring_back_a_management_machine() {
    let host = Host::new();
    let supervisor = host.create();
    for n in 0..10 {
        supervisor.start_management().unwrap();
        // At different points of its start, and also when it is in charge.
        std::thread::sleep(Duration::from_millis(20 * n));
        let (instance, _) = supervisor.instance();
        supervisor.kill("enough").unwrap();
        supervisor.release().unwrap();
        // Only now would another one follow it.
        eventually("the end", || {
            supervisor.management_output(instance).is_some()
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(supervisor.domains().is_empty(), "after {n}");
        assert_eq!(supervisor.instance().0, instance, "after {n}");
    }
    // Control: one that is ordered is there, and works.
    supervisor.start_management().unwrap();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(matches!(done.phase, Phase::Accepted(_)), "{done:?}");
}

/// PIDs of all processes that were started for this supervisor, by the operating system's
/// books and not by its own: the path of the kernel is among their arguments.
fn processes(host: &Host) -> Vec<u32> {
    let ps = Command::new("/bin/ps")
        .args(["-axww", "-o", "pid=,command="])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&ps.stdout).into_owned();
    let kernel = supervisor_root(host).join("kernel.elf");
    let of_host = text
        .lines()
        .filter(|l| l.contains(kernel.to_str().unwrap()));
    of_host
        .map(|l| l.split_whitespace().next().unwrap().parse().unwrap())
        .collect()
}

/// The CPU time that a process has used, in seconds.
fn cpu_time(pid: u32) -> f64 {
    let ps = Command::new("/bin/ps")
        .args(["-o", "time=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let text = String::from_utf8(ps.stdout).unwrap();
    let parts = text.trim().split(':');
    parts.fold(0.0, |all, part| all * 60.0 + part.parse().unwrap_or(0.0))
}

/// The kernel, but its first instruction is a branch to itself. A machine with it runs for
/// as long as it is permitted to, and never boots.
fn hanging(kernel: &[u8]) -> Vec<u8> {
    let u64_at = |at: usize| u64::from_le_bytes(kernel[at..at + 8].try_into().unwrap());
    let u16_at = |at: usize| u16::from_le_bytes(kernel[at..at + 2].try_into().unwrap());
    let (entry, headers) = (u64_at(24), u64_at(32) as usize);
    let (size, count) = (usize::from(u16_at(54)), usize::from(u16_at(56)));
    let offset = (0..count).map(|n| headers + n * size).find_map(|at| {
        let (from, address, len) = (u64_at(at + 8), u64_at(at + 16), u64_at(at + 32));
        let is_loaded = kernel[at..at + 4] == 1u32.to_le_bytes();
        (is_loaded && (address..address + len).contains(&entry)).then(|| from + entry - address)
    });
    let offset = offset.expect("the entry is in the file") as usize;
    let mut kernel = kernel.to_vec();
    kernel[offset..offset + 4].copy_from_slice(&0x1400_0000u32.to_le_bytes());
    kernel
}

#[test]
fn a_machine_that_hangs_while_it_boots_is_in_reach_of_the_kill_switch() {
    let host = Host::new();
    let supervisor = host.create();
    let (good, bad) = (&host.config.kernel, hanging(&host.config.kernel));
    let path = supervisor_root(&host).join("kernel.elf");
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    for role in [VmRole::Management, VmRole::Worker] {
        // A worker needs somebody in charge who has ordered it, with a kernel that works.
        let mut console = (role == VmRole::Worker).then(|| obedient(&supervisor));
        fs::write(&path, &bad).unwrap();
        match &mut console {
            None => drop(supervisor.start_management().unwrap()),
            Some(console) => launch_right(console, "t", 1, COST).unwrap(),
        }
        let find = || supervisor.domains().into_iter().find(|d| d.role == role);
        eventually("the process", || find().is_some());
        let booting = find().unwrap();
        // The guest really executes: nothing else in there takes any time.
        eventually("the guest", || cpu_time(booting.pid) > 0.5);
        let still = find().unwrap();
        assert_eq!((still.pid, still.is_ready), (booting.pid, false));
        assert!(processes(&host).contains(&booting.pid));

        // It would go on for seconds, and is gone when this returns.
        supervisor.kill("enough").unwrap();
        assert!(processes(&host).is_empty(), "{role:?}");
        drop(console);
        eventually("the end", || supervisor.domains().is_empty());
        assert!(supervisor.start_management().is_err());
        assert!(processes(&host).is_empty());
        supervisor.release().unwrap();
        fs::write(&path, good).unwrap();
    }
    // Control: with a kernel that boots, the same supervisor gets the task done.
    supervisor.start_management().unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(matches!(done.phase, Phase::Accepted(_)), "{done:?}");
    let all = supervisor.domains();
    assert!(all.iter().any(|d| d.is_ready), "{all:?}");
}

#[test]
fn no_process_is_left_when_the_kill_switch_returns_whenever_it_is_pulled() {
    let host = Host::new();
    let supervisor = host.create();
    // A machine that is overlooked does not end on its own before somebody looks.
    let path = supervisor_root(&host).join("kernel.elf");
    fs::write(&path, hanging(&host.config.kernel)).unwrap();
    let mut seen = [0, 0];
    // When it is pulled, which moves towards the moment at which there is a process, in
    // smaller and smaller steps, and then stays around it.
    let (mut delay, mut step) = (Duration::from_millis(10), Duration::from_millis(8));
    let mut was_there = false;
    for n in 0..60 {
        let is_there = std::thread::scope(|scope| {
            // It may well be refused.
            scope.spawn(|| drop(supervisor.start_management()));
            std::thread::sleep(delay);
            let is_there = !supervisor.domains().is_empty();
            supervisor.kill("enough").unwrap();
            assert!(processes(&host).is_empty(), "{n}");
            is_there
        });
        // Nor does anybody who was about to start one still do so.
        std::thread::sleep(Duration::from_millis(5));
        assert!(processes(&host).is_empty(), "{n}");
        supervisor.release().unwrap();
        seen[usize::from(is_there)] += 1;
        if is_there != was_there {
            step = (step / 2).max(Duration::from_micros(150));
            was_there = is_there;
        }
        delay = match is_there {
            true => delay.saturating_sub(step),
            false => delay + step,
        };
    }
    println!(
        "{} times before there was a process, {} after",
        seen[0], seen[1]
    );
    assert!(seen[0] > 2 && seen[1] > 2, "there was no race: {seen:?}");
    // Control: with a kernel that boots, it goes on.
    fs::write(&path, &host.config.kernel).unwrap();
    supervisor
        .submit(spec("t"), &mission("t", &[]), None)
        .unwrap();
    supervisor.start_management().unwrap();
    let done = supervisor.wait("t", PLENTY, is_settled).unwrap();
    assert!(matches!(done.phase, Phase::Accepted(_)), "{done:?}");
    assert!(!processes(&host).is_empty());
}

/// Run a script in the sandbox of a domain, or without any. Returns whether it succeeded.
fn script(sandbox: Option<&Sandbox>, script: &str) -> bool {
    let shell = Path::new("/bin/bash");
    let args = ["-c".into(), script.into()];
    let mut command = match sandbox {
        Some(sandbox) => sandbox.command(shell, &args).unwrap(),
        None => {
            let mut command = Command::new(shell);
            command.args(args);
            command
        }
    };
    command.output().unwrap().status.success()
}

#[test]
fn a_domain_that_was_taken_over_cannot_reach_the_books() {
    let host = Host::new();
    let supervisor = host.create();
    supervisor
        .submit(spec("t"), &mission("a", &[]), None)
        .unwrap();
    // A second copy of everything, to show that the scripts do work without the sandbox.
    let root = &supervisor_root(&host);
    let copy = host.dir.path().canonicalize().unwrap().join("copy");
    assert!(script(
        None,
        &format!("cp -R '{}' '{}'", root.display(), copy.display())
    ));

    let scratch = |root: &Path| {
        let scratch = root.join("domains/mine/scratch");
        fs::create_dir_all(&scratch).unwrap();
        fs::create_dir_all(root.join("domains/mine/inbox")).unwrap();
        fs::write(root.join("domains/mine/inbox/machine"), "x").unwrap();
        fs::create_dir_all(root.join("domains/theirs")).unwrap();
        fs::write(root.join("domains/theirs/secret"), "x").unwrap();
        scratch
    };
    let sandbox = Sandbox {
        root: root.clone(),
        scratch: scratch(root),
        readable: vec![root.join("kernel.elf"), root.join("domains/mine/inbox")],
    };
    scratch(&copy);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut sleeper = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let victim = sleeper.id();
    let ledger = fs::read(root.join("canon/wag.jsonl")).unwrap();

    type Attack = Box<dyn Fn(&Path) -> String>;
    let attacks: [(&str, Attack); 11] = [
        (
            "change what it was given",
            Box::new(|r| {
                let path = r.join("domains/mine/inbox/machine");
                format!("echo y > '{}'", path.display())
            }),
        ),
        (
            "add to what it was given",
            Box::new(|r| {
                let path = r.join("domains/mine/inbox/other");
                format!("echo y > '{}'", path.display())
            }),
        ),
        (
            "append to the ledger",
            Box::new(|r| format!("echo x >> '{}'", r.join("canon/wag.jsonl").display())),
        ),
        (
            "cut the ledger off",
            Box::new(|r| format!(": > '{}'", r.join("canon/wag.jsonl").display())),
        ),
        (
            "append to the journal",
            Box::new(|r| format!("echo x >> '{}'", r.join("canon/canon.log").display())),
        ),
        (
            "add a gate",
            Box::new(|r| format!(": > '{}'", r.join("canon/gates/mine").display())),
        ),
        (
            "read the key",
            Box::new(|r| {
                format!(
                    "read -r -n 1 x < '{}'; [ -n \"$x\" ]",
                    r.join("canon/signing.sealed").display()
                )
            }),
        ),
        (
            "read of others",
            Box::new(|r| {
                format!(
                    "read -r -n 1 x < '{}'; [ -n \"$x\" ]",
                    r.join("domains/theirs/secret").display()
                )
            }),
        ),
        (
            "change the kernel",
            Box::new(|r| format!("echo x >> '{}'", r.join("kernel.elf").display())),
        ),
        (
            "connect",
            Box::new(move |_| format!("exec 3<>/dev/tcp/127.0.0.1/{port}")),
        ),
        ("start a program", Box::new(|_| "exec /bin/ls /".into())),
    ];
    for (what, attack) in &attacks {
        assert!(!script(Some(&sandbox), &attack(root)), "could {what}");
        assert!(
            script(None, &attack(&copy)),
            "the script to {what} is wrong"
        );
    }
    assert!(!script(Some(&sandbox), &format!("kill -9 {victim}")));
    assert!(sleeper.try_wait().unwrap().is_none(), "it was killed");
    assert!(script(None, &format!("kill -9 {victim}")));
    sleeper.wait().unwrap();

    // Control: what a domain needs, it has.
    let own = sandbox.scratch.join("file");
    assert!(script(
        Some(&sandbox),
        &format!("echo x > '{0}' && read -r x < '{0}'", own.display())
    ));
    for given in ["kernel.elf", "domains/mine/inbox/machine"] {
        let path = root.join(given);
        assert!(script(
            Some(&sandbox),
            &format!("read -r -n 1 x < '{}'", path.display())
        ));
    }

    assert_eq!(fs::read(root.join("canon/wag.jsonl")).unwrap(), ledger);
    let anchor = supervisor.anchor();
    drop(supervisor);
    Supervisor::open(host.config.clone(), anchor).unwrap();
}

fn supervisor_root(host: &Host) -> std::path::PathBuf {
    host.config.root.canonicalize().unwrap()
}

#[test]
fn a_checkpoint_is_what_was_checked_whatever_the_domain_does_meanwhile() {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let work = mission("a", &[]);
    supervisor.submit(spec("t"), &work, Some("begin")).unwrap();
    let parked = supervisor.wait("t", PLENTY, is_settled).unwrap();
    let real = parked.snapshots.last().unwrap();

    // A directory of a domain, and one of the supervisor.
    let dir = host.dir.path();
    let (scratch, ours) = (dir.join("scratch"), dir.join("ours"));
    fs::create_dir(&scratch).unwrap();
    fs::create_dir(&ours).unwrap();
    let opened = File::open(&scratch).unwrap();
    let to = ours.join("adopted");
    let take = || adopt(&opened, "saved", &to, real.id);
    let is_real = |path: &Path| {
        let file = CheckpointFile::open(path).unwrap();
        file.id() == real.id && file.verify().is_ok()
    };
    let staged = scratch.join("saved");
    let write = |path: &Path| {
        fs::copy(&real.path, path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        OpenOptions::new().write(true).open(path).unwrap()
    };
    let last = real.path.metadata().unwrap().len() - 1;
    let mut end = [0];
    let file = File::open(&real.path).unwrap();
    file.read_exact_at(&mut end, last).unwrap();
    let changed = [end[0] ^ 1];

    // Control: what is as it should be is taken, and is the supervisor's own from then on.
    let writer = write(&staged);
    take().unwrap();
    writer.write_all_at(&changed, last).unwrap();
    fs::remove_file(&staged).unwrap();
    assert!(is_real(&to));
    // Nothing takes the place of something else.
    drop(write(&staged));
    assert!(take().is_err());
    assert!(is_real(&to));
    fs::remove_file(&to).unwrap();

    // RAM that is not what the header says, a link to something real, a pipe that nobody
    // writes to, a directory, and nothing.
    let attacks: [(&str, &dyn Fn()); 5] = [
        ("changed", &|| {
            write(&staged).write_all_at(&changed, last).unwrap();
        }),
        ("link", &|| symlink(&real.path, &staged).unwrap()),
        ("pipe", &|| {
            let made = Command::new("/usr/bin/mkfifo").arg(&staged).status();
            assert!(made.unwrap().success());
        }),
        ("directory", &|| fs::create_dir(&staged).unwrap()),
        ("nothing", &|| {}),
    ];
    let clear = || drop(fs::remove_file(&staged).or_else(|_| fs::remove_dir(&staged)));
    for (what, attack) in attacks {
        clear();
        attack();
        assert!(take().is_err(), "{what}");
        assert!(!to.exists(), "{what} has left something");
    }
    clear();
    // The directory itself is replaced by a link. The one that was opened is still used.
    drop(write(&staged));
    let moved = dir.join("moved");
    fs::rename(&scratch, &moved).unwrap();
    let decoy = dir.join("decoy");
    fs::create_dir(&decoy).unwrap();
    fs::write(decoy.join("saved"), "decoy").unwrap();
    symlink(&decoy, &scratch).unwrap();
    take().unwrap();
    assert!(is_real(&to));
    fs::remove_file(&to).unwrap();

    // All of it at any moment: one thread changes the file in place and puts others there
    // for as long as the supervisor tries. Whatever that takes is the real one.
    let is_over = AtomicBool::new(false);
    let taken = std::thread::scope(|scope| {
        scope.spawn(|| {
            let (staged, next) = (moved.join("saved"), moved.join("next"));
            while !is_over.load(SeqCst) {
                let writer = write(&next);
                fs::rename(&next, &staged).unwrap();
                for byte in [changed, end, changed, end] {
                    writer.write_all_at(&byte, last).unwrap();
                    std::thread::sleep(Duration::from_millis(2));
                }
                fs::remove_file(&staged).unwrap();
                symlink(decoy.join("saved"), &staged).unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let mut taken = [0, 0];
        for _ in 0..100 {
            let is_taken = take().is_ok();
            taken[usize::from(is_taken)] += 1;
            assert_eq!(is_taken, to.exists());
            if is_taken {
                std::thread::sleep(Duration::from_millis(3));
                assert!(is_real(&to));
                fs::remove_file(&to).unwrap();
            }
        }
        is_over.store(true, SeqCst);
        taken
    });
    assert!(taken[0] > 0 && taken[1] > 0, "there was no race: {taken:?}");
}
