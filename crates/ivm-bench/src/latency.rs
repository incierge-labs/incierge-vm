// SPDX-License-Identifier: Apache-2.0
//! How long things take. What is checked and prepared is not measured, except
//! where noted.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use ivm_devices::{Policy, Secret, Uart, VirtioTap, VirtioWag, agent};
use ivm_driver::{Manifest, clone_tree};
use ivm_proto::{
    ForkRequest, Reversibility, TapEvent, TapEventKind, VmId, WagGrant, WagLedger,
    verify_tap_events,
};
use ivm_vmm::{AgentPort, ChildVm, Handler, KernelImage, Reg, Stop, Tapped, Vcpu, Vm, submit};
use serde_json::Value;

use crate::controls::{Lab, ToolCall};
use crate::report::Latency;
use crate::{Result, ensure};

/// Far more than any guest here needs, unless it hangs.
const PLENTY: Duration = Duration::from_secs(10);
/// How many machines a fork makes.
pub const BRANCHES: usize = 8;
/// The workspace that is cloned: 64 files of 1 MiB in 8 directories.
const DIRECTORIES: usize = 8;
const FILES: usize = 64;
const FILE_LEN: usize = 1 << 20;

/// How often to measure what.
#[derive(Clone, Copy, Debug)]
pub struct Samples {
    /// Of a boot, a fork and a rewind each.
    pub vmm: usize,
    /// Of a clone, and of each request to the daemon.
    pub files: usize,
}

impl Samples {
    /// For results to publish.
    pub const FULL: Self = Self {
        vmm: 201,
        files: 51,
    };
    /// To see that it works.
    pub const QUICK: Self = Self { vmm: 11, files: 5 };
}

pub fn measure(kernel: &[u8], samples: Samples) -> Result<Vec<Latency>> {
    ensure(
        samples.vmm > 0 && samples.files > 0,
        "there is nothing to measure",
    )?;
    let mut latencies = vec![
        cold_boot_to_power_off(kernel, samples.vmm)?,
        cold_boot_to_ready(kernel, samples.vmm)?,
    ];
    latencies.extend(fork_and_rewind(kernel, samples.vmm)?);
    latencies.push(clone_workspace(samples.files)?);
    latencies.extend(requests(kernel, samples.files)?);
    Ok(latencies)
}

/// Collect `count` samples, after one that is discarded: it finds caches cold.
fn sample<const N: usize>(
    count: usize,
    mut measure: impl FnMut() -> Result<[Duration; N]>,
) -> Result<[Vec<Duration>; N]> {
    measure()?;
    let mut samples = [const { Vec::new() }; N];
    for _ in 0..count {
        for (all, one) in samples.iter_mut().zip(measure()?) {
            all.push(one);
        }
    }
    Ok(samples)
}

struct Nothing;
impl Handler for Nothing {}

/// The call that the kernel makes when it boots, and that is permitted.
const BOOT_CALL: ToolCall<'_> = ToolCall {
    tool: "http.get",
    jti: "kernel",
    cost_micro_usd: 40,
    request: b"/boot",
    response: b"200",
};

/// Whether the log of a boot is complete: the kernel has attested its boot first, one call was
/// made and answered, and the other one was denied, and nothing else was.
fn is_attested_boot(log: &[TapEvent]) -> bool {
    let of = |kind: TapEventKind| log.iter().filter(move |e| e.kind == kind);
    let boots = log.first().is_some_and(|e| {
        e.seq == 0
            && e.kind == TapEventKind::Exec
            && e.payload.starts_with(b"boot ivm-guest-kernel ")
    });
    let denials: Vec<Value> = of(TapEventKind::Denied)
        .map(|e| serde_json::from_slice(&e.payload).unwrap_or_default())
        .collect();
    let is_denied = match &denials[..] {
        [denial] => denial["denied"] == "wag" && denial["tool"] == "mail.send",
        _ => false,
    };
    let is_called = BOOT_CALL.is_the_only_one_in(log);
    boots && is_called && is_denied && verify_tap_events(log).is_ok()
}

/// From an ELF file in memory, and no VM, to the kernel's request to power off.
/// On the way, it logs its boot, makes a tool call that is granted and charged
/// for, which includes a flush of the ledger to the disk, and one that is not.
fn cold_boot_to_power_off(kernel: &[u8], count: usize) -> Result<Latency> {
    let [samples] = sample(count, || {
        let dir = tempfile::tempdir()?;
        let ledger = WagLedger::create(dir.path().join("wag.jsonl"))?;
        let grant = WagGrant {
            jti: BOOT_CALL.jti.into(),
            parent_jti: None,
            tool_scopes: [BOOT_CALL.tool.to_owned()].into(),
            reversibility: Reversibility::Reversible,
            exp_unix: u64::MAX,
            cost_cap_micro_usd: 100,
        };
        ledger.issue_root(grant, 0)?;
        let mut wag = VirtioWag::new(ledger.clone(), BOOT_CALL.jti);
        let policy = Policy {
            reversibility: Reversibility::Reversible,
            cost_micro_usd: BOOT_CALL.cost_micro_usd,
        };
        let secret = Secret::new("a-credential-of-the-host")?;
        wag.register_with_secret(BOOT_CALL.tool, policy, secret, |_, _| {
            Ok(BOOT_CALL.response.to_vec())
        });
        let mut tap = VirtioTap::new(VmId::new("boot")?, 64);
        let mut uart = Uart::new(16 << 10);

        let start = Instant::now();
        let image = KernelImage::parse(kernel)?;
        let mut vm = Vm::new()?;
        image.load(&mut vm)?;
        let mut vcpu = Vcpu::new(&vm, image.entry(), 0)?;
        let mut inner = Nothing;
        let mut handler = Tapped::new(&vm, &mut tap, &mut inner)
            .with_wag(&mut wag)
            .with_uart(&mut uart);
        let stop = vcpu.run(&mut handler, PLENTY)?;
        let elapsed = start.elapsed();

        let console = String::from_utf8_lossy(uart.output());
        let complete = stop == Stop::PowerOff
            && console.contains("wag: http.get: ok: 200\n")
            && console.contains("wag: mail.send: error ")
            && console.ends_with("power off\n");
        ensure(complete, "the kernel did not complete its boot")?;
        let is_attested = is_attested_boot(&tap.drain());
        ensure(
            is_attested,
            "the log lacks the boot, the call or the denial",
        )?;
        let spent = ledger.status(BOOT_CALL.jti)?.spent_micro_usd;
        ensure(
            spent == BOOT_CALL.cost_micro_usd,
            "the tool call was not charged for",
        )?;
        Ok([elapsed])
    })?;
    Ok(Latency::new(
        "cold_boot_to_power_off",
        "Lv.5 cold boot: no VM to kernel, tap attestation, paid tool call, power off",
        samples,
    ))
}

/// The devices of a machine in agent mode, without tools and files.
pub(crate) struct Agent {
    port: AgentPort,
    tap: VirtioTap,
}

impl Agent {
    pub(crate) fn new(vcpu: &Vcpu) -> Result<Self> {
        Ok(Self {
            port: AgentPort::new(vcpu),
            tap: VirtioTap::new(VmId::new("bench")?, 64),
        })
    }

    /// Boot until the kernel asks for a command.
    pub(crate) fn boot(&mut self, vm: &Vm, vcpu: &mut Vcpu) -> Result<()> {
        let mut uart = Uart::new(4096);
        let mut handler = Tapped::new(vm, &mut self.tap, &mut self.port).with_uart(&mut uart);
        let stop = vcpu.run(&mut handler, PLENTY)?;
        let ready = stop == Stop::Canceled && self.port.take_exit_code() == Some(0);
        ensure(ready, "the kernel did not ask for a command")
    }

    /// Run a command on `machine` and return why it has stopped. The machine stays as it is
    /// then.
    pub(crate) fn stop_of(
        &mut self,
        vm: &Vm,
        vcpu: &mut Vcpu,
        machine: &mut ChildVm,
        argv: &[&str],
    ) -> Result<Stop> {
        let command = agent::encode(argv, &[""; 0]).ok_or("the command is too long")?;
        submit(machine, &command)?;
        let mut uart = Uart::new(4096);
        let mut handler = Tapped::new(vm, &mut self.tap, &mut self.port).with_uart(&mut uart);
        Ok(machine.run(vcpu, &mut handler, PLENTY)?)
    }

    /// Run a command on `machine` and return its output.
    fn exec(
        &mut self,
        vm: &Vm,
        vcpu: &mut Vcpu,
        machine: &mut ChildVm,
        argv: &[&str],
    ) -> Result<Vec<u8>> {
        let command = agent::encode(argv, &[""; 0]).ok_or("the command is too long")?;
        submit(machine, &command)?;
        let mut uart = Uart::new(4096);
        let mut handler = Tapped::new(vm, &mut self.tap, &mut self.port).with_uart(&mut uart);
        let stop = machine.run(vcpu, &mut handler, PLENTY)?;
        let done = stop == Stop::Canceled && self.port.take_exit_code() == Some(0);
        ensure(done, "a command did not succeed")?;
        // Nobody reads the log here, and it must not fill up.
        self.tap.drain();
        Ok(uart.output().to_vec())
    }
}

fn cold_boot_to_ready(kernel: &[u8], count: usize) -> Result<Latency> {
    let [samples] = sample(count, || {
        let start = Instant::now();
        let image = KernelImage::parse(kernel)?;
        let mut vm = Vm::new()?;
        AgentPort::load(&image, &mut vm)?;
        let mut vcpu = AgentPort::power_on(&image, &vm)?;
        let mut agent = Agent::new(&vcpu)?;
        agent.boot(&vm, &mut vcpu)?;
        Ok([start.elapsed()])
    })?;
    Ok(Latency::new(
        "cold_boot_to_ready",
        "Lv.5 cold boot: no VM to kernel ready for its first command",
        samples,
    ))
}

fn ram(vm: &Vm) -> Result<Vec<Vec<u8>>> {
    let copy = |range: std::ops::Range<u64>| {
        let mut bytes = vec![0; (range.end - range.start) as usize];
        vm.read(range.start, &mut bytes)?;
        Ok(bytes)
    };
    vm.ram_ranges().into_iter().map(copy).collect()
}

/// Fail unless a fork has made as many machines as it was asked for.
fn ensure_forked(count: usize, wanted: usize) -> Result<()> {
    let what = format!("the fork has made {count} branches, and not {wanted}");
    ensure(count == wanted, &what)
}

/// A booted machine is forked, and, all of its RAM corrupted, rewound.
fn fork_and_rewind(kernel: &[u8], count: usize) -> Result<[Latency; 3]> {
    let image = KernelImage::parse(kernel)?;
    let mut vm = Vm::new()?;
    AgentPort::load(&image, &mut vm)?;
    let vm = vm;
    let mut vcpu = AgentPort::power_on(&image, &vm)?;
    let mut agent = Agent::new(&vcpu)?;
    agent.boot(&vm, &mut vcpu)?;

    let [forks, runs] = sample(count, || {
        let texts: [_; BRANCHES] = std::array::from_fn(|n| format!("branch {n}"));
        let start = Instant::now();
        let mut branches = vcpu.vm_fork(BRANCHES)?;
        let forked = start.elapsed();
        ensure_forked(branches.len(), BRANCHES)?;
        for (branch, text) in branches.iter_mut().zip(&texts) {
            agent.exec(&vm, &mut vcpu, branch, &["keep", text])?;
        }
        let ran = start.elapsed();

        // All have run, and each still has what it wrote to its own RAM.
        for (branch, text) in branches.iter_mut().zip(&texts) {
            let kept = agent.exec(&vm, &mut vcpu, branch, &["recall"])?;
            ensure(kept == text.as_bytes(), "a branch has lost its state")?;
        }
        let mut untouched = vcpu.vm_fork(1)?;
        ensure_forked(untouched.len(), 1)?;
        let kept = agent.exec(&vm, &mut vcpu, &mut untouched[0], &["recall"])?;
        ensure(kept.is_empty(), "a branch has changed its parent")?;
        Ok([forked, ran])
    })?;

    let checkpoint = vcpu.checkpoint()?;
    let intact = ram(&vm)?;
    let pc = vcpu.reg(Reg::PC)?;
    let [rewinds] = sample(count, || {
        for range in vm.ram_ranges() {
            vm.write(range.start, &vec![0xff; (range.end - range.start) as usize])?;
        }
        vcpu.set_reg(Reg::PC, 0)?;
        ensure(ram(&vm)? != intact, "the corruption had no effect")?;

        let start = Instant::now();
        vcpu.vm_rewind(&checkpoint)?;
        let elapsed = start.elapsed();

        let restored = ram(&vm)? == intact && vcpu.reg(Reg::PC)? == pc;
        ensure(restored, "the rewind is incomplete")?;
        let mut replay = vcpu.vm_fork(1)?;
        let output = agent.exec(&vm, &mut vcpu, &mut replay[0], &["echo", "alive"])?;
        ensure(output == b"alive\n", "the machine does not work any more")?;
        Ok([elapsed])
    })?;

    Ok([
        Latency::new("vm_fork_8", "`vm_fork` of a live VM into 8 branches", forks),
        Latency::new(
            "vm_fork_8_and_run",
            "`vm_fork` into 8 branches, and a command run in each, one after the other",
            runs,
        ),
        Latency::new(
            "vm_rewind",
            "`vm_rewind` after all RAM was corrupted",
            rewinds,
        ),
    ])
}

fn write_workspace(root: &Path) -> Result<()> {
    for n in 0..FILES {
        let dir = root.join(format!("d{}", n % DIRECTORIES));
        fs::create_dir_all(&dir)?;
        // Different in every page of every file, and the same in every run.
        let words = (0..FILE_LEN / 8).map(|word| (n * FILE_LEN + word) as u64);
        let content: Vec<u8> = words.flat_map(u64::to_le_bytes).collect();
        fs::write(dir.join(format!("f{n}")), content)?;
    }
    Ok(())
}

fn check_clone(source: &Path, clone: &Path, before: &Manifest) -> Result<()> {
    let inode = |root: &Path| fs::metadata(root.join("d0/f0")).map(|m| m.ino());
    ensure(inode(source)? != inode(clone)?, "it is the same file")?;
    ensure(&Manifest::scan(clone)? == before, "the clone differs")
}

fn clone_workspace(count: usize) -> Result<Latency> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    write_workspace(&source)?;
    let before = Manifest::scan(&source)?;

    let mut clones = 0;
    let [samples] = sample(count, || {
        clones += 1;
        let clone = dir.path().join(format!("clone-{clones}"));
        let start = Instant::now();
        clone_tree(&source, &clone)?;
        let elapsed = start.elapsed();

        check_clone(&source, &clone, &before)?;
        fs::write(clone.join("d0/f0"), "changed")?;
        fs::remove_dir_all(clone.join("d1"))?;
        Ok([elapsed])
    })?;
    let after = Manifest::scan(&source)?;
    ensure(after == before, "changes to a clone got into its source")?;
    Ok(Latency::new(
        "apfs_clone_workspace",
        "APFS `clonefile` of a workspace, 64 files with 64 MiB",
        samples,
    ))
}

fn check_charge(before: u64, after: u64, cost: u64) -> Result<()> {
    ensure(
        cost > 0 && after.checked_sub(before) == Some(cost),
        "the command charge differs from the requested cost",
    )
}

/// What a client of the daemon sees.
fn requests(kernel: &[u8], count: usize) -> Result<[Latency; 3]> {
    let mut lab = Lab::new(kernel)?;
    let grant = lab.unlimited_grant()?;
    let mut n = 0;
    let [creates, execs, forks] = sample(count, || {
        n += 1;
        let (parent, child) = (format!("p{n}"), format!("c{n}"));
        let start = Instant::now();
        let parent = lab.create(&parent, &grant)?.vm;
        let created = start.elapsed();

        let request = lab.command(&parent, &grant, &["write", "f", "content"]);
        let before = lab.spent(&grant)?;
        let start = Instant::now();
        let receipt = lab.client.exec(&request)?;
        let executed = start.elapsed();
        ensure(
            receipt.exit_code == Some(0)
                && !receipt.timed_out
                && receipt.vm == parent
                && receipt.cost_micro_usd == request.cost_micro_usd,
            "the command failed or returned an inconsistent receipt",
        )?;
        check_charge(before, lab.spent(&grant)?, request.cost_micro_usd)?;

        let request = ForkRequest {
            parent: parent.clone(),
            child: VmId::new(child)?,
            grant_jti: grant.clone(),
        };
        let start = Instant::now();
        let child = lab.client.fork(&request)?.vm;
        let forked = start.elapsed();
        let cat = lab.command(&child, &grant, &["cat", "f"]);
        let receipt = lab.client.exec(&cat)?;
        ensure(receipt.exit_code == Some(0), "reading the fork failed")?;
        let read = receipt.stdout;
        ensure(read == b"content", "the fork lacks a file")?;
        lab.client.destroy(&child)?;
        lab.client.destroy(&parent)?;
        Ok([created, executed, forked])
    })?;
    Ok([
        Latency::new(
            "rpc_vm_create",
            "Lv.1 `vm.create` over the socket: boot, workspace, base snapshot",
            creates,
        ),
        Latency::new(
            "rpc_vm_exec",
            "Lv.1 `vm.exec` over the socket: charge, write a file in the guest",
            execs,
        ),
        Latency::new(
            "rpc_vm_fork",
            "Lv.1 `vm.fork` over the socket: RAM, workspace, base snapshot",
            forks,
        ),
    ])
}

#[cfg(test)]
mod tests {
    use ivm_devices::wag::ToolReturn;
    use ivm_proto::Sha256Digest;
    use serde_json::json;

    use super::*;

    #[test]
    fn only_the_current_commands_charge_counts() {
        assert!(check_charge(12, 13, 1).is_ok());
        for after in [0, 11, 12, 14] {
            assert!(check_charge(12, after, 1).is_err());
        }
        assert!(check_charge(12, 12, 0).is_err());
    }

    #[test]
    fn later_clones_must_also_match_outside_the_mutated_paths() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        for n in 0..3 {
            let path = source.join(format!("d{n}"));
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join(format!("f{n}")), b"same").unwrap();
        }
        let before = Manifest::scan(&source).unwrap();
        for n in 0..2 {
            let clone = dir.path().join(format!("clone-{n}"));
            clone_tree(&source, &clone).unwrap();
            check_clone(&source, &clone, &before).unwrap();
            if n == 1 {
                fs::write(clone.join("d2/f2"), b"else").unwrap();
                assert!(check_clone(&source, &clone, &before).is_err());
                fs::remove_file(clone.join("d2/f2")).unwrap();
                assert!(check_clone(&source, &clone, &before).is_err());
            }
        }
        assert_eq!(Manifest::scan(&source).unwrap(), before);
    }

    #[test]
    fn a_boot_without_its_attestation_or_the_denied_call_is_no_sample() {
        let boot = (TapEventKind::Exec, b"boot ivm-guest-kernel 0.1.0".to_vec());
        let empty = (TapEventKind::Wag, b"{}".to_vec());
        let called = |tool: &str| {
            let request = Sha256Digest::of(b"/boot");
            let payload = json!({
                "call": tool, "jti": "kernel", "cost_micro_usd": 40, "request": request,
            });
            (TapEventKind::Wag, payload.to_string().into_bytes())
        };
        let returned = |name: &str| {
            let digest = Sha256Digest::of(b"200");
            let outcome = ToolReturn {
                name,
                len: 3,
                copied: 3,
                digest,
            };
            (TapEventKind::Wag, outcome.encode())
        };
        let (call, outcome) = (called("http.get"), returned("http.get"));
        let (other_call, other_outcome) = (called("mail.send"), returned("mail.send"));
        let denied = |tool: &str| {
            let payload = json!({"denied": "wag", "tool": tool, "reason": ""});
            (TapEventKind::Denied, payload.to_string().into_bytes())
        };
        let is_attested = |events: &[&(TapEventKind, Vec<u8>)]| {
            let mut tap = VirtioTap::new(VmId::new("boot").unwrap(), 64);
            for (kind, payload) in events {
                tap.record(*kind, payload.clone()).unwrap();
            }
            is_attested_boot(&tap.drain())
        };
        let (denial, other) = (denied("mail.send"), denied("http.get"));
        assert!(is_attested(&[&boot, &call, &outcome, &denial]));
        assert!(!is_attested(&[&call, &outcome, &denial]));
        assert!(!is_attested(&[&boot, &call, &outcome]));
        assert!(!is_attested(&[&boot, &call, &outcome, &other]));
        // Two events that are not this call and its outcome.
        assert!(!is_attested(&[&boot, &empty, &empty, &denial]));
        assert!(!is_attested(&[&boot, &call, &call, &denial]));
        assert!(!is_attested(&[&boot, &outcome, &call, &denial]));
        assert!(!is_attested(&[&boot, &other_call, &outcome, &denial]));
        assert!(!is_attested(&[&boot, &call, &other_outcome, &denial]));
        assert!(!is_attested(&[&boot, &denial]));
        assert!(!is_attested(&[]));
    }

    #[test]
    fn a_fork_with_another_number_of_branches_is_no_sample() {
        assert!(ensure_forked(BRANCHES, BRANCHES).is_ok());
        for count in [0, BRANCHES - 1, BRANCHES + 1] {
            assert!(ensure_forked(count, BRANCHES).is_err(), "{count}");
        }
    }

    #[test]
    fn no_samples_are_an_error() {
        for (vmm, files) in [(0, 1), (1, 0)] {
            let error = measure(b"no kernel", Samples { vmm, files }).unwrap_err();
            assert_eq!(error.to_string(), "there is nothing to measure");
        }
    }
}
