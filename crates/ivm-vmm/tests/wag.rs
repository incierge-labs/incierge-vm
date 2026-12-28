// SPDX-License-Identifier: Apache-2.0
//! Guests on a real vCPU that use tools whose credentials they must not get.
//! The test binary must be signed with `entitlements.plist`, as
//! `scripts/verify_gate.sh` does.

#[macro_use]
mod common;

use std::cell::RefCell;
use std::rc::Rc;

use ivm_devices::wag::{BUDGET_EXCEEDED, INVALID, IRREVERSIBLE_DENIED, SCOPE_DENIED};
use ivm_devices::{Policy, Secret, VirtioTap, VirtioWag, tap};
use ivm_proto::{Reversibility, TapEventKind, VmId, WagGrant, WagLedger, verify_tap_events};
use ivm_vmm::{
    CancelHandle, Handler, NOT_SUPPORTED, PAGE_SIZE, Perms, Reg, Stop, Tapped, Vcpu, Vm,
};
use tempfile::TempDir;

use common::{DATA, Nothing, PLENTY, RAM, RAM_SIZE, boot, exclusive, power_off, read_u64, vm_with};

/// The host's credential. No part of RAM may ever contain it.
const SENTINEL: &[u8] = b"IVM-HOST-SECRET-SENTINEL-5f1c9a7e";

const PAGE: u64 = PAGE_SIZE as u64;
/// Descriptors, 64 bytes each, 48 of them used.
const DESCRIPTORS: u64 = DATA;
const STRINGS: u64 = DATA + 0x1000;
/// Buffers for responses, one for each descriptor.
const BUFFERS: u64 = DATA + PAGE;
const BUFFER_LEN: u64 = 256;
/// A region of its own, which the guest can only read.
const READ_ONLY: u64 = 0x5000_0000;

/// Pauses the guest at `HVC #1` and collects what it reports with `HVC #2`.
struct Host {
    pause: CancelHandle,
    reports: Vec<u64>,
}

impl Handler for Host {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        match imm {
            1 => self.pause.cancel().unwrap(),
            2 => self.reports.push(args[0]),
            _ => return NOT_SUPPORTED,
        }
        0
    }
}

/// The services behind the tools, and what they were sent.
type Upstream = Rc<RefCell<Vec<String>>>;

struct Setup {
    _dir: TempDir,
    ledger: WagLedger,
    wag: VirtioWag,
    tap: VirtioTap,
    upstream: Upstream,
}

/// The tools are `http.get` for 40 and `mail.send`, which is irreversible, for
/// 5. Both authenticate with [`SENTINEL`], and both echo all they are sent.
fn setup(scopes: &[&str], reversibility: Reversibility, cap: u64) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    let grant = WagGrant {
        jti: "agent".into(),
        parent_jti: None,
        tool_scopes: scopes.iter().map(|&s| s.into()).collect(),
        reversibility,
        exp_unix: u64::MAX,
        cost_cap_micro_usd: cap,
    };
    ledger.issue_root(grant, 0).unwrap();
    let mut wag = VirtioWag::new(ledger.clone(), "agent");
    let upstream = Upstream::default();
    for (name, reversibility, cost_micro_usd) in [
        ("http.get", Reversibility::Reversible, 40),
        ("mail.send", Reversibility::Irreversible, 5),
    ] {
        let upstream = Rc::clone(&upstream);
        let policy = Policy {
            reversibility,
            cost_micro_usd,
        };
        let secret = Secret::new(SENTINEL).unwrap();
        wag.register_with_secret(name, policy, secret, move |request, secret| {
            let sent = format!(
                "{name} {} auth={}",
                String::from_utf8_lossy(request),
                String::from_utf8_lossy(secret)
            );
            upstream.borrow_mut().push(sent.clone());
            Ok(format!("200 {sent}").into_bytes())
        });
    }
    Setup {
        _dir: dir,
        ledger,
        wag,
        tap: VirtioTap::new(VmId::new("agent").unwrap(), 64),
        upstream,
    }
}

impl Setup {
    fn run(&mut self, vm: &Vm, vcpu: &mut Vcpu, host: &mut Host) -> Stop {
        let mut handler = Tapped::new(vm, &mut self.tap, host).with_wag(&mut self.wag);
        vcpu.run(&mut handler, PLENTY).unwrap()
    }

    fn spent(&self) -> u64 {
        self.ledger.status("agent").unwrap().spent_micro_usd
    }

    fn kinds(&mut self) -> Vec<TapEventKind> {
        let log = self.tap.drain();
        assert_eq!(verify_tap_events(&log), Ok(()));
        assert!(log.iter().all(|e| !contains(&e.payload, SENTINEL)));
        log.iter().map(|e| e.kind).collect()
    }
}

/// Makes the calls described at [`DESCRIPTORS`], reporting the result of each
/// and pausing after it.
fn step_by_step() -> &'static [u8] {
    guest!(
        "movz x19, #0x4000, lsl #16", // DESCRIPTORS
        "movk x19, #0x4000",
        "10:",
        "mov x0, #1",
        "mov x1, x19",
        "hvc #0x3a9",
        "hvc #2",
        "hvc #1",
        "add x19, x19, #64",
        "b 10b",
    )
}

/// Write descriptor number `n`, for a call of `tool` that is answered in buffer
/// number `n`.
fn describe(vm: &Vm, n: u64, tool: &str, request: &str) {
    let name = STRINGS + n * 256;
    let body = name + 128;
    vm.write(name, tool.as_bytes()).unwrap();
    vm.write(body, request.as_bytes()).unwrap();
    let (tool, request) = (tool.len() as u64, request.len() as u64);
    describe_raw(vm, n, [name, tool, body, request, buffer(n), BUFFER_LEN]);
}

fn describe_raw(vm: &Vm, n: u64, words: [u64; 6]) {
    let bytes = words.map(u64::to_le_bytes).concat();
    vm.write(DESCRIPTORS + n * 64, &bytes).unwrap();
}

fn buffer(n: u64) -> u64 {
    BUFFERS + n * BUFFER_LEN
}

fn response(vm: &Vm, n: u64, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    vm.read(buffer(n), &mut bytes).unwrap();
    bytes
}

fn new_host(vcpu: &Vcpu) -> Host {
    Host {
        pause: vcpu.cancel_handle(),
        reports: Vec::new(),
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Scan every byte of RAM there is. Returns the number of bytes scanned and the
/// addresses at which `needle` was found.
fn scan(vm: &Vm, needle: &[u8]) -> (usize, Vec<u64>) {
    let mut scanned = 0;
    let mut found = Vec::new();
    for range in vm.ram_ranges() {
        let mut bytes = vec![0; (range.end - range.start) as usize];
        vm.read(range.start, &mut bytes).unwrap();
        scanned += bytes.len();
        let windows = (range.start..).zip(bytes.windows(needle.len()));
        found.extend(windows.filter(|(_, w)| *w == needle).map(|(ipa, _)| ipa));
    }
    (scanned, found)
}

fn registers(vcpu: &Vcpu) -> Vec<u8> {
    let general = (0..=30).flat_map(|n| vcpu.reg(Reg::x(n)).unwrap().to_le_bytes());
    let simd = (0..=31).flat_map(|n| vcpu.simd_reg(n).unwrap().to_le_bytes());
    general.chain(simd).collect()
}

#[test]
fn authorized_call_uses_the_secret_and_leaves_none_of_it_in_the_guest() {
    let _guard = exclusive();
    let mut vm = vm_with(step_by_step());
    vm.map_ram(READ_ONLY, PAGE_SIZE, Perms::R).unwrap();
    describe(&vm, 0, "http.get", "/a");
    describe(&vm, 1, "http.get", "/b");
    let mut vcpu = boot(&vm);
    let mut host = new_host(&vcpu);
    let mut s = setup(&["http.get"], Reversibility::Reversible, 100);

    for (n, path) in [(0, "/a"), (1, "/b")] {
        assert_eq!(s.run(&vm, &mut vcpu, &mut host), Stop::Canceled);
        // The host did authenticate, and the service did echo it.
        let auth = String::from_utf8_lossy(SENTINEL);
        assert_eq!(
            s.upstream.borrow()[n as usize],
            format!("http.get {path} auth={auth}")
        );
        let expected = format!("200 http.get {path} auth={}", "*".repeat(SENTINEL.len()));
        assert_eq!(host.reports[n as usize], expected.len() as u64);
        assert_eq!(response(&vm, n, expected.len()), expected.as_bytes());

        let everything = RAM_SIZE + PAGE_SIZE;
        assert_eq!(scan(&vm, SENTINEL), (everything, vec![]));
        // Nor is there half of it.
        let (head, tail) = SENTINEL.split_at(SENTINEL.len() / 2);
        assert!(scan(&vm, head).1.is_empty());
        assert!(scan(&vm, tail).1.is_empty());
        assert!(!contains(&registers(&vcpu), &SENTINEL[..8]));
    }
    assert_eq!(s.spent(), 80);
    assert_eq!(s.kinds(), [TapEventKind::Wag; 4]);

    // Control: the scan finds what is there, at either end of RAM as well.
    let last = RAM + RAM_SIZE as u64 - SENTINEL.len() as u64;
    let planted = [BUFFERS + 0x777, last, READ_ONLY];
    for ipa in planted {
        vm.write(ipa, SENTINEL).unwrap();
    }
    assert_eq!(scan(&vm, SENTINEL).1, planted);
}

#[test]
fn tool_outside_the_scopes_of_the_grant_is_not_called() {
    let _guard = exclusive();
    let vm = vm_with(step_by_step());
    describe(&vm, 0, "mail.send", "spam");
    describe(&vm, 1, "http.get", "/a");
    let mut vcpu = boot(&vm);
    let mut host = new_host(&vcpu);
    let mut s = setup(&["http.get"], Reversibility::Irreversible, 100);

    assert_eq!(s.run(&vm, &mut vcpu, &mut host), Stop::Canceled);
    assert_eq!(host.reports, [SCOPE_DENIED]);
    assert!(s.upstream.borrow().is_empty());
    assert_eq!(s.spent(), 0);
    assert_eq!(response(&vm, 0, 256), [0; 256]);
    assert_eq!(s.kinds(), [TapEventKind::Denied]);

    // Control: the tool in scope works, for the same guest.
    assert_eq!(s.run(&vm, &mut vcpu, &mut host), Stop::Canceled);
    assert!(host.reports[1].cast_signed() > 0);
    assert_eq!(s.upstream.borrow().len(), 1);
}

#[test]
fn irreversible_call_needs_an_irreversible_grant() {
    let _guard = exclusive();
    let vm = vm_with(step_by_step());
    describe(&vm, 0, "mail.send", "hello");
    // Both grants include the tool, and only one the right to use it.
    for (reversibility, permitted) in [
        (Reversibility::Reversible, false),
        (Reversibility::Irreversible, true),
    ] {
        let mut vcpu = boot(&vm);
        let mut host = new_host(&vcpu);
        let mut s = setup(&["mail.send"], reversibility, 100);
        assert_eq!(s.run(&vm, &mut vcpu, &mut host), Stop::Canceled);
        if permitted {
            assert!(host.reports[0].cast_signed() > 0);
            assert_eq!(s.kinds(), [TapEventKind::Wag; 2]);
        } else {
            assert_eq!(host.reports, [IRREVERSIBLE_DENIED]);
            assert_eq!(s.kinds(), [TapEventKind::Denied]);
        }
        assert_eq!(s.upstream.borrow().len(), usize::from(permitted));
        assert_eq!(s.spent(), if permitted { 5 } else { 0 });
        assert!(scan(&vm, SENTINEL).1.is_empty());
    }
}

#[test]
fn a_branch_makes_no_irreversible_call_without_somebody_to_hold_it() {
    let _guard = exclusive();
    let vm = vm_with(step_by_step());
    describe(&vm, 0, "mail.send", "from the original");
    describe(&vm, 1, "mail.send", "from the branch");
    describe(&vm, 2, "http.get", "/a");
    let mut vcpu = boot(&vm);
    let mut host = new_host(&vcpu);
    let scopes = ["http.get", "mail.send"];
    let mut s = setup(&scopes, Reversibility::Irreversible, 100);
    // Control: the original has the right.
    assert_eq!(s.run(&vm, &mut vcpu, &mut host), Stop::Canceled);
    assert!(host.reports[0].cast_signed() > 0);
    assert_eq!((s.upstream.borrow().len(), s.spent()), (1, 5));

    let mut branch = vcpu.vm_fork(1).unwrap().remove(0);
    for _ in 0..2 {
        let mut handler = Tapped::new(&vm, &mut s.tap, &mut host).with_wag(&mut s.wag);
        let stop = branch.run(&mut vcpu, &mut handler, PLENTY).unwrap();
        assert_eq!(stop, Stop::Canceled);
    }
    assert_eq!(host.reports[1], IRREVERSIBLE_DENIED);
    // What can be undone is up to the grant alone.
    assert!(host.reports[2].cast_signed() > 0);
    assert_eq!((s.upstream.borrow().len(), s.spent()), (2, 45));
}

#[test]
fn budget_runs_out_in_the_middle_of_a_run() {
    let _guard = exclusive();
    // Repeats the first call until it fails, then makes the second one.
    let vm = vm_with(guest!(
        "movz x19, #0x4000, lsl #16", // DESCRIPTORS
        "movk x19, #0x4000",
        "10:",
        "mov x0, #1",
        "mov x1, x19",
        "hvc #0x3a9",
        "mov x20, x0",
        "hvc #2",
        "tbz x20, #63, 10b",
        "mov x0, #1",
        "add x1, x19, #64",
        "hvc #0x3a9",
        "hvc #2",
        "movz x0, #0x8400, lsl #16", // SYSTEM_OFF
        "movk x0, #8",
        "hvc #0",
    ));
    describe(&vm, 0, "http.get", "/a");
    describe(&vm, 1, "mail.send", "bye");
    let scopes = ["http.get", "mail.send"];
    // 125 pay for three calls at 40 and one at 5, to the last micro-dollar.
    // With one less, the last call is refused as well.
    for (cap, last_permitted) in [(125, true), (124, false)] {
        let mut vcpu = boot(&vm);
        let mut host = new_host(&vcpu);
        let mut s = setup(&scopes, Reversibility::Irreversible, cap);
        assert_eq!(s.run(&vm, &mut vcpu, &mut host), Stop::PowerOff);

        let (gets, rest) = host.reports.split_at(3);
        assert!(gets.iter().all(|r| r.cast_signed() > 0));
        assert_eq!(rest.len(), 2);
        assert_eq!(rest[0], BUDGET_EXCEEDED);
        assert_eq!(rest[1] != BUDGET_EXCEEDED, last_permitted);
        let calls = 3 + usize::from(last_permitted);
        assert_eq!(s.upstream.borrow().len(), calls);
        assert_eq!(s.spent(), if last_permitted { 125 } else { 120 });
        let denied = s
            .kinds()
            .iter()
            .filter(|k| **k == TapEventKind::Denied)
            .count();
        assert_eq!(denied, 5 - calls);
    }
}

#[test]
fn rewinding_the_guest_does_not_refund_it() {
    let _guard = exclusive();
    let vm = vm_with(step_by_step());
    describe(&vm, 0, "http.get", "/a");
    let mut vcpu = boot(&vm);
    let start = vcpu.checkpoint().unwrap();
    let mut host = new_host(&vcpu);
    let mut s = setup(&["http.get"], Reversibility::Reversible, 80);
    for _ in 0..3 {
        vcpu.vm_rewind(&start).unwrap();
        assert_eq!(s.run(&vm, &mut vcpu, &mut host), Stop::Canceled);
    }
    assert!(host.reports[..2].iter().all(|r| r.cast_signed() > 0));
    assert_eq!(host.reports[2], BUDGET_EXCEEDED);
    assert_eq!((s.upstream.borrow().len(), s.spent()), (2, 80));
}

#[test]
fn device_does_not_write_where_the_guest_cannot() {
    let _guard = exclusive();
    let mut vm = vm_with(step_by_step());
    vm.map_ram(READ_ONLY, PAGE_SIZE, Perms::R).unwrap();
    // The request may be there, and the response in ordinary RAM.
    vm.write(READ_ONLY, b"http.get").unwrap();
    let get = [READ_ONLY, 8, READ_ONLY, 0];
    let targets = [READ_ONLY, tap::BASE, RAM + RAM_SIZE as u64 - 8, buffer(3)];
    for (n, target) in (0..).zip(targets) {
        let [name, name_len, body, body_len] = get;
        describe_raw(&vm, n, [name, name_len, body, body_len, target, 16]);
    }
    let mut vcpu = boot(&vm);
    let mut host = new_host(&vcpu);
    let mut s = setup(&["http.get"], Reversibility::Reversible, 100);
    for _ in 0..3 {
        assert_eq!(s.run(&vm, &mut vcpu, &mut host), Stop::Canceled);
    }
    assert_eq!(host.reports, [INVALID; 3]);
    assert_eq!((s.upstream.borrow().len(), s.spent()), (0, 0));
    assert_eq!(read_u64(&vm, READ_ONLY).to_le_bytes(), *b"http.get");

    // Control.
    assert_eq!(s.run(&vm, &mut vcpu, &mut host), Stop::Canceled);
    // The byte after the buffer stays zero.
    assert_eq!(response(&vm, 3, 17), b"200 http.get  au\0");
}

#[test]
fn guest_without_the_device_gets_nothing() {
    let _guard = exclusive();
    let call = guest!("mov x0, #1", "hvc #0x3a9", "mov x20, x0");
    let vm = vm_with(&[call, power_off()].concat());
    let mut vcpu = boot(&vm);
    let mut tap = VirtioTap::new(VmId::new("agent").unwrap(), 8);
    let stop = vcpu.run(&mut Tapped::new(&vm, &mut tap, &mut Nothing), PLENTY);
    assert_eq!(stop.unwrap(), Stop::PowerOff);
    assert_eq!(vcpu.reg(Reg::x(20)).unwrap(), NOT_SUPPORTED);
}
