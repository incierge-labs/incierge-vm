// SPDX-License-Identifier: Apache-2.0
//! The whole stack: a client on a Unix socket, the daemon, and the guest kernel
//! on a real vCPU. The test binary must be signed with `entitlements.plist`, as
//! `scripts/verify_gate.sh` does.

#[path = "../../ivm-vmm/tests/common/guest_elf.rs"]
mod guest_elf;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ivm_devices::{Policy, Secret, tap, wag, workspace};
use ivm_proto::{
    BackendError, DiffEntry, EffectClass, ExecReceipt, ExecRequest, ForkRequest, IntentFrame,
    IntentOp, IntentOutcome, RefusalCode, Reversibility, SandboxBackend, Sha256Digest, SnapshotId,
    TapEvent, TapEventKind, VmId, VmSpec, WagError, WagGrant, WagLedger, verify_tap_events,
};
use ivm_server::capability::CommandVerifier;
use ivm_server::engine::{Config, Layout};
use ivm_server::rpc::{self, VmCreated};
use ivm_server::{Client, ClientError, HostTool, RunningServer, Server, Service, VmmBackend};
use serde_json::{Value, json};
use tempfile::TempDir;

const SENTINEL: &[u8] = b"IVM-HOST-SECRET-SENTINEL-5f1c9a7e";
const CAP: u64 = 1_000;
const MEMORY: u64 = 1 << 20;

/// What the services behind the tools were sent.
type Upstream = Arc<Mutex<Vec<String>>>;

/// The tools are `http.get` for 40 and `mail.send`, which is irreversible, for
/// 5. Both echo their credentials. `buggy` panics.
fn tools(upstream: &Upstream) -> Vec<HostTool> {
    let tool = |name: &str, reversibility, cost_micro_usd| {
        let (name, upstream) = (name.to_owned(), Arc::clone(upstream));
        HostTool {
            name: name.clone(),
            policy: Policy {
                reversibility,
                cost_micro_usd,
            },
            secret: Some(Secret::new(SENTINEL).unwrap()),
            handler: Arc::new(move |request, secret| {
                assert_eq!(secret, SENTINEL);
                let request = String::from_utf8_lossy(request);
                upstream.lock().unwrap().push(format!("{name} {request}"));
                Ok([b"200 ", secret].concat())
            }),
        }
    };
    let buggy = HostTool {
        handler: Arc::new(|_, _| panic!("a bug in a tool")),
        secret: None,
        ..tool("buggy", Reversibility::Reversible, 0)
    };
    vec![
        tool("http.get", Reversibility::Reversible, 40),
        tool("mail.send", Reversibility::Irreversible, 5),
        buggy,
    ]
}

/// A process can only have one VM, so tests take turns.
fn exclusive() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Files {
    ledger: WagLedger,
    dir: TempDir,
}

/// A ledger with the grant `root`, which permits `kernel`, the scope of all
/// `exec`s here, and `http.get`.
fn files() -> Files {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    let files = Files { ledger, dir };
    files.issue("root", &["kernel", "http.get"], CAP);
    files
}

impl Files {
    fn issue(&self, jti: &str, scopes: &[&str], cap: u64) {
        let grant = WagGrant {
            jti: jti.into(),
            parent_jti: None,
            tool_scopes: scopes.iter().map(|&s| s.into()).collect(),
            reversibility: Reversibility::Reversible,
            exp_unix: u64::MAX,
            cost_cap_micro_usd: cap,
        };
        self.ledger.issue_root(grant, 0).unwrap();
    }

    fn backend(&self, state: &str, upstream: &Upstream) -> Result<VmmBackend, BackendError> {
        let state = self.dir.path().join(state);
        let ledger = self.ledger.clone();
        VmmBackend::new(state, ledger, guest_elf::elf(), tools(upstream))
    }
}

struct Daemon {
    client: Client,
    upstream: Upstream,
    // Stops before its files disappear.
    _server: RunningServer,
    files: Files,
    _exclusive: MutexGuard<'static, ()>,
}

fn daemon() -> Daemon {
    let exclusive = exclusive();
    let files = files();
    let upstream = Upstream::default();
    let backend = files.backend("state", &upstream).unwrap();
    let service = Service::open(
        Box::new(backend),
        files.ledger.clone(),
        Layout::new(files.dir.path().join("control")),
        Config {
            court: Some(ivm_server::engine::CourtRunner {
                executable: env!("CARGO_BIN_EXE_ivm-court").into(),
                policy: ivm_server::engine::CourtPolicy {
                    offset: 0,
                    required: b"good".into(),
                    historical_failure: b"bad".into(),
                    workspace_pins: Default::default(),
                    artifact_path: None,
                    require_nonempty_workspace_diff: false,
                    min_executed_tests: 0,
                },
            }),
            verifier: Some(Arc::new(CommandVerifier {
                argv: ["/usr/bin/grep", "-q", "good"].map(String::from).into(),
                timeout: Duration::from_secs(5),
            })),
            ..Config::default()
        },
    )
    .unwrap();
    let server = Server::bind(files.dir.path().join("ivm.sock"), service)
        .unwrap()
        .spawn();
    Daemon {
        client: Client::connect(server.path()).unwrap(),
        upstream,
        _server: server,
        files,
        _exclusive: exclusive,
    }
}

fn vm(id: &str) -> VmId {
    VmId::new(id).unwrap()
}

fn spec(id: &str, source: Option<PathBuf>) -> VmSpec {
    VmSpec {
        dependency_source: None,
        strip_git_future_history: false,
        id: vm(id),
        grant_jti: "root".into(),
        vcpus: 1,
        memory_bytes: MEMORY,
        source,
    }
}

/// Run a command of the kernel for 1 micro-USD.
fn command(id: &str, argv: &[&str]) -> ExecRequest {
    ExecRequest {
        vm: vm(id),
        grant_jti: "root".into(),
        tool: "kernel".into(),
        reversibility: Reversibility::Reversible,
        argv: argv.iter().map(|&a| a.into()).collect(),
        env: BTreeMap::new(),
        timeout_ms: 10_000,
        cost_micro_usd: 1,
    }
}

impl Daemon {
    fn create(&mut self, id: &str) -> VmCreated {
        self.client.create(&spec(id, None)).unwrap()
    }

    fn fork(&mut self, parent: &str, child: &str) -> VmCreated {
        let request = ForkRequest {
            parent: vm(parent),
            child: vm(child),
            grant_jti: "root".into(),
        };
        self.client.fork(&request).unwrap()
    }

    fn exec(&mut self, id: &str, argv: &[&str]) -> ExecReceipt {
        self.client.exec(&command(id, argv)).unwrap()
    }

    /// The output of a command that is expected to succeed.
    #[track_caller]
    fn ok(&mut self, id: &str, argv: &[&str]) -> String {
        let receipt = self.exec(id, argv);
        let stdout = String::from_utf8(receipt.stdout).unwrap();
        assert_eq!(receipt.exit_code, Some(0), "{argv:?}: {stdout}");
        assert_eq!(receipt.stderr, b"");
        stdout
    }

    /// Expect a command to fail with an error code of a device.
    #[track_caller]
    fn refused(&mut self, id: &str, argv: &[&str], error: u64) {
        let receipt = self.exec(id, argv);
        let stdout = String::from_utf8(receipt.stdout).unwrap();
        assert_eq!(stdout, format!("error {}\n", error.cast_signed()));
        assert_eq!(receipt.exit_code, Some(1));
    }

    fn log(&mut self, id: &str) -> Vec<TapEvent> {
        let log = self.client.tap_read(&vm(id), 0).unwrap();
        assert_eq!(verify_tap_events(&log), Ok(()));
        log
    }

    fn diff(&mut self, id: &str, base: &SnapshotId) -> Vec<DiffEntry> {
        self.client.diff(&vm(id), base).unwrap()
    }

    fn spent(&self, jti: &str) -> u64 {
        self.files.ledger.status(jti).unwrap().spent_micro_usd
    }
}

fn payload(event: &TapEvent) -> Value {
    serde_json::from_slice(&event.payload).unwrap()
}

fn count(log: &[TapEvent], kind: TapEventKind) -> usize {
    log.iter().filter(|e| e.kind == kind).count()
}

fn added(path: &str, content: &str) -> DiffEntry {
    DiffEntry::Added {
        path: path.into(),
        after: Sha256Digest::of(content.as_bytes()),
    }
}

#[track_caller]
fn assert_code<T: std::fmt::Debug>(result: Result<T, ClientError>, code: i64) {
    match result {
        Err(ClientError::Rpc(e)) => assert_eq!(e.code, code, "{e}"),
        other => panic!("expected error {code}, got {other:?}"),
    }
}

#[test]
fn branches_diverge_in_ram_and_files_and_roll_back_in_both() {
    let mut d = daemon();
    d.create("parent");
    d.ok("parent", &["write", "f", "base"]);
    d.ok("parent", &["keep", "base in RAM"]);
    let base = d.fork("parent", "child").snapshot;

    // The child has what the parent had, in RAM that it did not write itself.
    assert_eq!(d.ok("child", &["recall"]), "base in RAM");
    assert_eq!(d.ok("child", &["cat", "f"]), "base");
    d.ok("child", &["keep", "child"]);
    d.ok("child", &["write", "f", "child"]);
    d.ok("child", &["write", "new", "n"]);
    d.ok("parent", &["keep", "parent"]);
    d.ok("parent", &["rm", "f"]);
    assert_eq!(d.ok("child", &["recall"]), "child");
    assert_eq!(d.ok("parent", &["recall"]), "parent");
    let (before, after) = (Sha256Digest::of(b"base"), Sha256Digest::of(b"child"));
    let modified = DiffEntry::Modified {
        path: "f".into(),
        before,
        after,
    };
    assert_eq!(d.diff("child", &base), [modified, added("new", "n")]);
    let deleted = DiffEntry::Deleted {
        path: "f".into(),
        before,
    };
    assert_eq!(d.diff("parent", &base), std::slice::from_ref(&deleted));

    for _ in 0..2 {
        d.client.rollback(&vm("child"), &base).unwrap();
        assert_eq!(d.diff("child", &base), []);
        assert_eq!(d.ok("child", &["recall"]), "base in RAM");
        assert_eq!(d.ok("child", &["cat", "f"]), "base");
        d.ok("child", &["keep", "again"]);
        d.ok("child", &["rm", "f"]);
    }
    assert_eq!(d.ok("parent", &["recall"]), "parent");
    assert_eq!(d.diff("parent", &base), [deleted]);

    // One micro-USD too much runs nothing, and what is left is enough.
    let left = CAP - d.spent("root");
    let mut last = command("child", &["write", "paid", "x"]);
    last.cost_micro_usd = left + 1;
    let error = d.client.exec(&last).unwrap_err().wag();
    let (requested, available) = (left + 1, left);
    let exceeded = WagError::BudgetExceeded {
        requested,
        available,
    };
    assert_eq!(error, Some(exceeded));
    assert!(!d.diff("child", &base).contains(&added("paid", "x")));
    last.cost_micro_usd = left;
    assert_eq!(d.client.exec(&last).unwrap().exit_code, Some(0));
    assert!(d.diff("child", &base).contains(&added("paid", "x")));

    d.client.destroy(&vm("child")).unwrap();
    assert_code(d.client.diff(&vm("child"), &base), rpc::VM_NOT_FOUND);
    assert_code(d.client.create(&spec("child", None)), rpc::VM_EXISTS);
    let log = d.log("child");
    assert_eq!(payload(log.last().unwrap())["event"], "destroyed");
    let workspaces = fs::read_dir(d.files.dir.path().join("state/vms")).unwrap();
    assert_eq!(workspaces.count(), 1);
}

#[test]
fn every_vm_boots_the_kernel_which_attests_it_in_its_own_log() {
    let mut d = daemon();
    for id in ["a", "b"] {
        d.create(id);
        let log = d.log(id);
        assert_eq!(log[1].kind, TapEventKind::Exec);
        assert!(log[1].payload.starts_with(b"boot ivm-guest-kernel "));
        let booted = payload(&log[2]);
        assert_eq!(booted["event"], "booted");
        // The guest has read the hash of its event back from the device.
        let head = format!("tap: event 1, head {}\n", log[1].hash);
        assert!(booted["console"].as_str().unwrap().contains(&head));
    }

    let mut request = command("a", &["env"]);
    request.env = [("K".into(), "v 1".into()), ("L".into(), String::new())].into();
    assert_eq!(d.client.exec(&request).unwrap().stdout, b"K=v 1\nL=\n");
    assert_eq!(d.ok("a", &["echo", "x", "", "y z"]), "x  y z\n");
    let receipt = d.exec("a", &["reboot"]);
    assert_eq!(receipt.exit_code, Some(127));
    assert_eq!(d.exec("a", &["write", "f"]).exit_code, Some(2));

    let before = d.log("a").len();
    let receipt = d.exec("a", &["write", "f", "data"]);
    let log = d.log("a");
    assert_eq!(log.last().unwrap().hash, receipt.tap_head);
    use TapEventKind::{Exec, Mutation};
    let kinds: Vec<_> = log[before..].iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [Exec, Mutation, Exec]);
    // The parent's log is not affected by what happens elsewhere.
    assert_eq!(d.log("b").len(), 4);
}

#[test]
fn what_a_guest_pays_for_tools_counts_as_spent_by_its_execution() {
    let mut d = daemon();
    d.create("a");
    let spent = |d: &mut Daemon| {
        let status = d.client.call("vm.status", json!({"vm": "a"})).unwrap();
        status["execution"]["spent_micro_usd"].as_u64().unwrap()
    };
    // Control: without a call, it is the command alone.
    d.ok("a", &["echo", "x"]);
    assert_eq!(spent(&mut d), 1);
    d.ok("a", &["call", "http.get", "/1"]);
    assert_eq!(spent(&mut d), 42);
    // One that the grant does not permit costs nothing.
    d.refused("a", &["call", "mail.send", "x"], wag::SCOPE_DENIED);
    assert_eq!(spent(&mut d), 43);
    assert_eq!(d.spent("root"), 43);
}

#[test]
fn tool_calls_of_guests_are_judged_by_the_grant_and_charged_to_it() {
    let mut d = daemon();
    d.create("a");
    let redacted = format!("200 {}", "*".repeat(SENTINEL.len()));
    assert_eq!(d.ok("a", &["call", "http.get", "/1"]), redacted);
    assert_eq!(d.spent("root"), 41);
    d.refused("a", &["call", "mail.send", "x"], wag::SCOPE_DENIED);
    d.refused("a", &["call", "nothing", "x"], wag::UNKNOWN_TOOL);
    assert_eq!(d.spent("root"), 43);

    let scopes = ["kernel", "http.get", "mail.send", "buggy"];
    d.files.issue("tight", &scopes, 42);
    let mut call = |tool: &str| {
        let mut request = command("a", &["call", tool, "/2"]);
        request.grant_jti = "tight".into();
        String::from_utf8(d.client.exec(&request).unwrap().stdout).unwrap()
    };
    let error = |code: u64| format!("error {}\n", code.cast_signed());
    // The scope is there now, but the grant is only for what is reversible.
    assert_eq!(call("mail.send"), error(wag::IRREVERSIBLE_DENIED));
    // The command itself takes the last but 40, so this is to the last one.
    assert_eq!(call("http.get"), redacted);
    assert_eq!(d.spent("tight"), 42);

    d.files.issue("short", &scopes, 40);
    let mut request = command("a", &["call", "http.get", "/3"]);
    request.grant_jti = "short".into();
    let stdout = d.client.exec(&request).unwrap().stdout;
    assert_eq!(stdout, error(wag::BUDGET_EXCEEDED).as_bytes());
    assert_eq!(d.spent("short"), 1, "only the command was charged for");
    request.argv[1] = "buggy".into();
    let stdout = d.client.exec(&request).unwrap().stdout;
    assert_eq!(stdout, error(wag::FAILED).as_bytes());

    assert_eq!(*d.upstream.lock().unwrap(), ["http.get /1", "http.get /2"]);
    let log = d.log("a");
    assert_eq!(count(&log, TapEventKind::Denied), 4);
}

#[test]
fn no_byte_of_a_secret_gets_into_the_ram_of_a_guest() {
    let _guard = exclusive();
    let files = files();
    let upstream = Upstream::default();
    let backend = files.backend("state", &upstream).unwrap();
    backend.create(&spec("a", None)).unwrap();
    let receipt = backend.exec(&command("a", &["call", "http.get", "/"]));
    assert_eq!(receipt.unwrap().exit_code, Some(0));
    // It was used, and echoed.
    assert_eq!(upstream.lock().unwrap().len(), 1);

    let found = |needle: &[u8]| {
        let ram = backend.read_ram(&vm("a")).unwrap();
        let bytes: usize = ram.iter().map(|(_, bytes)| bytes.len()).sum();
        assert!(bytes >= 5 * ivm_vmm::PAGE_SIZE, "all of RAM");
        ram.iter()
            .any(|(_, bytes)| bytes.windows(needle.len()).any(|w| w == needle))
    };
    let (head, tail) = SENTINEL.split_at(SENTINEL.len() / 2);
    assert!(!found(head) && !found(tail));
    // Control: the response is there, and so is what the guest is told.
    assert!(found(&[b'*'; SENTINEL.len()]));
    let told = str::from_utf8(head).unwrap();
    backend.exec(&command("a", &["keep", told])).unwrap();
    assert!(found(head));
}

#[test]
fn guest_that_attacks_its_log_only_adds_to_it() {
    let mut d = daemon();
    let base = d.create("a").snapshot;
    d.ok("a", &["emit", "1", "evidence"]);
    let before = d.log("a");
    assert_eq!(count(&before, TapEventKind::Tamper), 0);

    for register in ["tap.head", "tap.count", "tap.magic"] {
        d.ok("a", &["poke", register, "0"]);
    }
    let forged = tap::TAMPER.to_string();
    d.refused("a", &["emit", &forged, "x"], tap::FORBIDDEN);
    d.client.rollback(&vm("a"), &base).unwrap();
    // The registers are what they were.
    let seen = d.exec("a", &["peek", "tap.magic"]);
    let magic = u64::from(tap::MAGIC_VALUE) | 1 << 32;
    assert_eq!(seen.stdout, format!("{magic:#x}\n").as_bytes());

    let after = d.log("a");
    assert_eq!(after[..before.len()], before);
    assert_eq!(count(&after, TapEventKind::Tamper), 4);
    assert!(before.iter().any(|e| e.payload == b"evidence"));
}

#[test]
fn command_that_hangs_or_crashes_is_undone_in_ram_and_the_vm_lives_on() {
    let mut d = daemon();
    d.create("a");
    d.ok("a", &["keep", "before"]);

    let mut spin = command("a", &["spin"]);
    spin.timeout_ms = 50;
    let receipt = d.client.exec(&spin).unwrap();
    assert_eq!((receipt.exit_code, receipt.timed_out), (None, true));
    assert!(receipt.duration_ms >= 50);
    assert_eq!(d.ok("a", &["recall"]), "before");

    let log = d.log("a").len();
    // The last one is refused by the CPU, the others by the host.
    for target in ["code", "mailbox", "unmapped", "misaligned"] {
        let receipt = d.exec("a", &["poke", target, "0"]);
        assert_eq!((receipt.exit_code, receipt.timed_out), (None, false));
        let stderr = String::from_utf8(receipt.stderr).unwrap();
        assert!(stderr.starts_with("the machine stopped: "), "{stderr}");
        assert_eq!(d.ok("a", &["recall"]), "before");
    }
    let log = &d.log("a")[log..];
    let restored = |e: &&TapEvent| {
        e.kind == TapEventKind::Lifecycle && payload(e)["event"] == "machine_restored"
    };
    assert_eq!(log.iter().filter(restored).count(), 4);
    // The last one never got to the host as an access.
    assert_eq!(count(log, TapEventKind::Denied), 3);
}

/// Else a command could overwrite return addresses or whatever the kernel has
/// borrowed, which stage 2 permissions cannot prevent.
#[test]
fn commands_cannot_choose_an_address_in_the_kernel_to_store_to() {
    const VALUE: u64 = 0x1db7_c0de_5afe_f00d;
    let mut d = daemon();
    d.create("a");
    d.ok("a", &["keep", "before"]);
    let log = d.log("a").len();
    let value = format!("{VALUE:#x}");

    // The stack from end to end, `.bss`, and all else that is mapped.
    let image = ivm_vmm::KernelImage::parse(guest_elf::elf()).unwrap();
    let stack = image.uninitialized().last().unwrap();
    assert_eq!(stack.end - stack.start, 0x4000);
    let mut addresses: Vec<u64> = stack.step_by(0x400).collect();
    addresses.extend(image.uninitialized().flat_map(|r| [r.start, r.end - 8]));
    addresses.extend([image.entry(), ivm_devices::agent::MAILBOX, tap::BASE]);
    for address in addresses {
        for address in [address.to_string(), format!("{address:#x}")] {
            for argv in [&["poke", &address, &value][..], &["peek", &address]] {
                let receipt = d.exec("a", argv);
                assert_eq!(receipt.exit_code, Some(2), "{argv:?}");
                assert_eq!(receipt.stdout, b"wrong arguments\n");
            }
        }
    }
    // Nor can they get there from a target that exists.
    for target in ["scratch+16", "scratch ", "", "stack"] {
        assert_eq!(d.exec("a", &["poke", target, &value]).exit_code, Some(2));
    }
    assert_eq!(d.ok("a", &["recall"]), "before");
    let log = &d.log("a")[log..];
    assert_eq!(count(log, TapEventKind::Lifecycle), 0, "never restored");
    assert_eq!(count(log, TapEventKind::Tamper), 0);

    // Control: a store that is permitted has its effect, and only there.
    d.ok("a", &["poke", "scratch", &value]);
    assert_eq!(d.ok("a", &["peek", "scratch"]), format!("{value}\n"));
    assert_eq!(d.ok("a", &["recall"]), "before");
}

#[test]
fn guest_does_not_get_out_of_its_workspace() {
    let mut d = daemon();
    let source = d.files.dir.path().join("source");
    fs::create_dir_all(source.join("d")).unwrap();
    let text = "0123456789".repeat(1000);
    fs::write(source.join("d/f"), &text).unwrap();
    fs::write(d.files.dir.path().join("host"), "host").unwrap();
    symlink(d.files.dir.path().join("host"), source.join("link")).unwrap();
    symlink(d.files.dir.path(), source.join("up")).unwrap();
    d.client.create(&spec("a", Some(source.clone()))).unwrap();

    // Control: longer than the buffer of the kernel.
    assert_eq!(d.ok("a", &["cat", "d/f"]), text);
    d.ok("a", &["write", "d/f", "guest"]);
    let host = d.files.dir.path().join("host");
    let absolute = host.to_str().unwrap().to_owned();
    for path in ["../../../host", "link", "up/host", &absolute] {
        d.refused("a", &["cat", path], workspace::PATH_DENIED);
        d.refused("a", &["write", path, "x"], workspace::PATH_DENIED);
    }
    d.refused("a", &["cat", "none"], workspace::NOT_FOUND);
    assert_eq!(fs::read(&host).unwrap(), b"host");
    assert_eq!(fs::read_to_string(source.join("d/f")).unwrap(), text);
    assert_eq!(count(&d.log("a"), TapEventKind::Denied), 8);
}

#[test]
fn malformed_requests_are_refused_and_free() {
    let mut d = daemon();
    for (vcpus, memory_bytes) in [(0, MEMORY), (2, MEMORY), (1, 4096)] {
        let spec = VmSpec {
            vcpus,
            memory_bytes,
            ..spec("a", None)
        };
        assert_code(d.client.create(&spec), rpc::INVALID_PARAMS);
    }
    let unpaid = VmSpec {
        grant_jti: "nobody".into(),
        ..spec("a", None)
    };
    let error = d.client.create(&unpaid).unwrap_err().wag();
    assert!(matches!(error, Some(WagError::Unmeasurable { .. })));
    // None of these took the id.
    d.create("a");

    let long = "x".repeat(ivm_devices::agent::MAILBOX_SIZE);
    let mut no_time = command("a", &["env"]);
    no_time.timeout_ms = 0;
    for bad in [command("a", &["echo", &long]), command("a", &[]), no_time] {
        assert_code(d.client.exec(&bad), rpc::INVALID_PARAMS);
    }
    assert_code(d.client.exec(&command("b", &["env"])), rpc::VM_NOT_FOUND);
    let unknown = SnapshotId::new("vmm-99").unwrap();
    let result = d.client.rollback(&vm("a"), &unknown);
    assert_code(result, rpc::SNAPSHOT_NOT_FOUND);
    assert_eq!(d.spent("root"), 0);

    let mut wrong = command("a", &["write", "f", "x"]);
    wrong.tool = "shell".into();
    let error = d.client.exec(&wrong).unwrap_err().wag();
    assert!(matches!(error, Some(WagError::ScopeDenied { .. })));
    let log = d.log("a");
    let denied = log.last().unwrap();
    assert_eq!(denied.kind, TapEventKind::Denied);
    assert_eq!(payload(denied)["error"]["code"], json!("scope_denied"));
}

#[test]
fn hardware_belongs_to_one_backend_at_a_time() {
    let _guard = exclusive();
    let files = files();
    let upstream = Upstream::default();
    let first = files.backend("first", &upstream).unwrap();
    let second = files.backend("second", &upstream);
    assert!(matches!(second, Err(BackendError::Hypervisor(e)) if e.contains("busy")));
    // The failure has not harmed the first one, whose end makes room.
    first.create(&spec("a", None)).unwrap();
    drop(first);
    let third = files.backend("third", &upstream).unwrap();
    third.create(&spec("a", None)).unwrap();
    drop(third);

    let state = files.dir.path().join("state");
    let ledger = files.ledger.clone();
    let not_a_kernel = VmmBackend::new(state, ledger, b"\x7fELF", Vec::new());
    assert!(matches!(not_a_kernel, Err(BackendError::Hypervisor(_))));
}

impl Daemon {
    /// Do an operation on behalf of a VM.
    fn intent(&mut self, by: &VmCreated, seq: u64, op: IntentOp, payload: &[u8]) -> Answer {
        self.client.intent(&IntentFrame {
            epoch_id: by.identity.epoch,
            execution_id: by.identity.branch.execution().clone(),
            call_seq: seq,
            capability_id: None,
            reversibility: EffectClass::Irreversible,
            intent_op: op,
            payload_bytes: payload.to_vec(),
        })
    }
}

type Answer = Result<IntentOutcome, ClientError>;

#[test]
fn irreversible_calls_of_forked_guests_wait_for_the_commit_of_their_branch() {
    let mut d = daemon();
    let grant = WagGrant {
        jti: "mail".into(),
        parent_jti: None,
        tool_scopes: ["kernel", "http.get", "mail.send"].map(String::from).into(),
        reversibility: Reversibility::Irreversible,
        exp_unix: u64::MAX,
        cost_cap_micro_usd: CAP,
    };
    d.files.ledger.issue_root(grant, 0).unwrap();
    let send = |d: &mut Daemon, id: &str, tool: &str, text: &str| {
        let mut request = command(id, &["call", tool, text]);
        request.grant_jti = "mail".into();
        let receipt = d.client.exec(&request).unwrap();
        String::from_utf8(receipt.stdout).unwrap()
    };
    let root = d.create("root");
    let (left, right) = (d.fork("root", "left"), d.fork("root", "right"));
    let held = format!("error {}\n", wag::HELD.cast_signed());
    let answers = [
        send(&mut d, "left", "mail.send", "from-left"),
        send(&mut d, "right", "mail.send", "from-right"),
    ];
    for answer in answers {
        assert_eq!(answer, held);
    }
    assert_eq!(*d.upstream.lock().unwrap(), [""; 0]);
    // Control: the same guest may do what can be done twice, and the original
    // may do either.
    send(&mut d, "left", "http.get", "/");
    send(&mut d, "root", "mail.send", "from-root");
    let direct = ["http.get /", "mail.send from-root"];
    assert_eq!(*d.upstream.lock().unwrap(), direct);

    let submitted = d.intent(&left, 1, IntentOp::Submit, b"good").unwrap();
    let IntentOutcome::Submitted { artifact } = submitted else {
        panic!("{submitted:?}");
    };
    let result = json!({"execution": left.identity.branch.execution(), "artifact": artifact});
    let result = result.to_string().into_bytes();
    d.intent(&left, 2, IntentOp::Verify, &result).unwrap();
    // Neither branch can do it itself.
    for branch in [&left, &right] {
        let error = d.intent(branch, 3, IntentOp::Commit, &result).unwrap_err();
        let code = error.refusal().unwrap().refusal_code;
        assert_eq!(code, RefusalCode::UncommittedBranch);
    }
    assert_eq!(d.upstream.lock().unwrap().len(), 2);
    for _ in 0..2 {
        d.intent(&root, 1, IntentOp::Commit, &result).unwrap();
    }
    let all = [direct[0], direct[1], "mail.send from-left"];
    assert_eq!(*d.upstream.lock().unwrap(), all);
    // The response has the credentials in it, and what is stored has not.
    let artifacts = d.files.dir.path().join("control/artifacts");
    let mut stored = 0;
    for file in fs::read_dir(artifacts).unwrap() {
        let contents = fs::read(file.unwrap().path()).unwrap();
        assert!(!contents.windows(SENTINEL.len()).any(|w| w == SENTINEL));
        stored += usize::from(contents.starts_with(b"200 "));
    }
    assert_eq!(stored, 1);
}

/// A VM that was on the disk is still the execution that the engine knows, so what its guest
/// asks for is held as before, together with what it had asked for earlier.
#[test]
fn irreversible_calls_are_still_held_after_a_vm_was_on_the_disk() {
    let mut d = daemon();
    let grant = WagGrant {
        jti: "mail".into(),
        parent_jti: None,
        tool_scopes: ["kernel", "mail.send"].map(String::from).into(),
        reversibility: Reversibility::Irreversible,
        exp_unix: u64::MAX,
        cost_cap_micro_usd: CAP,
    };
    d.files.ledger.issue_root(grant, 0).unwrap();
    let send = |d: &mut Daemon, id: &str, text: &str| {
        let mut request = command(id, &["call", "mail.send", text]);
        request.grant_jti = "mail".into();
        let receipt = d.client.exec(&request).unwrap();
        assert_eq!(receipt.exit_code, Some(1));
        String::from_utf8(receipt.stdout).unwrap()
    };
    let held = format!("error {}\n", wag::HELD.cast_signed());
    let root = d.create("root");
    let left = d.fork("root", "left");
    assert_eq!(send(&mut d, "left", "before"), held);
    // More than once, as what comes back from the disk can go there again.
    for (n, text) in [(0, "once"), (1, "twice")] {
        let wait = json!({"wake_on": null, "reason": "nothing to do"}).to_string();
        d.intent(&left, 2 * n + 1, IntentOp::Suspend, wait.as_bytes())
            .unwrap();
        assert_eq!(parked(&d.files).len(), 1);
        d.intent(&left, 2 * n + 2, IntentOp::Resume, b"null")
            .unwrap();
        assert_eq!(parked(&d.files), [] as [PathBuf; 0]);
        assert_eq!(send(&mut d, "left", text), held);
    }
    assert_eq!(*d.upstream.lock().unwrap(), [""; 0]);
    assert_eq!(d.spent("mail"), 18);

    // All of it is performed with the branch, and once.
    let submitted = d.intent(&left, 5, IntentOp::Submit, b"good").unwrap();
    let IntentOutcome::Submitted { artifact } = submitted else {
        panic!("{submitted:?}");
    };
    let result = json!({"execution": left.identity.branch.execution(), "artifact": artifact});
    let result = result.to_string().into_bytes();
    d.intent(&left, 6, IntentOp::Verify, &result).unwrap();
    // Nor has it got any rights on the way.
    let error = d.intent(&left, 7, IntentOp::Commit, &result).unwrap_err();
    let code = error.refusal().unwrap().refusal_code;
    assert_eq!(code, RefusalCode::UncommittedBranch);
    d.intent(&root, 1, IntentOp::Commit, &result).unwrap();
    let mut sent = d.upstream.lock().unwrap().clone();
    sent.sort_unstable();
    assert_eq!(
        sent,
        ["mail.send before", "mail.send once", "mail.send twice"]
    );
}

/// The same for the backend alone: only going back makes another execution.
#[test]
fn a_vm_keeps_its_execution_on_the_disk_but_not_when_it_is_rolled_back() {
    let _exclusive = exclusive();
    let files = files();
    let backend = files.backend("state", &Upstream::default()).unwrap();
    backend.create(&spec("root", None)).unwrap();
    let request = ForkRequest {
        parent: vm("root"),
        child: vm("left"),
        grant_jti: "root".into(),
    };
    backend.fork(&request).unwrap();
    let snapshot = backend.snapshot(&vm("root")).unwrap();
    let old = backend.identity(&vm("root")).unwrap();
    backend.rollback(&vm("root"), &snapshot).unwrap();
    let rewound = backend.identity(&vm("root")).unwrap();
    assert_ne!(rewound.execution(), old.execution());
    assert!(rewound.may_commit() && !rewound.may_act_irreversibly());
    for id in ["root", "left"] {
        let before = backend.identity(&vm(id)).unwrap();
        for _ in 0..2 {
            backend.suspend(&vm(id)).unwrap();
            assert_eq!(backend.identity(&vm(id)).unwrap(), before);
            backend.resume(&vm(id)).unwrap();
            assert_eq!(backend.identity(&vm(id)).unwrap(), before);
            let receipt = backend.exec(&command(id, &["recall"])).unwrap();
            assert!(receipt.exit_code.is_some());
            assert_eq!(backend.identity(&vm(id)).unwrap(), before);
        }
    }
}

/// Nothing limits how often a VM can go to the disk, and it can still be copied and put back
/// after that.
#[test]
fn a_vm_can_go_to_the_disk_any_number_of_times() {
    let _exclusive = exclusive();
    let files = files();
    let backend = files.backend("state", &Upstream::default()).unwrap();
    backend.create(&spec("root", None)).unwrap();
    let snapshot = backend.snapshot(&vm("root")).unwrap();
    // As the execution that it was created with, and as the one that it is once it was put back.
    for put_back in [false, true] {
        let before = backend.identity(&vm("root")).unwrap();
        // A machine knows 16 of the executions that it was before one by one.
        for n in 0..40 {
            backend.suspend(&vm("root")).unwrap();
            assert_eq!(parked(&files).len(), 1);
            backend
                .resume(&vm("root"))
                .unwrap_or_else(|e| panic!("resume {n}, put back: {put_back}: {e}"));
            assert_eq!(parked(&files), [] as [PathBuf; 0]);
            assert_eq!(backend.identity(&vm("root")).unwrap(), before);
        }
        let receipt = backend.exec(&command("root", &["recall"])).unwrap();
        assert!(receipt.exit_code.is_some());
        // These get it back from the disk themselves.
        backend.suspend(&vm("root")).unwrap();
        backend.snapshot(&vm("root")).unwrap();
        backend.suspend(&vm("root")).unwrap();
        let child = if put_back { "right" } else { "left" };
        let request = ForkRequest {
            parent: vm("root"),
            child: vm(child),
            grant_jti: "root".into(),
        };
        backend.fork(&request).unwrap();
        assert_eq!(backend.identity(&vm("root")).unwrap(), before);
        let forked = backend.identity(&vm(child)).unwrap();
        assert_ne!(forked.execution(), before.execution());
        assert!(!forked.may_commit());
        backend.suspend(&vm("root")).unwrap();
        backend.rollback(&vm("root"), &snapshot).unwrap();
        let after = backend.identity(&vm("root")).unwrap();
        assert_ne!(after.execution(), before.execution());
    }
}

/// The device has charged a call that is held, but that was a while ago.
#[test]
fn held_calls_are_not_made_once_the_grant_has_expired_or_is_settled() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum End {
        None,
        Expired,
        Settled,
    }
    for end in [End::None, End::Expired, End::Settled] {
        let mut d = daemon();
        let now = || {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            now.unwrap().as_secs()
        };
        let exp_unix = match end {
            End::Expired => now() + 3,
            _ => u64::MAX,
        };
        let grant = WagGrant {
            jti: "mail".into(),
            parent_jti: None,
            tool_scopes: ["kernel", "mail.send"].map(String::from).into(),
            reversibility: Reversibility::Irreversible,
            exp_unix,
            cost_cap_micro_usd: CAP,
        };
        d.files.ledger.issue_root(grant, 0).unwrap();
        let root = d.create("root");
        let left = d.fork("root", "left");
        let mut request = command("left", &["call", "mail.send", "late"]);
        request.grant_jti = "mail".into();
        let stdout = d.client.exec(&request).unwrap().stdout;
        assert_eq!(
            stdout,
            format!("error {}\n", wag::HELD.cast_signed()).as_bytes()
        );
        assert_eq!(d.spent("mail"), 6);

        let submitted = d.intent(&left, 1, IntentOp::Submit, b"good").unwrap();
        let IntentOutcome::Submitted { artifact } = submitted else {
            panic!("{submitted:?}");
        };
        let result = json!({"execution": left.identity.branch.execution(), "artifact": artifact});
        let result = result.to_string().into_bytes();
        d.intent(&left, 2, IntentOp::Verify, &result).unwrap();
        match end {
            End::None => {}
            End::Expired => {
                while now() < exp_unix {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            End::Settled => drop(d.client.settle("mail").unwrap()),
        }
        let outcome = d.intent(&root, 1, IntentOp::Commit, &result).unwrap();
        let IntentOutcome::Committed { effects, .. } = outcome else {
            panic!("{outcome:?}");
        };
        let made = usize::from(end == End::None);
        assert_eq!(d.upstream.lock().unwrap().len(), made, "{end:?}");
        assert_eq!(effects.performed.len(), made);
        assert_eq!(effects.failed.len(), 1 - made);
        let status = d.client.call("status", json!({})).unwrap();
        let state = if end == End::None { "done" } else { "held" };
        assert_eq!(status["tasks"], json!({state: 1}), "{end:?}");
        assert_eq!(d.spent("mail"), 6, "charged once");
    }
}

#[test]
fn kill_switch_interrupts_a_guest_that_does_not_cooperate() {
    let mut d = daemon();
    d.create("a");
    d.ok("a", &["keep", "note"]);
    let path = d._server.path().to_path_buf();
    let mut spin = command("a", &["spin"]);
    spin.timeout_ms = 60_000;
    let start = Instant::now();
    let running = std::thread::spawn({
        let path = path.clone();
        move || Client::connect(path).unwrap().exec(&spin)
    });
    // `tap_read` does not wait for the guest, but what it does appears only at
    // the end. The ledger has the charge right before the guest runs.
    while d.files.ledger.status("root").unwrap().spent_micro_usd < 2 {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(2));
    }
    std::thread::sleep(Duration::from_millis(20));
    d.client
        .call("kill.engage", json!({"reason": "it does not end"}))
        .unwrap();
    let receipt = running.join().unwrap().unwrap();
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_eq!((receipt.exit_code, receipt.timed_out), (None, false));
    let refused = |d: &mut Daemon| {
        let error = d.client.exec(&command("a", &["recall"])).unwrap_err();
        assert_eq!(
            error.refusal().unwrap().refusal_code,
            RefusalCode::KillSwitchEngaged
        );
    };
    refused(&mut d);

    let token = fs::read_to_string(d.files.dir.path().join("control/operator.token")).unwrap();
    let release = json!({"reason": "over", "operator_token": token});
    d.client.call("kill.release", release).unwrap();
    // The machine goes on from before the command.
    assert!(d.ok("a", &["recall"]).contains("note"));
}

/// The attack that the ownership of snapshots is there to prevent: the RAM and
/// the CPU of a machine, not only its files, would end up with another agent.
#[test]
fn no_agent_gets_the_ram_of_another_by_rolling_back_to_its_snapshot() {
    let mut d = daemon();
    let register = json!({"agent": "alice", "token": null});
    d.client.call("agent.register", register).unwrap();
    d.create("a");
    d.ok("a", &["keep", "secret of alice"]);
    // The first snapshot of a fork has what the parent had in RAM.
    let secret = d.fork("a", "a2").snapshot;

    // Another process, so another agent, which has a budget of its own.
    d.files.issue("other", &["kernel"], CAP);
    let socket = d.files.dir.path().join("ivm.sock");
    let mallory = |method: &str, params: Value| -> Result<Value, String> {
        let output = Command::new(env!("CARGO_BIN_EXE_ivm"))
            .arg("call")
            .arg(&socket)
            .args([method, &params.to_string()])
            .output()
            .unwrap();
        if output.status.success() {
            Ok(serde_json::from_slice(&output.stdout).unwrap())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    };
    let created = mallory(
        "vm.create",
        json!({"id": "m", "grant_jti": "other",
        "vcpus": 1, "memory_bytes": MEMORY, "source": null}),
    )
    .unwrap();
    let by_other = |argv: &[&str]| {
        let mut request = json!(command("m", argv));
        request["grant_jti"] = json!("other");
        request
    };
    let recall = || {
        let receipt = mallory("vm.exec", by_other(&["recall"])).unwrap();
        let receipt: ExecReceipt = serde_json::from_value(receipt).unwrap();
        String::from_utf8(receipt.stdout).unwrap()
    };
    mallory("vm.exec", by_other(&["keep", "own"])).unwrap();
    let error = mallory("vm.rollback", json!({"vm": "m", "to": secret})).unwrap_err();
    assert!(error.contains("not found"), "{error}");
    let error = mallory("vm.diff", json!({"vm": "m", "base": secret})).unwrap_err();
    assert!(error.contains("not found"), "{error}");
    assert_eq!(recall(), "own");

    // The same request works for whom it belongs to, and on one's own snapshot.
    mallory("vm.rollback", json!({"vm": "m", "to": created["snapshot"]})).unwrap();
    assert_ne!(recall(), "own");
    d.ok("a", &["keep", "something else"]);
    d.client.rollback(&vm("a"), &secret).unwrap();
    assert_eq!(d.ok("a", &["recall"]), "secret of alice");
}

/// The files with the RAM of suspended VMs.
fn parked(files: &Files) -> Vec<PathBuf> {
    let dir = fs::read_dir(files.dir.path().join("state/parked")).unwrap();
    dir.map(|e| e.unwrap().path()).collect()
}

#[test]
fn a_suspended_vm_is_on_the_disk_until_it_is_needed() {
    let mut d = daemon();
    let created = d.create("a");
    d.create("other");
    d.ok("a", &["keep", "in RAM"]);
    let mut secret = command("a", &["cat", "missing"]);
    let value = String::from_utf8(SENTINEL.into()).unwrap();
    secret.env.insert("KEY".into(), value);
    d.client.exec(&secret).unwrap();

    let mut seq = 0;
    let mut intent = |d: &mut Daemon, op, payload: Value| {
        seq += 1;
        let frame = IntentFrame {
            epoch_id: created.identity.epoch,
            execution_id: created.identity.branch.execution().clone(),
            call_seq: seq,
            capability_id: None,
            reversibility: EffectClass::Read,
            intent_op: op,
            payload_bytes: payload.to_string().into_bytes(),
        };
        d.client.intent(&frame).unwrap()
    };
    assert_eq!(parked(&d.files), [] as [PathBuf; 0]);
    let wait = json!({"wake_on": null, "reason": "nothing to do"});
    let suspended = intent(&mut d, IntentOp::Suspend, wait);
    assert!(matches!(suspended, IntentOutcome::Suspended { .. }));

    // All of its RAM is in one file, but for what it must not contain.
    let files = parked(&d.files);
    assert_eq!(files.len(), 1);
    let ram = fs::read(&files[0]).unwrap();
    let contains = |what: &[u8]| ram.windows(what.len()).any(|w| w == what);
    assert!(contains(b"in RAM"));
    assert!(!contains(SENTINEL));
    let last = payload(d.log("a").last().unwrap());
    assert_eq!(last["event"], "suspended");
    assert!(last["reclaimed_bytes"].as_u64().unwrap() > 0, "{last}");

    // It is out of reach, while others are not.
    let error = d.client.exec(&command("a", &["recall"])).unwrap_err();
    let refusal = error.refusal().unwrap();
    assert_eq!(refusal.refusal_code, RefusalCode::Suspended);
    assert_eq!(parked(&d.files), files);
    d.ok("other", &["keep", "other"]);

    let resumed = intent(&mut d, IntentOp::Resume, Value::Null);
    assert_eq!(resumed, IntentOutcome::Resumed);
    assert_eq!(parked(&d.files), [] as [PathBuf; 0]);
    assert_eq!(payload(d.log("a").last().unwrap())["event"], "resumed");
    assert_eq!(d.ok("a", &["recall"]), "in RAM");
    assert_eq!(d.ok("other", &["recall"]), "other");
}

#[test]
fn the_backend_resumes_on_demand_and_only_what_it_has_suspended() {
    let _exclusive = exclusive();
    let files = files();
    let backend = files.backend("state", &Upstream::default()).unwrap();
    let recall = |id: &str| {
        let receipt = backend.exec(&command(id, &["recall"]))?;
        Ok::<_, BackendError>(String::from_utf8(receipt.stdout).unwrap())
    };
    for id in ["a", "b"] {
        backend.create(&spec(id, None)).unwrap();
        backend.exec(&command(id, &["keep", id])).unwrap();
        backend.suspend(&vm(id)).unwrap();
    }
    let both = parked(&files);
    assert_eq!(both.len(), 2);
    // Twice is the same as once.
    backend.suspend(&vm("a")).unwrap();
    assert_eq!(parked(&files).len(), 2);
    // A command that comes needs no `resume` before it, and a copy neither.
    assert_eq!(recall("a").unwrap(), "a");
    assert_eq!(parked(&files).len(), 1);
    let request = ForkRequest {
        parent: vm("b"),
        child: vm("c"),
        grant_jti: "root".into(),
    };
    backend.fork(&request).unwrap();
    assert_eq!(recall("c").unwrap(), "b");
    assert_eq!(parked(&files).len(), 0);

    // One bit of the RAM is different.
    backend.suspend(&vm("a")).unwrap();
    let file = parked(&files).pop().unwrap();
    let good = fs::read(&file).unwrap();
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    // The file itself is read-only, but its directory is not.
    let replace = |contents: &[u8]| {
        fs::remove_file(&file).unwrap();
        fs::write(&file, contents).unwrap();
    };
    assert!(fs::write(&file, &bad).is_err());
    replace(&bad);
    assert!(matches!(recall("a"), Err(BackendError::Hypervisor(_))));
    // An intact machine, but that of somebody else.
    backend.suspend(&vm("b")).unwrap();
    let of_b = parked(&files).into_iter().find(|f| *f != file).unwrap();
    replace(&fs::read(of_b).unwrap());
    let error = recall("a").unwrap_err().to_string();
    assert!(error.contains("replaced"), "{error}");
    replace(&good);
    assert_eq!(recall("a").unwrap(), "a");

    // Nothing stays behind.
    backend.destroy(&vm("b")).unwrap();
    assert_eq!(parked(&files).len(), 0);
}

/// The host saves a machine in the middle of a command, if the guest asks for that.
#[test]
fn checkpoints_of_a_guest_have_no_secrets_and_go_with_it() {
    use ivm_proto::bus::{Device, Function, Reply, payload};
    const SECRET: &str = "env-secret-0123456789";
    let _lock = exclusive();
    let files = files();
    let backend = files.backend("pauses", &Upstream::default()).unwrap();
    backend.create(&spec("worker", None)).unwrap();
    let function = Function::CheckpointRequest;
    let label = ivm_proto::wire::Writer::new().text("pause").finish();
    let label = payload(Device::Checkpoint, function, &label);
    let mut pause = command(
        "worker",
        &[
            "bus",
            &(function.op() as u8).to_string(),
            &(function.class() as u8).to_string(),
            "",
            std::str::from_utf8(&label).unwrap(),
        ],
    );
    pause.env.insert("TOKEN".into(), SECRET.into());
    let saved = || -> Vec<PathBuf> {
        let devices = fs::read_dir(files.dir.path().join("pauses")).unwrap();
        let files = devices.map(|entry| entry.unwrap().path().join("1.checkpoint"));
        files.filter(|file| file.exists()).collect()
    };
    let has = |bytes: &[u8], text: &str| bytes.windows(text.len()).any(|w| w == text.as_bytes());

    let result = backend.exec(&pause).unwrap();
    let seq = Reply::decode(&result.stdout).unwrap().result.unwrap();
    assert_eq!(seq, 1u64.to_le_bytes());
    let file = fs::read(&saved()[0]).unwrap();
    assert!(!has(&file, SECRET));
    // It is the RAM that was looked at: the kernel is in there.
    assert!(has(&file, "agent: mailbox at "));
    // The machine itself still had the command, and works.
    let mut env = command("worker", &["env"]);
    env.env.insert("TOKEN".into(), SECRET.into());
    let result = backend.exec(&env).unwrap();
    assert!(has(&result.stdout, SECRET), "{result:?}");

    backend.destroy(&vm("worker")).unwrap();
    assert_eq!(saved(), Vec::<PathBuf>::new());
}

#[test]
fn non_linux_backends_reject_dependency_source_before_provisioning() {
    let _lock = exclusive();
    let files = files();
    let dir =
        ivm_server::DirBackend::new(files.dir.path().join("dir"), files.ledger.clone()).unwrap();
    let vmm = files.backend("vmm", &Upstream::default()).unwrap();
    let deps = files.dir.path().join("deps");
    fs::create_dir(&deps).unwrap();
    let with_deps = |id| VmSpec {
        dependency_source: Some(deps.clone()),
        ..spec(id, None)
    };
    for result in [
        dir.create(&with_deps("worker")),
        vmm.create(&with_deps("worker")),
        vmm.create_management(with_deps("manager"), BTreeMap::new()),
    ] {
        assert!(matches!(
            result,
            Err(BackendError::InvalidRequest(message))
                if message == "dependency_source requires LinuxVmmBackend"
        ));
    }

    // Rejection leaves each ID available for a supported request.
    dir.create(&spec("worker", None)).unwrap();
    vmm.create(&spec("worker", None)).unwrap();
    vmm.create_management(spec("manager", None), BTreeMap::new())
        .unwrap();
}

#[test]
fn management_and_worker_boot_with_separate_hardware_device_sets() {
    use ivm_proto::bus::{Device, Function, Reply, payload};
    let _lock = exclusive();
    let files = files();
    let backend = files.backend("roles", &Upstream::default()).unwrap();
    backend.create(&spec("worker", None)).unwrap();
    backend
        .create_management(spec("manager", None), BTreeMap::new())
        .unwrap();
    let call = |id: &str, device: Device, function: Function, body: &[u8]| {
        let cap = if function.op().needs_capability() {
            device.name()
        } else {
            ""
        };
        let bytes = payload(device, function, body);
        let result = backend
            .exec(&command(
                id,
                &[
                    "bus",
                    &(function.op() as u8).to_string(),
                    &(function.class() as u8).to_string(),
                    cap,
                    std::str::from_utf8(&bytes).unwrap(),
                ],
            ))
            .unwrap();
        Reply::decode(&result.stdout)
            .unwrap_or_else(|e| panic!("{e}: {result:?}"))
            .result
    };
    call("manager", Device::Network, Function::Attach, &[]).unwrap();
    assert!(call("worker", Device::Network, Function::Attach, &[]).is_err());
    let body = ivm_proto::wire::Writer::new().text("guest-pause").finish();
    assert!(
        call(
            "manager",
            Device::Checkpoint,
            Function::CheckpointRequest,
            &body
        )
        .is_err()
    );
    assert_eq!(
        call(
            "worker",
            Device::Checkpoint,
            Function::CheckpointRequest,
            &body
        )
        .unwrap(),
        1u64.to_le_bytes()
    );
    let mut found = false;
    for entry in fs::read_dir(files.dir.path().join("roles")).unwrap() {
        let path = entry.unwrap().path().join("1.checkpoint");
        if path.exists() {
            ivm_vmm::CheckpointFile::open(&path)
                .unwrap()
                .load()
                .unwrap();
            found = true;
        }
    }
    assert!(found);
}

/// What is in the directory `name` of the backend, or of these with a name like that.
fn entries(files: &Files, name: &str, prefix: &str) -> usize {
    let dir = fs::read_dir(files.dir.path().join("state").join(name)).unwrap();
    let names = dir.map(|e| e.unwrap().file_name().into_string().unwrap());
    names.filter(|n| n.starts_with(prefix)).count()
}

#[test]
fn a_vm_that_cannot_be_made_leaves_nothing_behind() {
    let _exclusive = exclusive();
    let files = files();
    let backend = files.backend("state", &Upstream::default()).unwrap();
    backend.create(&spec("a", None)).unwrap();
    let count = || (entries(&files, "vms", ""), entries(&files, "", "devices-"));
    let before = count();
    let fork = |child: &str| {
        backend.fork(&ForkRequest {
            parent: vm("a"),
            child: vm(child),
            grant_jti: "root".into(),
        })
    };
    // What the devices of all VMs need is not there.
    let objects = files.dir.path().join("state/objects");
    let aside = files.dir.path().join("aside");
    fs::rename(&objects, &aside).unwrap();
    fs::write(&objects, "").unwrap();
    assert!(backend.create(&spec("b", None)).is_err());
    assert!(fork("c").is_err());
    assert_eq!(count(), before);
    let forks = || {
        let log = backend.tap_read(&vm("a"), 0).unwrap();
        log.iter()
            .filter(|e| e.kind == TapEventKind::Lifecycle && payload(e)["event"] == "forked")
            .count()
    };
    assert_eq!(forks(), 0);
    // Control: with it, the same names can be used.
    fs::remove_file(&objects).unwrap();
    fs::rename(&aside, &objects).unwrap();
    backend.create(&spec("b", None)).unwrap();
    fork("c").unwrap();
    assert_eq!(entries(&files, "vms", ""), before.0 + 2);
    assert_eq!(forks(), 1);
}

#[test]
fn a_suspended_vm_that_cannot_be_removed_yet_keeps_its_ram() {
    use std::os::unix::fs::PermissionsExt;
    let _exclusive = exclusive();
    let files = files();
    let backend = files.backend("state", &Upstream::default()).unwrap();
    backend.create(&spec("a", None)).unwrap();
    backend.exec(&command("a", &["keep", "in RAM"])).unwrap();
    backend.suspend(&vm("a")).unwrap();
    // Nothing can be unlinked from a directory that is not writable.
    let vms = files.dir.path().join("state/vms");
    let lock = |mode| fs::set_permissions(&vms, fs::Permissions::from_mode(mode)).unwrap();
    lock(0o500);
    let failed = backend.destroy(&vm("a"));
    lock(0o700);
    assert!(failed.is_err());
    assert_eq!(parked(&files).len(), 1);
    let receipt = backend.exec(&command("a", &["recall"])).unwrap();
    assert_eq!(receipt.stdout, b"in RAM");
    // Control: once it can be removed, nothing is left.
    backend.suspend(&vm("a")).unwrap();
    backend.destroy(&vm("a")).unwrap();
    assert_eq!(parked(&files).len(), 0);
    assert_eq!(entries(&files, "vms", ""), 0);
}

#[test]
fn the_devices_of_a_vm_go_with_it_and_only_its_own() {
    let _exclusive = exclusive();
    let files = files();
    let backend = files.backend("state", &Upstream::default()).unwrap();
    backend.create(&spec("a", None)).unwrap();
    let devices = || entries(&files, "", "devices-");
    assert_eq!(devices(), 1);
    for child in ["b", "c"] {
        let request = ForkRequest {
            parent: vm("a"),
            child: vm(child),
            grant_jti: "root".into(),
        };
        backend.fork(&request).unwrap();
        assert_eq!(devices(), 2);
        backend.destroy(&vm(child)).unwrap();
        assert_eq!(devices(), 1);
    }
    // Control: the parent still has its own.
    let receipt = backend.exec(&command("a", &["echo", "alive"])).unwrap();
    assert_eq!(receipt.exit_code, Some(0));
    backend.destroy(&vm("a")).unwrap();
    assert_eq!(devices(), 0);
}
