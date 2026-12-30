// SPDX-License-Identifier: Apache-2.0
//! Everything here talks to a live daemon over a real Unix socket, and `exec`
//! runs real processes.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ivm_proto::{
    DiffEntry, ExecReceipt, ExecRequest, ForkRequest, Reversibility, Sha256Digest, SnapshotId,
    TapEvent, TapEventKind, VmId, VmSpec, WagError, WagGrant, WagLedger, verify_tap_events,
};
use ivm_server::engine::{Config, Layout};
use ivm_server::rpc::{self, VmCreated};
use ivm_server::{Client, ClientError, DirBackend, RunningServer, Server, Service};
use serde_json::{Value, json};
use tempfile::TempDir;

/// Year 2100.
const FAR_FUTURE: u64 = 4_102_444_800;
const CAP: u64 = 1_000;

struct Daemon {
    // Dropped first, so that it stops before its files disappear.
    server: RunningServer,
    ledger: WagLedger,
    dir: TempDir,
}

/// A daemon whose ledger holds the root grant `root` with a budget of [`CAP`].
fn daemon() -> Daemon {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    ledger.issue_root(grant("root", None, CAP), 0).unwrap();
    let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
    let service = Service::open(
        Box::new(backend),
        ledger.clone(),
        Layout::new(dir.path().join("control")),
        Config::default(),
    )
    .unwrap();
    let server = Server::bind(dir.path().join("ivm.sock"), service)
        .unwrap()
        .spawn();
    Daemon {
        server,
        ledger,
        dir,
    }
}

impl Daemon {
    fn client(&self) -> Client {
        Client::connect(self.server.path()).unwrap()
    }

    fn spent(&self, jti: &str) -> u64 {
        self.ledger.status(jti).unwrap().spent_micro_usd
    }

    /// Paths of all workspaces, oldest VM first.
    fn workspaces(&self) -> Vec<PathBuf> {
        let mut paths: Vec<_> = fs::read_dir(self.dir.path().join("state/vms"))
            .unwrap()
            .map(|e| e.unwrap().path().canonicalize().unwrap())
            .collect();
        paths.sort_by_key(|p| {
            let name = p.file_name().unwrap().to_str().unwrap();
            name.parse::<u64>().unwrap()
        });
        paths
    }
}

fn grant(jti: &str, parent: Option<&str>, cap: u64) -> WagGrant {
    WagGrant {
        jti: jti.into(),
        parent_jti: parent.map(Into::into),
        tool_scopes: ["shell".to_string()].into(),
        reversibility: Reversibility::Reversible,
        exp_unix: FAR_FUTURE,
        cost_cap_micro_usd: cap,
    }
}

fn vm(id: &str) -> VmId {
    VmId::new(id).unwrap()
}

fn spec(id: &str) -> VmSpec {
    VmSpec {
        dependency_source: None,
        strip_git_future_history: false,
        id: vm(id),
        grant_jti: "root".into(),
        vcpus: 1,
        memory_bytes: 1 << 20,
        source: None,
    }
}

fn fork(parent: &str, child: &str) -> ForkRequest {
    ForkRequest {
        parent: vm(parent),
        child: vm(child),
        grant_jti: "root".into(),
    }
}

/// Run a shell script for 1 micro-USD.
fn sh(id: &str, script: &str) -> ExecRequest {
    ExecRequest {
        vm: vm(id),
        grant_jti: "root".into(),
        tool: "shell".into(),
        reversibility: Reversibility::Reversible,
        argv: ["/bin/sh", "-c", script].map(String::from).into(),
        env: BTreeMap::new(),
        timeout_ms: 20_000,
        cost_micro_usd: 1,
    }
}

#[track_caller]
fn run_ok(client: &mut Client, id: &str, script: &str) -> ExecReceipt {
    let receipt = client.exec(&sh(id, script)).unwrap();
    assert_eq!(
        receipt.exit_code,
        Some(0),
        "{script}: {}",
        String::from_utf8_lossy(&receipt.stderr)
    );
    receipt
}

#[track_caller]
fn stdout(client: &mut Client, id: &str, script: &str) -> String {
    String::from_utf8(run_ok(client, id, script).stdout).unwrap()
}

#[track_caller]
fn assert_code<T: std::fmt::Debug>(result: Result<T, ClientError>, code: i64) {
    match result {
        Err(ClientError::Rpc(e)) => assert_eq!(e.code, code, "{e}"),
        other => panic!("expected error {code}, got {other:?}"),
    }
}

fn payload(event: &TapEvent) -> Value {
    serde_json::from_slice(&event.payload).unwrap()
}

fn added(path: &str, content: &str) -> DiffEntry {
    DiffEntry::Added {
        path: path.into(),
        after: Sha256Digest::of(content.as_bytes()),
    }
}

fn modified(path: &str, before: &str, after: &str) -> DiffEntry {
    DiffEntry::Modified {
        path: path.into(),
        before: Sha256Digest::of(before.as_bytes()),
        after: Sha256Digest::of(after.as_bytes()),
    }
}

fn deleted(path: &str, before: &str) -> DiffEntry {
    DiffEntry::Deleted {
        path: path.into(),
        before: Sha256Digest::of(before.as_bytes()),
    }
}

#[test]
fn full_lifecycle_over_one_connection() {
    let d = daemon();
    let mut c = d.client();

    let empty = c.create(&spec("parent")).unwrap();
    assert_eq!(empty.vm, vm("parent"));
    assert_code(c.create(&spec("parent")), rpc::VM_EXISTS);

    let mut exec = sh(
        "parent",
        "printf base > f; printf gone > g; printf $X; exit 3",
    );
    exec.env.insert("X".into(), "out".into());
    exec.cost_micro_usd = 100;
    let receipt = c.exec(&exec).unwrap();
    assert_eq!(receipt.exit_code, Some(3));
    assert_eq!(
        (&receipt.stdout[..], receipt.timed_out),
        (&b"out"[..], false)
    );
    assert_eq!(d.spent("root"), 100);

    // Diverge, with both VMs writing the same path.
    let base = c.fork(&fork("parent", "child")).unwrap().snapshot;
    assert_ne!(base, empty.snapshot);
    run_ok(&mut c, "child", "printf child > f; rm g; printf new > n");
    run_ok(&mut c, "parent", "printf parent > f");
    let child_changes = [
        modified("f", "base", "child"),
        deleted("g", "gone"),
        added("n", "new"),
    ];
    assert_eq!(c.diff(&vm("child"), &base).unwrap(), child_changes);
    assert_eq!(
        c.diff(&vm("parent"), &base).unwrap(),
        [modified("f", "base", "parent")]
    );

    // Rolling back the child restores all three changes and spares the parent.
    c.rollback(&vm("child"), &base).unwrap();
    assert_eq!(c.diff(&vm("child"), &base).unwrap(), []);
    assert_eq!(stdout(&mut c, "child", "cat f g; ls"), "basegonef\ng\n");
    assert_eq!(stdout(&mut c, "parent", "cat f"), "parent");
    let unknown = SnapshotId::new("sha256-0").unwrap();
    assert_code(c.rollback(&vm("child"), &unknown), rpc::SNAPSHOT_NOT_FOUND);
    assert_code(c.diff(&vm("child"), &unknown), rpc::SNAPSHOT_NOT_FOUND);

    // One micro-USD over the remaining budget is refused and runs nothing.
    let left = CAP - d.spent("root");
    let mut over = sh("child", "printf ran > overspent");
    over.cost_micro_usd = left + 1;
    assert_eq!(
        c.exec(&over).unwrap_err().wag(),
        Some(WagError::BudgetExceeded {
            requested: left + 1,
            available: left,
        })
    );
    assert_eq!(c.diff(&vm("child"), &base).unwrap(), []);
    assert_eq!(d.spent("root"), CAP - left);
    // Exactly the remaining budget is accepted, after which nothing is left.
    over.cost_micro_usd = left;
    c.exec(&over).unwrap();
    assert_eq!(
        c.diff(&vm("child"), &base).unwrap(),
        [added("overspent", "ran")]
    );
    assert_eq!(
        c.exec(&sh("child", "true")).unwrap_err().wag(),
        Some(WagError::BudgetExceeded {
            requested: 1,
            available: 0,
        })
    );

    assert_eq!(d.workspaces().len(), 2);
    c.destroy(&vm("child")).unwrap();
    assert_eq!(d.workspaces().len(), 1);
    assert_code(c.diff(&vm("child"), &base), rpc::VM_NOT_FOUND);
    assert_code(c.exec(&sh("child", "true")), rpc::VM_NOT_FOUND);
    assert_code(c.destroy(&vm("child")), rpc::VM_NOT_FOUND);
    // The history survives, and a new VM cannot take over the id.
    let history = c.tap_read(&vm("child"), 0).unwrap();
    assert_eq!(payload(history.last().unwrap())["event"], "destroyed");
    assert_code(c.create(&spec("child")), rpc::VM_EXISTS);
    // The parent is unaffected.
    assert_eq!(
        c.diff(&vm("parent"), &base).unwrap(),
        [modified("f", "base", "parent")]
    );
}

#[test]
fn tap_records_executions_mutations_and_denials_in_a_verifiable_chain() {
    let d = daemon();
    let mut c = d.client();
    c.create(&spec("a")).unwrap();
    let start = c.tap_read(&vm("a"), 0).unwrap().len() as u64;

    let mut write = sh("a", "printf x > f; printf out; printf err >&2");
    write.env.insert("TOKEN".into(), "hunter2".into());
    let receipt = c.exec(&write).unwrap();
    let events = c.tap_read(&vm("a"), start).unwrap();
    use TapEventKind::{Denied, Exec, Mutation};
    let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [Exec, Mutation, Exec]);
    assert_eq!(payload(&events[0])["request"]["argv"], json!(write.argv));
    assert_eq!(
        payload(&events[1]),
        json!({"changes": [added("f", "x")]}),
        "mutations are observed by the host"
    );
    let exit = payload(&events[2]);
    assert_eq!(exit["exit_code"], 0);
    assert_eq!(exit["stdout"]["sha256"], json!(Sha256Digest::of(b"out")));
    assert_eq!(exit["stderr"]["sha256"], json!(Sha256Digest::of(b"err")));
    assert_eq!(events[2].hash, receipt.tap_head);
    let all = c.tap_read(&vm("a"), 0).unwrap();
    assert!(
        !all.iter()
            .any(|e| String::from_utf8_lossy(&e.payload).contains("hunter2")),
        "environment values leaked into the tap"
    );

    // A command that changes nothing reports no mutation; a denial is logged.
    run_ok(&mut c, "a", "cat f");
    let mut denied = sh("a", "true");
    denied.tool = "net".into();
    c.exec(&denied).unwrap_err();
    let tail = c.tap_read(&vm("a"), start + 3).unwrap();
    let kinds: Vec<_> = tail.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [Exec, Exec, Denied]);
    assert_eq!(payload(&tail[2])["error"]["code"], "scope_denied");

    let mut all = c.tap_read(&vm("a"), 0).unwrap();
    assert_eq!(verify_tap_events(&all), Ok(()));
    all[start as usize].payload[0] ^= 1;
    assert!(verify_tap_events(&all).is_err());
    assert_code(c.tap_read(&vm("nobody"), 0), rpc::VM_NOT_FOUND);
}

#[test]
fn grant_checks_precede_execution() {
    let d = daemon();
    let mut c = d.client();
    let base = c.create(&spec("a")).unwrap().snapshot;
    let mut expired = grant("expired", None, CAP);
    expired.exp_unix = 10;
    d.ledger.issue_root(expired, 0).unwrap();

    let jti = |s: &str| s.to_string();
    type Edit = fn(&mut ExecRequest);
    let denials: [(Edit, WagError); 3] = [
        (
            |r| r.tool = "net".into(),
            WagError::ScopeDenied {
                jti: jti("root"),
                tool: "net".into(),
            },
        ),
        (
            |r| r.reversibility = Reversibility::Irreversible,
            WagError::IrreversibleDenied { jti: jti("root") },
        ),
        (
            |r| r.grant_jti = "expired".into(),
            WagError::Expired {
                jti: jti("expired"),
            },
        ),
    ];
    for (edit, expected) in denials {
        let mut req = sh("a", "printf ran > f");
        edit(&mut req);
        assert_eq!(c.exec(&req).unwrap_err().wag(), Some(expected));
    }
    let unmeasurable = |e: ClientError| matches!(e.wag(), Some(WagError::Unmeasurable { .. }));
    let mut unknown = sh("a", "printf ran > f");
    unknown.grant_jti = "ghost".into();
    assert!(unmeasurable(c.exec(&unknown).unwrap_err()));

    // Creating and forking need a usable grant too.
    let mut create = spec("b");
    create.grant_jti = "expired".into();
    assert!(matches!(
        c.create(&create).unwrap_err().wag(),
        Some(WagError::Expired { .. })
    ));
    let mut forked = fork("a", "b");
    forked.grant_jti = "ghost".into();
    assert!(unmeasurable(c.fork(&forked).unwrap_err()));
    assert_eq!(d.workspaces().len(), 1);

    // Malformed requests are refused without being charged.
    let malformed: [Edit; 4] = [
        |r| r.argv.clear(),
        |r| r.argv[2].push('\0'),
        |r| r.timeout_ms = 0,
        |r| drop(r.env.insert("A=B".into(), String::new())),
    ];
    for edit in malformed {
        let mut req = sh("a", "printf ran > f");
        edit(&mut req);
        assert_code(c.exec(&req), rpc::INVALID_PARAMS);
    }

    assert_eq!(d.spent("root"), 0);
    assert_eq!(c.diff(&vm("a"), &base).unwrap(), [], "a denied command ran");
    // Control: the unedited request does run, and does change the workspace.
    run_ok(&mut c, "a", "printf ran > f");
    assert_eq!(c.diff(&vm("a"), &base).unwrap(), [added("f", "ran")]);

    // A corrupted ledger stops everything, whatever budget it used to show.
    let mut bytes = fs::read(d.ledger.path()).unwrap();
    let last = bytes.len() - 10;
    bytes[last] ^= 1;
    fs::write(d.ledger.path(), bytes).unwrap();
    assert!(unmeasurable(c.exec(&sh("a", "rm f")).unwrap_err()));
    assert!(unmeasurable(c.create(&spec("c")).unwrap_err()));
    assert!(unmeasurable(c.settle("root").unwrap_err()));
    assert_eq!(c.diff(&vm("a"), &base).unwrap(), [added("f", "ran")]);
}

#[test]
fn settle_refunds_the_parent_once_and_closes_the_grant() {
    let d = daemon();
    let mut c = d.client();
    d.ledger
        .allocate_child(grant("job", Some("root"), 400), 0)
        .unwrap();
    c.create(&spec("a")).unwrap();
    let mut req = sh("a", "true");
    req.grant_jti = "job".into();
    req.cost_micro_usd = 150;
    c.exec(&req).unwrap();
    let available = || d.ledger.status("root").unwrap().available_micro_usd();
    assert_eq!(available(), CAP - 400);

    let first = c.settle("job").unwrap();
    assert_eq!(
        (first.spent_micro_usd, first.refunded_micro_usd),
        (150, 250)
    );
    assert!(!first.already_settled);
    assert_eq!(available(), CAP - 150);

    assert!(c.settle("job").unwrap().already_settled);
    assert_eq!(available(), CAP - 150, "double refund");
    let closed = WagError::AlreadySettled { jti: "job".into() };
    assert_eq!(c.exec(&req).unwrap_err().wag(), Some(closed));
    assert!(matches!(
        c.settle("ghost").unwrap_err().wag(),
        Some(WagError::Unmeasurable { .. })
    ));
}

#[test]
fn commands_are_confined_to_their_workspace() {
    let d = daemon();
    let mut c = d.client();
    c.create(&spec("a")).unwrap();
    c.create(&spec("b")).unwrap();
    run_ok(&mut c, "b", "printf secret > s");
    let sibling = d.workspaces()[1].clone();
    let host_file = d.dir.path().canonicalize().unwrap().join("host");
    fs::write(&host_file, "host").unwrap();
    let ledger = fs::read(d.ledger.path()).unwrap();

    // Each pair is an attempt that must fail and the closest legitimate action,
    // which must succeed. Otherwise a broken shell would pass this test.
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"vm.destroy","params":{"vm":"b"}}"#;
    let (sibling, host) = (sibling.display(), host_file.display());
    let pairs = [
        (format!("echo x > '{sibling}/x'"), "echo x > x".to_string()),
        (format!("cat '{sibling}/s'"), "cat x".into()),
        (
            format!("echo x >> '{}'", d.ledger.path().display()),
            "echo x >> x".into(),
        ),
        (format!("echo x > '{host}'"), "echo x > /dev/null".into()),
        (format!("ln '{host}' h"), format!("ln -s '{host}' h")),
        ("chmod 000 .".into(), "mkdir d && chmod 000 d".into()),
        ("mv \"$PWD\" \"$PWD.moved\"".into(), "mv x y".into()),
        ("chflags uchg y".into(), "chmod 600 y".into()),
        (
            format!("kill -0 {}", std::process::id()),
            "sleep 9 & kill $!".into(),
        ),
        (
            format!(
                "echo '{ping}' | nc -U '{}' | grep jsonrpc",
                d.server.path().display()
            ),
            format!("echo '{ping}' | grep jsonrpc"),
        ),
    ];
    for (attempt, legitimate) in &pairs {
        let receipt = c.exec(&sh("a", attempt)).unwrap();
        assert_ne!(receipt.exit_code, Some(0), "succeeded: {attempt}");
        run_ok(&mut c, "a", legitimate);
    }

    assert_eq!(fs::read(&host_file).unwrap(), b"host");
    // Only the daemon's own appends reached the ledger.
    assert!(fs::read(d.ledger.path()).unwrap().starts_with(&ledger));
    d.ledger.status("root").unwrap();
    assert_eq!(stdout(&mut c, "b", "ls; cat s"), "s\nsecret");

    // Nothing is inherited from the daemon's environment.
    assert!(std::env::var_os("HOME").is_some());
    let env = stdout(&mut c, "a", "/usr/bin/env");
    assert!(!env.contains("HOME="), "{env}");

    // The socket attempt fails because of confinement: unconfined, it works.
    let reply = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!(
            "echo '{ping}' | nc -U '{}'",
            d.server.path().display()
        ))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&reply.stdout).contains("\"result\""));
    // The workspace contains a mode-000 directory. Exercise backend
    // reclamation so TempDir can also remove the control-plane keys.
    c.destroy(&vm("a")).unwrap();
    assert!(d.workspaces().is_empty());
}

#[test]
fn nothing_outlives_an_exec() {
    let d = daemon();
    let mut c = d.client();
    let base = c.create(&spec("a")).unwrap().snapshot;

    let mut slow = sh("a", "printf 1 > early; sleep 30; printf 1 > late");
    slow.timeout_ms = 500;
    let start = Instant::now();
    let receipt = c.exec(&slow).unwrap();
    assert!(start.elapsed() < Duration::from_secs(15));
    assert_eq!((receipt.timed_out, receipt.exit_code), (true, None));

    // A background job that holds stdout open neither blocks nor survives.
    let start = Instant::now();
    let receipt = run_ok(&mut c, "a", "(sleep 2; printf 1 > late) & printf done");
    assert!(start.elapsed() < Duration::from_millis(1900));
    assert_eq!(
        (&receipt.stdout[..], receipt.timed_out),
        (&b"done"[..], false)
    );
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(c.diff(&vm("a"), &base).unwrap(), [added("early", "1")]);
    // Control: the same job does write if the command waits for it.
    run_ok(&mut c, "a", "(sleep 0.1; printf 1 > late) & wait");
    assert_eq!(
        c.diff(&vm("a"), &base).unwrap(),
        [added("early", "1"), added("late", "1")]
    );

    // Long output is cut in the receipt, but measured in full by the tap.
    let receipt = run_ok(&mut c, "a", "head -c 1500000 /dev/zero");
    assert_eq!(receipt.stdout.len(), 1 << 20);
    let exit = c.tap_read(&vm("a"), 0).unwrap().pop().unwrap();
    assert_eq!(payload(&exit)["stdout"]["len"], 1_500_000);
}

#[test]
fn rollback_recovers_a_wrecked_workspace_but_refuses_an_altered_snapshot() {
    let d = daemon();
    let source = d.dir.path().join("source");
    fs::create_dir_all(source.join("d")).unwrap();
    fs::write(source.join("d/f"), "seed").unwrap();
    let mut c = d.client();
    let seeded = VmSpec {
        source: Some(source.clone()),
        ..spec("a")
    };
    let base = c.create(&seeded).unwrap().snapshot;
    assert_eq!(stdout(&mut c, "a", "cat d/f"), "seed");

    // Unreadable state fails loudly instead of being reported as unchanged.
    run_ok(
        &mut c,
        "a",
        "mkfifo p; mkdir -p x/y; printf z > d/f; chmod 0 x d",
    );
    assert_code(c.diff(&vm("a"), &base), rpc::INTERNAL_ERROR);
    let events = c.tap_read(&vm("a"), 0).unwrap();
    let mutation = events.iter().rfind(|e| e.kind == TapEventKind::Mutation);
    assert!(payload(mutation.unwrap())["unmeasurable"].is_string());

    c.rollback(&vm("a"), &base).unwrap();
    assert_eq!(c.diff(&vm("a"), &base).unwrap(), []);
    assert_eq!(stdout(&mut c, "a", "cat d/f; ls"), "seedd\n");
    assert_eq!(fs::read(source.join("d/f")).unwrap(), b"seed");
    let leftovers = fs::read_dir(d.dir.path().join("state/tmp")).unwrap();
    assert_eq!(leftovers.count(), 0);

    run_ok(&mut c, "a", "printf mine > d/f");
    let stored = d.dir.path().join("state/snapshots").join(base.as_str());
    fs::write(stored.join("d/f"), "evil").unwrap();
    assert_code(c.rollback(&vm("a"), &base), rpc::INTERNAL_ERROR);
    assert_eq!(stdout(&mut c, "a", "cat d/f"), "mine");

    for bad in [
        PathBuf::from("relative"),
        source.join("missing"),
        source.join("d/f"),
        d.dir.path().join("state/vms"),
        d.dir.path().to_path_buf(),
    ] {
        let spec = VmSpec {
            source: Some(bad),
            ..spec("b")
        };
        assert_code(c.create(&spec), rpc::INVALID_PARAMS);
    }
    // None of the failures reserved the id.
    c.create(&spec("b")).unwrap();
}

#[test]
fn concurrent_clients_cannot_overspend_or_share_a_child() {
    const CLIENTS: usize = 8;
    let d = daemon();
    d.ledger.issue_root(grant("small", None, 3), 0).unwrap();
    let mut c = d.client();
    c.create(&spec("p")).unwrap();
    let names: Vec<String> = (0..CLIENTS).map(|i| format!("vm{i}")).collect();
    for name in &names {
        c.create(&spec(name)).unwrap();
    }

    let results: Vec<_> = std::thread::scope(|s| {
        let workers: Vec<_> = names
            .iter()
            .map(|name| {
                let mut c = d.client();
                s.spawn(move || {
                    let mut req = sh(name, "printf ran > f");
                    req.grant_jti = "small".into();
                    (c.exec(&req), c.fork(&fork("p", "contested")))
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });

    let ran = results.iter().filter(|(exec, _)| exec.is_ok()).count();
    let forked = results.iter().filter(|(_, fork)| fork.is_ok()).count();
    assert_eq!((ran, forked), (3, 1));
    for (exec, fork) in results {
        if let Err(e) = exec {
            assert!(matches!(e.wag(), Some(WagError::BudgetExceeded { .. })));
        }
        if fork.is_err() {
            assert_code(fork, rpc::VM_EXISTS);
        }
    }
    let written = d.workspaces().into_iter().filter(|w| w.join("f").exists());
    assert_eq!(written.count(), 3);
}

/// Send raw lines on one connection and return the replies until EOF.
fn raw(path: &Path, input: &[u8]) -> Vec<Value> {
    let mut stream = UnixStream::connect(path).unwrap();
    stream.write_all(input).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    BufReader::new(stream)
        .lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
        .collect()
}

#[test]
fn protocol_errors_do_not_disturb_the_connection() {
    let d = daemon();
    d.client().create(&spec("a")).unwrap();
    d.client().create(&spec("b")).unwrap();
    let path = d.server.path();
    let input = concat!(
        "{oops\n",
        "\n",
        "[]\n",
        r#"{"id":2,"method":"vm.destroy","params":{"vm":"a"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":"s","method":"vm.nope"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"vm.destroy","params":["a"]}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":5,"method":"vm.destroy","params":{"vm":"../a"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":6,"method":"vm.destroy","params":{"vm":"a","x":1}}"#,
        "\n",
        // A notification is executed, but not answered.
        r#"{"jsonrpc":"2.0","method":"vm.destroy","params":{"vm":"b"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":7,"method":"vm.destroy","params":{"vm":"b"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":8,"method":"vm.diff","params":{"vm":"a","base":"none"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":9,"method":"vm.destroy","params":{"vm":"a"}}"#,
    );
    let replies = raw(path, input.as_bytes());
    let summary: Vec<_> = replies
        .iter()
        .map(|r| (r["id"].clone(), r["error"]["code"].as_i64().unwrap()))
        .collect();
    assert_eq!(
        summary,
        [
            (json!(null), rpc::PARSE_ERROR),
            (json!(null), rpc::INVALID_REQUEST),
            (json!(2), rpc::INVALID_REQUEST),
            (json!("s"), rpc::METHOD_NOT_FOUND),
            (json!(4), rpc::INVALID_PARAMS),
            (json!(5), rpc::INVALID_PARAMS),
            (json!(6), rpc::INVALID_PARAMS),
            (json!(7), rpc::VM_NOT_FOUND),
            // `a` still exists: no malformed request above destroyed it.
            (json!(8), rpc::SNAPSHOT_NOT_FOUND),
            // Request 9 lacks its newline, so it is torn and was not executed.
        ]
    );
    run_ok(&mut d.client(), "a", "true");

    let max = ivm_server::server::MAX_REQUEST_BYTES as usize;
    let replies = raw(path, &vec![b' '; max]);
    assert_eq!(replies[0]["error"]["code"], rpc::INVALID_REQUEST);
    let mut longest = vec![b' '; max];
    let request = br#"{"jsonrpc":"2.0","id":1,"method":"vm.destroy","params":{"vm":"a"}}"#;
    longest[..request.len()].copy_from_slice(request);
    longest[max - 1] = b'\n';
    assert_eq!(
        raw(path, &longest),
        [json!({"jsonrpc": "2.0", "id": 1, "result": {}})]
    );
}

#[test]
fn socket_is_private_exclusive_and_cleaned_up() {
    let d = daemon();
    let path = d.server.path().to_path_buf();
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let mut n = 0;
    let mut bind = |path: &Path| {
        n += 1;
        let state = d.dir.path().join(format!("state{n}"));
        let backend = DirBackend::new(state, d.ledger.clone()).unwrap();
        let layout = Layout::new(d.dir.path().join(format!("control{n}")));
        let service = Service::open(
            Box::new(backend),
            d.ledger.clone(),
            layout,
            Config::default(),
        )
        .unwrap();
        Server::bind(path, service)
    };
    // A live daemon keeps its socket, and an ordinary file is never replaced.
    assert!(bind(&path).is_err());
    d.client().create(&spec("a")).unwrap();
    let file = d.dir.path().join("file");
    fs::write(&file, "precious").unwrap();
    assert!(bind(&file).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"precious");

    // A socket left behind by a dead daemon is taken over.
    let stale = d.dir.path().join("stale.sock");
    drop(UnixListener::bind(&stale).unwrap());
    assert!(UnixStream::connect(&stale).is_err());
    let second = bind(&stale).unwrap().spawn();
    assert_code(
        Client::connect(&stale).unwrap().destroy(&vm("a")),
        rpc::VM_NOT_FOUND,
    );

    // Stopping disconnects idle clients rather than waiting for them.
    let mut idle = UnixStream::connect(&stale).unwrap();
    second.stop();
    assert!(!stale.exists());
    assert_eq!(idle.read(&mut [0]).unwrap(), 0);

    // State from an earlier run is not silently mixed in or overwritten.
    assert!(DirBackend::new(d.dir.path().join("state"), d.ledger.clone()).is_err());
}

#[test]
fn cli_runs_a_daemon_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let (ledger, socket, state) = (path("wag.jsonl"), path("s"), path("state"));
    let ivm = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ivm"))
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        if out.status.success() {
            Ok(text)
        } else {
            Err(text)
        }
    };

    let root = serde_json::to_string(&grant("root", None, 10)).unwrap();
    // The daemon does not start without a ledger, or invent one.
    assert!(ivm(&["serve", &socket, &state, &ledger]).is_err());
    assert!(ivm(&["grant", &ledger, &root]).is_err());
    ivm(&["ledger-init", &ledger]).unwrap();
    ivm(&["grant", &ledger, &root]).unwrap();
    let child = serde_json::to_string(&grant("child", Some("root"), 11)).unwrap();
    assert!(
        ivm(&["grant", &ledger, &child])
            .unwrap_err()
            .contains("budget exceeded")
    );

    let mut server = Command::new(env!("CARGO_BIN_EXE_ivm"))
        .args(["serve", &socket, &state, &ledger])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let call = |method: &str, params: Value| ivm(&["call", &socket, method, &params.to_string()]);
    let created = call("vm.create", json!(spec("a")));
    let ran = call("vm.exec", json!(sh("a", "printf hi > f")));
    let diff = created.as_ref().ok().and_then(|text| {
        let created: VmCreated = serde_json::from_str(text).ok()?;
        call("vm.diff", json!({"vm": "a", "base": created.snapshot})).ok()
    });
    let mut costly = sh("a", "true");
    costly.cost_micro_usd = 10;
    let denied = call("vm.exec", json!(costly));
    // Stop the daemon before asserting, so that a failure does not leak it.
    server.kill().unwrap();
    server.wait().unwrap();

    assert_eq!(line, format!("listening on {socket}\n"));
    ran.unwrap();
    let diff: Vec<DiffEntry> = serde_json::from_str(&diff.unwrap()).unwrap();
    assert_eq!(diff, [added("f", "hi")]);
    assert!(denied.unwrap_err().contains("budget exceeded"));
    // The spend outlives the daemon.
    let status = WagLedger::open(&ledger).unwrap().status("root").unwrap();
    assert_eq!(status.spent_micro_usd, 1);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    assert!(status.check_usable(now.as_secs()).is_ok());
}

#[test]
fn additional_protocols_register_once_and_dispatch_through_the_socket() {
    use ivm_server::adapter::{Ingress, Outcome, ProtocolAdapter};
    use std::sync::Arc;
    struct Echo;
    impl ProtocolAdapter for Echo {
        fn protocol(&self) -> &'static str {
            "echo"
        }
        fn ingress(&self, message: &Value, _: Option<&str>) -> Ingress {
            Ingress::Reply(json!({"echo":message}))
        }
        fn egress(&self, _: &Value, _: &Outcome) -> Value {
            unreachable!()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
    let mut service = Service::open(
        Box::new(backend),
        ledger,
        Layout::new(dir.path().join("control")),
        Config::default(),
    )
    .unwrap();
    service.register_adapter(Arc::new(Echo)).unwrap();
    assert!(service.register_adapter(Arc::new(Echo)).is_err());
    let server = Server::bind(dir.path().join("s"), service).unwrap().spawn();
    let mut client = Client::connect(server.path()).unwrap();
    let send = |protocol: &str| json!({"protocol":protocol,"message":"hello"});
    assert!(client.call("adapter.message", send("absent")).is_err());
    assert_eq!(
        client.call("adapter.message", send("echo")).unwrap()["reply"]["echo"],
        "hello"
    );
}

/// Found by the second audit for docs/M18_CVP.md: whoever could reach the port for A2A had the
/// daemon close the connection behind it, which nobody opened again.
#[test]
fn a_request_that_is_too_long_does_not_cost_the_connection() {
    let daemon = daemon();
    let mut client = daemon.client();
    let limit = ivm_server::server::MAX_REQUEST_BYTES as usize;
    let long = |len: usize| json!({"filler": "a".repeat(len)});
    let error = client.call("no.such.method", long(limit)).unwrap_err();
    assert!(matches!(error, ClientError::TooLong(_)), "{error}");
    // The daemon still answers on the same connection, also to one that just fits.
    let empty = r#"{"id":1,"jsonrpc":"2.0","method":"no.such.method","params":{"filler":""}}"#;
    let room = limit - empty.len() - 1;
    for (len, fits) in [(room, true), (room + 1, false)] {
        let error = client.call("no.such.method", long(len)).unwrap_err();
        assert_eq!(matches!(error, ClientError::Rpc(_)), fits, "{error}");
    }
}
