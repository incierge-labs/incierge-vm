// SPDX-License-Identifier: Apache-2.0
//! Owner scenarios on the signed Linux VMM, APFS, hardware Court and Spine.
//! Agent names identify the two sessions making requests. No model inference
//! or 24-hour elapsed-time measurement is attributed to these controls.
#[path = "common/development.rs"]
mod development;
use development::*;
use ivm_proto::{
    BackendError, ExecutionIdentity, ForkRequest, IntentOp, IntentOutcome, Receipt, RefusalCode,
    Sealed, Sha256Digest, Verdict, WagError,
};
use ivm_server::{
    Client,
    cas::FlightRecord,
    engine::{
        Caller, Engine, VmError,
        model::{ExperienceRow, ReuseMode::*, ReuseOutcome, Task, TaskState, stream},
    },
    linux_backend::RAM_BYTES,
    rpc::{CreateParams, VmCreated},
    spine::{self, Spine},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::Barrier,
    thread,
    time::{Duration, Instant},
};

const IVM: &str = env!("CARGO_BIN_EXE_ivm");
const SUSPEND: &[u8] = br#"{"reason":"end of shift","wake_on":null}"#;

#[test]
fn scenario_1_environment_preflight() {
    let root = tempfile::tempdir().unwrap();
    let inspect = |state: &Path, expected: bool| {
        let out = Command::new(IVM)
            .args(["env-check", "--json"])
            .arg(state)
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
        assert_eq!(out.status.success(), expected, "{report}");
        assert_eq!(report["healthy"], expected);
        report
    };
    let report = inspect(root.path(), true);
    for key in [
        "chip",
        "macos",
        "hvf",
        "vz",
        "apfs",
        "foreground_qos",
        "socket_path",
        "disk",
        "ram",
        "state_dir",
    ] {
        assert_eq!(report["checks"][key], true, "{key}");
    }
    assert!(report["chip"].as_str().unwrap().starts_with("Apple "));
    assert!(!report["macos"].as_str().unwrap().is_empty());
    for (available, required) in [
        ("available_ram_bytes", "min_ram_bytes"),
        ("free_disk_bytes", "min_disk_bytes"),
    ] {
        let floor = report[required].as_u64().unwrap();
        assert!(floor >= RAM_BYTES as u64 && report[available].as_u64().unwrap() >= floor);
    }
    let file = root.path().join("occupied");
    fs::write(&file, b"keep").unwrap();
    assert_eq!(inspect(&file, false)["checks"]["state_dir"], false);
    assert_eq!(fs::read(file).unwrap(), b"keep");
}

fn judge(
    e: &Engine,
    user: &Caller,
    id: &ExecutionIdentity,
    seq: u64,
    source: &[u8],
    expected: Verdict,
) {
    let data = submit(e, user, id, seq, source);
    let verify = frame(id, seq + 1, IntentOp::Verify, &data);
    let IntentOutcome::Verified {
        verdict, evidence, ..
    } = e.call(user, &verify).unwrap()
    else {
        panic!("missing verdict")
    };
    assert_eq!(verdict, expected, "{evidence}");
    let commit = frame(id, seq + 2, IntentOp::Commit, &data);
    if expected == Verdict::Pass {
        let outcome = e.call(user, &commit).unwrap();
        assert!(matches!(outcome, IntentOutcome::Committed { .. }));
        assert_eq!(e.call(user, &commit).unwrap(), outcome);
        assert_eq!(e.read_task(user, &id.task).unwrap().state, TaskState::Done);
        receipt(e.spine(), id);
    } else {
        assert_eq!(
            e.call(user, &commit).unwrap_err().refusal_code,
            RefusalCode::NotVerified
        );
        assert!(
            e.spine()
                .get::<Sealed<Receipt>>(stream::RECEIPT, id.task.as_str())
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn scenario_2_multifile_repair() {
    let lab = Lab::new();
    let e = lab.boot(lab.options());
    let user = worker("developer");
    let id = lab.start(&e, &user, CleanRoom);
    run(
        &e,
        &user,
        &id,
        "test $(uname -m) = aarch64; uname -r | grep '^6[.]1[.]155'; grep '^3[.]21[.]' /etc/alpine-release; git init -q; git add *.py",
        0,
    );
    let failed = run(&e, &user, &id, "python3 -m pytest -q", 1);
    assert!(String::from_utf8_lossy(&failed.stdout).contains("2 failed"));
    judge(&e, &user, &id, 1, BAD, Verdict::Fail);
    let passed = run(&e, &user, &id, REPAIR, 0);
    assert!(String::from_utf8_lossy(&passed.stdout).contains("2 passed"));
    let result = run(
        &e,
        &user,
        &id,
        "test \"$(git diff --name-only)\" = \"$(printf 'add.py\\nproduct.py')\"; cat add.py",
        0,
    );
    assert_eq!(result.stdout, GOOD);
    assert_eq!(
        fs::read(lab.dir.path().join("project/add.py")).unwrap(),
        BAD
    );
    judge(&e, &user, &id, 4, &result.stdout, Verdict::Pass);
    e.destroy(&user, id.branch.vm()).unwrap();
}

/// Supervise the real CLI with its normal successor lifeline. Closing the
/// pipe drains the server and waits for process exit before a second boot.
struct Daemon(Child);
impl Daemon {
    fn launch(lab: &Lab) -> (Self, Client) {
        let path = lab.dir.path();
        let socket = path.join("s");
        let config = path.join("contract.json");
        fs::write(&config, lab.config.to_string()).unwrap();
        let mut child = Self(
            Command::new(IVM)
                .arg("serve-linux")
                .arg(&socket)
                .arg(path.join("state"))
                .arg(lab.ledger.path())
                .arg(&*KERNEL)
                .arg(&*ROOTFS)
                .arg(config)
                .env(ivm_server::upgrade::SUCCESSOR, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut line = String::new();
        BufReader::new(child.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), format!("listening on {}", socket.display()));
        (child, Client::connect(socket).unwrap())
    }
    fn shutdown(mut self, client: Client) {
        drop(client);
        drop(self.0.stdin.take());
        let start = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "daemon did not stop"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn scenario_3_daemon_restart() {
    let lab = Lab::new();
    let (daemon, mut c) = Daemon::launch(&lab);
    let first = c.call("status", json!({})).unwrap()["run"].clone();
    let task: Task = c.typed("task.register", register(ExperienceReuse)).unwrap();
    let params = json!({"task":task.id});
    c.call("task.claim", params.clone()).unwrap();
    let created: VmCreated = c
        .typed(
            "vm.create",
            CreateParams {
                spec: lab.spec(&task.grant_jti),
                task: Some(task.id.clone()),
            },
        )
        .unwrap();
    let id = created.identity;
    let step=c.exec(&command(&id,"git init -q; git add *.py; echo progress > state; echo ram-only > /tmp/marker; printf diagnostic")).unwrap();
    assert_eq!(step.stdout, b"diagnostic");
    assert!(matches!(
        c.intent(&frame(&id, 1, IntentOp::Suspend, SUSPEND))
            .unwrap(),
        IntentOutcome::Suspended { .. }
    ));
    let err = c.exec(&command(&id, "touch stale")).unwrap_err();
    assert_eq!(err.refusal().unwrap().refusal_code, RefusalCode::Suspended);
    daemon.shutdown(c);
    let parked = fs::read_dir(lab.dir.path().join("state/workers"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(parked.join("suspended").is_file() && parked.join("ram").metadata().unwrap().len() > 0);
    assert_eq!(
        fs::read(parked.join("workspace/state")).unwrap(),
        b"progress\n"
    );
    assert!(!lab.dir.path().join("project/state").exists());

    let (daemon, mut c) = Daemon::launch(&lab);
    assert_ne!(first, c.call("status", json!({})).unwrap()["run"]);
    let resumed: Task = c
        .typed("task.claim", json!({"task":task.id,"reuse_mode":"resume"}))
        .unwrap();
    let sent = resumed.handoff.unwrap();
    assert_eq!(&sent.packet.execution, id.branch.execution());
    let next = sent.successor;
    assert_eq!(next.branch.vm(), id.branch.vm());
    assert_eq!(next.epoch, id.epoch.next());
    assert_eq!(
        c.intent(&frame(&id, 2, IntentOp::Submit, GOOD))
            .unwrap_err()
            .refusal()
            .unwrap()
            .refusal_code,
        RefusalCode::StaleEpoch
    );
    let trace: Vec<FlightRecord> = c.typed("flight.list", params).unwrap();
    assert!(trace.iter().any(|r| r.event == "task.resume"
        && r.parent.as_ref() == Some(id.branch.execution())
        && r.blobs["tree"].body.sha256 == sent.workspace_digest));
    assert!(trace.iter().any(|r| r.event == "vm.exec"
        && r.blobs["stdout"].body.sha256 == Sha256Digest::of(b"diagnostic")));
    let finish = format!(
        "test ! -e stale; test -d .git; grep ram-only /tmp/marker; grep progress state; {REPAIR}"
    );
    let result = c.exec(&command(&next, &finish)).unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert!(!parked.join("suspended").exists());
    let bytes = c.exec(&command(&next, "cat add.py")).unwrap().stdout;
    assert_eq!(bytes, GOOD);
    assert!(matches!(
        c.intent(&frame(&next, 1, IntentOp::Submit, &bytes))
            .unwrap(),
        IntentOutcome::Submitted { .. }
    ));
    let data = payload(&next, &bytes);
    assert!(matches!(
        c.intent(&frame(&next, 2, IntentOp::Verify, &data)).unwrap(),
        IntentOutcome::Verified {
            verdict: Verdict::Pass,
            ..
        }
    ));
    assert!(matches!(
        c.intent(&frame(&next, 3, IntentOp::Commit, &data)).unwrap(),
        IntentOutcome::Committed { .. }
    ));
    c.destroy(next.branch.vm()).unwrap();
    daemon.shutdown(c);
    receipt(&Spine::open(lab.layout.spine()).unwrap(), &next);
}

#[test]
fn scenario_4_checkpoint_handoff() {
    let lab = Lab::new();
    let e = lab.boot(lab.options());
    let (a, b) = (worker("claude-code"), worker("codex"));
    let old = lab.start(&e, &a, ExperienceReuse);
    let vm = old.branch.vm();
    let result = run(
        &e,
        &a,
        &old,
        "git init -q; git add *.py; echo diagnosed >> /tmp/steps; python3 -m pytest -q",
        1,
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("2 failed"));
    let snapshot = e.snapshot(&a, vm).unwrap();
    let sent=e.handoff(&a,serde_json::from_value(json!({
        "task":old.task,"epoch":old.epoch,"execution":old.branch.execution(),"to_agent":"codex",
        "summary":"both modules used the wrong operation","completed_steps":["ran failing pytest"],
        "next_hypothesis":"correct the two operators","snapshot_or_vm":snapshot
    })).unwrap()).unwrap();
    assert!(e.backend().persistent_suspension(vm));
    assert!(
        e.claim_with_mode(&a, Some(&old.task), Some(Resume))
            .unwrap()
            .is_none()
    );
    let claim = e
        .claim_with_mode(&b, Some(&old.task), Some(Resume))
        .unwrap()
        .unwrap();
    assert_eq!(claim.handoff.as_ref(), Some(&sent));
    assert_eq!(sent.packet.completed_steps, ["ran failing pytest"]);
    assert_eq!(sent.packet.snapshot_or_vm, snapshot.to_string());
    let next = &sent.successor;
    let history = e.flights(&b, Some(&old.task)).unwrap();
    for name in ["vm.snapshot", "task.handoff", "task.resume"] {
        let entry = history.iter().find(|r| r.event == name).unwrap();
        assert_eq!(entry.blobs["tree"].body.sha256, sent.workspace_digest);
        if name == "task.handoff" {
            assert_eq!(entry.sequence, sent.flight_cursor);
        }
    }
    assert_eq!(
        e.call(&a, &frame(&old, 1, IntentOp::Submit, GOOD))
            .unwrap_err()
            .refusal_code,
        RefusalCode::StaleEpoch
    );
    assert!(
        matches!(e.exec(&a,&command(&old,"touch stale")),Err(VmError::Refused(r)) if r.refusal_code==RefusalCode::IdentityMismatch)
    );
    run(
        &e,
        &b,
        next,
        &format!("test ! -e stale; test -d .git; test \"$(cat /tmp/steps)\" = diagnosed; {REPAIR}"),
        0,
    );
    judge(&e, &b, next, 1, GOOD, Verdict::Pass);
    let log = e.flights(&operator(), Some(&old.task)).unwrap();
    let steps: Vec<_> = log
        .iter()
        .filter(|r| r.event == "vm.exec")
        .map(|r| r.exit_code)
        .collect();
    assert_eq!(steps, [Some(1), Some(0)]);
    e.destroy(&b, vm).unwrap();
}

fn seed(lab: &Lab, e: &Engine, user: &Caller) -> (ExecutionIdentity, Sha256Digest) {
    let first = lab.start(e, user, ExperienceReuse);
    run(
        e,
        user,
        &first,
        "printf history-only; python3 -m pytest -q >&2",
        1,
    );
    judge(e, user, &first, 1, BAD, Verdict::Fail);
    let atoms: Vec<ExperienceRow> = e.spine().list(stream::EXPERIENCE).unwrap();
    assert_eq!(atoms.len(), 1);
    let atom = atoms[0].sealed.verified(&*e.spine().sealer()).unwrap();
    assert_eq!(atom.verdict(), Verdict::Fail);
    assert!(atom.experience().reuse.eligible);
    (first, atom.id())
}

#[test]
fn scenario_5_experience_retry() {
    let lab = Lab::new();
    let e = lab.boot(lab.options());
    let user = worker("developer");
    let (first, atom) = seed(&lab, &e, &user);
    e.fail_task(&user, &first.task, first.epoch, "failed independently")
        .unwrap();
    e.destroy(&user, first.branch.vm()).unwrap();
    let retry = e
        .claim_with_mode(&user, Some(&first.task), Some(ExperienceReuse))
        .unwrap()
        .unwrap();
    assert_eq!(retry.failed_attempts, 1);
    let second = e
        .create_vm(&user, &lab.spec(&retry.grant_jti), Some(&retry.id))
        .unwrap()
        .identity;
    assert_eq!(second.epoch, first.epoch.next());
    let decision = || {
        e.reuse_list(&user, Some(&retry.id))
            .unwrap()
            .into_iter()
            .find(|r| &r.execution == second.branch.execution())
            .unwrap()
    };
    let d = decision();
    assert_eq!(d.referenced_atoms, [atom]);
    assert_eq!(d.selected.len(), 1);
    assert_eq!(d.selected[0].verdict, Verdict::Fail);
    assert!(!d.selected[0].why_selected.is_empty() && !d.precondition_drift_detected);
    run(&e, &user, &second, REPAIR, 0);
    judge(&e, &user, &second, 1, GOOD, Verdict::Pass);
    assert_eq!(decision().outcome, ReuseOutcome::PositiveTransfer);
    e.destroy(&user, second.branch.vm()).unwrap();
    // Change the external verifier's compared file alone.
    fs::write(lab.dir.path().join("expected"), b"different specification").unwrap();
    let changed = lab.start(&e, &user, ExperienceReuse);
    let d = e
        .reuse_list(&user, Some(&changed.task))
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(d.assumptions_digest, decision().assumptions_digest);
    assert!(
        d.selected.is_empty() && d.referenced_atoms.is_empty() && d.precondition_drift_detected
    );
    assert!(d.excluded.iter().any(|x| x.candidate_id == atom
        && x.precondition_drift
        && x.why_excluded.contains("oracle")));
    e.destroy(&user, changed.branch.vm()).unwrap();
}

fn check_blobs(e: &Engine, rows: &[FlightRecord]) {
    let mut n = 0;
    for row in rows {
        assert_ne!(row.state, "unmeasurable");
        for blob in row.blobs.values() {
            let data = e.cas_get(&operator(), blob.body.sha256).unwrap();
            assert!(blob.body.matches(&data));
            n += 1;
        }
    }
    assert!(n > 0);
}

#[track_caller]
fn withheld<T: std::fmt::Debug>(result: Result<T, VmError>) {
    assert!(
        matches!(&result, Err(VmError::Refused(r)) if r.refusal_code == RefusalCode::PermissionDenied),
        "{result:?}"
    );
}

#[test]
fn scenario_6_clean_room() {
    let lab = Lab::new();
    let e = lab.boot(lab.options());
    let user = worker("developer");
    let (old, _) = seed(&lab, &e, &user);
    let op = operator();
    let digest = Sha256Digest::of(b"history-only");
    let prior = old.branch.vm();
    let base = e.snapshot(&user, prior).unwrap();
    run(&e, &user, &old, "echo historic > note", 0);
    assert!(!e.diff(&user, prior, &base).unwrap().is_empty());
    assert!(!e.tap_read(&user, prior, 0).unwrap().is_empty());
    assert_eq!(e.cas_get(&user, digest).unwrap(), b"history-only");
    let discover = frame(&old, 1, IntentOp::Discover, b"{}");
    assert!(matches!(
        e.call(&user, &discover).unwrap(),
        IntentOutcome::Discovered { .. }
    ));
    let fork = ForkRequest {
        parent: prior.clone(),
        child: lab.spec("unused").id,
        grant_jti: command(&old, "true").grant_jti,
    };
    let task = claim(&e, &user, CleanRoom);
    let isolated =
        |current: &Task| {
            assert!(e.flights(&user, Some(&old.task)).unwrap().is_empty());
            assert!(e.reuse_list(&user, Some(&old.task)).unwrap().is_empty());
            withheld(e.tap_read(&user, prior, 0));
            withheld(e.diff(&user, prior, &base));
            withheld(e.exec(&user, &command(&old, "cat note")));
            withheld(e.fork_vm(&user, &fork));
            withheld(e.snapshot(&user, prior));
            withheld(e.rollback(&user, prior, &base));
            for request in [&discover, &frame(&old, 1, IntentOp::Submit, BAD)] {
                assert_eq!(
                    e.call(&user, request).unwrap_err().refusal_code,
                    RefusalCode::PermissionDenied
                );
            }
            assert!(e.vm(&op, &fork.child).unwrap().is_none());
            assert_eq!(
                e.cas_get(&user, digest).unwrap_err().refusal_code,
                RefusalCode::NotFound
            );
            assert!(!e.diff(&op, prior, &base).unwrap().is_empty());
            assert!(!e.tap_read(&op, prior, 0).unwrap().is_empty());
            let visible = e.flights(&user, None).unwrap();
            assert!(visible.iter().any(|r| r.event == "task.claim"));
            assert!(visible.iter().all(|r| r.task == task.id
                && r.epoch == current.epoch
                && r.experience_id.is_none()));
            for row in e.reuse_list(&user, None).unwrap() {
                assert_eq!(row.task, task.id);
                assert!(
                    row.referenced_atoms.is_empty()
                        && row.selected.is_empty()
                        && row.excluded.is_empty()
                );
            }
        };
    isolated(&task);
    let made = e
        .create_vm(&user, &lab.spec(&task.grant_jti), Some(&task.id))
        .unwrap();
    let id = made.identity;
    let vm = id.branch.vm();
    run(
        &e,
        &user,
        &id,
        "test ! -e note; printf current-epoch; echo progress > state",
        0,
    );
    isolated(&task);
    assert!(!e.diff(&user, vm, &made.snapshot).unwrap().is_empty());
    assert!(!e.tap_read(&user, vm, 0).unwrap().is_empty());
    withheld(e.diff(&user, vm, &base));
    let mut current = id.clone();
    for _ in 0..2 {
        assert!(matches!(
            e.call(&user, &frame(&current, 1, IntentOp::Suspend, SUSPEND))
                .unwrap(),
            IntentOutcome::Suspended { .. }
        ));
        let boundary = e.tap_read(&op, vm, 0).unwrap().len();
        let resumed = e
            .claim_with_mode(&user, Some(&task.id), Some(Resume))
            .unwrap()
            .unwrap();
        isolated(&resumed);
        let handoff = resumed.handoff.as_ref().unwrap();
        assert_eq!(handoff.base_reuse_mode, Some(CleanRoom));
        assert_eq!(handoff.successor.epoch, current.epoch.next());
        assert_eq!(
            e.call(&user, &frame(&current, 2, IntentOp::Discover, b"{}"))
                .unwrap_err()
                .refusal_code,
            RefusalCode::PermissionDenied
        );
        current = handoff.successor.clone();
        assert_eq!(
            e.cas_get(&user, Sha256Digest::of(b"current-epoch"))
                .unwrap_err()
                .refusal_code,
            RefusalCode::NotFound
        );
        let own = e.snapshot(&user, vm).unwrap();
        assert!(e.diff(&user, vm, &own).unwrap().is_empty());
        run(
            &e,
            &user,
            &current,
            "test ! -e note; grep progress state; echo progress >> state",
            0,
        );
        isolated(&resumed);
        assert!(!e.diff(&user, vm, &own).unwrap().is_empty());
        withheld(e.diff(&user, vm, &made.snapshot));
        assert!(!e.diff(&op, vm, &made.snapshot).unwrap().is_empty());
        let taps = e.tap_read(&user, vm, 0).unwrap();
        assert!(!taps.is_empty());
        ivm_proto::verify_tap_events(&taps).unwrap();
        assert_eq!(taps, e.tap_read(&op, vm, 0).unwrap()[boundary..]);
    }
    let rows = e.flights(&op, Some(&task.id)).unwrap();
    assert_eq!(
        rows.iter().map(|r| r.event.as_str()).collect::<Vec<_>>(),
        [
            "task.register",
            "task.claim",
            "vm.create",
            "vm.exec",
            "task.handoff",
            "task.claim",
            "task.resume",
            "vm.snapshot",
            "vm.exec",
            "task.handoff",
            "task.claim",
            "task.resume",
            "vm.snapshot",
            "vm.exec"
        ]
    );
    check_blobs(&e, &rows);
    let audit = e.reuse_list(&op, Some(&task.id)).unwrap();
    assert_eq!(audit.len(), 3);
    assert!(
        audit.iter().all(|r| r.referenced_atoms.is_empty()
            && r.selected.is_empty()
            && r.excluded.is_empty())
    );
    e.destroy(&user, vm).unwrap();
    e.destroy(&user, prior).unwrap();
}

#[test]
fn scenario_7_durable_evidence() {
    let lab = Lab::new();
    let e = lab.boot(lab.options());
    let user = worker("developer");
    let op = operator();
    for (script, code) in [
        ("echo draft > work; printf unsubmitted", 0),
        ("printf failed; printf diagnostic >&2; exit 7", 7),
    ] {
        let id = lab.start(&e, &user, ExperienceReuse);
        run(&e, &user, &id, script, code);
        e.destroy(&user, id.branch.vm()).unwrap();
        assert!(e.backend().workspace_root(id.branch.vm()).is_err());
    }
    let id = lab.start(&e, &user, ExperienceReuse);
    run(&e, &user, &id, REPAIR, 0);
    judge(&e, &user, &id, 1, GOOD, Verdict::Pass);
    let accepted = receipt(e.spine(), &id);
    e.destroy(&user, id.branch.vm()).unwrap();
    let expected = e.flights(&op, None).unwrap();
    let validate = |e: &Engine| {
        let records = e.flights(&op, None).unwrap();
        assert_eq!(records, expected);
        check_blobs(e, &records);
        let get =
            |row: &FlightRecord, role: &str| e.cas_get(&op, row.blobs[role].body.sha256).unwrap();
        for state in ["failed", "uncommitted_normal_exit", "committed"] {
            assert_eq!(
                records
                    .iter()
                    .filter(|r| r.event == "vm.destroy" && r.state == state)
                    .count(),
                1
            );
        }
        let commands: Vec<_> = records.iter().filter(|r| r.event == "vm.exec").collect();
        assert_eq!(commands.len(), 3);
        assert_eq!(get(commands[0], "stdout"), b"unsubmitted");
        assert_eq!(get(commands[1], "stdout"), b"failed");
        assert_eq!(get(commands[1], "stderr"), b"diagnostic");
        assert_eq!(commands[1].exit_code, Some(7));
        let diff = String::from_utf8(get(commands[2], "diff")).unwrap();
        for line in [
            "--- a/add.py",
            "+++ b/product.py",
            "-def add(a,b): return a-b",
            "+def product(a,b): return a*b",
        ] {
            assert!(diff.contains(line), "{diff}");
        }
        let prompt = records.iter().find(|r| r.event == "task.register").unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&get(prompt, "prompt")).unwrap()["objective"],
            OBJECTIVE
        );
        let verified = records.iter().find(|r| r.event == "task.verify").unwrap();
        assert_eq!(verified.experience_id, Some(accepted.experience_id));
        assert_eq!(get(verified, "source"), GOOD);
        assert!(!get(verified, "court").is_empty());
        assert_eq!(receipt(e.spine(), &id), accepted);
        assert_eq!(
            spine::verify_history(&lab.layout.spine()).unwrap(),
            e.spine().head()
        );
    };
    validate(&e);
    drop(e);
    let root = lab.layout.spine();
    fs::remove_file(root.join("hot.sqlite")).unwrap();
    for name in ["hot.sqlite-shm", "hot.sqlite-wal"] {
        let path = root.join(name);
        if path.try_exists().unwrap() {
            fs::remove_file(path).unwrap();
        }
    }
    let e = lab.boot(lab.options());
    assert!(e.spine().last_hot_rebuild_ms.unwrap() < 5000);
    assert_eq!(spine::verify_index(&root).unwrap(), e.spine().head());
    validate(&e);
    let id = Sha256Digest::of(b"failed");
    fs::write(
        lab.layout.cas().join("blobs").join(id.to_string()),
        b"altered",
    )
    .unwrap();
    assert_eq!(
        e.cas_get(&op, id).unwrap_err().refusal_code,
        RefusalCode::Unmeasurable
    );
    assert_eq!(
        e.cas_gc(&op).unwrap_err().refusal_code,
        RefusalCode::Unmeasurable
    );
}

#[test]
fn scenario_8_quota_enforcement() {
    let mut lab = Lab::new();
    lab.config["max_total_ram_bytes"] = json!(RAM_BYTES);
    let e = lab.boot(lab.options());
    let user = worker("developer");
    let task = claim(&e, &user, ExperienceReuse);
    let mut too_small = lab.spec(&task.grant_jti);
    too_small.memory_bytes -= 1;
    assert!(
        matches!(e.create_vm(&user,&too_small,Some(&task.id)),Err(VmError::Backend(BackendError::InvalidRequest(msg))) if msg.contains(&RAM_BYTES.to_string()))
    );
    assert!(e.backend().identity(&too_small.id).is_err());
    let id = e
        .create_vm(&user, &lab.spec(&task.grant_jti), Some(&task.id))
        .unwrap()
        .identity;
    let vm = id.branch.vm();
    let extra = claim(&e, &user, ExperienceReuse);
    let second = lab.spec(&extra.grant_jti);
    let launch = || e.create_vm(&user, &second, Some(&extra.id));
    let spent = || lab.ledger.status(&extra.grant_jti).unwrap().spent_micro_usd;
    let before = e.cas_status().unwrap().used_bytes;
    assert!(matches!(
        launch(),
        Err(VmError::Backend(BackendError::ResourceExhausted(_)))
    ));
    let fork = ForkRequest {
        parent: vm.clone(),
        child: second.id.clone(),
        grant_jti: task.grant_jti.clone(),
    };
    assert!(matches!(
        e.fork_vm(&user, &fork),
        Err(VmError::Backend(BackendError::ResourceExhausted(_)))
    ));
    assert!(e.vm(&user, &second.id).unwrap().is_none());
    assert!(matches!(
        e.backend().identity(&second.id),
        Err(BackendError::VmNotFound(_))
    ));
    assert!(matches!(
        e.backend().tap_read(&second.id, 0),
        Err(BackendError::VmNotFound(_))
    ));
    assert!(e.read_task(&user, &extra.id).unwrap().executions.is_empty());
    assert_eq!(e.cas_status().unwrap().used_bytes, before);
    assert_eq!(spent(), 0);
    // Parking frees precisely one slot. Neither a fork nor a resume may
    // activate the parked VM when that would oversubscribe guest RAM.
    e.backend().suspend(vm).unwrap();
    assert!(matches!(
        e.fork_vm(&user, &fork),
        Err(VmError::Backend(BackendError::ResourceExhausted(_)))
    ));
    assert!(e.backend().persistent_suspension(vm));
    launch().unwrap();
    assert!(matches!(
        e.backend().resume(vm),
        Err(BackendError::ResourceExhausted(_))
    ));
    assert!(e.backend().persistent_suspension(vm));
    assert_eq!(e.backend().identity(vm).unwrap(), id.branch);
    assert_eq!(
        lab.ledger.status(&task.grant_jti).unwrap().spent_micro_usd,
        0
    );
    assert_eq!(spent(), 0);
    assert!(matches!(
        e.call(&user, &frame(&id, 1, IntentOp::Suspend, SUSPEND))
            .unwrap(),
        IntentOutcome::Suspended { .. }
    ));
    let resume = frame(&id, 2, IntentOp::Resume, b"{}");
    assert_eq!(
        e.call(&user, &resume).unwrap_err().refusal_code,
        RefusalCode::ResourceExhausted
    );
    assert!(e.backend().persistent_suspension(vm));
    assert_eq!(
        lab.ledger.status(&task.grant_jti).unwrap().spent_micro_usd,
        0
    );
    e.destroy(&user, &second.id).unwrap();
    assert_eq!(e.call(&user, &resume).unwrap(), IntentOutcome::Resumed);
    assert!(!e.backend().persistent_suspension(vm));
    let ram = run(
        &e,
        &user,
        &id,
        "awk '/^MemTotal:/ {print $2}' /proc/meminfo",
        0,
    );
    let kib = std::str::from_utf8(&ram.stdout)
        .unwrap()
        .trim()
        .parse::<usize>()
        .unwrap();
    assert!(kib > 0 && kib * 1024 <= RAM_BYTES);
    let mut over = command(&id, "echo forbidden > excess");
    over.cost_micro_usd = CAP;
    let denied = e.exec(&user, &over);
    assert!(
        matches!(denied,Err(VmError::Backend(BackendError::Wag(WagError::BudgetExceeded{requested:CAP,available}))) if available==CAP-1),
        "{denied:?}"
    );
    assert_eq!(
        lab.ledger.status(&task.grant_jti).unwrap().spent_micro_usd,
        1
    );
    run(&e, &user, &id, "test ! -e excess; echo retained", 0);
    // Two requests each fit the available budget, but their sum cannot.
    let gate = Barrier::new(2);
    let spend = || {
        let mut req = command(&id, "echo authorized >> log");
        req.cost_micro_usd = CAP - 2;
        gate.wait();
        e.exec(&user, &req)
    };
    let results = thread::scope(|s| {
        let t = s.spawn(spend);
        [spend(), t.join().unwrap()]
    });
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r,Ok(x) if x.exit_code==Some(0)))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(
                r,
                Err(VmError::Backend(BackendError::Wag(
                    WagError::BudgetExceeded { available: 0, .. }
                )))
            ))
            .count(),
        1
    );
    assert_eq!(
        fs::read(e.backend().workspace_root(vm).unwrap().join("log")).unwrap(),
        b"authorized\n"
    );
    assert_eq!(
        lab.ledger.status(&task.grant_jti).unwrap().spent_micro_usd,
        CAP
    );

    let op = operator();
    let before = e.cas_status().unwrap();
    let head = e.spine().head();
    assert!(before.pinned_bytes > 0);
    let oversized = vec![b'x'; (before.cas_max_bytes - before.pinned_bytes + 1) as usize];
    assert_eq!(
        e.cas_put(&op, &oversized).unwrap_err().refusal_code,
        RefusalCode::ResourceExhausted
    );
    assert_eq!(e.cas_status().unwrap().used_bytes, before.used_bytes);
    assert_eq!(e.spine().head(), head);
    assert_eq!(spine::verify_history(&lab.layout.spine()).unwrap(), head);
    check_blobs(&e, &e.flights(&op, Some(&task.id)).unwrap());
    let scratch = e.cas_put(&op, b"small upload").unwrap();
    assert_eq!(e.cas_gc(&op).unwrap().removed, [scratch.body.sha256]);
    assert_eq!(
        e.cas_get(&op, Sha256Digest::of(b"retained\n")).unwrap(),
        b"retained\n"
    );
    e.destroy(&user, vm).unwrap();
}
