// SPDX-License-Identifier: Apache-2.0
//! Local signed installs, real daemon replacement, guest checkpoints and offline data ownership.
mod common;
use common::{Agent, grant, sh};
use ivm_proto::{IntentOp, IntentOutcome, Receipt, Sealed, Sha256Digest, Verdict, WagLedger};
use ivm_server::{
    Client,
    cas::FlightRecord,
    engine::model::{ExperienceRow, stream},
    linux_backend::RAM_BYTES,
    spine::{self, Spine, hot::Reader},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

const IVM: &str = env!("CARGO_BIN_EXE_ivm");
const COURT: &str = env!("CARGO_BIN_EXE_ivm-court");
const PLIST: &str = "Library/LaunchAgents/jp.incierge.ivm.plist";
const SOURCE: &str = "good implementation";
const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

struct Install(tempfile::TempDir);
struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Daemon {
    fn stop(mut self) {
        drop(self.0.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn image(script: &str) -> PathBuf {
    let output = Command::new(Path::new(REPO).join("scripts").join(script))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().into()
}

fn sign(path: &Path, id: &str) {
    let out = Command::new("/usr/bin/codesign")
        .args([
            "--force",
            "--sign",
            "-",
            "--identifier",
            id,
            "--entitlements",
        ])
        .arg(Path::new(REPO).join("entitlements.plist"))
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
}

impl Install {
    fn new() -> Self {
        let host = Self(tempfile::tempdir().unwrap());
        fs::create_dir(host.path("bin")).unwrap();
        for (name, src) in [("ivm", IVM), ("ivm-court", COURT)] {
            let path = host.path("bin").join(name);
            ivm_driver::clone_file(Path::new(src), &path).unwrap();
            sign(&path, &format!("jp.incierge.{name}.first"));
        }
        host
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(IVM)
            .current_dir(self.0.path())
            .args(args)
            .output()
            .unwrap()
    }
    #[track_caller]
    fn ok(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    #[track_caller]
    fn refused(&self, args: &[&str]) {
        assert!(!self.run(args).status.success(), "{args:?}");
    }

    fn serve(&self) -> Daemon {
        self.serve_with_diff_gate(false)
    }

    fn serve_with_diff_gate(&self, require_diff: bool) -> Daemon {
        if !self.path("wag").exists() {
            let wag = WagLedger::create(self.path("wag")).unwrap();
            wag.issue_root(grant("root", None, 10000), 0).unwrap();
        }
        let program = self.path("bin/ivm");
        let kernel = image("fetch_linux.sh");
        let archive = image("fetch_dev_rootfs.py");
        let mut config = json!({
            "verifier":{"argv":["/usr/bin/grep","-qx",SOURCE]},
            "court":{
                "offset":0,"required":b"good","historical_failure":b"bad","artifact_path":"answer",
                "require_nonempty_workspace_diff":require_diff
            }
        });
        if self.path("credential").exists() {
            config["agents"] = json!([{
                "url":"http://127.0.0.1:8080/", "description":"local",
                "token_file":"credential",
                "policy":{"capability":"agent.test","effect":"idempotent","cost_micro_usd":1}
            }]);
        }
        fs::write(self.path("config"), config.to_string()).unwrap();
        let args = [
            "serve-linux",
            "s",
            "state",
            "wag",
            kernel.to_str().unwrap(),
            archive.to_str().unwrap(),
            "config",
        ];
        let out = Command::new(&program)
            .current_dir(self.0.path())
            .args(["launchd-plist", "jp.incierge.ivm", "wag"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
        fs::create_dir_all(self.path(PLIST).parent().unwrap()).unwrap();
        fs::write(self.path(PLIST), out.stdout).unwrap();
        let mut process = Daemon(
            Command::new(program)
                .current_dir(self.0.path())
                .args(args)
                .env(ivm_server::upgrade::SUCCESSOR, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let line = BufReader::new(process.0.stdout.take().unwrap())
            .lines()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(line, "listening on s");
        process
    }

    fn work(&self, id: &str) -> (Client, Agent) {
        let mut client = Client::connect(self.path("s")).unwrap();
        client
            .call(
                "task.register",
                json!({"id":id,"objective":"repair answer",
            "grant":{"parent_jti":"root","tool_scopes":["shell"],"reversibility":"reversible",
            "exp_unix":4102444800u64,"cost_cap_micro_usd":50}}),
            )
            .unwrap();
        assert_eq!(
            client.call("task.claim", json!({"task":id})).unwrap()["id"],
            id
        );
        let jti = format!("task-grant:{id}");
        let created = client
            .call(
                "vm.create",
                json!({"id":id,"task":id,"vcpus":1,"memory_bytes":RAM_BYTES,"grant_jti":jti}),
            )
            .unwrap();
        let agent = Agent::of(serde_json::from_value(created).unwrap());
        let run = client
            .exec(&sh(
                &agent.vm,
                &jti,
                "printf 'good implementation' > answer; echo recorded",
            ))
            .unwrap();
        assert_eq!(run.stdout, b"recorded\n");
        (client, agent)
    }
    fn seal(&self) {
        let (mut client, mut agent) = self.work("done");
        let execution = agent.execution.clone();
        let mut call = |op, bytes: &[u8]| {
            agent.seq += 1;
            client.intent(&agent.frame(op, None, bytes)).unwrap()
        };
        let artifact = Sha256Digest::of(SOURCE.as_bytes());
        assert_eq!(
            call(IntentOp::Submit, SOURCE.as_bytes()),
            IntentOutcome::Submitted { artifact }
        );
        let payload = json!({"execution":execution,"artifact":artifact}).to_string();
        assert!(matches!(
            call(IntentOp::Verify, payload.as_bytes()),
            IntentOutcome::Verified {
                verdict: Verdict::Pass,
                ..
            }
        ));
        assert!(matches!(
            call(IntentOp::Commit, payload.as_bytes()),
            IntentOutcome::Committed { .. }
        ));
        client.destroy(&agent.vm).unwrap();
    }
    fn history(&self) -> Vec<Value> {
        let reader = Reader::open(self.path("wag.control/spine")).unwrap();
        let mut records = vec![];
        for stream in [stream::EXPERIENCE, stream::RECEIPT, stream::FLIGHT] {
            let rows = reader.list(stream).unwrap();
            assert!(!rows.is_empty());
            for row in rows {
                if stream == stream::FLIGHT {
                    let flight: FlightRecord = serde_json::from_value(row.body.clone()).unwrap();
                    for b in flight.blobs.values() {
                        assert!(
                            b.body.matches(
                                &fs::read(
                                    self.path("wag.control/cas/blobs")
                                        .join(b.body.sha256.to_string())
                                )
                                .unwrap()
                            )
                        );
                    }
                }
                records.push(row.body);
            }
        }
        records
    }
}

#[test]
fn signed_install_preflight_and_schema() {
    let host = Install::new();
    let installed = host.path("bin/ivm");
    let out = Command::new(&installed)
        .current_dir(host.0.path())
        .args(["env-check", "--json", "state"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(out.status.success(), "{report}");
    assert_eq!(report["healthy"], true, "{report}");
    assert!(!host.path("state").exists());
    for key in ["env-check", "export-data", "purge-data", "uninstall"] {
        assert!(host.ok(&["--schema"])["cli"][key].is_string());
    }
    let long = "x".repeat(96);
    let oversized = Command::new(&installed)
        .args(["env-check", "--json", &long])
        .current_dir(host.0.path())
        .output()
        .unwrap();
    assert!(!oversized.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&oversized.stdout).unwrap()["checks"]["socket_path"],
        false
    );
    let background = Command::new("/usr/sbin/taskpolicy")
        .arg("-b")
        .arg(&installed)
        .args(["env-check", "--json"])
        .current_dir(host.0.path())
        .output()
        .unwrap();
    assert!(!background.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&background.stdout).unwrap()["checks"]["foreground_qos"],
        false
    );
    assert!(
        Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&installed)
            .output()
            .unwrap()
            .status
            .success()
    );
    let unsigned = Command::new(installed)
        .args(["env-check", "--json"])
        .current_dir(host.0.path())
        .output()
        .unwrap();
    assert!(!unsigned.status.success());
    let checks = serde_json::from_slice::<Value>(&unsigned.stdout).unwrap();
    for name in ["hvf", "vz"] {
        assert_eq!(checks["checks"][name], false);
    }
}

#[test]
fn sealed_export_rejects_drift_and_purge_requires_exclusive_confirmation() {
    let host = Install::new();
    let daemon = host.serve_with_diff_gate(true);
    host.seal();
    host.refused(&["purge-data", "wag", "--confirm"]);
    host.refused(&["uninstall", ".", "wag", "--confirm", "--purge-data"]);
    host.refused(&["export-data", "wag", "busy"]);
    assert!(!host.path("busy").exists());
    let (mut client, mut parked) = host.work("parked");
    parked.seq += 1;
    let request = parked.frame(
        IntentOp::Suspend,
        None,
        br#"{"reason":"park","wake_on":null}"#,
    );
    assert!(matches!(
        client.intent(&request).unwrap(),
        IntentOutcome::Suspended { .. }
    ));
    drop(client);
    daemon.stop();
    let workers = host.path("state/workers");
    assert!(
        fs::read_dir(&workers)
            .unwrap()
            .any(|e| e.unwrap().path().join("ram").is_file())
    );
    let before = host.history();
    host.refused(&["purge-data", "wag"]);
    assert_eq!(before, host.history());

    // The purge manifest cannot be repointed at an unrelated working tree.
    let manifest = host.path("wag.control/local-runtime.json");
    let signed = fs::read(&manifest).unwrap();
    let mut altered: Value = serde_json::from_slice(&signed).unwrap();
    altered["value"]["paths"] = json!({});
    fs::write(&manifest, altered.to_string()).unwrap();
    host.refused(&["purge-data", "wag", "--confirm"]);
    assert_eq!(before, host.history());
    fs::write(&manifest, signed).unwrap();
    let exported = host.ok(&["export-data", "wag", "export", "--scrub-verify"]);
    assert_eq!(exported["scrub_verified"], true);
    assert_eq!(exported["complete"], true);
    let root = exported["root"].as_str().unwrap();
    host.refused(&["export-data", "wag", "export"]);
    assert!(!host.path("export/operator.token").exists());
    assert!(!host.path("export/spine/hot.sqlite").exists());
    host.ok(&["verify-backup", "export", root]);
    host.ok(&["restore", "export", root, "restored"]);
    let restored = Spine::open(host.path("restored.control/spine")).unwrap();
    let rows = restored.list::<ExperienceRow>(stream::EXPERIENCE).unwrap();
    let receipts = restored.list::<Sealed<Receipt>>(stream::RECEIPT).unwrap();
    assert_eq!((rows.len(), receipts.len()), (1, 1));
    let key = restored.sealer();
    let atom = rows[0].sealed.verified(&*key).unwrap();
    let receipt = receipts[0].verified(&*key).unwrap();
    assert_eq!(receipt.experience_id, atom.id());
    assert_eq!(atom.verdict(), Verdict::Pass);
    drop(restored);
    let source = Sha256Digest::of(SOURCE.as_bytes()).to_string();
    let blob = host.path("wag.control/cas/blobs").join(&source);
    fs::write(&blob, b"different").unwrap();
    host.refused(&["export-data", "wag", "bad"]);
    assert!(!host.path("bad").exists());
    fs::write(&blob, SOURCE).unwrap();
    // A correctly named, inspectable but unsanitized artifact is also rejected.
    for contents in [b"password=private-test-marker".as_slice(), b"\0\xff\x00"] {
        let body = host
            .path("wag.control/artifacts")
            .join(Sha256Digest::of(contents).to_string());
        fs::write(&body, contents).unwrap();
        host.refused(&["export-data", "wag", "bad"]);
        assert!(!host.path("bad").exists());
        fs::remove_file(body).unwrap();
    }
    let local = Spine::open(host.path("wag.control/spine")).unwrap();
    local
        .transact(|tx| tx.put("local", "comment", &"owner@163.test"))
        .unwrap();
    drop(local);
    host.refused(&["export-data", "wag", "bad", "--scrub-verify"]);
    assert!(!host.path("bad").exists());
    host.ok(&["purge-data", "wag", "--confirm"]);
    for path in [
        "wag",
        "wag.control",
        "state/linux.sealed",
        "state/workers",
        "state/snapshots",
    ] {
        assert!(!host.path(path).exists(), "{path}");
    }
    assert_eq!(host.ok(&["doctor", "restored"])["healthy"], true);
    host.ok(&["purge-data", "wag", "--confirm"]);
    let path = host.path("restored.control/cas/blobs").join(&source);
    assert_eq!(fs::read(path).unwrap(), SOURCE.as_bytes());
    host.ok(&["verify-backup", "export", root]);
    fs::write(host.path("export/cas/blobs").join(source), "different").unwrap();
    host.refused(&["verify-backup", "export", root]);
}

// Compile a second package version on an isolated CoW checkout. Both
// versions run the real server and Court with the current on-disk schema.
fn build_successor(host: &Install) -> String {
    let root = Path::new(REPO);
    let src = tempfile::tempdir_in(root.join("target")).unwrap();
    for dir in ["crates", "swift"] {
        ivm_driver::clone_tree(&root.join(dir), &src.path().join(dir)).unwrap();
    }
    for file in ["Cargo.toml", "Cargo.lock"] {
        ivm_driver::clone_file(&root.join(file), &src.path().join(file)).unwrap();
    }
    let manifest = src.path().join("crates/ivm-server/Cargo.toml");
    let next = format!(
        "{}.{}.{}-upgrade-test",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH").parse::<u32>().unwrap() + 1
    );
    let package = fs::read_to_string(&manifest).unwrap().replacen(
        "version.workspace = true",
        &format!("version = \"{next}\""),
        1,
    );
    fs::write(manifest, package).unwrap();
    let output = root.join("target/upgrade-test");
    // The signed gate runs tests directly. Keep rustup from switching
    // compiler versions in dependencies with a local rust-toolchain file.
    let cargo = Path::new(env!("CARGO"));
    let built = Command::new(cargo)
        .env("RUSTC", cargo.with_file_name("rustc"))
        .current_dir(src.path())
        .args([
            "build",
            "--offline",
            "-p",
            "ivm-server",
            "--bins",
            "--target-dir",
        ])
        .arg(&output)
        .env("CARGO_TARGET_DIR", &output)
        .env("CARGO_PROFILE_DEV_DEBUG", "0")
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    for (name, file) in [("ivm", "next"), ("ivm-court", "ivm-court")] {
        let candidate = host.path(file);
        ivm_driver::clone_file(&output.join("debug").join(name), &candidate).unwrap();
        sign(&candidate, &format!("jp.incierge.{name}.second"));
    }
    next
}

#[test]
fn upgrade_and_uninstall_keep_the_same_history_until_explicit_purge() {
    let host = Install::new();
    let next = build_successor(&host);
    let daemon = host.serve();
    host.seal();
    let before = host.history();
    let initial = host.ok(&["status", "s"]);
    let candidate = host.path("next");
    let digest = Sha256Digest::of(&fs::read(&candidate).unwrap());
    let wrong = Sha256Digest::of(&fs::read(host.path("bin/ivm")).unwrap());
    assert_ne!(digest, wrong);
    let params = json!({"binary":candidate,"sha256":wrong});
    host.refused(&["operator", "s", "wag", "admin.upgrade", &params.to_string()]);
    assert_eq!(host.ok(&["status", "s"])["run"], initial["run"]);
    assert_eq!(host.history(), before);
    host.ok(&["upgrade", "s", "wag", "next"]);
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let output = host.run(&["status", "s"]);
        if output.status.success() {
            let status: Value = serde_json::from_slice(&output.stdout).unwrap();
            if status["run"] != initial["run"] {
                assert_eq!(
                    status["last_upgrade"]["from_version"],
                    env!("CARGO_PKG_VERSION")
                );
                assert_eq!(status["last_upgrade"]["to_version"], next);
                assert_eq!(status["last_upgrade"]["binary_sha256"], json!(digest));
                assert_eq!(status["last_upgrade"]["reverted"], Value::Null);
                break;
            }
        }
        assert!(Instant::now() < deadline, "successor not ready");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(host.history(), before);
    daemon.stop();
    spine::verify_history(&host.path("wag.control/spine")).unwrap();
    for opts in [
        &["uninstall", ".", "wag"][..],
        &["uninstall", ".", "wag", "--dry-run", "--purge-data"],
    ] {
        assert_eq!(host.ok(opts)["dry_run"], true);
        for path in [
            "bin/ivm",
            "bin/ivm-court",
            PLIST,
            "wag.control/upgrades/current",
        ] {
            assert!(host.path(path).exists());
        }
    }
    host.refused(&["uninstall", ".", "wag", "--dry-run", "--confirm"]);
    fs::write(host.path("bin/other"), "keep").unwrap();
    for _ in 0..2 {
        host.ok(&["uninstall", ".", "wag", "--confirm"]);
        for path in [
            "bin/ivm",
            "bin/ivm-court",
            PLIST,
            "wag.control/upgrades/current",
            "s",
        ] {
            assert!(fs::symlink_metadata(host.path(path)).is_err());
        }
        assert_eq!(host.history(), before);
        assert_eq!(host.ok(&["doctor", "wag"])["healthy"], true);
    }
    host.ok(&["uninstall", ".", "wag", "--confirm", "--purge-data"]);
    assert!(!host.path("wag.control").exists());
    assert_eq!(fs::read(host.path("bin/other")).unwrap(), b"keep");
}

const OPAQUE: &str = "twelve-copper-lanterns-428";

#[test]
fn retained_inputs_follow_signed_history_through_restore_rotation_and_local_loss() {
    let host = Install::new();
    fs::write(host.path("credential"), OPAQUE).unwrap();
    let daemon = host.serve();
    host.seal();
    let manifest = host.ok(&["backup", "s", "wag", "saved"]);
    daemon.stop();
    let root = manifest["root"].as_str().unwrap();
    host.ok(&["restore", "saved", root, "copy"]);
    host.refused(&["export-data", "copy", "out"]);
    fs::rename(host.path("credential"), host.path("retained")).unwrap();
    fs::write(host.path("credential"), "a-new-opaque-input-643").unwrap();
    host.refused(&[
        "export-data",
        "copy",
        "out",
        "--redaction-input",
        "credential",
    ]);
    let exported = host.ok(&[
        "export-data",
        "copy",
        "out",
        "--redaction-input",
        "retained",
    ]);
    assert_eq!(exported["complete"], true);
    // Even a valid digest and matching file cannot authorize leaking the value.
    let leaked = host
        .path("copy.control/artifacts")
        .join(Sha256Digest::of(OPAQUE.as_bytes()).to_string());
    fs::write(leaked, OPAQUE).unwrap();
    host.refused(&[
        "export-data",
        "copy",
        "unsafe",
        "--redaction-input",
        "retained",
    ]);
    assert!(!host.path("unsafe").exists());
    host.refused(&["export-data", "wag", "rotated"]);
    host.ok(&[
        "export-data",
        "wag",
        "rotated",
        "--redaction-input",
        "retained",
    ]);
    // The next boot must add its new input without forgetting the old one.
    host.serve().stop();
    host.refused(&["export-data", "wag", "both"]);
    host.ok(&[
        "export-data",
        "wag",
        "both",
        "--redaction-input",
        "retained",
    ]);
    fs::remove_file(host.path("wag.control/local-runtime.json")).unwrap();
    host.refused(&["export-data", "wag", "missing"]);
    host.refused(&[
        "export-data",
        "wag",
        "missing",
        "--redaction-input",
        "retained",
    ]);
    host.ok(&[
        "export-data",
        "wag",
        "missing",
        "--redaction-input",
        "retained",
        "--redaction-input",
        "credential",
    ]);
    host.refused(&["purge-data", "wag", "--confirm"]);
    host.refused(&["purge-data", "wag", "--confirm", "--state-dir", "bin"]);
    assert!(host.path("bin/ivm").exists());
    host.ok(&["purge-data", "wag", "--confirm", "--state-dir", "state"]);
    assert!(!host.path("state/workers").exists());
    host.ok(&["purge-data", "copy", "--confirm", "--allow-missing-runtime"]);
}

#[test]
fn git_export_omits_only_opaque_objects_and_checks_compressed_content() {
    let host = Install::new();
    fs::write(host.path("credential"), OPAQUE).unwrap();
    let daemon = host.serve();
    let (mut client, agent) = host.work("git");
    let mut run = |cmd: &str| {
        let result = client.exec(&sh(&agent.vm, "task-grant:git", cmd)).unwrap();
        assert_eq!(
            result.exit_code,
            Some(0),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        result.stdout
    };
    let index = run(
        "set -e; git init -q; git config user.name Tester; git config user.email tester@localhost; git add answer; git commit -qm initial; sha256sum .git/index",
    );
    let index = std::str::from_utf8(&index)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    let manifest = host.ok(&["backup", "s", "wag", "clean"]);
    let root = manifest["root"].as_str().unwrap();
    // The log and command are scrubbed at capture. The compressed commit
    // object still contains the original and must stop export independently.
    run(&format!("git commit -q --allow-empty -m {OPAQUE}"));
    client.destroy(&agent.vm).unwrap();
    drop(client);
    host.ok(&["backup", "s", "wag", "leaked"]);
    daemon.stop();
    host.ok(&["restore", "leaked", root, "leaked-copy"]);
    host.refused(&[
        "export-data",
        "leaked-copy",
        "unsafe",
        "--redaction-input",
        "credential",
    ]);
    assert!(!host.path("unsafe").exists());
    host.refused(&["export-data", "wag", "unsafe", "--scrub-verify"]);
    assert!(!host.path("unsafe").exists());
    host.ok(&["restore", "clean", root, "copy"]);
    let args = [
        "export-data",
        "copy",
        "export",
        "--scrub-verify",
        "--redaction-input",
        "credential",
    ];
    host.refused(&[&args[..], &["--require-complete"]].concat());
    assert!(!host.path("export").exists());
    let result = host.ok(&args);
    assert_eq!(result["scrub_verified"], true);
    assert_eq!(result["complete"], false);
    let omissions = result["omitted_uninspectable_blobs"].as_array().unwrap();
    assert!(omissions.iter().any(|b| b["sha256"] == index));
    for blob in omissions {
        let path = format!("cas/blobs/{}", blob["sha256"].as_str().unwrap());
        assert_eq!(
            fs::metadata(host.path("clean").join(&path)).unwrap().len(),
            blob["size_bytes"]
        );
        assert!(!host.path("export").join(&path).exists());
    }
    let verified = host.ok(&["verify-backup", "export", root]);
    assert_eq!(
        verified["omitted_binary_blobs"],
        result["omitted_uninspectable_blobs"]
    );
    assert_eq!(verified["complete"], false);
    assert!(
        fs::read_dir(host.path("export/cas/blobs"))
            .unwrap()
            .any(|entry| {
                let body = fs::read(entry.unwrap().path()).unwrap();
                miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&body, 65536)
                    .is_ok_and(|data| data.starts_with(b"commit ") && data.ends_with(b"initial\n"))
            })
    );
    host.ok(&["restore", "export", root, "partial"]);
    assert_eq!(host.ok(&["doctor", "partial"])["healthy"], true);
    let reexport = [
        "export-data",
        "partial",
        "second",
        "--redaction-input",
        "credential",
    ];
    host.refused(&[&reexport[..], &["--require-complete"]].concat());
    assert_eq!(
        host.ok(&reexport)["omitted_uninspectable_blobs"],
        result["omitted_uninspectable_blobs"]
    );
    host.ok(&["verify-backup", "second", root]);
    let ledger = WagLedger::open(host.path("partial")).unwrap();
    let backend = ivm_server::DirBackend::new(host.path("new-state"), ledger.clone()).unwrap();
    let service = ivm_server::Service::open(
        Box::new(backend),
        ledger,
        ivm_server::engine::Layout::beside(&host.path("partial")),
        Default::default(),
    )
    .unwrap();
    assert!(service.engine().cas_status().unwrap().pinned > 0);
    let text_id = Sha256Digest::of(SOURCE.as_bytes()).to_string();
    fs::remove_file(host.path("partial.control/cas/blobs").join(text_id)).unwrap();
    assert!(service.engine().cas_status().is_err());
    drop(service);
    let manifest = host.path("export/manifest.json");
    let original = fs::read(&manifest).unwrap();
    let mut value: Value = serde_json::from_slice(&original).unwrap();
    value["manifest"]["omitted_binary_blobs"][0]["size_bytes"] = json!(0);
    fs::write(&manifest, value.to_string()).unwrap();
    host.refused(&["verify-backup", "export", root]);
    fs::write(manifest, original).unwrap();
    let text = Sha256Digest::of(SOURCE.as_bytes()).to_string();
    fs::remove_file(host.path("export/cas/blobs").join(text)).unwrap();
    host.refused(&["verify-backup", "export", root]);
}

#[test]
fn failed_startup_and_interrupted_purge_keep_an_exact_recovery_scope() {
    let host = Install::new();
    WagLedger::create(host.path("wag")).unwrap();
    fs::write(host.path("s"), b"unrelated").unwrap();
    host.refused(&["serve", "s", "state", "wag"]);
    assert!(host.path("state/boot-0/vms").is_dir());
    let record: Value =
        serde_json::from_slice(&fs::read(host.path("wag.control/local-runtime.json")).unwrap())
            .unwrap();
    assert!(
        record["value"]["intended"]
            .as_object()
            .unwrap()
            .keys()
            .any(|p| p.ends_with("/s"))
    );
    // Make the deletion observable long enough to interrupt a real purge.
    let tree = host.path("state/boot-0/vms");
    for n in 0..2000 {
        fs::write(tree.join(n.to_string()), b"x").unwrap();
    }
    let mut child = Command::new(IVM)
        .current_dir(host.0.path())
        .args(["purge-data", "wag", "--confirm"])
        .spawn()
        .unwrap();
    let marker = host.path("wag.control.purge-intent");
    let until = Instant::now() + Duration::from_secs(15);
    while !marker.exists() {
        assert!(child.try_wait().unwrap().is_none() && Instant::now() < until);
        std::thread::yield_now();
    }
    child.kill().unwrap();
    child.wait().unwrap();
    if tree.exists() {
        fs::remove_dir_all(tree).unwrap();
    }
    fs::rename(host.path("state/boot-0"), host.path("original")).unwrap();
    fs::create_dir(host.path("state/boot-0")).unwrap();
    host.refused(&["purge-data", "wag", "--confirm"]);
    fs::remove_dir(host.path("state/boot-0")).unwrap();
    fs::rename(host.path("original"), host.path("state/boot-0")).unwrap();
    host.ok(&["purge-data", "wag", "--confirm"]);
    assert!(!host.path("state/boot-0").exists() && !marker.exists());
    assert_eq!(fs::read(host.path("s")).unwrap(), b"unrelated");
    host.ok(&["purge-data", "wag", "--confirm"]);
}

#[test]
fn invalid_input_does_not_poison_a_later_valid_boot() {
    let host = Install::new();
    WagLedger::create(host.path("wag")).unwrap();
    fs::write(host.path("credential"), "short").unwrap();
    fs::write(host.path("invalid"), json!({
        "agents":[{"url":"http://127.0.0.1:8080/", "description":"local", "token_file":"credential",
            "policy":{"capability":"agent.test","effect":"idempotent","cost_micro_usd":1}}]
    }).to_string()).unwrap();
    host.refused(&["serve", "s", "state", "wag", "invalid"]);
    assert!(!host.path("state").exists());
    fs::remove_file(host.path("credential")).unwrap();
    host.serve().stop();
    host.ok(&["export-data", "wag", "clean", "--require-complete"]);
    fs::remove_file(host.path("wag.control/local-runtime.json")).unwrap();
    host.refused(&["export-data", "wag", "unsafe"]);
    host.refused(&["purge-data", "wag", "--confirm"]);
}

#[test]
fn interrupted_control_removal_blocks_restart_and_resumes_without_the_spine_key() {
    use std::os::unix::fs::MetadataExt;
    let host = Install::new();
    let daemon = host.serve();
    daemon.stop();
    let identity = |file: &str| {
        let m = fs::metadata(host.path(file)).unwrap();
        (m.dev(), m.ino())
    };
    fs::write(
        host.path("wag.control.purge-intent"),
        json!({
            "ledger":identity("wag"), "control":identity("wag.control")
        })
        .to_string(),
    )
    .unwrap();
    fs::rename(host.path("wag.control"), host.path("wag.control.purging")).unwrap();
    fs::remove_file(host.path("wag.control.purging/spine/signing.sealed")).unwrap();
    host.refused(&["serve", "s", "fresh", "wag"]);
    assert!(!host.path("wag.control").exists());
    host.ok(&["purge-data", "wag", "--confirm"]);
    for name in ["wag", "wag.control.purging", "wag.control.purge-intent"] {
        assert!(!host.path(name).exists());
    }
}
