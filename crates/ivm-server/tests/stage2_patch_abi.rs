// SPDX-License-Identifier: Apache-2.0
//! Native edits: what they change, what they refuse to change, and that both are on record.
mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ivm_driver::Manifest;
use ivm_proto::{
    AgentId, EffectClass, ExecutionIdentity, IntentFrame, IntentOp, IntentOutcome, RefusalCode,
    SandboxBackend, Sha256Digest, SnapshotId, Verdict, VmId, WagLedger, intent::ArtifactPayload,
};
use ivm_server::DirBackend;
use ivm_server::capability::CommandVerifier;
use ivm_server::cas::FlightRecord;
use ivm_server::engine::{Caller, Config, CourtPolicy, CourtRunner, Engine, Layout, VmError};
use ivm_server::rpc::{self, PatchLinesReceipt, RpcError, WriteChunkReceipt};
use serde_json::{Value, json};

const CAP: u64 = 100;
const GOOD_PY: &str = "def add(a, b):\n    return a - b\n\n\ndef twice(a):\n    return a + a\n";

struct Lab {
    engine: Arc<Engine>,
    ledger: WagLedger,
    caller: Caller,
    vm: VmId,
    identity: ExecutionIdentity,
    opening: SnapshotId,
    workspace: PathBuf,
    dir: tempfile::TempDir,
}

impl Lab {
    /// A VM with these files. A result is accepted if `source` is `good`, and only if there
    /// is a net change of the workspace.
    fn new(files: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let mut root = common::grant("root", None, CAP);
        root.tool_scopes.insert("edit".into());
        ledger.issue_root(root, 0).unwrap();
        let backend = Arc::new(DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap());
        let config = Config {
            court: Some(CourtRunner {
                executable: env!("CARGO_BIN_EXE_ivm-court").into(),
                policy: CourtPolicy {
                    offset: 0,
                    required: b"good".into(),
                    historical_failure: b"bad!".into(),
                    artifact_path: Some("source".into()),
                    workspace_pins: Default::default(),
                    require_nonempty_workspace_diff: true,
                    min_executed_tests: 0,
                },
            }),
            verifier: Some(Arc::new(CommandVerifier {
                argv: ["/bin/sh", "-c", "grep -qx good"].map(String::from).into(),
                timeout: Duration::from_secs(5),
            })),
            ..Config::default()
        };
        let layout = Layout::beside(ledger.path());
        let engine = Engine::open(layout, backend.clone(), ledger.clone(), config).unwrap();
        let source = dir.path().join("input");
        fs::create_dir(&source).unwrap();
        for (name, contents) in files {
            fs::write(source.join(name), contents).unwrap();
        }
        let mut spec = common::spec("vm");
        spec.source = Some(source.canonicalize().unwrap());
        let caller = caller("worker");
        let made = engine.create_vm(&caller, &spec, None).unwrap();
        let workspace = backend.workspace_root(&spec.id).unwrap();
        Self {
            engine,
            ledger,
            caller,
            vm: spec.id,
            identity: made.identity,
            opening: made.snapshot,
            workspace,
            dir,
        }
    }

    /// Params as they come from outside, so that what is left out has its default.
    fn params(&self, path: &str, more: Value) -> Value {
        let mut params = json!({"vm": self.vm, "grant_jti": "root", "path": path});
        params
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        params
    }

    fn patch_as(
        &self,
        caller: &Caller,
        path: &str,
        more: Value,
    ) -> Result<PatchLinesReceipt, VmError> {
        let params = serde_json::from_value(self.params(path, more)).unwrap();
        self.engine.patch_lines(caller, &params)
    }

    fn patch(&self, path: &str, more: Value) -> Result<PatchLinesReceipt, VmError> {
        self.patch_as(&self.caller, path, more)
    }

    fn chunk(
        &self,
        path: &str,
        (index, total): (u32, u32),
        content: &str,
    ) -> Result<WriteChunkReceipt, VmError> {
        let more = json!({"chunk_index": index, "total_chunks": total, "content": content,
                          "cost_micro_usd": 2});
        let params = serde_json::from_value(self.params(path, more)).unwrap();
        self.engine.write_chunk(&self.caller, &params)
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.workspace.join(path)).unwrap()
    }

    /// Everything in the workspace, including modes and links.
    fn state(&self) -> Sha256Digest {
        Manifest::scan(&self.workspace).unwrap().digest()
    }

    fn spent(&self) -> u64 {
        self.ledger.status("root").unwrap().spent_micro_usd
    }

    fn edits(&self) -> Vec<FlightRecord> {
        let mut rows = self.engine.flights(&self.caller, None).unwrap();
        rows.retain(|r| matches!(r.event.as_str(), "vm.patch_lines" | "vm.write_chunk"));
        rows
    }

    fn blob(&self, record: &FlightRecord, role: &str) -> String {
        let id = record.blobs[role].body.sha256;
        String::from_utf8(self.engine.cas_get(&self.caller, id).unwrap()).unwrap()
    }

    /// Nothing may come of `edit`: neither a change, nor a charge, nor a record.
    #[track_caller]
    fn refuses<T: std::fmt::Debug>(
        &self,
        code: RefusalCode,
        edit: impl FnOnce() -> Result<T, VmError>,
    ) {
        let before = (self.state(), self.spent(), self.edits().len());
        let error = RpcError::from(edit().unwrap_err());
        assert_eq!(error.refusal().unwrap().refusal_code, code, "{error}");
        assert_eq!((self.state(), self.spent(), self.edits().len()), before);
    }

    /// Submit `good`, and have it judged.
    fn judge(&self) -> Verdict {
        let call = |call_seq, intent_op, payload_bytes| {
            let frame = IntentFrame {
                epoch_id: self.identity.epoch,
                execution_id: self.identity.branch.execution().clone(),
                call_seq,
                capability_id: None,
                reversibility: EffectClass::Irreversible,
                intent_op,
                payload_bytes,
            };
            self.engine.call(&self.caller, &frame).unwrap()
        };
        call(1, IntentOp::Submit, b"good".to_vec());
        let what = ArtifactPayload {
            execution: self.identity.branch.execution().clone(),
            artifact: Sha256Digest::of(b"good"),
        };
        match call(2, IntentOp::Verify, serde_json::to_vec(&what).unwrap()) {
            IntentOutcome::Verified { verdict, .. } => verdict,
            other => panic!("{other:?}"),
        }
    }
}

fn caller(name: &str) -> Caller {
    Caller {
        agent: AgentId::new(name).unwrap(),
        operator: false,
    }
}

fn hunk(old: &str, new: &str) -> Value {
    json!({"hunks": [{"old": old, "new": new}]})
}

fn lines(start: usize, end: usize, replacement: &str) -> Value {
    json!({"line_range": {"start_line": start, "end_line": end, "replacement": replacement}})
}

#[test]
fn hunks_and_line_ranges_edit_files_and_are_recorded() {
    let lab = Lab::new(&[("add.py", GOOD_PY), ("a.json", "{\n  \"a\": 1\n}\n")]);
    fs::set_permissions(
        lab.workspace.join("add.py"),
        fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    let mut edit = hunk("a - b", "a + b");
    edit["cost_micro_usd"] = 3.into();
    edit["context_lines"] = 1.into();
    let receipt = lab.patch("add.py", edit).unwrap();
    let expected = GOOD_PY.replace("a - b", "a + b");
    assert_eq!(lab.read("add.py"), expected);
    assert!(receipt.applied && !receipt.rolled_back);
    assert!(receipt.syntax_checked, "{}", receipt.syntax_diagnostics);
    assert_eq!(receipt.syntax_ok, Some(true));
    assert_eq!(receipt.before_sha256, Sha256Digest::of(GOOD_PY.as_bytes()));
    assert_eq!(receipt.after_sha256, Sha256Digest::of(expected.as_bytes()));
    assert_eq!((receipt.lines_before, receipt.lines_after), (6, 6));
    assert_eq!(
        receipt.numbered_excerpt,
        "   1 | def add(a, b):\n   2 |     return a + b\n   3 | "
    );
    let mode = fs::metadata(lab.workspace.join("add.py"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o750);
    // The check is part of the edit, and not paid for again.
    assert_eq!(lab.spent(), 3);

    let receipt = lab
        .patch("a.json", lines(2, 2, "  \"a\": 1,\n  \"b\": 2"))
        .unwrap();
    assert_eq!(lab.read("a.json"), "{\n  \"a\": 1,\n  \"b\": 2\n}\n");
    assert_eq!((receipt.lines_before, receipt.lines_after), (3, 4));
    assert_eq!(receipt.syntax_ok, Some(true));
    assert!(receipt.numbered_excerpt.contains("   3 |   \"b\": 2"));

    // Neither edits nor checks leave anything else behind.
    assert_eq!(fs::read_dir(&lab.workspace).unwrap().count(), 2);
    let edits = lab.edits();
    assert_eq!(edits.len(), 2);
    for (record, change) in edits.iter().zip(["+    return a + b", "+  \"b\": 2"]) {
        assert_eq!(
            (record.event.as_str(), record.state.as_str()),
            ("vm.patch_lines", "applied")
        );
        assert_eq!(
            record.execution.as_ref(),
            Some(lab.identity.branch.execution())
        );
        // Each one only has its own change.
        let diff = lab.blob(record, "diff");
        assert!(diff.contains(change), "{diff}");
        assert_eq!(diff.matches("+++ ").count(), 1, "{diff}");
    }
}

#[test]
fn an_edit_without_any_command_is_a_net_change_for_the_court() {
    let edited = Lab::new(&[("source", "bad!")]);
    let receipt = edited.patch("source", lines(1, 1, "good")).unwrap();
    // Nothing here knows this kind of file, and that is no pass.
    assert_eq!((receipt.syntax_checked, receipt.syntax_ok), (false, None));
    assert_eq!(edited.judge(), Verdict::Pass);

    let written = Lab::new(&[("source", "bad!")]);
    assert!(written.chunk("source", (0, 1), "good").unwrap().applied);
    assert_eq!(written.judge(), Verdict::Pass);

    // Controls: no edit, one that was taken back, and one that was rejected.
    assert_eq!(Lab::new(&[("source", "good")]).judge(), Verdict::Fail);
    let reverted = Lab::new(&[("source", "good")]);
    reverted.patch("source", hunk("good", "bad!")).unwrap();
    reverted.patch("source", hunk("bad!", "good")).unwrap();
    assert_eq!(reverted.judge(), Verdict::Fail);
    let rejected = Lab::new(&[("source", "good"), ("a.py", GOOD_PY)]);
    let receipt = rejected.patch("a.py", hunk("(a, b)", "(")).unwrap();
    assert!(receipt.rolled_back);
    let receipt = rejected
        .chunk("new/deep/b.py", (0, 1), "def broken(:\n")
        .unwrap();
    assert!(receipt.rolled_back);
    assert_eq!(rejected.judge(), Verdict::Fail);
}

#[test]
fn a_failed_backup_move_after_exchange_restores_the_original() {
    let lab = Lab::new(&[("a.json", "{}\n")]);
    let before = lab.state();
    let original = fs::File::open(lab.workspace.join("a.json")).unwrap();
    // The workspace permits the same-directory exchange. Its parent refuses
    // the subsequent move that keeps the backup out of the checked tree.
    let parent = lab.workspace.parent().unwrap();
    let permissions = fs::metadata(parent).unwrap().permissions();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o500)).unwrap();
    let result = lab.patch("a.json", hunk("{}", "[]"));
    fs::set_permissions(parent, permissions).unwrap();

    let error = RpcError::from(result.unwrap_err());
    assert_eq!(error.refusal().unwrap().refusal_code, RefusalCode::Internal);
    assert_eq!(lab.edits().last().unwrap().state, "failed");
    assert_eq!(lab.state(), before);
    assert_eq!(lab.read("a.json"), "{}\n");
    assert_eq!(
        fs::metadata(lab.workspace.join("a.json")).unwrap().ino(),
        original.metadata().unwrap().ino()
    );

    assert!(lab.patch("a.json", hunk("{}", "[]")).unwrap().applied);
    assert_eq!(lab.read("a.json"), "[]\n");
    assert_eq!(fs::read_dir(parent).unwrap().count(), 1);
    assert_eq!(original.metadata().unwrap().nlink(), 0);
}

#[test]
fn json_edits_check_grammar_without_converting_values() {
    let lab = Lab::new(&[("a.json", "null\n")]);
    let deep = format!("{}0{}", "[".repeat(200), "]".repeat(200));
    for (valid, invalid) in [
        (r#"{"x": 1e999}"#, r#"{"x": 1e+}"#),
        (r#"{"x": "\ud800"}"#, r#"{"x": "\ud80z"}"#),
        (deep.as_str(), &deep[1..]),
    ] {
        let kept = lab.patch("a.json", lines(1, 1, valid)).unwrap();
        assert!(kept.applied && kept.syntax_ok == Some(true), "{kept:?}");
        let rejected = lab.patch("a.json", lines(1, 1, invalid)).unwrap();
        assert!(
            rejected.rolled_back && rejected.syntax_ok == Some(false),
            "{rejected:?}"
        );
        assert_eq!(lab.read("a.json"), format!("{valid}\n"));
    }
}

#[test]
fn shell_edits_use_the_declared_dialect_without_running_the_script() {
    let lab = Lab::new(&[
        ("direct.sh", "#!/bin/bash\ntouch ran\n"),
        ("env.sh", "#!/usr/bin/env bash\ntouch ran\n"),
        ("other.sh", "#!/bin/other\ntouch ran\n"),
    ]);
    for path in ["direct.sh", "env.sh", "other.sh"] {
        let kept = lab
            .patch(path, hunk("touch ran", "a=(1 2)\ntouch ran"))
            .unwrap();
        assert!(kept.applied && !lab.workspace.join("ran").exists());
        if path == "other.sh" {
            assert_eq!((kept.syntax_checked, kept.syntax_ok), (false, None));
            continue;
        }
        assert_eq!(kept.syntax_ok, Some(true), "{kept:?}");
        let rejected = lab.patch(path, hunk("a=(1 2)", "if true; then")).unwrap();
        assert!(
            rejected.rolled_back && rejected.syntax_ok == Some(false),
            "{rejected:?}"
        );
        assert!(lab.read(path).contains("a=(1 2)"));
    }
}

#[test]
fn a_syntax_error_is_explained_and_leaves_the_file_as_it_was() {
    let sh = "#!/bin/sh\necho hi\n";
    let rs = "fn main() {\n    f();\n}\n";
    let json = "{\n  \"a\": 1\n}\n";
    let lab = Lab::new(&[
        ("a.py", GOOD_PY),
        ("a.sh", sh),
        ("a.rs", rs),
        ("a.json", json),
    ]);
    let before = lab.state();
    let cases = [
        (
            "a.py",
            GOOD_PY,
            lines(1, 1, "def broken(:\n"),
            "SyntaxError",
        ),
        ("a.sh", sh, hunk("echo hi", "if true; then"), "yntax error"),
        ("a.rs", rs, hunk("f();", "f(;"), "line 3"),
        ("a.json", json, hunk("1", "1,"), "line 3"),
    ];
    for (path, text, edit, error) in cases.clone() {
        // Keep the original inode in use so a rewritten copy cannot reuse its number.
        let original = fs::File::open(lab.workspace.join(path)).unwrap();
        let receipt = lab.patch(path, edit).unwrap();
        assert!(!receipt.applied && receipt.rolled_back, "{receipt:?}");
        assert!(receipt.syntax_checked);
        assert_eq!(receipt.syntax_ok, Some(false), "{path}");
        let why = &receipt.syntax_diagnostics;
        assert!(why.contains(error), "{path}: {why}");
        assert_eq!(receipt.after_sha256, receipt.before_sha256);
        assert_eq!(receipt.lines_after, receipt.lines_before);
        // The lines that are there now, not those that were rejected.
        let first = text.lines().next().unwrap();
        let shown = &receipt.numbered_excerpt;
        assert!(shown.starts_with(&format!("   1 | {first}")), "{shown}");
        assert_eq!(lab.read(path), text);
        let restored = fs::metadata(lab.workspace.join(path)).unwrap();
        assert_eq!(restored.ino(), original.metadata().unwrap().ino(), "{path}");
        assert_eq!(restored.nlink(), 1);
        assert_eq!(lab.state(), before, "{path} has left something behind");
    }
    let edits = lab.edits();
    assert_eq!(edits.len(), cases.len());
    for (record, (_, _, _, error)) in edits.iter().zip(&cases) {
        assert_eq!(record.state, "rejected_syntax");
        assert!(lab.blob(record, "syntax_diagnostics").contains(error));
        assert!(record.blobs.contains_key("rejected"));
        assert_eq!(record.blobs["tree"], edits[0].blobs["tree"]);
    }

    // Controls: whoever wants to can go on from there, or do without the check.
    let (path, _, mut edit, _) = cases[0].clone();
    edit["rollback_on_syntax_error"] = false.into();
    let receipt = lab.patch(path, edit).unwrap();
    assert!(receipt.applied && !receipt.rolled_back);
    assert_eq!(receipt.syntax_ok, Some(false));
    assert!(lab.read(path).starts_with("def broken(:\n"));
    let (path, _, mut edit, _) = cases[3].clone();
    edit["syntax_check"] = false.into();
    let receipt = lab.patch(path, edit).unwrap();
    assert!(receipt.applied);
    assert_eq!((receipt.syntax_checked, receipt.syntax_ok), (false, None));
}

#[test]
fn edits_that_are_unclear_or_change_nothing_are_refused() {
    let lab = Lab::new(&[("a.py", GOOD_PY)]);
    let refuse = |edit: Value| {
        lab.refuses(RefusalCode::InvalidRequest, || lab.patch("a.py", edit));
    };
    refuse(hunk("return", "yield"));
    refuse(hunk("missing", "x"));
    refuse(hunk("", "x"));
    refuse(hunk("a - b", "a - b"));
    // One that fits does not make up for one that does not.
    refuse(json!({"hunks": [{"old": "a - b", "new": "a + b"}, {"old": "a - b", "new": "c"}]}));
    refuse(lines(2, 2, "    return a - b"));
    refuse(lines(0, 1, "x"));
    refuse(lines(3, 2, "x"));
    refuse(lines(6, 7, "x"));
    refuse(json!({}));
    let mut both = hunk("a - b", "a + b");
    both["line_range"] = lines(1, 1, "x")["line_range"].clone();
    refuse(both);
    lab.refuses(RefusalCode::NotFound, || lab.patch("b.py", hunk("a", "b")));
    // Control.
    assert!(lab.patch("a.py", hunk("a - b", "a + b")).unwrap().applied);
}

#[test]
fn no_path_leads_out_of_the_workspace() {
    let lab = Lab::new(&[("a.json", "{}\n")]);
    let outside = lab.dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("b.json"), "{}\n").unwrap();
    symlink("/etc/hosts", lab.workspace.join("evil")).unwrap();
    symlink(outside.join("b.json"), lab.workspace.join("evil.json")).unwrap();
    symlink(&outside, lab.workspace.join("sub")).unwrap();
    fs::hard_link(outside.join("b.json"), lab.workspace.join("hard.json")).unwrap();
    let hosts = fs::read("/etc/hosts").unwrap();
    let absolute = outside.join("b.json");
    let paths = [
        "evil",
        "evil.json",
        "sub/b.json",
        "sub/new.json",
        "sub/deeper/new.json",
        "hard.json",
        "../escape",
        "a/../../escape",
        "./a.json",
        "sub//b.json",
        "a.json/",
        "a\0.json",
        "",
        absolute.to_str().unwrap(),
    ];
    for path in paths {
        for edit in [hunk("{}", "[]"), lines(1, 1, "[]")] {
            // That there is no such file could only be said of the first component.
            lab.refuses(RefusalCode::InvalidRequest, || lab.patch(path, edit));
        }
        // Also the first of several chunks, which does not write anything yet.
        for of in [(0, 1), (0, 2)] {
            lab.refuses(RefusalCode::InvalidRequest, || lab.chunk(path, of, "[]"));
        }
    }
    assert_eq!(fs::read("/etc/hosts").unwrap(), hosts);
    assert_eq!(fs::read(outside.join("b.json")).unwrap(), b"{}\n");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    assert!(!lab.workspace.parent().unwrap().join("escape").exists());
    // Control.
    assert!(lab.patch("a.json", hunk("{}", "[]")).unwrap().applied);
    assert!(lab.chunk("new/b.json", (0, 1), "[]").unwrap().applied);
}

#[test]
fn chunks_become_a_file_only_once_all_of_them_are_there() {
    let lab = Lab::new(&[("a.py", GOOD_PY)]);
    let parts = ["def f():\n", "    x = 1\n", "    return x\n"];
    let before = lab.state();
    let path = "pkg/deep/f.py";
    let first = lab.chunk(path, (0, 3), parts[0]).unwrap();
    assert!(!first.finalized && !first.applied);
    assert_eq!(first.next_chunk_index, Some(1));
    assert_eq!(first.received_bytes, parts[0].len());
    assert_eq!(first.after_sha256, None);

    // A gap is refused, and what was there is dropped.
    lab.refuses(RefusalCode::InvalidRequest, || {
        lab.chunk(path, (2, 3), parts[2])
    });
    lab.refuses(RefusalCode::InvalidRequest, || {
        lab.chunk(path, (1, 3), parts[1])
    });
    for (n, part) in parts[..2].iter().enumerate() {
        let receipt = lab.chunk(path, (n as u32, 3), part).unwrap();
        assert!(!receipt.finalized);
        assert_eq!(lab.state(), before, "chunk {n} has touched the workspace");
        assert_eq!((lab.spent(), lab.edits().len()), (0, 0));
    }
    let last = lab.chunk(path, (2, 3), parts[2]).unwrap();
    let whole = parts.concat();
    assert_eq!(lab.read(path), whole);
    assert!(last.finalized && last.applied && !last.rolled_back);
    assert_eq!((last.next_chunk_index, last.lines_after), (None, 3));
    assert_eq!(last.received_bytes, whole.len());
    assert_eq!(last.before_sha256, None);
    assert_eq!(last.after_sha256, Some(Sha256Digest::of(whole.as_bytes())));
    assert_eq!(last.syntax_ok, Some(true), "{}", last.syntax_diagnostics);
    assert!(last.numbered_excerpt.contains("   3 |     return x"));
    assert_eq!(lab.spent(), 2);
    let edits = lab.edits();
    assert_eq!(edits.len(), 1);
    assert_eq!(
        (edits[0].event.as_str(), edits[0].state.as_str()),
        ("vm.write_chunk", "applied")
    );
    assert!(lab.blob(&edits[0], "diff").contains("+    return x"));

    // The numbers have to make sense, and to stay the same.
    for of in [(0, 0), (1, 1), (0, 257)] {
        lab.refuses(RefusalCode::InvalidRequest, || lab.chunk("g", of, "x"));
    }
    lab.chunk("g", (0, 3), "x").unwrap();
    lab.refuses(RefusalCode::InvalidRequest, || lab.chunk("g", (1, 2), "x"));
}

#[test]
fn a_file_that_cannot_be_parsed_is_not_created_or_replaced() {
    let lab = Lab::new(&[("a.py", GOOD_PY)]);
    fs::create_dir(lab.workspace.join("kept")).unwrap();
    let before = lab.state();
    let nested = "kept/new/deep/b.py";
    for path in ["new/deep/b.py", nested, "b.py", "a.py"] {
        lab.chunk(path, (0, 3), "x = 1\n").unwrap();
        lab.chunk(path, (1, 3), "y = 2\n").unwrap();
        let receipt = lab.chunk(path, (2, 3), "def broken(:\n").unwrap();
        assert!(receipt.finalized && !receipt.applied && receipt.rolled_back);
        assert_eq!(receipt.syntax_ok, Some(false));
        assert!(receipt.syntax_diagnostics.contains("SyntaxError"));
        // The sender sees which of its lines is meant.
        let shown = &receipt.numbered_excerpt;
        assert!(shown.contains("   3 | def broken(:"), "{shown}");
        assert_eq!(receipt.after_sha256, receipt.before_sha256);
        assert_eq!(receipt.after_sha256.is_some(), path == "a.py");
        assert_eq!(lab.state(), before, "{path} has left something behind");
    }
    assert!(!lab.workspace.join("new").exists());
    assert!(lab.workspace.join("kept").is_dir());
    assert!(!lab.workspace.join("kept/new").exists());
    assert!(lab.edits().iter().all(|r| r.state == "rejected_syntax"));
    // Control.
    assert!(lab.chunk(nested, (0, 1), GOOD_PY).unwrap().applied);
    assert_eq!(lab.read(nested), GOOD_PY);
    assert_ne!(lab.state(), before);
    assert!(lab.chunk("a.py", (0, 1), "x = 1\n").unwrap().applied);
    assert_eq!(lab.read("a.py"), "x = 1\n");
}

#[test]
fn a_rollback_drops_files_in_the_making() {
    let lab = Lab::new(&[]);
    lab.chunk("a", (0, 2), "x").unwrap();
    lab.engine
        .rollback(&lab.caller, &lab.vm, &lab.opening)
        .unwrap();
    lab.refuses(RefusalCode::InvalidRequest, || lab.chunk("a", (1, 2), "y"));
    // Control: without one, the same chunk completes the file.
    lab.chunk("a", (0, 2), "x").unwrap();
    assert!(lab.chunk("a", (1, 2), "y").unwrap().applied);
    assert_eq!(lab.read("a"), "xy");
}

#[test]
fn a_vm_can_only_have_so_much_in_the_making() {
    let lab = Lab::new(&[]);
    for n in 0..4 {
        lab.chunk(&format!("f{n}"), (0, 2), "x").unwrap();
    }
    lab.refuses(RefusalCode::ResourceLimit, || lab.chunk("g", (0, 2), "x"));
    // What is complete at once does not have to wait.
    assert!(lab.chunk("g", (0, 1), "x").unwrap().applied);
    assert!(lab.chunk("f0", (1, 2), "y").unwrap().applied);
    lab.chunk("h", (0, 2), "x").unwrap();

    let half = "x".repeat(2 << 20);
    lab.chunk("f1", (0, 3), &half).unwrap();
    lab.chunk("f1", (1, 3), &half).unwrap();
    lab.refuses(RefusalCode::InvalidRequest, || lab.chunk("f1", (2, 3), "x"));
}

#[test]
fn nobody_edits_without_the_rights_and_the_budget_for_it() {
    let lab = Lab::new(&[("a.json", "{}\n")]);
    let with = |key: &str, value: Value| {
        let mut edit = hunk("{}", "[]");
        edit[key] = value;
        edit
    };
    let write = |caller: &Caller, of: (u32, u32), cost: u64| {
        let more = json!({"chunk_index": of.0, "total_chunks": of.1, "content": "[]",
                          "cost_micro_usd": cost});
        let params = serde_json::from_value(lab.params("a.json", more)).unwrap();
        lab.engine.write_chunk(caller, &params)
    };
    let other = caller("other");
    lab.refuses(RefusalCode::IdentityMismatch, || {
        lab.patch_as(&other, "a.json", hunk("{}", "[]"))
    });
    lab.refuses(RefusalCode::BudgetExceeded, || {
        lab.patch("a.json", with("cost_micro_usd", (CAP + 1).into()))
    });
    lab.refuses(RefusalCode::ScopeDenied, || {
        lab.patch("a.json", with("tool", "unknown".into()))
    });
    // Nothing is known of what is left of such a grant.
    lab.refuses(RefusalCode::Unmeasurable, || {
        lab.patch("a.json", with("grant_jti", "none".into()))
    });
    for of in [(0, 1), (0, 2)] {
        lab.refuses(RefusalCode::IdentityMismatch, || write(&other, of, 0));
        lab.refuses(RefusalCode::BudgetExceeded, || {
            write(&lab.caller, of, CAP + 1)
        });
    }
    lab.engine.engage_kill_switch(&lab.caller, "stop").unwrap();
    lab.refuses(RefusalCode::KillSwitchEngaged, || {
        lab.patch("a.json", hunk("{}", "[]"))
    });
    lab.refuses(RefusalCode::KillSwitchEngaged, || {
        write(&lab.caller, (0, 2), 0)
    });
    let operator = Caller {
        operator: true,
        ..lab.caller.clone()
    };
    lab.engine.release_kill_switch(&operator, "go on").unwrap();

    // Control: all of the budget can be spent, but only once.
    let edit = with("cost_micro_usd", CAP.into());
    assert!(lab.patch("a.json", edit).unwrap().applied);
    assert_eq!(lab.spent(), CAP);
    lab.refuses(RefusalCode::BudgetExceeded, || {
        write(&lab.caller, (0, 1), 1)
    });
}

#[test]
fn clients_find_and_use_both_methods() {
    let mut host = common::Host::new();
    let vm = host.create("a").vm;
    let schema = rpc::schema();
    for name in ["vm.patch_lines", "vm.write_chunk"] {
        let methods = schema["methods"].as_array().unwrap();
        assert!(methods.iter().any(|m| m["name"] == name), "{name}");
    }
    for name in ["PatchLinesReceipt", "WriteChunkReceipt", "LineRangeEdit"] {
        assert!(schema["$defs"][name].is_object(), "{name}");
    }
    let write = json!({"vm": vm, "grant_jti": "root", "tool": "shell", "path": "a.json",
                       "chunk_index": 0, "total_chunks": 1, "content": "{}\n"});
    let write = serde_json::from_value(write).unwrap();
    assert!(host.client.write_chunk(&write).unwrap().applied);
    let patch = json!({"vm": vm, "grant_jti": "root", "tool": "shell", "path": "a.json",
                       "hunks": [{"old": "{}", "new": "{"}]});
    let mut patch: rpc::PatchLinesParams = serde_json::from_value(patch).unwrap();
    let receipt = host.client.patch_lines(&patch).unwrap();
    assert_eq!((receipt.applied, receipt.syntax_ok), (false, Some(false)));
    patch.tool = "edit".into();
    common::refused(host.client.patch_lines(&patch), RefusalCode::ScopeDenied);
    // A misspelled option would otherwise be taken for the default.
    let typo = json!({"vm": vm, "grant_jti": "root", "path": "a.json", "sintax_check": false});
    common::refused(
        host.call("vm.patch_lines", typo),
        RefusalCode::InvalidRequest,
    );
}
