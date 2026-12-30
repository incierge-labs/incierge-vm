// SPDX-License-Identifier: Apache-2.0
//! Native edits below a real Linux guest: it sees them, checks them, and can still be parked.
#[allow(dead_code)]
#[path = "common/development.rs"]
mod development;

use development::*;
use ivm_driver::Manifest;
use ivm_proto::{IntentOp, IntentOutcome, Verdict};
use ivm_server::{engine::model::ReuseMode, rpc::PatchLinesReceipt};
use rustix::fs::{AtFlags, CWD, Mode, chmodat};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::{MetadataExt, symlink},
    path::Path,
};

#[test]
fn edits_by_the_host_reach_the_guest_and_survive_parking() {
    let lab = Lab::new();
    let engine = lab.boot(lab.options());
    let user = worker("editor");
    let id = lab.start(&engine, &user, ReuseMode::CleanRoom);
    let vm = id.branch.vm();
    let edit = |path: &str, old: &str, new: &str, syntax_check: bool| -> PatchLinesReceipt {
        let params = json!({
            "vm": vm, "grant_jti": format!("task-grant:{}", id.task), "tool": "build",
            "cost_micro_usd": 1, "path": path, "hunks": [{"old": old, "new": new}],
            "syntax_check": syntax_check
        });
        let params = serde_json::from_value(params).unwrap();
        engine.patch_lines(&user, &params).unwrap()
    };
    let sh = |script: &str| run(&engine, &user, &id, script, 0);

    // The first check imports the whole tree, and those after it only what is different.
    let workspace = engine.backend().workspace_root(vm).unwrap();
    let before = Manifest::scan(&workspace).unwrap().digest();
    let original = fs::File::open(workspace.join("add.py")).unwrap();
    let reject = || edit("add.py", "a-b", "(a-b", true);
    for attempt in 0..2 {
        let wrong = if attempt == 0 {
            reject()
        } else {
            std::thread::scope(|scope| {
                let pending = scope.spawn(reject);
                // Request suspension as soon as the candidate reaches the workspace.
                while fs::read(workspace.join("add.py")).unwrap() == BAD {
                    assert!(!pending.is_finished(), "missed the candidate");
                    std::thread::yield_now();
                }
                let pause = br#"{"reason":"pause","wake_on":null}"#;
                assert_eq!(
                    engine
                        .call(&user, &frame(&id, 1, IntentOp::Suspend, pause))
                        .unwrap(),
                    IntentOutcome::Suspended { wake_on: None }
                );
                let wrong = pending.join().unwrap();
                assert!(engine.backend().persistent_suspension(vm));
                assert_eq!(
                    engine
                        .call(&user, &frame(&id, 2, IntentOp::Resume, b"{}"))
                        .unwrap(),
                    IntentOutcome::Resumed
                );
                wrong
            })
        };
        assert!(wrong.rolled_back && !wrong.applied, "{wrong:?}");
        assert_eq!(wrong.syntax_ok, Some(false), "{wrong:?}");
        assert!(wrong.syntax_diagnostics.contains("SyntaxError"));
        assert_eq!(Manifest::scan(&workspace).unwrap().digest(), before);
        let restored = fs::metadata(workspace.join("add.py")).unwrap();
        assert_eq!(restored.ino(), original.metadata().unwrap().ino());
        assert_eq!(restored.nlink(), 1);
        // The guest had the rejected file, and must have the old one again.
        sh(
            "grep -qx 'def add(a,b): return a-b' add.py; test ! -e __pycache__; test -z \"$(find . -name '.ivm-edit-*')\"",
        );
    }
    for (path, old, new) in [("add.py", "a-b", "a+b"), ("product.py", "a+b", "a*b")] {
        let right = edit(path, old, new, true);
        assert!(right.applied, "{right:?}");
        assert_eq!(right.syntax_ok, Some(true), "{right:?}");
    }
    sh("python3 -m pytest -q; echo kept > /tmp/marker");

    // The Linux image may provide only ash. A missing Bash leaves the edit unchecked.
    let probe = sh("printf '#!/usr/bin/env bash\\na=1\\n' > array.sh; command -v bash || :");
    let kept = edit("array.sh", "a=1", "a=(1 2)", true);
    assert!(kept.applied && !kept.rolled_back, "{kept:?}");
    assert_eq!(kept.syntax_ok, (!probe.stdout.is_empty()).then_some(true));
    assert_eq!(kept.syntax_checked, kept.syntax_ok.is_some());
    sh("grep -Fx 'a=(1 2)' array.sh; printf '#!/bin/sh\\ntrue\\n' > simple.sh");
    let wrong = edit("simple.sh", "true", "if true; then", true);
    assert!(
        wrong.rolled_back && wrong.syntax_ok == Some(false),
        "{wrong:?}"
    );
    sh("grep -qx true simple.sh");

    // Without a check, only the edit itself can wake the machine up.
    let backend = engine.backend();
    backend.suspend(vm).unwrap();
    assert!(backend.persistent_suspension(vm));
    assert!(edit("add.py", "a+b", "b+a", false).applied);
    assert!(!backend.persistent_suspension(vm));
    // What is saved from here on is consistent with the edit.
    backend.suspend(vm).unwrap();
    backend.resume(vm).unwrap();
    sh("grep -q 'return b+a' add.py; grep -q kept /tmp/marker; python3 -m pytest -q");
    engine.destroy(&user, vm).unwrap();
}

#[test]
fn rt09_ignores_recreated_link_modes_but_counts_retargeting_and_file_modes() {
    let lab = Lab::new();
    let project = lab.dir.path().join("project");
    fs::write(project.join("add.py"), GOOD).unwrap();
    fs::write(
        project.join("product.py"),
        b"def product(a,b): return a*b\n",
    )
    .unwrap();
    let link = project.join("current");
    symlink("add.py", &link).unwrap();
    // Give the source link a mode different from a newly exported link,
    // without changing the process umask for other tests.
    let mode = |path: &Path| fs::symlink_metadata(path).unwrap().mode() & 0o777;
    let exported = mode(&link);
    let initial = if exported == 0o777 { 0o755 } else { 0o777 };
    chmodat(
        CWD,
        &link,
        Mode::from_raw_mode(initial),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .unwrap();

    let mut options = lab.options();
    options
        .court
        .as_mut()
        .unwrap()
        .policy
        .require_nonempty_workspace_diff = true;
    let engine = lab.boot(options);
    let user = worker("editor");
    for (script, expected) in [
        ("true", Verdict::Fail),
        ("ln -sf product.py current", Verdict::Pass),
        ("chmod u+x add.py", Verdict::Pass),
    ] {
        let id = lab.start(&engine, &user, ReuseMode::CleanRoom);
        let vm = id.branch.vm();
        let root = engine.backend().workspace_root(vm).unwrap();
        let before = Manifest::scan(&root).unwrap();
        assert_ne!(mode(&root.join("current")), exported);
        run(&engine, &user, &id, script, 0);
        assert_eq!(mode(&root.join("current")), exported);
        assert_eq!(
            before == Manifest::scan(&root).unwrap(),
            expected == Verdict::Fail
        );
        let data = submit(&engine, &user, &id, 1, GOOD);
        let verify = frame(&id, 2, IntentOp::Verify, &data);
        let IntentOutcome::Verified {
            verdict, evidence, ..
        } = engine.call(&user, &verify).unwrap()
        else {
            panic!("missing Court verdict")
        };
        assert_eq!(verdict, expected, "{script} {evidence}");
        engine.destroy(&user, vm).unwrap();
    }
}

#[test]
fn rejecting_a_nested_file_restores_the_tree_in_the_host_and_guest() {
    let lab = Lab::new();
    let engine = lab.boot(lab.options());
    let user = worker("editor");
    let id = lab.start(&engine, &user, ReuseMode::CleanRoom);
    let vm = id.branch.vm();
    let sh = |script: &str| run(&engine, &user, &id, script, 0);
    let write = |content: &str| {
        let params = json!({
            "vm": vm, "grant_jti": format!("task-grant:{}", id.task), "tool": "build",
            "cost_micro_usd": 1, "path": "kept/new/deep/b.py", "chunk_index": 0,
            "total_chunks": 1, "content": content, "syntax_check": true
        });
        engine
            .write_chunk(&user, &serde_json::from_value(params).unwrap())
            .unwrap()
    };

    // Exercise the first full workspace exchange and a later delta with the same edit.
    let workspace = engine.backend().workspace_root(vm).unwrap();
    fs::create_dir(workspace.join("kept")).unwrap();
    let digest = || Manifest::scan(&workspace).unwrap().digest();
    let before = digest();
    for _ in 0..2 {
        let wrong = write("def broken(:\n");
        assert!(
            wrong.finalized && wrong.rolled_back && !wrong.applied,
            "{wrong:?}"
        );
        assert_eq!(wrong.syntax_ok, Some(false));
        assert!(wrong.syntax_diagnostics.contains("SyntaxError"));
        assert_eq!((wrong.before_sha256, wrong.after_sha256), (None, None));
        assert_eq!(digest(), before);
        sh("test -d kept; test ! -e kept/new");
        assert_eq!(digest(), before);
    }

    let right = write("x = 1\n");
    assert!(right.applied && !right.rolled_back, "{right:?}");
    assert_eq!(right.syntax_ok, Some(true));
    assert_ne!(digest(), before);
    sh("grep -qx 'x = 1' kept/new/deep/b.py");
    engine.destroy(&user, vm).unwrap();
}
