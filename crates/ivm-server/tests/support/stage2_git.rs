// SPDX-License-Identifier: Apache-2.0
//! RT-11. The seed keeps its history, the worker gets a single working-tree commit.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

use ivm_proto::{BackendError, SandboxBackend, WagLedger};
use ivm_server::DirBackend;

use crate::common;

const SENTINEL: &str = "FUTURE_ANSWER_SENTINEL_465";

fn backend(dir: &Path) -> DirBackend {
    let ledger = WagLedger::create(dir.join("wag")).unwrap();
    ledger
        .issue_root(common::grant("root", None, 100), 0)
        .unwrap();
    DirBackend::new(dir.join("state"), ledger).unwrap()
}

#[track_caller]
fn git(dir: &Path, args: &[&str]) -> Vec<u8> {
    // Apple's Git launcher may write a cache to TMPDIR.
    let scratch = tempfile::tempdir_in(dir.parent().unwrap()).unwrap();
    let out = Command::new("/usr/bin/git")
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", scratch.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["-c", "user.name=Tester", "-c", "user.email=test@localhost"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn contains_answer(bytes: &[u8]) -> bool {
    bytes
        .windows(SENTINEL.len())
        .any(|window| window == SENTINEL.as_bytes())
}

fn inspect_git(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            inspect_git(&entry.path());
        } else {
            assert!(kind.is_file());
            assert!(!contains_answer(&fs::read(entry.path()).unwrap()));
        }
    }
}

#[test]
fn rt11_orphan_has_only_current_bytes_and_no_reachable_or_unreachable_history() {
    let tmp = tempfile::tempdir().unwrap();
    let backend = backend(tmp.path());
    let source = tmp.path().join("seed");
    fs::create_dir(&source).unwrap();
    git(&source, &["init", "--template=", "-b", "main"]);
    fs::write(source.join("source"), "old\n").unwrap();
    git(&source, &["add", "source"]);
    git(&source, &["commit", "-m", "first"]);
    git(&source, &["checkout", "-b", "future"]);
    fs::write(source.join("source"), SENTINEL).unwrap();
    git(&source, &["commit", "-am", SENTINEL]);
    git(&source, &["tag", "answer"]);
    git(&source, &["checkout", "main"]);
    fs::write(source.join(".git/private"), SENTINEL).unwrap();
    fs::write(source.join("source"), "current\n").unwrap();
    fs::write(source.join("untracked\n\""), [0, 42, 255]).unwrap();
    symlink("../outside", source.join("opaque")).unwrap();
    let objects = ["cat-file", "--batch-all-objects", "--batch"];
    assert!(contains_answer(&git(&source, &objects)));

    let mut spec = common::spec("one");
    spec.source = Some(source.clone());
    spec.strip_git_future_history = true;
    backend.create(&spec).unwrap();
    let worker = backend.workspace_root(&spec.id).unwrap();
    assert_eq!(git(&worker, &["rev-list", "--count", "--all"]), b"1\n");
    assert_eq!(
        git(
            &worker,
            &["log", "--all", "--format=%an %ae %at %cn %ce %ct %s"]
        ),
        b"ivm ivm@localhost 0 ivm ivm@localhost 0 Workspace\n"
    );
    inspect_git(&worker.join(".git"));
    assert!(!contains_answer(&git(&worker, &objects)));
    assert_eq!(git(&worker, &["show", "HEAD:opaque"]), b"../outside");
    assert_eq!(
        fs::read(worker.join("untracked\n\"")).unwrap(),
        [0, 42, 255]
    );
    assert_eq!(git(&worker, &["show", "HEAD:untracked\n\""]), [0, 42, 255]);
    assert_eq!(git(&worker, &["show", "HEAD:source"]), b"current\n");
    let mut edit = common::sh(
        &spec.id,
        "root",
        "set -e; status=$(/usr/bin/git status --porcelain); test -z \"$status\"; \
         /usr/bin/git diff --exit-code; echo edited > source; /usr/bin/git diff",
    );
    edit.env
        .insert("TMPDIR".into(), worker.join(".git").display().to_string());
    let result = backend.exec(&edit).unwrap();
    assert_eq!(
        result.exit_code,
        Some(0),
        "{:?}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("-current\n+edited\n"));

    spec.id = common::spec("two").id;
    backend.create(&spec).unwrap();
    let second = backend.workspace_root(&spec.id).unwrap();
    let head = ["rev-parse", "HEAD"];
    assert_eq!(git(&worker, &head), git(&second, &head));
    assert!(contains_answer(&git(&source, &["log", "--all"])));
    assert_eq!(fs::read(source.join("source")).unwrap(), b"current\n");
}

#[test]
fn rt11_checks_nested_metadata_even_without_a_root_repository() {
    let tmp = tempfile::tempdir().unwrap();
    let backend = backend(tmp.path());
    let source = tmp.path().join("seed");
    let project = source.join("nested/project");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("source"), "current\n").unwrap();
    git(&project, &["init", "--template=", "-b", "main"]);
    git(&project, &["commit", "--allow-empty", "-m", SENTINEL]);
    let mut spec = common::spec("nested");
    spec.source = Some(source);
    spec.strip_git_future_history = true;
    let refused = || {
        let error = backend.create(&spec).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("nested or ambiguous Git metadata"),
            "{error}"
        );
        assert!(backend.workspace_root(&spec.id).is_err());
    };
    assert!(contains_answer(&git(&project, &["log", "--all"])));
    refused();
    let metadata = project.join(".git");
    let outside = tmp.path().join("outside");
    fs::rename(&metadata, &outside).unwrap();
    fs::write(&metadata, format!("gitdir: {}\n", outside.display())).unwrap();
    assert!(contains_answer(&git(&project, &["log", "--all"])));
    refused();
    fs::remove_file(&metadata).unwrap();
    symlink(&outside, &metadata).unwrap();
    refused();
    fs::remove_file(&metadata).unwrap();

    // The same id and nested files are accepted once there is no Git metadata.
    backend.create(&spec).unwrap();
    let worker = backend.workspace_root(&spec.id).unwrap();
    assert!(!worker.join(".git").exists());
    assert_eq!(
        fs::read(worker.join("nested/project/source")).unwrap(),
        b"current\n"
    );
}

#[test]
fn rt11_rejects_gitdir_indirection_and_linked_source_components_without_publishing() {
    let tmp = tempfile::tempdir().unwrap();
    let backend = backend(tmp.path());
    let source = tmp.path().join("seed");
    let target = tmp.path().join("outside");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(target.join("proof"), SENTINEL).unwrap();
    let mut spec = common::spec("refused");
    spec.strip_git_future_history = true;
    let link = tmp.path().join("link");
    symlink(tmp.path(), &link).unwrap();
    spec.source = Some(link.join("seed"));
    assert!(matches!(
        backend.create(&spec),
        Err(BackendError::InvalidRequest(_))
    ));
    spec.source = Some(source.clone());
    let git_dir = source.join(".git");
    symlink(&target, &git_dir).unwrap();
    for pointer in [false, true] {
        if pointer {
            fs::write(&git_dir, format!("gitdir: {}\n", target.display())).unwrap();
        }
        assert!(matches!(
            backend.create(&spec),
            Err(BackendError::InvalidRequest(_))
        ));
        assert!(backend.workspace_root(&spec.id).is_err());
        assert_eq!(fs::read_to_string(target.join("proof")).unwrap(), SENTINEL);
        fs::remove_file(&git_dir).unwrap();
    }
    // An ordinary directory has no repository to replace, and can reuse the id.
    backend.create(&spec).unwrap();
    assert!(
        !backend
            .workspace_root(&spec.id)
            .unwrap()
            .join(".git")
            .exists()
    );
}
