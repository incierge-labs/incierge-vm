// SPDX-License-Identifier: Apache-2.0
//! Requires APFS. Each worker runs a real offline Cargo build.

use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;
use std::thread;

use ivm_driver::{Manifest, SlotCache, tree};
use tempfile::TempDir;

const MARKER: &str = ".metadata_never_index";

// Cargo holds the build directory lock while running build.rs. Each build
// must observe its peer inside that critical section before either can exit.
// The timeout turns accidental serialization into a failure instead of a hang.
const BUILD_SCRIPT: &str = r#"
use std::{env, fs, path::Path, thread, time::{Duration, Instant}};

fn main() {
    println!("cargo:rerun-if-env-changed=WORKER");
    let id = env::var("WORKER").unwrap();
    if id == "seed" {
        return;
    }
    let peer = if id == "0" { "1.ready" } else { "0.ready" };
    fs::write(format!("{id}.ready"), b"ready").unwrap();
    let start = Instant::now();
    while !Path::new(peer).exists() {
        assert!(start.elapsed() < Duration::from_secs(30), "builds serialized");
        thread::sleep(Duration::from_millis(10));
    }
}
"#;

fn cargo(project: &Path, worker: &str) -> Command {
    let cargo = Path::new(env!("CARGO"));
    let mut command = Command::new(cargo);
    command
        .current_dir(project)
        .env("RUSTC", cargo.with_file_name("rustc"))
        .env("WORKER", worker)
        .args(["build", "--offline"]);
    command
}

fn build(mut command: Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn parallel_builds_hold_independent_cargo_locks() {
    let tmp = TempDir::new().unwrap();
    let project = &tmp.path().join("project");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[workspace]\n[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(project.join("build.rs"), BUILD_SCRIPT).unwrap();
    fs::write(
        project.join("src/main.rs"),
        r#"fn main() { print!("{}", env!("WORKER")); }"#,
    )
    .unwrap();
    let base = tmp.path().join("seed");
    let mut seed = cargo(project, "seed");
    seed.env("CARGO_TARGET_DIR", &base)
        .env("CARGO_BUILD_BUILD_DIR", &base);
    build(seed);
    let lock = "debug/.cargo-lock";
    let seed_lock = fs::metadata(base.join(lock)).unwrap().ino();
    fs::set_permissions(&base, Permissions::from_mode(0o555)).unwrap();
    let original = Manifest::scan(&base).unwrap();
    let cache = SlotCache::new(&base, tmp.path(), 2).unwrap();
    let slots = [cache.acquire(0).unwrap(), cache.acquire(1).unwrap()];
    let [left, right] = slots.each_ref().map(|slot| {
        fs::metadata(slot.target_dir().join(lock)).unwrap().ino()
    });
    assert_ne!(left, seed_lock);
    assert_ne!(right, seed_lock);
    assert_ne!(left, right);
    thread::scope(|scope| {
        for (index, slot) in slots.into_iter().enumerate() {
            scope.spawn(move || {
                let target = slot.target_dir();
                assert!(target.ends_with(format!("slot_{index}")));
                assert!(target.join(MARKER).is_file());
                assert!(target.join("debug/probe").is_file());
                let id = index.to_string();
                let mut command = cargo(project, &id);
                slot.configure(&mut command);
                build(command);
                let result = Command::new(target.join("debug/probe")).output().unwrap();
                assert!(result.status.success());
                assert_eq!(result.stdout, id.as_bytes());
                let path = target.to_owned();
                slot.dispose().unwrap();
                assert!(!path.try_exists().unwrap());
            });
        }
    });
    assert_eq!(Manifest::scan(&base).unwrap(), original);
    assert!(fs::metadata(&base).unwrap().permissions().readonly());
    tree::remove(&base).unwrap();
}

#[test]
fn corruption_is_private_and_reacquisition_starts_clean() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("seed");
    let artifact = "debug/artifact";
    fs::create_dir_all(base.join("debug")).unwrap();
    fs::write(base.join(artifact), b"pristine").unwrap();
    fs::set_permissions(base.join(artifact), Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(base.join("debug"), Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&base, Permissions::from_mode(0o555)).unwrap();
    let original = Manifest::scan(&base).unwrap();
    let cache = SlotCache::new(&base, tmp.path(), 2).unwrap();
    let first = cache.acquire(0).unwrap();
    let second = cache.acquire(1).unwrap();
    let other = Manifest::scan(second.target_dir()).unwrap();
    assert_eq!(
        cache.acquire(0).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    fs::write(first.target_dir().join(artifact), b"corrupt").unwrap();
    fs::write(first.target_dir().join("debug/new"), b"private").unwrap();
    assert_eq!(fs::read(first.target_dir().join(artifact)).unwrap(), b"corrupt");
    assert_eq!(Manifest::scan(&base).unwrap(), original);
    assert_eq!(Manifest::scan(second.target_dir()).unwrap(), other);
    first.dispose().unwrap();
    assert_eq!(Manifest::scan(second.target_dir()).unwrap(), other);
    let fresh = cache.acquire(0).unwrap();
    assert_eq!(fs::read(fresh.target_dir().join(artifact)).unwrap(), b"pristine");
    assert!(!fresh.target_dir().join("debug/new").exists());
    fresh.dispose().unwrap();
    second.dispose().unwrap();
    assert_eq!(Manifest::scan(&base).unwrap(), original);
    tree::remove(&base).unwrap();
}

#[test]
fn cleaning_a_target_does_not_release_its_slot() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("seed");
    fs::create_dir(&base).unwrap();
    let cache = SlotCache::new(&base, tmp.path(), 1).unwrap();
    let slot = cache.acquire(0).unwrap();
    fs::remove_dir_all(slot.target_dir()).unwrap();
    assert_eq!(
        cache.acquire(0).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    slot.dispose().unwrap();
    let next = cache.acquire(0).unwrap();
    let path = next.target_dir().to_owned();
    drop(next);
    assert!(!path.try_exists().unwrap());
    let pool = path.parent().unwrap();
    assert!(pool.join(MARKER).is_file());
    drop(cache);
    assert!(!pool.try_exists().unwrap());
}

#[test]
fn bad_bounds_links_and_changed_base_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("seed");
    fs::create_dir(&base).unwrap();
    let seed = base.join("artifact");
    fs::write(&seed, b"original").unwrap();
    assert!(SlotCache::new(&base, tmp.path(), 0).is_err());
    assert!(SlotCache::new(&base, &base, 1).is_err());
    symlink(&seed, base.join(MARKER)).unwrap();
    let linked = SlotCache::new(&base, tmp.path(), 1).unwrap();
    assert_eq!(linked.acquire(0).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(fs::read(&seed).unwrap(), b"original");
    fs::remove_file(base.join(MARKER)).unwrap();

    let cache = SlotCache::new(&base, tmp.path(), 1).unwrap();
    assert_eq!(cache.acquire(1).unwrap_err().kind(), ErrorKind::InvalidInput);
    let slot = cache.acquire(0).unwrap();
    let path = slot.target_dir().to_owned();
    fs::write(&seed, b"external change").unwrap();
    assert_eq!(slot.dispose().unwrap_err().kind(), ErrorKind::InvalidData);
    assert!(!path.try_exists().unwrap());
    assert_eq!(cache.acquire(0).unwrap_err().kind(), ErrorKind::InvalidData);
    assert!(!path.try_exists().unwrap());
}

#[test]
fn a_change_to_the_read_only_root_is_detected_even_with_an_empty_manifest() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("seed");
    fs::create_dir(&base).unwrap();
    fs::set_permissions(&base, Permissions::from_mode(0o555)).unwrap();
    let cache = SlotCache::new(&base, tmp.path(), 1).unwrap();
    let slot = cache.acquire(0).unwrap();
    let path = slot.target_dir().to_owned();
    assert!(!fs::metadata(&path).unwrap().permissions().readonly());
    assert!(fs::metadata(&base).unwrap().permissions().readonly());
    fs::set_permissions(&base, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(slot.dispose().unwrap_err().kind(), ErrorKind::InvalidData);
    assert!(!path.try_exists().unwrap());
    assert_eq!(cache.acquire(0).unwrap_err().kind(), ErrorKind::InvalidData);
}
