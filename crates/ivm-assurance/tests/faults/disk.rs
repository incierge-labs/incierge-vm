// SPDX-License-Identifier: Apache-2.0
//! What happens when a disk is full or no file can be opened any more. The disk is a small
//! one of its own, so that nothing else suffers.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ivm_assurance::catalog::Outcome;
use ivm_assurance::harness::{Injector, Probe};
use ivm_assurance::resources::FileLimit;
use ivm_devices::{BlobStore, VirtioTap, Workspace};
use ivm_lifecycle::journal::Journal;
use ivm_lifecycle::store::Sink;
use ivm_proto::{
    Epoch, MediaType, Reversibility, TapEventKind, TaskId, VmId, WagError, WagGrant, WagLedger,
    verify_tap_events,
};
use ivm_vmm::CheckpointFile;
use tempfile::TempDir;

use crate::gate::Task;
use crate::guest::{self, boot, exclusive, vm_with};
use crate::ledger;

pub const INJECTORS: &[(&str, Injector)] = &[
    ("F05-01", ledger_full),
    ("F05-02", journal_full),
    ("F05-03", gate_full),
    ("F05-04", blobs_full),
    ("F05-05", snapshot_full),
    ("F05-06", workspace_full),
    ("F05-07", results_full),
    ("F05-12", log_full),
    ("F05-13", |p| no_files_left(p, false)),
    ("F05-14", |p| no_files_left(p, true)),
];

/// A volume of 24 MiB, for as long as this lives.
struct Volume {
    device: String,
    dir: TempDir,
}

fn hdiutil(args: &[&str]) -> String {
    let done = Command::new("/usr/bin/hdiutil")
        .args(args)
        .output()
        .unwrap();
    assert!(done.status.success(), "{args:?}: {done:?}");
    String::from_utf8(done.stdout).unwrap()
}

impl Volume {
    fn mount() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("volume.dmg");
        let point = dir.path().join("volume");
        fs::create_dir(&point).unwrap();
        let (image, point) = (image.to_str().unwrap(), point.to_str().unwrap());
        hdiutil(&[
            "create", "-quiet", "-size", "24m", "-fs", "APFS", "-volname", "ivm-full", image,
        ]);
        let output = hdiutil(&["attach", "-nobrowse", "-mountpoint", point, image]);
        let device = output.split_whitespace().next().unwrap().to_owned();
        Self { device, dir }
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        let detached = Command::new("/usr/bin/hdiutil")
            .args(["detach", "-quiet", "-force", &self.device])
            .status();
        let is_gone = detached.is_ok_and(|s| s.success());
        if !std::thread::panicking() {
            assert!(is_gone, "{} is still at {:?}", self.device, self.dir);
        }
    }
}

/// Each worker owns its mount. A late worker can only fill (or detach) its own disk.
/// Bind the volume first so its directory is dropped before detaching.
fn small() -> (Volume, TempDir) {
    let volume = Volume::mount();
    let dir = tempfile::tempdir_in(volume.dir.path().join("volume")).unwrap();
    (volume, dir)
}

#[test]
fn a_full_disk_cannot_exhaust_the_next_scenario() {
    let (_first, old) = small();
    let ballast = Ballast::fill(old.path());
    let write = |dir: &TempDir| fs::write(dir.path().join("probe"), vec![9; 1 << 20]);
    assert_eq!(write(&old).unwrap_err().raw_os_error(), Some(libc::ENOSPC));
    let (_next, fresh) = small();
    write(&fresh).unwrap();
    assert_eq!(
        fs::read(fresh.path().join("probe")).unwrap(),
        vec![9; 1 << 20]
    );
    drop(ballast);
    write(&old).unwrap();
}

/// Takes all that is left on the disk, until it is dropped.
struct Ballast(PathBuf);

impl Ballast {
    fn fill(dir: &Path) -> Self {
        use std::io::Write;
        let path = dir.join("ballast");
        let mut file = fs::File::create(&path).unwrap();
        // The last pieces are small, so that there is no room for a block.
        for size in [1 << 20, 1 << 14, 1 << 12] {
            let mut tries = 0;
            while tries < 3 {
                match file
                    .write_all(&vec![0xa5; size])
                    .and_then(|()| file.sync_data())
                {
                    Ok(()) => tries = 0,
                    Err(e) => {
                        assert_eq!(e.raw_os_error(), Some(libc::ENOSPC), "{e}");
                        tries += 1;
                    }
                }
            }
        }
        Self(path)
    }
}

impl Drop for Ballast {
    fn drop(&mut self) {
        fs::remove_file(&self.0).unwrap();
    }
}

/// Blocks that are partly used have some room left, so it takes several writes to fail.
const TRIES: u64 = 4000;

fn grant() -> WagGrant {
    WagGrant {
        jti: "root".into(),
        parent_jti: None,
        tool_scopes: ["exec".to_string()].into(),
        reversibility: Reversibility::Reversible,
        exp_unix: 1000,
        cost_cap_micro_usd: 1_000_000,
    }
}

fn ledger_full(p: &mut Probe) {
    let (_volume, dir) = small();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    ledger.issue_root(grant(), 0).unwrap();
    let ballast = Ballast::fill(dir.path());
    p.inject();
    let mut paid = 0;
    let denied = (0..TRIES).find_map(|_| match ledger.charge("root", 1, 0) {
        Ok(()) => {
            paid += 1;
            None
        }
        Err(e) => Some(Err::<(), WagError>(e)),
    });
    p.observe(denied.as_ref().map_or(Outcome::Recovered, ledger::outcome));
    drop(ballast);
    let again = ledger.charge("root", 1, 0);
    p.control(&format!("with room, it works: {again:?}"), again.is_ok());
    let spent = ledger.status("root").unwrap().spent_micro_usd;
    p.invariant("what was denied was not spent", spent == paid + 1);
}

fn journal_full(p: &mut Probe) {
    let (_volume, dir) = small();
    let path = dir.path().join("journal");
    let journal = Journal::open::<u64>(&path).unwrap().journal;
    let ballast = Ballast::fill(dir.path());
    p.inject();
    let write = |n| journal.wait(journal.enqueue(&n)?);
    let written = (0..TRIES).take_while(|&n| write(n).is_ok()).count() as u64;
    p.observe(match written {
        TRIES => Outcome::Recovered,
        _ => Outcome::Stopped,
    });
    drop(ballast);
    p.invariant("it stays stopped", write(written).is_err());
    drop(journal);
    let opened = Journal::open::<u64>(&path).unwrap();
    p.invariant(
        "all that was acknowledged is there",
        opened.events == Vec::from_iter(0..written),
    );
    let journal = opened.journal;
    let again = journal.enqueue(&0).and_then(|t| journal.wait(t));
    p.control("with room, the next one goes on", again.is_ok());
}

fn gate_full(p: &mut Probe) {
    let (_volume, dir) = small();
    let task = Task::at(dir.path().to_owned(), dir);
    // These are there before the disk is full.
    let candidates: Vec<_> = (0..200).map(|_| task.candidate("good")).collect();
    let before = task.gate.candidates().len();
    let ballast = Ballast::fill(&task.path);
    p.inject();
    let mut taken = 0;
    let denied = candidates.iter().find_map(|c| match task.gate.submit(c) {
        Ok(_) => {
            taken += 1;
            None
        }
        Err(refusal) => Some(Err::<(), _>(refusal)),
    });
    p.observe(denied.as_ref().map_or(Outcome::Recovered, crate::outcome));
    let known = task.gate.candidates().len();
    p.invariant("what was refused is not there", known == before + taken);
    let head = task.gate.head();
    drop(ballast);
    let ended = task.end();
    let reopened = ended.open(head).unwrap();
    p.invariant("nor on the disk", reopened.candidates().len() == known);
    p.control(
        "with room, it is taken",
        reopened.submit(&candidates[taken]).is_ok(),
    );
}

fn blobs_full(p: &mut Probe) {
    let (_volume, dir) = small();
    let store = BlobStore::open(dir.path().join("blobs")).unwrap();
    let contents = vec![7; 1 << 20];
    let ballast = Ballast::fill(dir.path());
    p.inject();
    let refused = store.put(&contents, MediaType::octets());
    p.observe(if refused.is_err() {
        Outcome::Refused
    } else {
        Outcome::Recovered
    });
    let digest = ivm_proto::Sha256Digest::of(&contents);
    p.invariant("no part of it is there", !store.path(&digest).exists());
    drop(ballast);
    let blob = store.put(&contents, MediaType::octets());
    let is_whole = blob.is_ok_and(|b| store.get(&b).is_ok_and(|c| c == contents));
    p.control("with room, it is", is_whole);
}

fn snapshot_full(p: &mut Probe) {
    let _guard = exclusive();
    let (_volume, dir) = small();
    let vm = vm_with(guest::power_off());
    // Contents that take room, unlike zeros.
    let address = guest::RAM + 0x8000;
    let contents = [0x5a; 0x4000];
    vm.write(address, &contents).unwrap();
    let checkpoint = boot(&vm).checkpoint().unwrap();
    let path = dir.path().join("snapshot");
    let ballast = Ballast::fill(dir.path());
    p.inject();
    let refused = checkpoint.save(&path);
    p.observe(if refused.is_err() {
        Outcome::Refused
    } else {
        Outcome::Recovered
    });
    p.invariant("no part of it is there", !path.exists());
    drop(ballast);
    checkpoint.save(&path).unwrap();
    let loaded = CheckpointFile::open(&path).and_then(|f| f.load());
    p.control(
        &format!(
            "with room, the saved RAM is restored: {:?}",
            loaded.as_ref().err()
        ),
        path.exists()
            && loaded.is_ok_and(|snapshot| {
                let mut restored = [0; 0x4000];
                snapshot.thaw().read(address, &mut restored).is_ok() && restored == contents
            }),
    );
}

fn workspace_full(p: &mut Probe) {
    let (_volume, dir) = small();
    let workspace = Workspace::open(dir.path()).unwrap();
    workspace.replace("file", b"before").unwrap();
    let ballast = Ballast::fill(dir.path());
    p.inject();
    let refused = workspace.replace("file", &[7; 1 << 20]);
    p.observe(if refused.is_err() {
        Outcome::Refused
    } else {
        Outcome::Recovered
    });
    let now = fs::read(dir.path().join("file")).unwrap();
    p.invariant("the old contents are complete", now == b"before");
    drop(ballast);
    let replaced = workspace.replace("file", &[7; 1 << 20]);
    p.control("with room, it is replaced", replaced.is_ok());
}

fn results_full(p: &mut Probe) {
    let (_volume, dir) = small();
    let sink = Sink::open(dir.path().join("results")).unwrap();
    let id = TaskId::new("a").unwrap();
    let result = [7; 1 << 20];
    let ballast = Ballast::fill(dir.path());
    p.inject();
    let refused = sink.publish(&id, Epoch::FIRST, &result);
    p.observe(if refused.is_err() {
        Outcome::Refused
    } else {
        Outcome::Recovered
    });
    p.invariant("there is no result", sink.receipt(&id).unwrap().is_none());
    drop(ballast);
    let is_new = sink.publish(&id, Epoch::FIRST, &result);
    p.control("with room, there is", matches!(is_new, Ok(true)));
}

fn log_full(p: &mut Probe) {
    let mut tap = VirtioTap::new(VmId::mint(), 4);
    let mut emit = |n: u8| tap.record(TapEventKind::Exec, vec![n]);
    p.control("there is room for some", (0..4).all(|n| emit(n).is_some()));
    p.inject();
    p.observe(match emit(4) {
        None => Outcome::Refused,
        Some(_) => Outcome::Recovered,
    });
    let events = tap.drain();
    p.invariant("the earlier ones are all there", events.len() == 4);
    p.invariant("their chain is whole", verify_tap_events(&events).is_ok());
    p.control(
        "once they are read, there is room",
        tap.record(TapEventKind::Exec, vec![5]).is_some(),
    );
}

/// The process has as many files open as it may.
fn no_files_left(p: &mut Probe, is_gate: bool) {
    let task = Task::new();
    let candidate = task.candidate("good");
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    ledger.issue_root(grant(), 0).unwrap();
    p.inject();
    let limit = FileLimit::exhaust().unwrap();
    let outcome = match is_gate {
        true => crate::outcome(&task.gate.submit(&candidate)),
        false => ledger::outcome(&ledger.charge("root", 1, 0)),
    };
    drop(limit);
    p.observe(outcome);
    let spent = ledger.status("root").unwrap().spent_micro_usd;
    p.invariant("nothing was spent", spent == 0);
    p.invariant("nothing was handed in", task.gate.candidates().is_empty());
    p.control(
        "later, both work",
        ledger.charge("root", 1, 0).is_ok() && task.is_usable(),
    );
}
