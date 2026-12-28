// SPDX-License-Identifier: Apache-2.0
//! What the tests of the lifecycle manager have in common: real workers, with real
//! machines.
#![allow(dead_code)]

#[path = "../../../ivm-vmm/tests/common/guest_elf.rs"]
pub mod guest_elf;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use ivm_lifecycle::admission::Limits;
use ivm_lifecycle::fleet::{Config, Fleet};
use ivm_lifecycle::model::{Job, Phase};
use ivm_lifecycle::spec::{Argv, JobSpec, Step, Verify};
use ivm_proto::{Reversibility, TaskId, WagGrant, WagLedger};
use tempfile::TempDir;

pub const PLENTY: Duration = Duration::from_secs(60);
pub const MIB: u64 = 1 << 20;
pub const BUDGET: u64 = 1_000_000;

/// The program of the workers. `ivm-assurance` includes this file, and has its own.
const FLEET: &str = match option_env!("CARGO_BIN_EXE_ivm-fleet") {
    Some(path) => path,
    None => match option_env!("CARGO_BIN_EXE_ivm-assurance") {
        Some(path) => path,
        None => panic!("one of the two is built"),
    },
};

/// The program, signed so that it may use the hypervisor.
fn program(dir: &Path) -> PathBuf {
    let path = dir.join("ivm-fleet");
    fs::copy(FLEET, &path).unwrap();
    let entitlements = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../entitlements.plist");
    let signed = Command::new("/usr/bin/codesign")
        .args(["--sign", "-", "--force", "--entitlements"])
        .args([&entitlements, &path])
        .output()
        .unwrap();
    assert!(signed.status.success(), "{signed:?}");
    path
}

pub fn new_ledger(dir: &Path) -> WagLedger {
    let ledger = WagLedger::create(dir.join("wag.jsonl")).unwrap();
    let grant = WagGrant {
        jti: "fleet".into(),
        parent_jti: None,
        tool_scopes: ["exec".to_string()].into(),
        reversibility: Reversibility::Reversible,
        exp_unix: 4_000_000_000,
        cost_cap_micro_usd: BUDGET,
    };
    ledger.issue_root(grant, 0).unwrap();
    ledger
}

/// A host of its own, with a ledger of its own.
pub struct Host {
    pub dir: TempDir,
    pub config: Config,
}

impl Host {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ledger = new_ledger(dir.path());
        let worker = vec![program(dir.path()), "worker".into()];
        let elf = guest_elf::elf().to_vec();
        let mut config = Config::new(dir.path().join("fleet"), ledger, "fleet", elf, worker);
        config.limits = Limits {
            headroom_bytes: 64 * MIB,
            ..Limits::default()
        };
        Self { dir, config }
    }

    pub fn open(&self) -> Fleet {
        Fleet::open(self.config.clone()).unwrap()
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.config.root.join(name)
    }

    pub fn count(&self, dir: &str) -> usize {
        fs::read_dir(self.path(dir)).unwrap().count()
    }

    /// Budget that is reserved for jobs.
    pub fn reserved(&self) -> u64 {
        self.config
            .ledger
            .status("fleet")
            .unwrap()
            .reserved_micro_usd
    }

    pub fn spent(&self) -> u64 {
        self.config.ledger.status("fleet").unwrap().spent_micro_usd
    }
}

pub fn id(name: &str) -> TaskId {
    TaskId::new(name).unwrap()
}

pub fn argv(line: &str) -> Argv {
    line.split(' ').map(Into::into).collect()
}

pub fn step(line: &str) -> Step {
    Step {
        argv: argv(line),
        pure: false,
    }
}

pub fn pure(line: &str) -> Step {
    Step {
        argv: argv(line),
        pure: true,
    }
}

/// A job whose result has to be `output`, in the file `out`.
pub fn job(name: &str, output: &str) -> JobSpec {
    let verify = Verify {
        argv: argv("cat out"),
        output: output.into(),
    };
    let mut spec = JobSpec::new(id(name), "out", verify);
    spec.cost_cap_micro_usd = 100;
    spec.step_cost_micro_usd = 1;
    spec
}

/// Wait until a job is in `phase`, and fail if it ends in another.
#[track_caller]
pub fn reach(fleet: &Fleet, name: &str, phase: Phase) -> Job {
    let id = id(name);
    fleet.wait(PLENTY, |state| {
        let now = state.jobs[&id].phase;
        now == phase || now.is_final()
    });
    let job = fleet.job(&id).unwrap();
    assert_eq!(
        job.phase,
        phase,
        "{name}: {} {:?}",
        job.reason,
        fleet.status()
    );
    job
}
