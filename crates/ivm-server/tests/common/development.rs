// SPDX-License-Identifier: Apache-2.0
//! A real System C worker and a host-owned acceptance contract shared by the
//! living scenarios and lock schedules. One HVF owner per test process.
use ivm_proto::{
    AgentId, EffectClass, ExecReceipt, ExecRequest, ExecutionIdentity, IntentFrame, IntentOp,
    IntentOutcome, Receipt, Reversibility, Sealed, Sha256Digest, Verdict, VmId, VmSpec, WagGrant,
    WagLedger, intent::ArtifactPayload,
};
use ivm_server::{
    LinuxVmmBackend,
    adapter::HostConfig,
    engine::{
        Caller, Config, Engine, Layout,
        model::{ExperienceRow, ReuseMode, Task, stream},
    },
    linux_backend::RAM_BYTES,
    spine::Spine,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, LazyLock, Mutex, MutexGuard},
};
use tempfile::TempDir;

pub const BAD: &[u8] = b"def add(a,b): return a-b\n";
pub const GOOD: &[u8] = b"def add(a,b): return a+b\n";
pub const REPAIR: &str =
    "sed -i 's/a-b/a+b/' add.py; sed -i 's/a+b/a*b/' product.py; python3 -m pytest -q";
const TEST: &[u8] = b"from add import add\nfrom product import product\ndef test_sum(): assert add(3,2)==5\ndef test_product(): assert product(3,2)==6\n";
pub const OBJECTIVE: &str = "Correct addition and multiplication in the two Python modules";
pub const CAP: u64 = 100;

fn fetch(name: &str, args: &[&str]) -> PathBuf {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts")
        .join(name);
    let out = Command::new(script).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
}

pub static KERNEL: LazyLock<PathBuf> = LazyLock::new(|| fetch("fetch_linux.sh", &[]));
pub static ROOTFS: LazyLock<PathBuf> =
    LazyLock::new(|| fetch("fetch_dev_rootfs.py", &["--profile", "full"]));

pub struct Lab {
    pub dir: TempDir,
    pub ledger: WagLedger,
    pub layout: Layout,
    pub config: Value,
    _hvf: MutexGuard<'static, ()>,
}

impl Lab {
    pub fn new() -> Self {
        static HVF: Mutex<()> = Mutex::new(());
        let guard = HVF.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let ledger = WagLedger::create(path.join("wag")).unwrap();
        ledger
            .issue_root(
                WagGrant {
                    jti: "dev".into(),
                    parent_jti: None,
                    tool_scopes: ["build".to_owned()].into(),
                    reversibility: Reversibility::Reversible,
                    exp_unix: u64::MAX,
                    cost_cap_micro_usd: 100 * CAP,
                },
                0,
            )
            .unwrap();
        let layout = Layout::beside(ledger.path());
        let project = path.join("project");
        fs::create_dir(&project).unwrap();
        fs::write(project.join("add.py"), BAD).unwrap();
        fs::write(
            project.join("product.py"),
            b"def product(a,b): return a+b\n",
        )
        .unwrap();
        fs::write(project.join("test_math.py"), TEST).unwrap();
        // This host fixture is outside the cloned project. The Court also
        // binds the second implementation and the original test to the tree.
        let expected = path.join("expected");
        fs::write(&expected, GOOD).unwrap();
        let config = json!({
            "cas_max_bytes": 1 << 20,
            "verifier": {"argv":["/usr/bin/cmp", "-s", expected, "-"],"timeout_ms":5000},
            "court": {"offset":0, "required":GOOD, "historical_failure":BAD,
                "workspace_pins": {
                    "test_math.py": Sha256Digest::of(TEST),
                    "product.py": Sha256Digest::of(b"def product(a,b): return a*b\n")
                }, "artifact_path":"add.py"}
        });
        Self {
            dir,
            ledger,
            layout,
            config,
            _hvf: guard,
        }
    }

    pub fn options(&self) -> Config {
        let host: HostConfig = serde_json::from_value(self.config.clone()).unwrap();
        let mut options = host.connect().unwrap();
        options.court.as_mut().unwrap().executable = env!("CARGO_BIN_EXE_ivm-court").into();
        options
    }

    pub fn boot(&self, options: Config) -> Arc<Engine> {
        let host: HostConfig = serde_json::from_value(self.config.clone()).unwrap();
        let backend = LinuxVmmBackend::new_with_ram_limit(
            self.dir.path().join("state"),
            self.ledger.clone(),
            &fs::read(&*KERNEL).unwrap(),
            &fs::read(&*ROOTFS).unwrap(),
            host.max_total_ram_bytes,
        )
        .unwrap();
        Engine::open(
            self.layout.clone(),
            Arc::new(backend),
            self.ledger.clone(),
            options,
        )
        .unwrap()
    }

    pub fn spec(&self, grant: &str) -> VmSpec {
        VmSpec {
            dependency_source: None,
            strip_git_future_history: false,
            id: VmId::mint(),
            grant_jti: grant.into(),
            source: Some(self.dir.path().join("project")),
            memory_bytes: RAM_BYTES as u64,
            vcpus: 1,
        }
    }

    pub fn start(&self, e: &Engine, user: &Caller, mode: ReuseMode) -> ExecutionIdentity {
        let task = claim(e, user, mode);
        let spec = self.spec(&task.grant_jti);
        e.create_vm(user, &spec, Some(&task.id)).unwrap().identity
    }
}

pub fn worker(name: &str) -> Caller {
    Caller {
        agent: AgentId::new(name).unwrap(),
        operator: false,
    }
}

pub fn operator() -> Caller {
    Caller {
        operator: true,
        ..worker("operator")
    }
}

pub fn register(mode: ReuseMode) -> Value {
    json!({"objective":OBJECTIVE,"reuse_mode":mode,"grant":{
        "parent_jti":"dev","tool_scopes":["build"],"reversibility":"reversible",
        "exp_unix":u64::MAX,"cost_cap_micro_usd":CAP
    }})
}

pub fn claim(e: &Engine, user: &Caller, mode: ReuseMode) -> Task {
    let task = e
        .register_task(user, serde_json::from_value(register(mode)).unwrap())
        .unwrap();
    let claimed = e
        .claim_with_mode(user, Some(&task.id), Some(mode))
        .unwrap()
        .unwrap();
    assert_eq!(claimed.reuse_mode, Some(mode));
    claimed
}

pub fn command(id: &ExecutionIdentity, script: &str) -> ExecRequest {
    ExecRequest {
        vm: id.branch.vm().clone(),
        grant_jti: format!("task-grant:{}", id.task),
        tool: "build".into(),
        reversibility: Reversibility::Reversible,
        argv: ["/bin/sh", "-ec", script].map(String::from).into(),
        env: Default::default(),
        timeout_ms: 60_000,
        cost_micro_usd: 1,
    }
}

#[track_caller]
pub fn run(
    e: &Engine,
    user: &Caller,
    id: &ExecutionIdentity,
    script: &str,
    code: i32,
) -> ExecReceipt {
    let out = e.exec(user, &command(id, script)).unwrap();
    assert_eq!(
        out.exit_code,
        Some(code),
        "{script}\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

pub fn frame(
    id: &ExecutionIdentity,
    call_seq: u64,
    intent_op: IntentOp,
    data: &[u8],
) -> IntentFrame {
    IntentFrame {
        execution_id: id.branch.execution().clone(),
        epoch_id: id.epoch,
        call_seq,
        capability_id: None,
        reversibility: EffectClass::Irreversible,
        intent_op,
        payload_bytes: data.into(),
    }
}

pub fn payload(id: &ExecutionIdentity, data: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&ArtifactPayload {
        artifact: Sha256Digest::of(data),
        execution: id.branch.execution().clone(),
    })
    .unwrap()
}

pub fn submit(e: &Engine, user: &Caller, id: &ExecutionIdentity, seq: u64, data: &[u8]) -> Vec<u8> {
    let result = e
        .call(user, &frame(id, seq, IntentOp::Submit, data))
        .unwrap();
    assert_eq!(
        result,
        IntentOutcome::Submitted {
            artifact: Sha256Digest::of(data)
        }
    );
    payload(id, data)
}

pub fn receipt(spine: &Spine, id: &ExecutionIdentity) -> Receipt {
    let row: Sealed<Receipt> = spine
        .get(stream::RECEIPT, id.task.as_str())
        .unwrap()
        .unwrap();
    let sealer = spine.sealer();
    let r = row.verified(&*sealer).unwrap();
    assert_eq!(r.task, id.task);
    assert_eq!(r.epoch, id.epoch);
    assert_eq!(&r.branch, id.branch.execution());
    assert_eq!(r.artifact, Sha256Digest::of(GOOD));
    let rows: Vec<ExperienceRow> = spine.list(stream::EXPERIENCE).unwrap();
    let matching = rows
        .iter()
        .find(|a| a.task == id.task && a.sealed.value.id() == r.experience_id)
        .unwrap();
    let atom = matching.sealed.verified(&*sealer).unwrap();
    assert_eq!(atom.verdict(), Verdict::Pass);
    assert_eq!(atom.experience().state.delta_digest, r.artifact);
    assert_eq!(atom.experience().execution.branch_id, r.branch);
    row.value
}
