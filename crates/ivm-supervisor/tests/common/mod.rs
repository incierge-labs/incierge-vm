// SPDX-License-Identifier: Apache-2.0
//! What the tests of the supervisor have in common: a real one, with real machines, and
//! services that keep books of their own.
#![allow(dead_code)]

#[path = "../../../ivm-vmm/tests/common/guest_elf.rs"]
pub mod guest_elf;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ivm_devices::wag::Policy;
use ivm_proto::bus::{Device, Function, Reply, payload};
use ivm_proto::wire::Writer;
use ivm_proto::{RefusalCode, Reversibility, Sha256Digest};
use ivm_supervisor::{
    CallError, Config, Console, ExternalService, Limits, Lookup, Mission, Status, Supervisor,
    TaskSpec,
};
use tempfile::TempDir;

pub const PLENTY: Duration = Duration::from_secs(60);
pub const COST: u64 = 100;

/// The program that runs a machine. `ivm-assurance` includes this file, and has its own.
const DOMAIN: &str = match option_env!("CARGO_BIN_EXE_ivm-domain") {
    Some(path) => path,
    None => match option_env!("CARGO_BIN_EXE_ivm-assurance") {
        Some(path) => path,
        None => panic!("one of the two is built"),
    },
};

/// `ivm-domain`, signed so that it may use the hypervisor.
pub fn program() -> &'static Path {
    static PROGRAM: OnceLock<(TempDir, PathBuf)> = OnceLock::new();
    let (_, path) = PROGRAM.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ivm-domain");
        fs::copy(DOMAIN, &path).unwrap();
        let entitlements = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../entitlements.plist");
        let signed = Command::new("/usr/bin/codesign")
            .args(["--sign", "-", "--force", "--entitlements"])
            .args([&entitlements, &path])
            .output()
            .unwrap();
        assert!(signed.status.success(), "{signed:?}");
        (dir, path)
    });
    path
}

/// What happens to a call on its way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Good,
    /// It happens, but the response is lost.
    DropsResponses,
    /// It is lost on its way there, which looks just the same.
    DropsRequests,
}

/// Runs while a call is on its way.
pub type Hook = Box<dyn Fn() + Send + Sync>;

/// A service that does what it is told each time it is told, like most do. What it has done
/// is in a file of its own, one line for each time, that the supervisor knows nothing of.
pub struct Site {
    name: String,
    file: PathBuf,
    pub link: Mutex<Link>,
    /// Whether it can say what has become of a call.
    pub can_look_up: AtomicBool,
    /// Like `hook`, but while it is asked about a call.
    pub on_lookup: Mutex<Option<Hook>>,
    lock: Mutex<()>,
    pub hook: Mutex<Option<Hook>>,
    pub is_down: AtomicBool,
}

impl Site {
    pub fn new(dir: &Path, name: &str, link: Link, can_look_up: bool) -> Arc<Self> {
        let file = dir.join(format!("{name}.site"));
        fs::write(&file, "").unwrap();
        Arc::new(Self {
            name: name.into(),
            file,
            link: Mutex::new(link),
            can_look_up: AtomicBool::new(can_look_up),
            on_lookup: Mutex::new(None),
            lock: Mutex::new(()),
            hook: Mutex::new(None),
            is_down: AtomicBool::new(false),
        })
    }

    /// Everything that it has done: which operation, and with what.
    pub fn done(&self) -> Vec<(String, String)> {
        let _turn = self.lock.lock().unwrap();
        let text = fs::read_to_string(&self.file).unwrap();
        text.lines()
            .map(|line| line.split_once(' ').unwrap())
            .map(|(id, payload)| (id.into(), payload.into()))
            .collect()
    }

    /// How often it has done this.
    pub fn count(&self, payload: &str) -> usize {
        self.done().iter().filter(|(_, p)| p == payload).count()
    }
}

impl ExternalService for Site {
    fn name(&self) -> &str {
        &self.name
    }

    fn policy(&self) -> Policy {
        Policy {
            reversibility: Reversibility::Irreversible,
            cost_micro_usd: COST,
        }
    }

    fn perform(&self, operation: &str, payload: &[u8]) -> Result<Vec<u8>, CallError> {
        if self.is_down.load(SeqCst) {
            return Err(CallError::Refused("closed".into()));
        }
        let link = *self.link.lock().unwrap();
        if link != Link::DropsRequests {
            let _turn = self.lock.lock().unwrap();
            let mut file = fs::OpenOptions::new()
                .append(true)
                .open(&self.file)
                .unwrap();
            writeln!(file, "{operation} {}", str::from_utf8(payload).unwrap()).unwrap();
        }
        if let Some(hook) = &*self.hook.lock().unwrap() {
            hook();
        }
        match link {
            Link::Good => Ok(b"done".to_vec()),
            _ => Err(CallError::Unknown("no response".into())),
        }
    }

    fn lookup(&self, operation: &str) -> Lookup {
        if let Some(hook) = &*self.on_lookup.lock().unwrap() {
            hook();
        }
        match self.can_look_up.load(SeqCst) {
            false => Lookup::Unknown,
            true if self.done().iter().any(|(id, _)| id == operation) => {
                Lookup::Performed(b"done".to_vec())
            }
            true => Lookup::NotPerformed,
        }
    }
}

/// A supervisor with a directory and services of its own.
pub struct Host {
    pub dir: TempDir,
    pub config: Config,
    pub sites: Vec<Arc<Site>>,
}

impl Host {
    /// `good` answers. `lossy` does not, but can be asked later. `blackbox` can do neither.
    /// `lost` never gets to know, and says so.
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let site = |name, link, can| Site::new(dir.path(), name, link, can);
        let sites = vec![
            site("good", Link::Good, true),
            site("lossy", Link::DropsResponses, true),
            site("blackbox", Link::DropsResponses, false),
            site("lost", Link::DropsRequests, true),
        ];
        let services = sites.iter().map(|s| s.clone() as Arc<dyn ExternalService>);
        let config = Config {
            root: dir.path().join("supervisor"),
            program: program().into(),
            kernel: guest_elf::elf().to_vec(),
            workers: None,
            services: services.collect(),
            budget: 1_000_000,
            limits: Limits::default(),
        };
        Self { dir, config, sites }
    }

    pub fn create(&self) -> Supervisor {
        Supervisor::create(self.config.clone()).unwrap()
    }

    pub fn site(&self, name: &str) -> &Site {
        self.sites.iter().find(|s| s.name == name).unwrap()
    }
}

pub fn spec(name: &str) -> TaskSpec {
    TaskSpec {
        budget: 2_000,
        attempt_cost: 4 * COST,
        tools: ["good", "lossy", "blackbox", "lost"]
            .map(String::from)
            .into(),
        ..TaskSpec::named(name)
    }
}

/// One whose artifact depends on `seed`.
pub fn mission(seed: &str, effects: &[(&str, &str)]) -> Mission {
    let effects = effects.iter();
    Mission {
        seed: Sha256Digest::of(seed.as_bytes()).0,
        rounds: 12,
        effects: effects
            .map(|(tool, payload)| (tool.to_string(), payload.as_bytes().to_vec()))
            .collect(),
    }
}

/// What the right artifact is, by nobody's code but this one's.
pub fn artifact(purpose: &Sha256Digest, mission: &Mission) -> Sha256Digest {
    let mut value = mission.seed;
    for _ in 0..mission.rounds {
        value = Sha256Digest::of(&value).0;
    }
    Sha256Digest::of(&[&b"IVMA"[..], &purpose.0, &value].concat())
}

/// Wait for something other than the state of a task.
pub fn eventually(what: &str, is_so: impl Fn() -> bool) {
    let end = Instant::now() + PLENTY;
    while !is_so() {
        assert!(Instant::now() < end, "{what} takes too long");
        std::thread::sleep(Duration::from_millis(2));
    }
}

pub fn signal(name: &str, pid: u32) {
    let sent = Command::new("/bin/kill")
        .args([name, &pid.to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
}

pub fn is_settled(status: &Status) -> bool {
    use ivm_supervisor::Phase::*;
    status.running == 0 && matches!(status.phase, Held(_) | Accepted(_) | Parked)
}

/// Have the guest of a console call a function of its device with this body.
pub fn request(
    console: &mut Console,
    function: Function,
    body: &[u8],
) -> Result<Vec<u8>, RefusalCode> {
    let op = (function.op() as u8).to_string();
    let class = (function.class() as u8).to_string();
    let name = match function.op().needs_capability() {
        true => Device::Control.name(),
        false => "",
    };
    let payload = payload(Device::Control, function, body);
    let argv: [&[u8]; 5] = [
        b"bus",
        op.as_bytes(),
        class.as_bytes(),
        name.as_bytes(),
        &payload,
    ];
    let stopped = console.exec(&argv, PLENTY).unwrap();
    let reply = Reply::decode(&stopped.output).unwrap();
    reply.result.map_err(|refusal| refusal.refusal_code)
}

/// A management machine that obeys the test, and may be as wrong as it likes.
pub fn obedient(supervisor: &Supervisor) -> Console {
    let mut console = supervisor.console().unwrap();
    let payload = payload(Device::Control, Function::Attach, b"");
    let argv: [&[u8]; 5] = [b"bus", b"2", b"0", b"io.control", &payload];
    let stopped = console.exec(&argv, PLENTY).unwrap();
    Reply::decode(&stopped.output).unwrap().result.unwrap();
    console
}

pub fn about(task: &str, epoch: u64) -> Writer {
    Writer::new().text(task).u64(epoch)
}

/// The strategy that is right.
pub fn launch_right(
    console: &mut Console,
    task: &str,
    epoch: u64,
    cost_cap: u64,
) -> Result<(), RefusalCode> {
    let body = about(task, epoch).u32(1).u64(cost_cap).finish();
    request(console, Function::ControlLaunch, &body).map(drop)
}

/// Whether a line of a worker says that something was refused with this code.
pub fn says(output: &str, what: &str, epoch: u64, code: Option<RefusalCode>) -> bool {
    let line = match code {
        None => format!("{what} at {epoch}: ok"),
        Some(code) => format!("{what} at {epoch}: refused {}", code.code()),
    };
    output.lines().any(|l| l == line)
}

pub fn spent(supervisor: &Supervisor, grant: &str) -> u64 {
    let status = supervisor.ledger().status(grant).unwrap();
    status.spent_micro_usd
}
