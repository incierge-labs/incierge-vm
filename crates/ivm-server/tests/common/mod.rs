// SPDX-License-Identifier: Apache-2.0
//! A host with a control plane that can be restarted, and a service outside of
//! it whose effects can be counted.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ivm_proto::intent::{ArtifactPayload, CapabilityInfo};
use ivm_proto::{
    CapabilityId, EffectClass, Epoch, ExecRequest, ExecutionId, IntentFrame, IntentOp,
    IntentOutcome, RefusalCode, Reversibility, Sha256Digest, Verdict, VmId, VmSpec, WagGrant,
    WagLedger,
};
use ivm_server::capability::{
    Capability, ExternalCall, Lookup, News, PerformError, Performed, Verifier,
};
use ivm_server::engine::{Config, Layout, Refusable};
use ivm_server::rpc::VmCreated;
use ivm_server::{Client, ClientError, DirBackend, RunningServer, Server, Service};
use serde_json::{Value, json};
use tempfile::TempDir;

pub const FAR_FUTURE: u64 = 4_102_444_800;
pub const CAP: u64 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Works,
    Refuses,
    /// It does what it is asked for, but nobody hears of it.
    LosesResponses,
    /// It refuses with a very long text.
    Rambles,
    /// It accepts work under a very long name.
    NamesLong,
    /// The other agent has its result at once.
    AnswersAtOnce,
}

/// A service that writes down what it does.
pub struct Upstream {
    pub done: Mutex<Vec<(String, String)>>,
    pub mode: Mutex<Mode>,
    /// Whether it can be asked about earlier calls.
    pub remembers: Mutex<bool>,
    pub tokens: Mutex<Vec<String>>,
    pub news: Mutex<Option<News>>,
    /// How often it was asked about delegated work.
    pub polls: AtomicU32,
    /// While somebody holds this, it does not answer that.
    pub silence: Mutex<()>,
    /// Nothing can be written to it once the other agent has answered.
    pub locks_dir: Mutex<Option<PathBuf>>,
    /// What the other agent does with the token that it was given, before it answers.
    pub before_answer: Mutex<Option<Hook>>,
}

pub type Hook = Box<dyn FnOnce(&str) + Send>;

impl Default for Upstream {
    fn default() -> Self {
        Self {
            done: Mutex::default(),
            mode: Mutex::new(Mode::Works),
            remembers: Mutex::new(false),
            tokens: Mutex::default(),
            news: Mutex::default(),
            polls: AtomicU32::default(),
            silence: Mutex::default(),
            locks_dir: Mutex::default(),
            before_answer: Mutex::default(),
        }
    }
}

impl Upstream {
    /// The requests that had an effect.
    pub fn done(&self) -> Vec<String> {
        let done = self.done.lock().unwrap();
        done.iter().map(|(_, request)| request.clone()).collect()
    }

    pub fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }

    pub fn token(&self) -> String {
        self.tokens.lock().unwrap().last().unwrap().clone()
    }
}

struct Tool {
    id: &'static str,
    effect: EffectClass,
    delegate: bool,
    upstream: Arc<Upstream>,
}

impl Capability for Tool {
    fn info(&self) -> CapabilityInfo {
        CapabilityInfo {
            id: CapabilityId::new(self.id).unwrap(),
            description: self.id.into(),
            reversibility: self.effect,
            cost_micro_usd: 10,
            delegate: self.delegate,
            input_schema: json!({"type": "object"}),
        }
    }

    fn perform(&self, call: &ExternalCall<'_>) -> Result<Performed, PerformError> {
        let mode = *self.upstream.mode.lock().unwrap();
        if mode == Mode::Refuses {
            return Err(PerformError::Refused("not today".into()));
        }
        if mode == Mode::Rambles {
            return Err(PerformError::Refused("é".repeat(1 << 20)));
        }
        let request = String::from_utf8_lossy(call.payload).into_owned();
        let mut done = self.upstream.done.lock().unwrap();
        done.push((call.op_id.into(), request.clone()));
        if mode == Mode::LosesResponses {
            return Err(PerformError::Unknown("no response".into()));
        }
        if self.delegate && mode == Mode::AnswersAtOnce {
            if let Some(dir) = &*self.upstream.locks_dir.lock().unwrap() {
                let read_only = std::os::unix::fs::PermissionsExt::from_mode(0o500);
                std::fs::set_permissions(dir, read_only).unwrap();
            }
            return Ok(Performed::Output(format!("did {request}").into_bytes()));
        }
        if self.delegate {
            let mut tokens = self.upstream.tokens.lock().unwrap();
            tokens.push(call.callback_token.into());
            if let Some(hook) = self.upstream.before_answer.lock().unwrap().take() {
                hook(call.callback_token);
            }
            let name = if mode == Mode::NamesLong {
                "x".repeat(1 << 20)
            } else {
                "remote".into()
            };
            return Ok(Performed::Accepted {
                external_ref: format!("{name}-{}", tokens.len()),
                news: None,
            });
        }
        Ok(Performed::Output(format!("did {request}").into_bytes()))
    }

    fn lookup(&self, op_id: &str) -> Lookup {
        if !*self.upstream.remembers.lock().unwrap() {
            return Lookup::Unknown;
        }
        let done = self.upstream.done.lock().unwrap();
        match done.iter().find(|(id, _)| id == op_id) {
            Some((_, request)) => Lookup::Performed(request.clone().into_bytes()),
            None => Lookup::NotPerformed,
        }
    }

    fn poll(&self, _external_ref: &str) -> Option<News> {
        self.upstream.polls.fetch_add(1, Ordering::SeqCst);
        let _silence = self.upstream.silence.lock().unwrap();
        self.upstream.news.lock().unwrap().clone()
    }
}

/// Passes what starts with `good`, fails what starts with `bad`, and cannot tell
/// otherwise.
struct Judge;

impl Verifier for Judge {
    fn judge(&self, _objective: &str, artifact: &[u8]) -> (Verdict, String) {
        let verdict = match artifact {
            [b'g', b'o', b'o', b'd', ..] => Verdict::Pass,
            [b'b', b'a', b'd', ..] => Verdict::Fail,
            _ => Verdict::Unmeasurable,
        };
        (verdict, "looked at the first letters".into())
    }

    fn digest(&self) -> std::io::Result<Sha256Digest> {
        Ok(Sha256Digest::of(b"judge"))
    }
}

pub fn grant(jti: &str, parent: Option<&str>, cap: u64) -> WagGrant {
    let scopes = ["shell", "notes.read", "notes.put", "mail.send", "agent.b"];
    WagGrant {
        jti: jti.into(),
        parent_jti: parent.map(Into::into),
        tool_scopes: scopes.map(String::from).into(),
        reversibility: Reversibility::Irreversible,
        exp_unix: FAR_FUTURE,
        cost_cap_micro_usd: cap,
    }
}

pub struct Host {
    // Dropped first, so that it stops before its files disappear.
    pub server: Option<RunningServer>,
    pub client: Client,
    pub upstream: Arc<Upstream>,
    pub ledger: WagLedger,
    pub dir: TempDir,
    runs: u32,
}

impl Host {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
        ledger.issue_root(grant("root", None, CAP), 0).unwrap();
        let upstream = Arc::new(Upstream::default());
        let server = Self::start(&dir, &ledger, &upstream, 0).unwrap();
        Self {
            client: Client::connect(server.path()).unwrap(),
            server: Some(server),
            upstream,
            ledger,
            dir,
            runs: 1,
        }
    }

    fn start(
        dir: &TempDir,
        ledger: &WagLedger,
        upstream: &Arc<Upstream>,
        run: u32,
    ) -> Refusable<RunningServer> {
        let state = dir.path().join(format!("state{run}"));
        let backend = DirBackend::new(state, ledger.clone()).unwrap();
        let tool = |id, effect, delegate| {
            Arc::new(Tool {
                id,
                effect,
                delegate,
                upstream: Arc::clone(upstream),
            }) as Arc<dyn Capability>
        };
        let config = Config {
            capabilities: vec![
                tool("notes.read", EffectClass::Read, false),
                tool("notes.put", EffectClass::Idempotent, false),
                tool("mail.send", EffectClass::Irreversible, false),
                tool("agent.b", EffectClass::Idempotent, true),
            ],
            court: Some(ivm_server::engine::CourtRunner {
                executable: env!("CARGO_BIN_EXE_ivm-court").into(),
                policy: ivm_server::engine::CourtPolicy {
                    offset: 0,
                    required: b"good".into(),
                    historical_failure: b"bad".into(),
                    workspace_pins: Default::default(),
                    artifact_path: None,
                    require_nonempty_workspace_diff: false,
                    min_executed_tests: 0,
                },
            }),
            verifier: Some(Arc::new(Judge)),
            ..Config::default()
        };
        let layout = Layout::beside(ledger.path());
        let service = Service::open(Box::new(backend), ledger.clone(), layout, config)?;
        let socket = dir.path().join("ivm.sock");
        Ok(Server::bind(socket, service).unwrap().spawn())
    }

    pub fn stop(&mut self) {
        self.server.take().unwrap().stop();
    }

    /// Start again on the same files, as after a crash or a reboot.
    pub fn restart(&mut self) -> Refusable<()> {
        if self.server.is_some() {
            self.stop();
        }
        self.runs += 1;
        let server = Self::start(&self.dir, &self.ledger, &self.upstream, self.runs)?;
        self.client = Client::connect(server.path()).unwrap();
        self.server = Some(server);
        Ok(())
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, ClientError> {
        self.client.call(method, params)
    }

    #[track_caller]
    pub fn ok(&mut self, method: &str, params: Value) -> Value {
        let result = self.client.call(method, params);
        result.unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    /// Call a method with the operator token.
    pub fn operator(&mut self, method: &str, mut params: Value) -> Result<Value, ClientError> {
        let token = Layout::beside(self.ledger.path()).operator_token();
        params["operator_token"] = std::fs::read_to_string(token).unwrap().into();
        self.client.call(method, params)
    }

    #[track_caller]
    pub fn create(&mut self, id: &str) -> Agent {
        Agent::of(self.client.create(&spec(id)).unwrap())
    }

    /// Register a task with a budget, claim it, and create a VM for it.
    #[track_caller]
    pub fn work(&mut self, task: &str, vm: &str) -> Agent {
        self.register(task, json!({}));
        assert_eq!(self.ok("task.claim", json!({}))["id"], task);
        self.create_for(task, vm)
    }

    #[track_caller]
    pub fn register(&mut self, task: &str, constraints: Value) -> Value {
        let grant = grant("", None, 1000);
        self.ok(
            "task.register",
            json!({
                "id": task,
                "objective": "be good",
                "constraints": constraints,
                "grant": {
                    "parent_jti": "root",
                    "tool_scopes": grant.tool_scopes,
                    "reversibility": grant.reversibility,
                    "exp_unix": grant.exp_unix,
                    "cost_cap_micro_usd": grant.cost_cap_micro_usd,
                },
            }),
        )
    }

    #[track_caller]
    pub fn create_for(&mut self, task: &str, vm: &str) -> Agent {
        let mut params = json!(spec(vm));
        params["grant_jti"] = format!("task-grant:{task}").into();
        params["task"] = task.into();
        let created = self.ok("vm.create", params);
        Agent::of(serde_json::from_value(created).unwrap())
    }

    #[track_caller]
    pub fn fork(&mut self, parent: &Agent, child: &str) -> Agent {
        let execution = self.ok("vm.status", json!({"vm": parent.vm}));
        let created = self.ok(
            "vm.fork",
            json!({"parent": parent.vm, "child": child,
                   "grant_jti": execution["execution"]["grant_jti"]}),
        );
        Agent::of(serde_json::from_value(created).unwrap())
    }

    pub fn task(&mut self, id: &str) -> Value {
        self.ok("task.get", json!({"task": id}))
    }

    pub fn wag(&self, jti: &str) -> ivm_proto::GrantStatus {
        self.ledger.status(jti).unwrap()
    }
}

/// The side of an execution that makes calls.
#[derive(Debug, Clone)]
pub struct Agent {
    pub vm: VmId,
    pub created: VmCreated,
    pub execution: ExecutionId,
    pub epoch: Epoch,
    pub seq: u64,
}

pub type Answer = Result<IntentOutcome, ClientError>;

impl Agent {
    pub fn of(created: VmCreated) -> Self {
        Self {
            vm: created.vm.clone(),
            execution: created.identity.branch.execution().clone(),
            epoch: created.identity.epoch,
            seq: 0,
            created,
        }
    }

    pub fn frame(&self, op: IntentOp, capability: Option<&str>, payload: &[u8]) -> IntentFrame {
        IntentFrame {
            epoch_id: self.epoch,
            execution_id: self.execution.clone(),
            call_seq: self.seq,
            capability_id: capability.map(|c| CapabilityId::new(c).unwrap()),
            reversibility: EffectClass::Irreversible,
            intent_op: op,
            payload_bytes: payload.to_vec(),
        }
    }

    pub fn call(
        &mut self,
        host: &mut Host,
        op: IntentOp,
        capability: Option<&str>,
        payload: &[u8],
    ) -> Answer {
        self.seq += 1;
        host.client.intent(&self.frame(op, capability, payload))
    }

    pub fn json(&mut self, host: &mut Host, op: IntentOp, payload: Value) -> Answer {
        self.call(host, op, None, payload.to_string().as_bytes())
    }

    pub fn invoke(&mut self, host: &mut Host, capability: &str, payload: &str) -> Answer {
        let payload = payload.as_bytes();
        self.call(host, IntentOp::Invoke, Some(capability), payload)
    }

    /// Ask for an irreversible effect. Returns its name.
    #[track_caller]
    pub fn stage(&mut self, host: &mut Host, payload: &str) -> String {
        match self.invoke(host, "mail.send", payload).unwrap() {
            IntentOutcome::Staged { op_id } => op_id,
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    pub fn delegate(&mut self, host: &mut Host, payload: &str) -> String {
        let answer = self.call(
            host,
            IntentOp::Delegate,
            Some("agent.b"),
            payload.as_bytes(),
        );
        match answer.unwrap() {
            IntentOutcome::Delegated { op_id } => op_id,
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    pub fn submit(&mut self, host: &mut Host, artifact: &str) -> ArtifactPayload {
        let answer = self.call(host, IntentOp::Submit, None, artifact.as_bytes());
        let artifact = Sha256Digest::of(artifact.as_bytes());
        assert_eq!(answer.unwrap(), IntentOutcome::Submitted { artifact });
        ArtifactPayload {
            execution: self.execution.clone(),
            artifact,
        }
    }

    #[track_caller]
    pub fn verify(&mut self, host: &mut Host, what: &ArtifactPayload) -> Verdict {
        match self.json(host, IntentOp::Verify, json!(what)).unwrap() {
            IntentOutcome::Verified { verdict, .. } => verdict,
            other => panic!("{other:?}"),
        }
    }

    pub fn commit(&mut self, host: &mut Host, what: &ArtifactPayload) -> Answer {
        self.json(host, IntentOp::Commit, json!(what))
    }

    #[track_caller]
    pub fn observe(&mut self, host: &mut Host, what: Value) -> Value {
        match self.json(host, IntentOp::Observe, what).unwrap() {
            IntentOutcome::Observed { state } => state,
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    pub fn op_state(&mut self, host: &mut Host, op_id: &str) -> String {
        let state = self.observe(host, json!({"of": "operation", "op_id": op_id}));
        state["operation"]["state"].as_str().unwrap().into()
    }
}

pub fn spec(id: &str) -> VmSpec {
    VmSpec {
        dependency_source: None,
        strip_git_future_history: false,
        id: VmId::new(id).unwrap(),
        grant_jti: "root".into(),
        vcpus: 1,
        memory_bytes: 1 << 20,
        source: None,
    }
}

pub fn sh(vm: &VmId, grant_jti: &str, script: &str) -> ExecRequest {
    ExecRequest {
        vm: vm.clone(),
        grant_jti: grant_jti.into(),
        tool: "shell".into(),
        reversibility: Reversibility::Reversible,
        argv: ["/bin/sh", "-c", script].map(String::from).into(),
        env: BTreeMap::new(),
        timeout_ms: 20_000,
        cost_micro_usd: 1,
    }
}

#[track_caller]
pub fn refused<T: std::fmt::Debug>(result: Result<T, ClientError>, code: RefusalCode) {
    let error = result.unwrap_err();
    let refusal = error.refusal().unwrap_or_else(|| panic!("{error}"));
    assert_eq!(refusal.refusal_code, code, "{refusal}");
    assert!(!refusal.allowed_next_actions.is_empty());
}
