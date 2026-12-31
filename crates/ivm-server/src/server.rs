// SPDX-License-Identifier: Apache-2.0
//! The control-plane daemon.

use std::collections::HashMap;
use std::fs::{self, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use ivm_lifecycle::spec::JobSpec;
use ivm_proto::{
    BackendError, ExecRequest, ForkRequest, IntentFrame, PeerIdentity, SandboxBackend, TaskId,
    VmId, WagLedger,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::adapter::{Ingress, ProtocolAdapter, Request, adapters};
use crate::engine::{
    Caller, Config, Engine, Layout, Refusable, VmError, operator_required, require_operator,
};
use crate::jobs::Jobs;
use crate::peer;
use crate::rpc::{self, RpcError, VmCreated};
use crate::upgrade::{self, UpgradeReport};

/// Longest accepted request line, including its newline.
pub const MAX_REQUEST_BYTES: u64 = 4 << 20;

/// How long a connection may wait for changes with one request.
const MAX_WAIT: Duration = Duration::from_secs(60);

/// The RPC methods, independent of any transport.
pub struct Service {
    engine: Arc<Engine>,
    adapters: Vec<Arc<dyn ProtocolAdapter>>,
    /// Set once the daemon is to be replaced.
    upgrade: OnceLock<UpgradeReport>,
    /// That of the connection which has asked for it, and is still to be answered.
    upgrade_thread: OnceLock<ThreadId>,
    // No VM may slip between the live VM check and handover.
    admission: std::sync::RwLock<()>,
    jobs: Option<Jobs>,
}

impl Service {
    /// Open the control plane in `layout`, or create it. `ledger` must be the one
    /// that `backend` charges.
    pub fn open(
        backend: Box<dyn SandboxBackend>,
        ledger: WagLedger,
        layout: Layout,
        config: Config,
    ) -> Refusable<Self> {
        Ok(Self::from_engine(Engine::open(
            layout,
            Arc::from(backend),
            ledger,
            config,
        )?))
    }

    pub(crate) fn from_engine(engine: Arc<Engine>) -> Self {
        Self {
            engine,
            adapters: adapters(),
            upgrade: OnceLock::new(),
            upgrade_thread: OnceLock::new(),
            admission: std::sync::RwLock::new(()),
            jobs: None,
        }
    }

    /// Run jobs as well, unless the kill switch is engaged. Their grant belongs to
    /// the host from then on.
    pub fn attach_jobs(&mut self, jobs: Jobs) -> Refusable<()> {
        self.engine.keep_grant(jobs.grant_jti())?;
        jobs.resume(|| Ok(self.engine.stopped()))?;
        self.jobs = Some(jobs);
        Ok(())
    }

    fn jobs(&self, caller: &Caller) -> Refusable<&Jobs> {
        require_operator(caller)?;
        self.jobs.as_ref().ok_or_else(|| {
            let why = "this host is not configured to run jobs";
            ivm_proto::ActionableRefusal::new(ivm_proto::RefusalCode::WrongState, why)
        })
    }

    /// Install another protocol before the listener starts serving.
    /// A plugin cannot shadow an already registered protocol.
    pub fn register_adapter(&mut self, adapter: Arc<dyn ProtocolAdapter>) -> Refusable<()> {
        let name = adapter.protocol();
        if name.trim().is_empty() || self.adapters.iter().any(|a| a.protocol() == name) {
            return Err(ivm_proto::ActionableRefusal::new(
                ivm_proto::RefusalCode::InvalidRequest,
                format!("invalid or duplicate adapter name {name:?}"),
            ));
        }
        self.adapters.push(adapter);
        Ok(())
    }

    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    fn dispatch(
        &self,
        peer: &PeerIdentity,
        method: &str,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        // What is not in the schema does not exist.
        if !rpc::METHODS.iter().any(|m| m.name == method) {
            let why = format!("unknown method {method:?}");
            return Err(RpcError::new(rpc::METHOD_NOT_FOUND, why));
        }
        let token = params
            .as_object_mut()
            .and_then(|params| params.remove("operator_token"));
        let token = match &token {
            None => None,
            Some(Value::String(token)) => Some(token.as_str()),
            Some(_) => {
                let why = "operator_token must be a string";
                return Err(RpcError::new(rpc::INVALID_PARAMS, why));
            }
        };
        let engine = &*self.engine;
        if method == "admin.reload" {
            // Repairs the spine, so it cannot depend on what that says about the caller.
            if !engine.is_operator(token)? {
                return Err(operator_required().into());
            }
            parse::<rpc::NoParams>(params)?;
            return encode(engine.reload()?);
        }
        if method == "kill.engage" {
            // The socket has already admitted this peer. Only attribution needs the spine.
            engine.is_operator(token)?;
            let p: rpc::ReasonParams = parse(params)?;
            let engaged = engine.stop_and_record(
                &p.reason,
                || {
                    if let Some(jobs) = &self.jobs {
                        jobs.halt_unless(|| Ok(!engine.stopped()));
                    }
                },
                || engine.caller(peer, token).map(|caller| caller.agent),
            )?;
            return encode(engaged);
        }
        if method == "event.wait" {
            let p: rpc::WaitParams = parse(params)?;
            let timeout = Duration::from_millis(p.timeout_ms).min(MAX_WAIT);
            return encode(engine.wait_for_peer(peer, token, p.after_seq, p.limit, timeout)?);
        }
        let caller = engine.caller(peer, token)?;
        let _admission =
            matches!(method, "vm.create" | "vm.create_management" | "vm.fork").then(|| {
                self.admission
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
            });
        if _admission.is_some() && self.upgrade.get().is_some() {
            return Err(ivm_proto::ActionableRefusal::new(
                ivm_proto::RefusalCode::WrongState,
                "the daemon is upgrading",
            )
            .into());
        }
        if method.starts_with("vm.") {
            return self.dispatch_vm(&caller, method, params);
        }
        match method {
            "flight.list" => {
                let p: rpc::FlightParams = parse(params)?;
                encode(engine.flights(&caller, p.task.as_ref())?)
            }
            "cas.get" => {
                let p: rpc::BlobParams = parse(params)?;
                encode(engine.cas_get(&caller, p.sha256)?)
            }
            "cas.status" => {
                parse::<rpc::NoParams>(params)?;
                encode(engine.cas_status()?)
            }
            "cas.gc" => {
                parse::<rpc::NoParams>(params)?;
                encode(engine.cas_gc(&caller)?)
            }
            "wag.settle" => {
                let p: rpc::SettleParams = parse(params)?;
                encode(engine.settle(&caller, &p.jti)?)
            }
            "wag.assign" => {
                let p: rpc::AssignParams = parse(params)?;
                encode(engine.assign_grant(&caller, &p.jti, p.holders)?)
            }
            "agent.register" => {
                let p: rpc::RegisterParams = parse(params)?;
                let token = engine.register_agent(peer, &p.agent, p.token.as_deref())?;
                encode(rpc::Registered {
                    agent: p.agent,
                    token,
                })
            }
            "agent.whoami" => {
                parse::<rpc::NoParams>(params)?;
                encode(rpc::WhoAmI {
                    peer: peer.clone(),
                    agent: caller.agent,
                    operator: caller.operator,
                })
            }
            "task.register" => encode(engine.register_task(&caller, parse(params)?)?),
            "task.get" => {
                let p: rpc::TaskParams = parse(params)?;
                encode(rpc::TaskView {
                    task: engine.read_task(&caller, &p.task)?,
                    reuse: engine.reuse_list(&caller, Some(&p.task))?,
                })
            }
            "task.handoff" => encode(engine.handoff(&caller, parse(params)?)?),
            "reuse.list" => {
                let p: rpc::FlightParams = parse(params)?;
                encode(engine.reuse_list(&caller, p.task.as_ref())?)
            }
            "task.list" => {
                parse::<rpc::NoParams>(params)?;
                encode(engine.tasks(&caller)?)
            }
            "task.claim" => {
                let p: rpc::ClaimParams = parse(params)?;
                encode(engine.claim_with_mode(&caller, p.task.as_ref(), p.reuse_mode)?)
            }
            "task.update" => {
                let p: rpc::UpdateTaskParams = parse(params)?;
                encode(engine.update_task(&caller, &p.task, p.objective, p.constraints)?)
            }
            "task.cancel" => {
                let p: rpc::CancelTaskParams = parse(params)?;
                encode(engine.cancel_task(&caller, &p.task, &p.reason)?)
            }
            "task.fail" => {
                let p: rpc::AttemptParams = parse(params)?;
                encode(engine.fail_task(&caller, &p.task, p.epoch, &p.reason)?)
            }
            "task.switch_model" => {
                let p: rpc::AttemptParams = parse(params)?;
                encode(engine.switch_model(&caller, &p.task, p.epoch, &p.reason)?)
            }
            "task.resolve" => {
                let p: rpc::ResolveTaskParams = parse(params)?;
                encode(engine.resolve_task(&caller, &p.task, p.decision, &p.reason)?)
            }
            "tokens.reserve" => {
                let p: rpc::ReserveParams = parse(params)?;
                let reservation = engine.reserve_tokens(&caller, &p.task, p.epoch, p.tokens)?;
                encode(rpc::Reserved { reservation })
            }
            "tokens.settle" => {
                let p: rpc::SettleTokensParams = parse(params)?;
                encode(engine.settle_tokens(&caller, &p.reservation, p.used)?)
            }
            "schedule.put" => {
                let p: rpc::ScheduleParams = parse(params)?;
                let schedule =
                    engine.put_schedule(&caller, &p.id, p.task, p.first_unix, p.every_secs)?;
                encode(schedule)
            }
            "schedule.list" => {
                parse::<rpc::NoParams>(params)?;
                encode(engine.schedules(&caller)?)
            }
            "schedule.delete" => {
                let p: rpc::ScheduleId = parse(params)?;
                engine.delete_schedule(&caller, &p.id)?;
                Ok(json!({}))
            }
            "intent.call" => {
                let frame: IntentFrame = parse(params)?;
                encode(engine.call(&caller, &frame)?)
            }
            "adapter.message" => {
                let reply = self.adapt(&caller, &parse(params)?)?;
                encode(rpc::AdapterReply { reply })
            }
            "kill.release" => {
                let p: rpc::ReasonParams = parse(params)?;
                let released = engine.release_kill_switch(&caller, &p.reason)?;
                if let Some(jobs) = &self.jobs {
                    jobs.resume(|| Ok(self.engine.stopped()))?;
                }
                encode(released)
            }
            "job.submit" => {
                let jobs = self.jobs(&caller)?;
                let spec: JobSpec = parse(params)?;
                let id = spec.id.clone();
                jobs.with(|fleet| fleet.submit(spec))?;
                encode(jobs.view(&id)?)
            }
            "job.get" => {
                let p: rpc::JobParams = parse(params)?;
                encode(self.jobs(&caller)?.view(&p.job)?)
            }
            "job.release" => {
                let p: rpc::JobParams = parse(params)?;
                let jobs = self.jobs(&caller)?;
                jobs.with(|fleet| fleet.release(&p.job))?;
                encode(jobs.view(&p.job)?)
            }
            "job.resume" => {
                let p: rpc::ResumeJobParams = parse(params)?;
                let jobs = self.jobs(&caller)?;
                jobs.with(|fleet| fleet.resume(&p.job, p.epoch))?;
                encode(jobs.view(&p.job)?)
            }
            "job.signal" => {
                let p: rpc::SignalParams = parse(params)?;
                self.jobs(&caller)?.with(|fleet| fleet.signal(&p.event))?;
                Ok(json!({}))
            }
            "job.status" => {
                parse::<rpc::NoParams>(params)?;
                encode(self.jobs(&caller)?.with(|fleet| Ok(fleet.status()))?)
            }
            "gate.commit" => {
                let p: rpc::CommitParams = parse(params)?;
                encode(engine.commit(&caller, &p.task, &p.result)?)
            }
            "effect.resolve" => {
                let p: rpc::ResolveEffectParams = parse(params)?;
                encode(engine.resolve_effect(&caller, &p.op_id, p.decision, &p.reason)?)
            }
            "status" => {
                parse::<rpc::NoParams>(params)?;
                encode(engine.status(&caller)?)
            }
            "spine.rollover_epoch" => {
                require_operator(&caller)?;
                parse::<rpc::NoParams>(params)?;
                encode(engine.rollover_epoch()?)
            }
            "spine.restore_drill" => {
                require_operator(&caller)?;
                parse::<rpc::NoParams>(params)?;
                encode(engine.restore_drill()?)
            }
            "admin.backup" => {
                require_operator(&caller)?;
                let p: rpc::BackupParams = parse(params)?;
                encode(engine.backup(&p.dest)?)
            }
            "admin.upgrade" => {
                require_operator(&caller)?;
                let _guard = self
                    .admission
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                if self.upgrade.get().is_some() {
                    return Err(ivm_proto::ActionableRefusal::new(
                        ivm_proto::RefusalCode::InProgress,
                        "an upgrade is already pending",
                    )
                    .into());
                }
                let report = upgrade::prepare(engine, &parse(params)?)?;
                // Takes effect once this is answered, for which this thread sees to it.
                let _ = self.upgrade_thread.set(thread::current().id());
                let first = self.upgrade.get_or_init(|| report);
                encode(first)
            }
            "rpc.schema" => {
                parse::<rpc::NoParams>(params)?;
                Ok(rpc::schema())
            }
            _ => Err(RpcError::new(
                rpc::INTERNAL_ERROR,
                format!("{method} is not implemented"),
            )),
        }
    }

    fn dispatch_vm(&self, caller: &Caller, method: &str, params: Value) -> Result<Value, RpcError> {
        let engine = &*self.engine;
        // Tells the caller where it stands, whoever has refused.
        let explained = |e: VmError, vm: &VmId, task: Option<&TaskId>, jti: Option<&str>| {
            RpcError::from(e).explained(|refusal| engine.explain_to(caller, refusal, vm, task, jti))
        };
        match method {
            "vm.create_management" => {
                let p: rpc::ManagementParams = parse(params)?;
                let created = engine.create_management(caller, &p.spec, p.destinations)?;
                encode(VmCreated {
                    vm: p.spec.id,
                    snapshot: created.snapshot,
                    identity: created.identity,
                })
            }
            "vm.control_device" => {
                require_operator(caller)?;
                let p: rpc::ControlParams = parse(params)?;
                encode(engine.backend().control_device(&p.vm, p.control)?)
            }
            "vm.create" => {
                let p: rpc::CreateParams = parse(params)?;
                let (vm, jti) = (p.spec.id.clone(), p.spec.grant_jti.clone());
                let created = engine
                    .create_vm(caller, &p.spec, p.task.as_ref())
                    .map_err(|e| explained(e, &vm, p.task.as_ref(), Some(&jti)))?;
                encode(VmCreated {
                    vm,
                    snapshot: created.snapshot,
                    identity: created.identity,
                })
            }
            "vm.fork" => {
                let p: rpc::ForkParams = parse(params)?;
                let request = ForkRequest {
                    parent: p.parent,
                    child: p.child.unwrap_or_else(VmId::mint),
                    grant_jti: p.grant_jti,
                };
                let created = engine
                    .fork_at(caller, &request, p.snapshot.as_ref())
                    .map_err(|e| explained(e, &request.parent, None, Some(&request.grant_jti)))?;
                encode(VmCreated {
                    vm: request.child,
                    snapshot: created.snapshot,
                    identity: created.identity,
                })
            }
            "vm.snapshot" => {
                let p: rpc::VmParams = parse(params)?;
                encode(engine.snapshot(caller, &p.vm)?)
            }
            "vm.exec" => {
                let req: ExecRequest = parse(params)?;
                let receipt = engine.exec(caller, &req);
                encode(receipt.map_err(|e| explained(e, &req.vm, None, Some(&req.grant_jti)))?)
            }
            "vm.patch_lines" => {
                let p: rpc::PatchLinesParams = parse(params)?;
                let receipt = engine.patch_lines(caller, &p);
                encode(receipt.map_err(|e| explained(e, &p.vm, None, Some(&p.grant_jti)))?)
            }
            "vm.write_chunk" => {
                let p: rpc::WriteChunkParams = parse(params)?;
                let receipt = engine.write_chunk(caller, &p);
                encode(receipt.map_err(|e| explained(e, &p.vm, None, Some(&p.grant_jti)))?)
            }
            "vm.tap_read" => {
                let p: rpc::TapReadParams = parse(params)?;
                let events = engine.tap_read(caller, &p.vm, p.from_seq);
                encode(events.map_err(|e| explained(e, &p.vm, None, None))?)
            }
            "vm.export_workspace" => {
                let p: rpc::ExportWorkspaceParams = parse(params)?;
                encode(engine.export_workspace_with_reserved(
                    caller,
                    &p,
                    &crate::adapter::reserved_workspace_names(),
                )?)
            }
            "vm.diff" => {
                let p: rpc::DiffParams = parse(params)?;
                let changes = engine.diff(caller, &p.vm, &p.base);
                encode(changes.map_err(|e| explained(e, &p.vm, None, None))?)
            }
            "vm.rollback" => {
                let p: rpc::RollbackParams = parse(params)?;
                let done = engine.rollback(caller, &p.vm, &p.to);
                done.map_err(|e| explained(e, &p.vm, None, None))?;
                Ok(json!({}))
            }
            "vm.destroy" => {
                let p: rpc::VmParams = parse(params)?;
                let done = engine.destroy(caller, &p.vm);
                done.map_err(|e| explained(e, &p.vm, None, None))?;
                Ok(json!({}))
            }
            "vm.status" => {
                let p: rpc::VmParams = parse(params)?;
                let found = engine.vm(caller, &p.vm)?;
                let (vm, execution) = found.ok_or(BackendError::VmNotFound(p.vm))?;
                encode(rpc::VmStatus { vm, execution })
            }
            _ => Err(RpcError::new(
                rpc::INTERNAL_ERROR,
                format!("{method} is not implemented"),
            )),
        }
    }

    /// Have an adapter translate a message, and its outcome.
    fn adapt(&self, caller: &Caller, p: &rpc::AdapterParams) -> Result<Option<Value>, RpcError> {
        let adapter = self.adapters.iter().find(|a| a.protocol() == p.protocol);
        let adapter = adapter.ok_or_else(|| {
            let why = format!("there is no adapter for {:?}", p.protocol);
            RpcError::new(rpc::INVALID_PARAMS, why)
        })?;
        match adapter.ingress(&p.message, p.token.as_deref()) {
            Ingress::Reply(reply) => Ok(Some(reply)),
            Ingress::Ignore => Ok(None),
            Ingress::Event {
                token,
                external_ref,
                news,
            } => {
                self.engine
                    .receive_message(&token, external_ref.as_deref(), news)?;
                Ok(None)
            }
            Ingress::Intent(request) => {
                let frame = p.frame.as_ref().ok_or_else(|| {
                    let why = "the message needs an execution to act for";
                    RpcError::new(rpc::INVALID_PARAMS, why)
                })?;
                let outcome = self.engine.call(
                    caller,
                    &IntentFrame {
                        epoch_id: frame.epoch_id,
                        execution_id: frame.execution_id.clone(),
                        call_seq: frame.call_seq,
                        capability_id: request.capability,
                        reversibility: Request::REVERSIBILITY,
                        intent_op: request.op,
                        payload_bytes: request.payload,
                    },
                );
                Ok(Some(adapter.egress(&p.message, &outcome)))
            }
        }
    }

    /// Handle one request line. Returns `None` for notifications.
    fn handle(&self, peer: &PeerIdentity, line: &[u8]) -> Option<Value> {
        let request: Value = match serde_json::from_slice(line) {
            Ok(request) => request,
            Err(e) => {
                let error = RpcError::new(rpc::PARSE_ERROR, e.to_string());
                return Some(response(Value::Null, Err(error)));
            }
        };
        let invalid = |id: Value, why: &str| {
            let error = RpcError::new(rpc::INVALID_REQUEST, why);
            Some(response(id, Err(error)))
        };
        let Value::Object(mut request) = request else {
            return invalid(Value::Null, "expected a request object");
        };
        let id = request.remove("id");
        if !matches!(
            id,
            None | Some(Value::Null | Value::String(_) | Value::Number(_))
        ) {
            return invalid(Value::Null, "id must be a string, number or null");
        }
        let error_id = id.clone().unwrap_or_default();
        if request.get("jsonrpc") != Some(&json!("2.0")) {
            return invalid(error_id, "jsonrpc must be \"2.0\"");
        }
        let Some(Value::String(method)) = request.remove("method") else {
            return invalid(error_id, "method must be a string");
        };
        let params = request.remove("params").unwrap_or_else(|| json!({}));
        // A bug in one call must not take down the daemon.
        let result = catch_unwind(AssertUnwindSafe(|| self.dispatch(peer, &method, params)))
            .unwrap_or_else(|_| {
                Err(RpcError::new(
                    rpc::INTERNAL_ERROR,
                    format!("{method} panicked"),
                ))
            });
        id.map(|id| response(id, result))
    }
}

fn parse<T: DeserializeOwned>(params: Value) -> Result<T, RpcError> {
    // serde would also accept positional params, silently tied to field order.
    if !params.is_object() {
        return Err(RpcError::new(
            rpc::INVALID_PARAMS,
            "params must be an object",
        ));
    }
    serde_json::from_value(params).map_err(|e| RpcError::new(rpc::INVALID_PARAMS, e.to_string()))
}

fn encode(value: impl Serialize) -> Result<Value, RpcError> {
    serde_json::to_value(value)
        .map_err(|e| BackendError::Io(io::Error::new(io::ErrorKind::InvalidData, e)).into())
}

fn response(id: Value, result: Result<Value, RpcError>) -> Value {
    match result {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
    }
}

/// Check the spelling supplied to AF_UNIX, which can point through a short
/// directory symlink. Darwin's sun_path has 104 bytes including the terminator.
pub(crate) fn check_socket_path(path: &Path) -> io::Result<()> {
    if path
        .to_str()
        .is_some_and(|s| !s.is_empty() && s.len() < 96 && !s.contains('\0'))
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "use a control socket path of 1–95 UTF-8 bytes without NUL, separate from a long state path",
    ))
}

pub(crate) fn connect_socket(path: &Path) -> io::Result<UnixStream> {
    check_socket_path(path)?;
    UnixStream::connect(path)
}

/// A bound, not yet serving daemon.
pub struct Server {
    listener: UnixListener,
    path: PathBuf,
    service: Service,
    stopping: Arc<AtomicBool>,
}

impl Server {
    /// Bind to `path` (1–95 UTF-8 bytes), accessible to the current user only. A socket left by a
    /// dead daemon is replaced; a live one, or any other file, is an error.
    pub fn bind(path: impl Into<PathBuf>, service: Service) -> io::Result<Self> {
        let path = path.into();
        check_socket_path(&path)?;
        remove_stale_socket(&path)?;
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            path,
            service,
            stopping: Arc::default(),
        })
    }

    /// Stops the server from another thread.
    pub fn stopper(&self) -> Stopper {
        Stopper {
            path: self.path.clone(),
            stopping: Arc::clone(&self.stopping),
        }
    }

    /// Serve until stopped, with one thread per connection. Requests on one
    /// connection run in order; use several connections for concurrency.
    ///
    /// Returns the upgrade that this was stopped for, if there is one.
    pub fn run(self) -> Option<UpgradeReport> {
        let stopper = self.stopper();
        let open: Mutex<HashMap<u64, UnixStream>> = Mutex::default();
        let open = || open.lock().unwrap_or_else(PoisonError::into_inner);
        thread::scope(|scope| {
            let engine = self.service.engine();
            scope.spawn(|| engine.run_clock(|| self.stopping.load(Ordering::SeqCst)));
            for id in 0u64.. {
                let accepted = self.listener.accept();
                if self.stopping.load(Ordering::SeqCst) {
                    break;
                }
                // Fails when out of descriptors, for example. Back off, since
                // that lasts until some connection closes.
                let Ok((stream, tracked)) =
                    accepted.and_then(|(stream, _)| Ok((stream.try_clone()?, stream)))
                else {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                };
                open().insert(id, tracked);
                let (service, stopper) = (&self.service, &stopper);
                let open = &open;
                let serve = move || {
                    // An I/O error only means that this client is gone.
                    let _ = serve_connection(service, &stream);
                    open().remove(&id);
                    // Any other connection could end before that one has its answer.
                    if service.upgrade_thread.get() == Some(&thread::current().id()) {
                        stopper.stop();
                    }
                };
                if thread::Builder::new().spawn_scoped(scope, serve).is_err() {
                    // Without a thread for it, the connection is closed. Others go on.
                    open().remove(&id);
                    thread::sleep(Duration::from_millis(50));
                }
            }
            // Whoever waits for changes is told that there are none.
            engine.spine().end_waits();
            // Unblock idle connections. Leaving the scope then waits for the
            // requests still running.
            for stream in open().values() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        let _ = fs::remove_file(&self.path);
        self.service.upgrade.into_inner()
    }

    /// Serve on a background thread.
    pub fn spawn(self) -> RunningServer {
        RunningServer {
            engine: Arc::downgrade(self.service.engine()),
            stopper: self.stopper(),
            thread: Some(thread::spawn(move || drop(self.run()))),
        }
    }
}

/// Makes a [`Server`] stop.
#[derive(Debug, Clone)]
pub struct Stopper {
    path: PathBuf,
    stopping: Arc<AtomicBool>,
}

impl Stopper {
    /// Returns whether the server will stop. If its socket is gone, it cannot be
    /// woken.
    pub fn stop(&self) -> bool {
        self.stopping.store(true, Ordering::SeqCst);
        connect_socket(&self.path).is_ok()
    }
}

/// A daemon on a background thread, stopped when dropped.
pub struct RunningServer {
    stopper: Stopper,
    engine: Weak<Engine>,
    thread: Option<JoinHandle<()>>,
}

impl RunningServer {
    pub fn path(&self) -> &Path {
        &self.stopper.path
    }

    /// The control plane, as long as the daemon runs.
    pub fn engine(&self) -> Option<Arc<Engine>> {
        self.engine.upgrade()
    }

    /// Close all connections, wait for running requests and remove the socket.
    pub fn stop(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        // Otherwise joining would hang.
        if self.stopper.stop() {
            let _ = thread.join();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

pub(crate) fn remove_stale_socket(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    let in_use = |why: &str| {
        let message = format!("{}: {why}", path.display());
        Err(io::Error::new(io::ErrorKind::AddrInUse, message))
    };
    if !meta.file_type().is_socket() {
        return in_use("exists and is not a socket");
    }
    match connect_socket(path) {
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path),
        Err(e) => Err(e),
        Ok(_) => in_use("another daemon is listening"),
    }
}

fn serve_connection(service: &Service, stream: &UnixStream) -> io::Result<()> {
    // Once for all requests: the kernel keeps who has connected.
    let peer = match peer::identify(stream).and_then(|p| peer::admit(&p).map(|()| p)) {
        Ok(peer) => peer,
        Err(refusal) => return send(stream, &response(Value::Null, Err(refusal.into()))),
    };
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        reader
            .by_ref()
            .take(MAX_REQUEST_BYTES)
            .read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\n") {
            if line.len() as u64 == MAX_REQUEST_BYTES {
                let error = RpcError::new(rpc::INVALID_REQUEST, "request line too long");
                send(stream, &response(Value::Null, Err(error)))?;
            }
            // Otherwise the client closed. A torn request is never executed.
            return Ok(());
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        if let Some(reply) = service.handle(&peer, &line) {
            if service.upgrade_thread.get() == Some(&thread::current().id()) {
                return send_upgrade(stream, &reply, Duration::from_secs(2));
            }
            send(stream, &reply)?;
        }
        if service.upgrade.get().is_some() {
            return Ok(());
        }
    }
}

/// The initiating connection closes after this reply, including on timeout.
fn send_upgrade(stream: &UnixStream, message: &Value, grace: Duration) -> io::Result<()> {
    let deadline = Instant::now() + grace;
    let line = format!("{message}\n");
    stream.set_nonblocking(true)?;
    crate::adapter::write_until(&mut &*stream, line.as_bytes(), deadline, None)
        .map_err(io::Error::other)
}

fn send(mut stream: &UnixStream, message: &Value) -> io::Result<()> {
    let mut line = message.to_string();
    line.push('\n');
    stream.write_all(line.as_bytes())
}

#[cfg(test)]
mod tests {
    use ivm_proto::Sha256Digest;

    use super::*;
    use crate::{Client, DirBackend};

    #[test]
    fn a_stalled_upgrade_reader_cannot_keep_the_initiator_open() {
        let (sender, mut receiver) = UnixStream::pair().unwrap();
        let small = json!({"id": 1, "result": true});
        send_upgrade(&sender, &small, Duration::from_secs(2)).unwrap();
        let line = format!("{small}\n");
        let mut received = vec![0; line.len()];
        receiver.read_exact(&mut received).unwrap();
        assert_eq!(received, line.as_bytes());
        let large = json!({"id": "x".repeat(3 << 20), "result": true});
        let start = Instant::now();
        assert!(send_upgrade(&sender, &large, Duration::from_millis(200)).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn event_deadlines_include_identity_and_visibility_under_writer_contention() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let service = Service::open(Box::new(backend), ledger, layout, Config::default()).unwrap();
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let _client = UnixStream::connect(socket).unwrap();
        let peer = peer::identify(&listener.accept().unwrap().0).unwrap();
        let engine = service.engine();
        let caller = engine.caller(&peer, None).unwrap();
        let head = engine.spine().head().seq;
        let wait = || {
            service
                .dispatch(
                    &peer,
                    "event.wait",
                    json!({
                        "after_seq":head, "timeout_ms":50
                    }),
                )
                .unwrap()
        };
        let timeout = Duration::from_millis(50);
        thread::scope(|scope| {
            let (send, receive) = std::sync::mpsc::channel();
            engine
                .spine()
                .frozen(|_, _| {
                    let caller = &caller;
                    scope.spawn(move || {
                        let start = Instant::now();
                        let changes = engine.wait_for_changes(caller, head, 10, timeout).unwrap();
                        assert!(changes.rows.is_empty());
                        assert_eq!(changes.next_seq, head);
                        assert!(start.elapsed() >= timeout);
                        let hidden = engine.wait_for_changes(caller, 0, 10, timeout).unwrap();
                        assert!(hidden.rows.is_empty());
                        assert_eq!(hidden.next_seq, 0);
                        let reply = wait();
                        assert_eq!(reply["rows"], json!([]));
                        assert_eq!(reply["next_seq"], head);
                        send.send(()).unwrap();
                    });
                    // The worker must finish before the writer is released.
                    receive.recv_timeout(Duration::from_secs(2)).unwrap();
                    Ok(())
                })
                .unwrap();
        });
        engine.engage_kill_switch(&caller, "test").unwrap();
        let reply = wait();
        assert_eq!(reply["rows"][0]["key"], "kill_switch");
        assert_eq!(reply["next_seq"], engine.spine().head().seq);
    }

    #[test]
    fn an_admitted_peer_can_stop_the_backend_while_the_spine_is_frozen() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let grant = json!({"jti":"root","parent_jti":null,"tool_scopes":["shell"],
            "reversibility":"reversible","exp_unix":u64::MAX,"cost_cap_micro_usd":10});
        ledger
            .issue_root(serde_json::from_value(grant).unwrap(), 0)
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let service = Service::open(Box::new(backend), ledger, layout, Config::default()).unwrap();
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let _client = UnixStream::connect(socket).unwrap();
        let peer = peer::identify(&listener.accept().unwrap().0).unwrap();
        let invalid = json!({"operator_token":"bad","reason":"test"});
        assert!(service.dispatch(&peer, "kill.engage", invalid).is_err());
        let engine = service.engine();
        let spec = serde_json::from_value(json!({"id":"a","grant_jti":"root",
            "vcpus":1,"memory_bytes":1 << 20,"source":null}))
        .unwrap();
        engine.backend().create(&spec).unwrap();
        let stop = || service.dispatch(&peer, "kill.engage", json!({"reason":"test"}));
        thread::scope(|scope| {
            let worker = engine
                .spine()
                .frozen(|_, _| {
                    let worker = scope.spawn(stop);
                    let start = Instant::now();
                    while !engine.stopped()
                        || !matches!(engine.backend().create(&spec), Err(BackendError::Halted))
                    {
                        assert!(start.elapsed() < Duration::from_secs(5));
                        thread::sleep(Duration::from_millis(5));
                    }
                    assert!(!worker.is_finished());
                    Ok(worker)
                })
                .unwrap();
            assert_eq!(worker.join().unwrap().unwrap()["engaged"], true);
        });
        assert!(engine.kill_switch().unwrap().unwrap().engaged);

        let mut operator = engine.caller(&peer, None).unwrap();
        operator.operator = true;
        engine.release_kill_switch(&operator, "repaired").unwrap();
        assert!(matches!(
            engine.backend().create(&spec),
            Err(BackendError::VmExists(_))
        ));
        let log = engine.layout().spine().join("cold/000001.jsonl");
        let good = fs::read(&log).unwrap();
        fs::write(&log, b"broken").unwrap();
        assert!(engine.spine().reload().is_err());
        assert!(stop().is_err());
        assert!(matches!(
            engine.backend().create(&spec),
            Err(BackendError::Halted)
        ));
        fs::write(&log, good).unwrap();
        engine.spine().reload().unwrap();
        assert!(engine.stopped());
        assert_eq!(stop().unwrap()["engaged"], true);
    }

    #[test]
    fn a_connection_that_has_not_asked_for_the_upgrade_does_not_stop_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("ledger")).unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let layout = Layout::beside(ledger.path());
        let service = Service::open(Box::new(backend), ledger, layout, Config::default()).unwrap();
        // As if another connection had prepared one, and was about to be answered.
        let report = UpgradeReport {
            at_unix_ms: 0,
            from_version: "1".into(),
            to_version: "2".into(),
            binary: "new".into(),
            binary_sha256: Sha256Digest::ZERO,
            backup: "backup".into(),
            state_sha256: Sha256Digest::ZERO,
            reverted: None,
        };
        service.upgrade.set(report).unwrap();
        let server = Server::bind(dir.path().join("s"), service).unwrap();
        let stopping = Arc::clone(&server.stopping);
        let server = server.spawn();
        for _ in 0..3 {
            let mut client = Client::connect(server.path()).unwrap();
            client.call("status", json!({})).unwrap();
            drop(client);
            thread::sleep(Duration::from_millis(100));
            assert!(!stopping.load(Ordering::SeqCst));
        }
        // Control: whoever may stop it can.
        server.stop();
        assert!(stopping.load(Ordering::SeqCst));
        assert!(!dir.path().join("s").exists());
    }
}
