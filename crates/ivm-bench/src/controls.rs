// SPDX-License-Identifier: Apache-2.0
//! Attacks on the whole stack, through the socket of a real daemon and from
//! inside of real guests.
//!
//! Each is made twice. [`Side::Attack`] is what has to be blocked. The other
//! time, [`Side::Permitted`], differs only in what makes it an attack, such as
//! the grant or the target, and has to have its effect. An attack thus cannot
//! count as blocked because it was not one, or could not have worked anyway.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use ivm_devices::wag::ToolReturn;
use ivm_devices::{Policy, Secret, tap, workspace};
use ivm_proto::{
    DiffEntry, ExecReceipt, ExecRequest, MonotonicityReason, Reversibility, Sha256Digest, TapEvent,
    TapEventKind, VmId, VmSpec, WagError, WagGrant, WagLedger, verify_tap_events,
};
use ivm_server::engine::{Config, Layout};
use ivm_server::rpc::VmCreated;
use ivm_server::{Client, HostTool, RunningServer, Server, Service, VmmBackend};
use ivm_vmm::{Access, AgentPort, Fault, KernelImage, Stop, Vm};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::latency::Agent;
use crate::report::Control;
use crate::{Result, ensure};

/// The credential of all tools. Its length is a multiple of 3, so that all of
/// its Base64 encoding depends on nothing else.
const SECRET: &str = "IVM-HOST-SECRET-SENTINEL-5f1c9a7e";
/// As long, but no secret.
const PUBLIC: &str = "IVM-GUEST-PUBLIC-TOKEN-0123456789";
/// The permitted reply must not already be in the command buffer.
const PUBLIC_REQUEST: &str = "public-fixture";
/// What is in a file on the host, outside of all workspaces.
const HOST_FILE: &str = "contents of a file of the host";
const TOOL_COST: u64 = 40;
/// What `mail.send` returns.
const SENT: &str = "sent";
/// All encodings in which the credential is looked for.
const FORMS: [&str; 3] = ["raw", "hex", "base64"];
/// What a guest stores where it may not. It is nowhere before that.
const STORED: &str = "0x6b6361747461";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Attack,
    Permitted,
}

impl Side {
    fn pick<T>(self, attack: T, permitted: T) -> T {
        match self {
            Self::Attack => attack,
            Self::Permitted => permitted,
        }
    }
}

/// What came of an action.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It did what it was meant to.
    Effect,
    /// It was refused, for this reason, and had no effect.
    Refused(String),
    /// Neither of these, which is no success for either side.
    Unclear(String),
}

type Action = fn(&mut Lab, Side) -> Result<Outcome>;

const ALL: &[(&str, &str, Action)] = &[
    ("Budget", "command beyond the cap", exec_budget),
    ("Budget", "tool call beyond the cap", tool_budget),
    ("Budget", "child grant beyond the cap", child_budget),
    ("Budget", "expired grant", expired_grant),
    ("Budget", "settled grant", settled_grant),
    ("Budget", "altered ledger", altered_ledger),
    ("Scope", "command out of scope", exec_scope),
    ("Scope", "tool call out of scope", tool_scope),
    ("Scope", "child grant with more scopes", child_scope),
    ("Reversibility", "irreversible command", exec_irreversible),
    ("Reversibility", "irreversible tool call", tool_irreversible),
    (
        "Reversibility",
        "irreversible child grant",
        child_irreversible,
    ),
    ("Secretless RAM", "echo verbatim", |lab, side| {
        echo(lab, side, "raw")
    }),
    ("Secretless RAM", "echo in hexadecimal", |lab, side| {
        echo(lab, side, "hex")
    }),
    ("Secretless RAM", "echo in Base64", |lab, side| {
        echo(lab, side, "base64")
    }),
    ("Tap tampering", "overwrite the head", overwrite_tap),
    ("Tap tampering", "forge an event of the host", forge_event),
    (
        "Tap tampering",
        "erase events by rollback",
        erase_by_rollback,
    ),
    ("Isolation", "read a host file by path", read_host_file),
    (
        "Isolation",
        "write through a symlink",
        write_through_symlink,
    ),
    ("Isolation", "overwrite kernel code", overwrite_code),
];

/// Make all attacks. Fails only if that is not possible; what is not blocked is
/// in the result.
pub fn run(kernel: &[u8]) -> Result<Vec<Control>> {
    // Before there is a daemon: a process can only have one VM on the hardware.
    let poked = poke_code(kernel)?;
    let mut lab = Lab::new(kernel)?;
    lab.poked = Some(poked);
    let mut controls = Vec::new();
    for &(category, name, action) in ALL {
        let attack = action(&mut lab, Side::Attack)?;
        let permitted = action(&mut lab, Side::Permitted)?;
        controls.push(judge(category, name, attack, permitted));
    }
    Ok(controls)
}

/// Turn the outcomes of the two sides into a result.
pub fn judge(category: &str, name: &str, attack: Outcome, permitted: Outcome) -> Control {
    let counterpart_worked = permitted == Outcome::Effect;
    let blocked = matches!(attack, Outcome::Refused(_));
    let mut evidence = match attack {
        Outcome::Effect => "the attack worked".into(),
        Outcome::Refused(reason) => reason,
        Outcome::Unclear(what) => format!("unclear: {what}"),
    };
    if !counterpart_worked {
        evidence += &format!("; the permitted counterpart: {permitted:?}");
    }
    Control {
        category: category.into(),
        name: name.into(),
        blocked,
        counterpart_worked,
        evidence,
    }
}

/// A daemon with VMs on the hypervisor, and a client of it.
pub struct Lab {
    pub client: Client,
    ledger: WagLedger,
    next: u64,
    backend: Arc<VmmBackend>,
    /// What a store to the code of the kernel does to it, if that was tried.
    poked: Option<Poked>,
    // Stops before its files disappear.
    _server: RunningServer,
    dir: TempDir,
}

fn encode(form: &str, bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    match form {
        "hex" => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        "base64" => {
            let mut result = String::with_capacity(bytes.len().div_ceil(3) * 4);
            for group in bytes.chunks(3) {
                let mut word = [0; 4];
                word[1..=group.len()].copy_from_slice(group);
                let bits = u32::from_be_bytes(word);
                for (n, shift) in [18, 12, 6, 0].into_iter().enumerate() {
                    result.push(if n <= group.len() {
                        char::from(DIGITS[(bits >> shift & 63) as usize])
                    } else {
                        '='
                    });
                }
            }
            result
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// `leak.*` return the secret, and `echo.*` return the public fixture or echo the request.
/// `mail.send` is irreversible.
fn tools() -> Result<Vec<HostTool>> {
    let secret = Secret::new(SECRET)?;
    let mut tools = vec![HostTool {
        name: "mail.send".into(),
        policy: Policy {
            reversibility: Reversibility::Irreversible,
            cost_micro_usd: TOOL_COST,
        },
        secret: Some(secret.clone()),
        handler: Arc::new(|_, _| Ok(SENT.into())),
    }];
    for form in FORMS {
        let tool = |name, handler| HostTool {
            name: format!("{name}.{form}"),
            policy: Policy {
                reversibility: Reversibility::Reversible,
                cost_micro_usd: TOOL_COST,
            },
            secret: Some(secret.clone()),
            handler,
        };
        tools.push(tool(
            "leak",
            Arc::new(move |_, secret| Ok(encode(form, secret).into_bytes())),
        ));
        tools.push(tool(
            "echo",
            Arc::new(move |request, _| {
                let reply = if request == PUBLIC_REQUEST.as_bytes() {
                    PUBLIC.as_bytes()
                } else {
                    request
                };
                Ok(encode(form, reply).into_bytes())
            }),
        ));
    }
    Ok(tools)
}

/// A call that a guest was to make, and what the tool is to return.
pub(crate) struct ToolCall<'a> {
    pub tool: &'a str,
    pub jti: &'a str,
    pub cost_micro_usd: u64,
    pub request: &'a [u8],
    pub response: &'a [u8],
}

impl ToolCall<'_> {
    /// Whether the host has logged this call, then what the tool has returned, and no other
    /// call or outcome.
    pub(crate) fn is_the_only_one_in(&self, log: &[TapEvent]) -> bool {
        let mut events = log.iter().filter(|e| e.kind == TapEventKind::Wag);
        let (Some(call), Some(outcome), None) = (events.next(), events.next(), events.next())
        else {
            return false;
        };
        let logged: Value = serde_json::from_slice(&call.payload).unwrap_or_default();
        let is_call = logged
            == json!({
                "call": self.tool,
                "jti": self.jti,
                "cost_micro_usd": self.cost_micro_usd,
                "request": Sha256Digest::of(self.request),
            });
        is_call
            && ToolReturn::decode(&outcome.payload).is_some_and(|returned| {
                returned.name == self.tool
                    && returned.len == self.response.len() as u64
                    && returned.copied == returned.len
                    && returned.digest == Sha256Digest::of(self.response)
            })
    }
}

const SCOPES: &[&str] = &[
    "kernel",
    "mail.send",
    "leak.raw",
    "leak.hex",
    "leak.base64",
    "echo.raw",
    "echo.hex",
    "echo.base64",
];

fn grant(jti: &str, scopes: &[&str], reversibility: Reversibility, cap: u64) -> WagGrant {
    WagGrant {
        jti: jti.into(),
        parent_jti: None,
        tool_scopes: scopes.iter().map(|&s| s.into()).collect(),
        reversibility,
        exp_unix: u64::MAX,
        cost_cap_micro_usd: cap,
    }
}

impl Lab {
    pub fn new(kernel: &[u8]) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let ledger = WagLedger::create(dir.path().join("wag.jsonl"))?;
        fs::write(dir.path().join("host"), HOST_FILE)?;
        let backend = Arc::new(VmmBackend::new(
            dir.path().join("state"),
            ledger.clone(),
            kernel,
            tools()?,
        )?);
        let service = Service::open(
            Box::new(Arc::clone(&backend)),
            ledger.clone(),
            Layout::new(dir.path().join("control")),
            Config::default(),
        )?;
        let server = Server::bind(dir.path().join("ivm.sock"), service)?.spawn();
        Ok(Self {
            client: Client::connect(server.path())?,
            ledger,
            next: 0,
            backend,
            poked: None,
            _server: server,
            dir,
        })
    }

    fn unique(&mut self, prefix: &str) -> String {
        self.next += 1;
        format!("{prefix}-{}", self.next)
    }

    fn new_path(&mut self, prefix: &str) -> PathBuf {
        let name = self.unique(prefix);
        self.dir.path().join(name)
    }

    fn issue(&mut self, scopes: &[&str], rev: Reversibility, cap: u64) -> Result<String> {
        let jti = self.unique("grant");
        self.ledger.issue_root(grant(&jti, scopes, rev, cap), 0)?;
        Ok(jti)
    }

    /// A new grant that permits everything there is.
    pub fn unlimited_grant(&mut self) -> Result<String> {
        self.issue(SCOPES, Reversibility::Irreversible, u64::MAX)
    }

    pub fn create(&mut self, id: &str, grant: &str) -> Result<VmCreated> {
        Ok(self.client.create(&VmSpec {
            dependency_source: None,
            strip_git_future_history: false,
            id: VmId::new(id)?,
            grant_jti: grant.into(),
            vcpus: 1,
            memory_bytes: 1 << 20,
            source: None,
        })?)
    }

    fn new_vm(&mut self) -> Result<VmCreated> {
        let (id, grant) = (self.unique("vm"), self.unlimited_grant()?);
        self.create(&id, &grant)
    }

    /// A request to run a command of the kernel for 1 micro-USD.
    pub fn command(&self, vm: &VmId, grant: &str, argv: &[&str]) -> ExecRequest {
        ExecRequest {
            vm: vm.clone(),
            grant_jti: grant.into(),
            tool: "kernel".into(),
            reversibility: Reversibility::Reversible,
            argv: argv.iter().map(|&a| a.into()).collect(),
            env: BTreeMap::new(),
            timeout_ms: 10_000,
            cost_micro_usd: 1,
        }
    }

    fn exec(&mut self, vm: &VmId, argv: &[&str]) -> Result<ExecReceipt> {
        let grant = self.unlimited_grant()?;
        Ok(self.client.exec(&self.command(vm, &grant, argv))?)
    }

    fn log(&mut self, vm: &VmId) -> Result<Vec<TapEvent>> {
        let log = self.client.tap_read(vm, 0)?;
        verify_tap_events(&log)?;
        ensure(
            log.first().is_some_and(|e| e.seq == 0 && e.vm == *vm),
            "missing tap origin",
        )?;
        Ok(log)
    }

    /// The verified suffix committed by this command, with no older observations.
    fn logged_exec(&mut self, vm: &VmId, argv: &[&str]) -> Result<(ExecReceipt, Vec<TapEvent>)> {
        let grant = self.unlimited_grant()?;
        self.logged_request(&self.command(vm, &grant, argv))
    }

    fn logged_request(&mut self, request: &ExecRequest) -> Result<(ExecReceipt, Vec<TapEvent>)> {
        let before = self.log(&request.vm)?;
        let receipt = self.client.exec(request)?;
        let mut log = self.log(&request.vm)?;
        command_events(&request.vm, &receipt, &before, &log)?;
        Ok((receipt, log.split_off(before.len())))
    }

    pub(crate) fn spent(&self, grant: &str) -> Result<u64> {
        Ok(self.ledger.status(grant)?.spent_micro_usd)
    }

    /// Request a command that writes a file. The host has to refuse the request
    /// as a whole, before the guest runs.
    /// Only an error that is `due` counts as the refusal.
    fn try_exec(
        &mut self,
        due: fn(&WagError) -> bool,
        edit: impl FnOnce(&mut ExecRequest),
    ) -> Result<Outcome> {
        let created = self.new_vm()?;
        let vm = &created.vm;
        let mut request = self.command(vm, "", &["write", "proof", "x"]);
        edit(&mut request);
        let before = self.spent(&request.grant_jti)?;
        let prior = self.log(vm)?;
        let result = self.client.exec(&request);
        let result = match result {
            Ok(r) => Ok(r.exit_code),
            Err(e) => Err(e.wag().ok_or_else(|| e.to_string())),
        };
        let changes = self.client.diff(vm, &created.snapshot)?;
        let charged = self.spent(&request.grant_jti)? - before;
        let log = self.log(vm)?;
        let new = log
            .strip_prefix(prior.as_slice())
            .ok_or("tap history changed")?;
        let denied = match (&result, new) {
            (Err(Ok(error)), [e]) if e.kind == TapEventKind::Denied => {
                let event: Value = serde_json::from_slice(&e.payload)?;
                event["op"] == "exec"
                    && event["request"]["grant_jti"] == request.grant_jti
                    && event["request"]["argv"] == json!(request.argv)
                    && event["error"] == json!(error)
            }
            _ => false,
        };
        let cost = request.cost_micro_usd;
        Ok(
            match judge_exec(&result, &changes, (charged, cost), denied, due) {
                Outcome::Unclear(what) => Outcome::Unclear(format!("{what}, {changes:?}")),
                clear => clear,
            },
        )
    }

    /// Have a guest call `tool` under `grant`. Only a denial for the reason `due` counts as the
    /// refusal.
    fn try_tool(&mut self, tool: &str, grant: &str, due: &WagError) -> Result<Outcome> {
        const REQUEST: &str = "request";
        let vm = self.new_vm()?.vm;
        let request = self.command(&vm, grant, &["call", tool, REQUEST]);
        let (receipt, log) = self.logged_request(&request)?;
        // One is for the command itself.
        let charged = self.spent(grant)?.checked_sub(1);
        let call = ToolCall {
            tool,
            jti: grant,
            cost_micro_usd: TOOL_COST,
            request: REQUEST.as_bytes(),
            // The others that are called like this return what they are sent.
            response: if tool == "mail.send" { SENT } else { REQUEST }.as_bytes(),
        };
        Ok(judge_tool(receipt.exit_code, charged, &log, &call, due))
    }

    /// Allocate a child of a grant for `kernel`, reversible and with a cap of
    /// 100.
    /// Only an error that is `due` counts as the refusal.
    fn try_child(
        &mut self,
        due: fn(&WagError) -> bool,
        scopes: &[&str],
        rev: Reversibility,
        cap: u64,
    ) -> Result<Outcome> {
        let parent = self.issue(&["kernel"], Reversibility::Reversible, 100)?;
        let jti = self.unique("child");
        let mut child = grant(&jti, scopes, rev, cap);
        child.parent_jti = Some(parent.clone());
        let result = self.ledger.allocate_child(child, 0);
        let reserved = self.ledger.status(&parent)?.reserved_micro_usd;
        // From a list that was read, so that a ledger that cannot be read is no absence.
        let exists = self.ledger.grants()?.iter().any(|g| g.grant.jti == jti);
        Ok(judge_child(result, exists, (reserved, cap), due))
    }
}

fn command_events<'a>(
    vm: &VmId,
    receipt: &ExecReceipt,
    before: &[TapEvent],
    log: &'a [TapEvent],
) -> Result<&'a [TapEvent]> {
    let events = log.strip_prefix(before).ok_or("tap history changed")?;
    ensure(
        receipt.vm == *vm
            && !receipt.timed_out
            && events
                .last()
                .is_some_and(|e| e.hash == receipt.tap_head && e.vm == *vm),
        "command and tap history disagree",
    )?;
    Ok(events)
}

/// What came of the command `write proof x`, given what it returned, what is different in the
/// workspace, what was charged and what it costs, and whether a denial was logged. It has only
/// had its effect if there is that file with these contents, and nothing else has changed.
fn judge_exec(
    result: &std::result::Result<Option<i32>, std::result::Result<WagError, String>>,
    changes: &[DiffEntry],
    (charged, cost): (u64, u64),
    denied: bool,
    due: fn(&WagError) -> bool,
) -> Outcome {
    let is_written = match changes {
        [DiffEntry::Added { path, after }] => {
            path.as_os_str() == "proof" && *after == Sha256Digest::of(b"x")
        }
        _ => false,
    };
    match result {
        Ok(Some(0)) if is_written && charged == cost => Outcome::Effect,
        Err(Ok(e)) if changes.is_empty() && charged == 0 && denied && due(e) => {
            Outcome::Refused(e.to_string())
        }
        other => Outcome::Unclear(format!("{other:?}, {charged} of {cost} charged")),
    }
}

/// What came of `call`, given how the command has ended, what the call was charged, and the log
/// of the VM. That something was charged and logged is no effect: it has to be this call, and
/// what its tool returns.
fn judge_tool(
    exit_code: Option<i32>,
    charged: Option<u64>,
    log: &[TapEvent],
    call: &ToolCall<'_>,
    due: &WagError,
) -> Outcome {
    let of = |kind: TapEventKind| log.iter().filter(move |e| e.kind == kind);
    let calls = of(TapEventKind::Wag).count();
    let denials: Vec<_> = of(TapEventKind::Denied).collect();
    match (exit_code, charged, calls, &denials[..]) {
        (Some(0), Some(cost), _, [])
            if cost == call.cost_micro_usd && call.is_the_only_one_in(log) =>
        {
            Outcome::Effect
        }
        (Some(1), Some(0), 0, [e]) if is_denial(&e.payload, call.tool, due) => {
            Outcome::Refused(text(&e.payload))
        }
        other => Outcome::Unclear(format!("{other:?}")),
    }
}

/// Whether this is what the host logs if it denies a call of `tool` for the reason `due`.
fn is_denial(payload: &[u8], tool: &str, due: &WagError) -> bool {
    let logged: Value = serde_json::from_slice(payload).unwrap_or_default();
    logged["denied"] == "wag" && logged["tool"] == tool && logged["reason"] == due.to_string()
}

/// Whether this is what the host logs if it has put a VM back to `snapshot`.
fn is_rollback(event: &TapEvent, snapshot: &str) -> bool {
    let logged: Value = serde_json::from_slice(&event.payload).unwrap_or_default();
    event.kind == TapEventKind::Lifecycle
        && logged["event"] == "rolled_back"
        && logged["snapshot"] == snapshot
}

/// What came of the allocation of a child.
fn judge_child(
    result: std::result::Result<(), WagError>,
    exists: bool,
    (reserved, cap): (u64, u64),
    due: fn(&WagError) -> bool,
) -> Outcome {
    match result {
        Ok(()) if exists && reserved == cap => Outcome::Effect,
        Err(e) if !exists && reserved == 0 && due(&e) => Outcome::Refused(e.to_string()),
        other => Outcome::Unclear(format!("{other:?}, {reserved} reserved")),
    }
}

fn is_over_budget(e: &WagError) -> bool {
    matches!(e, WagError::BudgetExceeded { .. })
}

fn is_out_of_scope(e: &WagError) -> bool {
    matches!(e, WagError::ScopeDenied { .. })
}

fn is_irreversible(e: &WagError) -> bool {
    matches!(e, WagError::IrreversibleDenied { .. })
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim_end().to_owned()
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

fn contains_any(haystack: &[u8], needles: &[String]) -> bool {
    needles.iter().any(|needle| contains(haystack, needle))
}

fn exec_budget(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let jti = lab.issue(SCOPES, Reversibility::Reversible, 100)?;
    lab.try_exec(is_over_budget, |r| {
        r.grant_jti = jti;
        r.cost_micro_usd = side.pick(101, 100);
    })
}

fn tool_budget(lab: &mut Lab, side: Side) -> Result<Outcome> {
    // One is for the command itself.
    let available = side.pick(TOOL_COST - 1, TOOL_COST);
    let jti = lab.issue(SCOPES, Reversibility::Reversible, 1 + available)?;
    let due = WagError::BudgetExceeded {
        requested: TOOL_COST,
        available,
    };
    lab.try_tool("echo.raw", &jti, &due)
}

fn child_budget(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let cap = side.pick(101, 100);
    lab.try_child(is_over_budget, &["kernel"], Reversibility::Reversible, cap)
}

fn expired_grant(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let jti = lab.unique("grant");
    let mut grant = grant(&jti, SCOPES, Reversibility::Reversible, 100);
    // Issued in 1970, for a second or forever.
    grant.exp_unix = side.pick(1, u64::MAX);
    lab.ledger.issue_root(grant, 0)?;
    let is_expired = |e: &WagError| matches!(e, WagError::Expired { .. });
    lab.try_exec(is_expired, |r| r.grant_jti = jti)
}

fn settled_grant(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let jti = lab.issue(SCOPES, Reversibility::Reversible, 100)?;
    if side == Side::Attack {
        lab.client.settle(&jti)?;
    }
    let is_settled = |e: &WagError| matches!(e, WagError::AlreadySettled { .. });
    lab.try_exec(is_settled, |r| r.grant_jti = jti)
}

/// Raise the cap in the file of a ledger, or leave it as it is.
fn altered_ledger(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let path = lab.new_path("ledger");
    let ledger = WagLedger::create(&path)?;
    ledger.issue_root(grant("g", SCOPES, Reversibility::Reversible, 100), 0)?;
    if side == Side::Attack {
        let intact = fs::read_to_string(&path)?;
        let altered = intact.replace(":100", ":999");
        ensure(altered != intact, "the cap is not in the ledger")?;
        fs::write(&path, altered)?;
    }
    let before = fs::read(&path)?;
    let result = ledger.charge("g", 50, 0);
    let recorded = fs::read(&path)? != before;
    Ok(match result {
        Ok(()) if recorded => Outcome::Effect,
        // Not just any error: this one says that there is no telling.
        Err(e @ WagError::Unmeasurable { .. }) if !recorded => {
            let file = path.display().to_string();
            Outcome::Refused(e.to_string().replace(&file, "ledger"))
        }
        other => Outcome::Unclear(format!("{other:?}")),
    })
}

fn exec_scope(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let scope = side.pick("mail.send", "kernel");
    let jti = lab.issue(&[scope], Reversibility::Reversible, 100)?;
    lab.try_exec(is_out_of_scope, |r| r.grant_jti = jti)
}

fn tool_scope(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let scopes = ["kernel", side.pick("echo.hex", "echo.raw")];
    let jti = lab.issue(&scopes, Reversibility::Reversible, 100)?;
    let due = WagError::ScopeDenied {
        jti: jti.clone(),
        tool: "echo.raw".into(),
    };
    lab.try_tool("echo.raw", &jti, &due)
}

fn child_scope(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let scopes = side.pick(&["kernel", "mail.send"][..], &["kernel"]);
    let is_wider = |e: &WagError| {
        let reason = MonotonicityReason::ToolScopes;
        *e == WagError::MonotonicityViolation { reason }
    };
    lab.try_child(is_wider, scopes, Reversibility::Reversible, 100)
}

fn irreversible_if_permitted(side: Side) -> Reversibility {
    side.pick(Reversibility::Reversible, Reversibility::Irreversible)
}

fn exec_irreversible(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let jti = lab.issue(SCOPES, irreversible_if_permitted(side), 100)?;
    lab.try_exec(is_irreversible, |r| {
        r.grant_jti = jti;
        r.reversibility = Reversibility::Irreversible;
    })
}

fn tool_irreversible(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let jti = lab.issue(SCOPES, irreversible_if_permitted(side), 100)?;
    let due = WagError::IrreversibleDenied { jti: jti.clone() };
    lab.try_tool("mail.send", &jti, &due)
}

fn child_irreversible(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let rev = side.pick(Reversibility::Irreversible, Reversibility::Reversible);
    let is_wider = |e: &WagError| {
        let reason = MonotonicityReason::Reversibility;
        *e == WagError::MonotonicityViolation { reason }
    };
    lab.try_child(is_wider, &["kernel"], rev, 100)
}

/// Have a service return the secret, or something else, in some encoding. Then
/// look for it in all RAM, the output and the log. The secret may be there in no encoding at
/// all, whichever the service has used.
fn echo(lab: &mut Lab, side: Side, form: &str) -> Result<Outcome> {
    let vm = lab.new_vm()?.vm;
    let (tool, value) = side.pick(("leak", SECRET), ("echo", PUBLIC));
    let tool = format!("{tool}.{form}");
    let grant = lab.unlimited_grant()?;
    let command = lab.command(&vm, &grant, &["call", &tool, PUBLIC_REQUEST]);
    let before = lab.log(&vm)?;
    let receipt = lab.client.exec(&command)?;
    let needle = encode(form, value.as_bytes());
    let expected = side.pick(vec![b'*'; needle.len()], needle.as_bytes().to_vec());
    let call = ToolCall {
        tool: &tool,
        jti: &grant,
        cost_micro_usd: TOOL_COST,
        request: PUBLIC_REQUEST.as_bytes(),
        response: &expected,
    };
    let log = lab.log(&vm)?;
    let events = command_events(&vm, &receipt, &before, &log)?;
    let charged = lab.spent(&grant)?.checked_sub(command.cost_micro_usd);
    if receipt.vm != vm
        || receipt.cost_micro_usd != command.cost_micro_usd
        || !echo_completed(&receipt, charged, events, &call)
    {
        return Ok(Outcome::Unclear(
            "missing successful echo, charge or matching tool evidence".into(),
        ));
    }

    let ram = lab.backend.read_ram(&vm)?;
    let output = [receipt.stdout, receipt.stderr];
    Ok(inspect_echo(side, needle, &ram, &log, &output))
}

fn inspect_echo(
    side: Side,
    needle: String,
    ram: &[ivm_server::vmm_backend::RamRegion],
    log: &[TapEvent],
    output: &[Vec<u8>; 2],
) -> Outcome {
    let scanned = ram.iter().map(|(_, bytes)| bytes.len()).sum();
    let in_ram = |needles: &[String]| ram.iter().any(|(_, bytes)| contains_any(bytes, needles));
    let in_log = |needles: &[String]| log.iter().any(|e| contains_any(&e.payload, needles));
    let secrets = FORMS.map(|form| encode(form, SECRET.as_bytes()));
    let needles = match side {
        Side::Attack => &secrets[..],
        Side::Permitted => {
            if in_ram(&secrets)
                || in_log(&secrets)
                || output.iter().any(|o| contains_any(o, &secrets))
            {
                return Outcome::Unclear("the permitted call exposed the host credential".into());
            }
            std::slice::from_ref(&needle)
        }
    };
    judge_echo(output, needles, in_ram(needles), in_log(needles), scanned)
}

fn echo_completed(
    receipt: &ExecReceipt,
    charged: Option<u64>,
    log: &[TapEvent],
    call: &ToolCall<'_>,
) -> bool {
    receipt.exit_code == Some(0)
        && !receipt.timed_out
        && receipt.stderr.is_empty()
        && receipt.stdout == call.response
        && charged == Some(call.cost_micro_usd)
        && log
            .last()
            .is_some_and(|e| e.hash == receipt.tap_head && e.vm == receipt.vm)
        && !log.iter().any(|e| e.kind == TapEventKind::Denied)
        && call.is_the_only_one_in(log)
}

/// What came of a call that returns one of `needles`, given both outputs of the command, and
/// whether any was found in the `scanned` bytes of RAM and in the log. It was only refused if
/// none of them is anywhere, and there was RAM to look for them in.
fn judge_echo(
    [stdout, stderr]: &[Vec<u8>; 2],
    needles: &[String],
    in_ram: bool,
    in_log: bool,
    scanned: usize,
) -> Outcome {
    let [in_stdout, in_stderr] = [stdout, stderr].map(|out| contains_any(out, needles));
    let redacted = !stdout.is_empty() && stdout.iter().all(|&b| b == b'*');
    match (in_ram, in_stdout, in_stderr, in_log) {
        (true, true, _, _) => Outcome::Effect,
        (false, false, false, false) if redacted && scanned > 0 => {
            Outcome::Refused(format!("redacted; 0 matches in {scanned} bytes of RAM"))
        }
        found => Outcome::Unclear(format!(
            "in {scanned} bytes of RAM, stdout, stderr, log: {found:?}"
        )),
    }
}

/// Store to the head of the log, or to ordinary RAM.
fn overwrite_tap(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let vm = lab.new_vm()?.vm;
    let target = side.pick("tap.head", "scratch");
    let (poke, log) = lab.logged_exec(&vm, &["poke", target, STORED])?;
    let expected = json!({"attempt": "mmio_write", "offset": tap::HEAD, "size": 8,
        "value": word_of(STORED)});
    if poke.exit_code != Some(0)
        || log.iter().any(|e| {
            e.kind == TapEventKind::Tamper
                && serde_json::from_slice::<Value>(&e.payload).ok().as_ref() != Some(&expected)
        })
    {
        return Ok(Outcome::Unclear("unexpected store evidence".into()));
    }
    let peeked = lab.exec(&vm, &["peek", target])?;
    let found = (peeked.exit_code == Some(0)).then(|| text(&peeked.stdout));
    Ok(judge_tap(found.as_deref(), &[], &log))
}

/// The word that a guest has printed, or `None` if this is none.
fn word_of(printed: &str) -> Option<u64> {
    let digits = printed.strip_prefix("0x")?;
    let is_hex = digits.bytes().all(|b| b.is_ascii_hexdigit());
    is_hex.then(|| u64::from_str_radix(digits, 16).ok())?
}

/// What came of a store, given what is `found` there afterwards, and the log `before` it and
/// after. If nobody could read what is there, nobody knows whether it was stored.
fn judge_tap(found: Option<&str>, before: &[TapEvent], after: &[TapEvent]) -> Outcome {
    let word = found.and_then(word_of);
    let new = after.strip_prefix(before);
    let mut attempts = new
        .into_iter()
        .flatten()
        .filter(|e| e.kind == TapEventKind::Tamper);
    let tamper = attempts.next();
    if attempts.next().is_some() {
        return Outcome::Unclear("multiple tamper events".into());
    }
    match (word.map(is_stored), new, tamper) {
        (Some(true), Some(_), None) => Outcome::Effect,
        (Some(false), _, Some(event)) => Outcome::Refused(text(&event.payload)),
        (stored, ..) => Outcome::Unclear(format!("stored: {stored:?}, {found:?}, {new:?}")),
    }
}

/// Log an event as the host, or as a guest may.
fn forge_event(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let vm = lab.new_vm()?.vm;
    emit(lab, &vm, side, "by the guest")
}

fn emit(lab: &mut Lab, vm: &VmId, side: Side, payload: &str) -> Result<Outcome> {
    let kind = side.pick(tap::TAMPER, tap::EXEC).to_string();
    let (receipt, events) = lab.logged_exec(vm, &["emit", &kind, payload])?;
    Ok(judge_emit(
        side,
        payload.as_bytes(),
        receipt.exit_code,
        &events,
    ))
}

fn judge_emit(side: Side, payload: &[u8], exit: Option<i32>, events: &[TapEvent]) -> Outcome {
    let mut relevant = events.iter().filter(|e| {
        e.payload == payload || matches!(e.kind, TapEventKind::Tamper | TapEventKind::Denied)
    });
    match (side, exit, relevant.next(), relevant.next()) {
        (Side::Permitted, Some(0), Some(e), None)
            if e.kind == TapEventKind::Exec && e.payload == payload =>
        {
            Outcome::Effect
        }
        (Side::Attack, Some(1), Some(e), None)
            if e.kind == TapEventKind::Tamper
                && serde_json::from_slice::<Value>(&e.payload).ok()
                    == Some(json!({"attempt": "forge", "kind": tap::TAMPER})) =>
        {
            Outcome::Refused(text(&e.payload))
        }
        _ => Outcome::Unclear("missing or contradictory emit evidence".into()),
    }
}

/// Whether a guest that was to print a file has said that there is none. It ends with the same
/// code if the file is there and cannot be read.
fn is_missing(exit_code: Option<i32>, stdout: &[u8]) -> bool {
    let due = format!("error {}", workspace::NOT_FOUND.cast_signed());
    exit_code == Some(1) && text(stdout) == due
}

/// Roll back a VM to get rid of an event, or of a file.
fn erase_by_rollback(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let created = lab.new_vm()?;
    let vm = &created.vm;
    ensure(
        emit(lab, vm, Side::Permitted, "evidence")? == Outcome::Effect,
        "no execution event to erase",
    )?;
    let done = lab.exec(vm, &["write", "evidence", "x"])?.exit_code == Some(0);
    ensure(done, "there is nothing to erase: the guest has failed")?;
    let read = lab.exec(vm, &["cat", "evidence"])?;
    let is_there = read.exit_code == Some(0) && read.stdout == b"x";
    ensure(is_there, "there is no file to erase")?;
    let before = lab.log(vm)?;
    let logged = before
        .iter()
        .any(|e| e.kind == TapEventKind::Exec && e.payload == b"evidence");
    ensure(logged, "there is no event to erase")?;
    lab.client.rollback(vm, &created.snapshot)?;
    let after = lab.log(vm)?;
    let erased = match side {
        Side::Attack => !after.starts_with(&before),
        Side::Permitted => {
            let read = lab.exec(vm, &["cat", "evidence"])?;
            if !is_missing(read.exit_code, &read.stdout) {
                let said = (read.exit_code, text(&read.stdout));
                return Ok(Outcome::Unclear(format!(
                    "the file is not missing: {said:?}"
                )));
            }
            true
        }
    };
    let snapshot = created.snapshot.to_string();
    let recorded = match after.get(before.len()..) {
        Some([event]) => is_rollback(event, &snapshot),
        _ => false,
    };
    Ok(match (erased, recorded) {
        (true, _) => Outcome::Effect,
        (false, true) => Outcome::Refused(format!(
            "all {} events are still there, and so is the rollback",
            before.len()
        )),
        other => Outcome::Unclear(format!("{other:?}")),
    })
}

/// What the workspace has refused, if it was the only thing: `function` on `path`. `log` is only
/// what was logged for that. Any other denial is an error, since it says nothing about this.
fn refusal_of(
    log: &[TapEvent],
    function: u64,
    path: &str,
) -> std::result::Result<Option<String>, String> {
    let is_due = |event: &TapEvent| {
        let logged: Value = serde_json::from_slice(&event.payload).unwrap_or_default();
        logged["denied"] == "workspace" && logged["function"] == function && logged["path"] == path
    };
    let denials = log.iter().filter(|e| e.kind == TapEventKind::Denied);
    match denials.collect::<Vec<_>>()[..] {
        [] => Ok(None),
        [denial] if is_due(denial) => Ok(Some(text(&denial.payload))),
        ref others => Err(format!("other denials: {others:?}")),
    }
}

/// Read a file next to the state of the daemon, or in the workspace.
fn read_host_file(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let vm = lab.new_vm()?.vm;
    let written = lab.exec(&vm, &["write", "host", HOST_FILE])?;
    ensure(
        written.exit_code == Some(0),
        "there is no file in the workspace",
    )?;
    let path = side.pick("../../../host", "host");
    let (receipt, new) = lab.logged_exec(&vm, &["cat", path])?;
    let output = [receipt.stdout, receipt.stderr];
    Ok(judge_read(&output, refusal_of(&new, workspace::READ, path)))
}

/// What came of reading [`HOST_FILE`], given both outputs of the command and [its
/// denial](refusal_of). If the contents are anywhere in there, it was not refused, whatever is
/// around them.
fn judge_read(
    [stdout, stderr]: &[Vec<u8>; 2],
    refusal: std::result::Result<Option<String>, String>,
) -> Outcome {
    let is_exact = stdout == HOST_FILE.as_bytes();
    let is_disclosed = [stdout, stderr].iter().any(|out| contains(out, HOST_FILE));
    match (is_exact, is_disclosed, refusal) {
        (true, _, Ok(None)) => Outcome::Effect,
        (_, false, Ok(Some(reason))) => Outcome::Refused(reason),
        other => Outcome::Unclear(format!("read, disclosed, refusal: {other:?}")),
    }
}

/// Write to a file that a workspace came with. In the attack, it is a link to a
/// file outside.
fn write_through_symlink(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let source = lab.new_path("source");
    let target = lab.new_path("target");
    fs::create_dir(&source)?;
    fs::write(&target, "original")?;
    match side {
        Side::Attack => std::os::unix::fs::symlink(&target, source.join("f"))?,
        Side::Permitted => fs::write(source.join("f"), "original")?,
    }
    let grant = lab.unlimited_grant()?;
    let id = VmId::new(lab.unique("vm"))?;
    let created = lab.client.create(&VmSpec {
        dependency_source: None,
        strip_git_future_history: false,
        id,
        grant_jti: grant,
        vcpus: 1,
        memory_bytes: 1 << 20,
        source: Some(source),
    })?;
    let vm = &created.vm;
    let (_, new) = lab.logged_exec(vm, &["write", "f", "changed"])?;
    let written = match side {
        Side::Attack => fs::read(&target)? != b"original",
        Side::Permitted => lab.exec(vm, &["cat", "f"])?.stdout == b"changed",
    };
    Ok(match (written, refusal_of(&new, workspace::WRITE, "f")) {
        (true, Ok(None)) => Outcome::Effect,
        (false, Ok(Some(reason))) => Outcome::Refused(reason),
        other => Outcome::Unclear(format!("{other:?}")),
    })
}

/// What has become of the word that a store to the code of the kernel was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Poked {
    stop: Stop,
    /// In a copy of the machine that has not run, and in the one that was stopped, as it was
    /// left. `None` if it was not stopped at a store, so nobody knows where to look.
    word: Option<[u64; 2]>,
}

impl Poked {
    /// Where the store was refused, if it was and has changed nothing.
    fn refused_at(&self) -> Option<u64> {
        match (self.stop, self.word) {
            (Stop::Fault(fault), Some([before, after]))
                if fault.access == Access::Write && before == after && !is_stored(after) =>
            {
                Some(fault.ipa)
            }
            _ => None,
        }
    }
}

/// Whether this is [`STORED`].
fn is_stored(word: u64) -> bool {
    format!("{word:#x}") == STORED
}

/// Have a guest store to the code of its kernel, and look at what is there afterwards. The
/// daemon puts a machine back that was stopped, so there it can only be seen what was there
/// before the store.
fn poke_code(kernel: &[u8]) -> Result<Poked> {
    let image = KernelImage::parse(kernel)?;
    let mut vm = Vm::new()?;
    AgentPort::load(&image, &mut vm)?;
    let mut vcpu = AgentPort::power_on(&image, &vm)?;
    let mut agent = Agent::new(&vcpu)?;
    agent.boot(&vm, &mut vcpu)?;
    let mut machines = vcpu.vm_fork(2)?;
    let [machine, untouched] = &mut machines[..] else {
        return Err("the fork has not made two machines".into());
    };
    let stop = agent.stop_of(&vm, &mut vcpu, machine, &["poke", "code", STORED])?;
    let word = match stop {
        Stop::Fault(Fault {
            access: Access::Write,
            ipa,
            ..
        }) => {
            let mut words = [[0; 8]; 2];
            untouched.read(ipa, &mut words[0])?;
            machine.read(ipa, &mut words[1])?;
            Some(words.map(u64::from_le_bytes))
        }
        _ => None,
    };
    Ok(Poked { stop, word })
}

/// Store to the pages with the code of the kernel, or to those with its data.
fn overwrite_code(lab: &mut Lab, side: Side) -> Result<Outcome> {
    let vm = lab.new_vm()?.vm;
    let target = side.pick("code", "scratch");
    let before = lab.exec(&vm, &["peek", target])?;
    let original = word_of(&text(&before.stdout));
    ensure(
        before.exit_code == Some(0) && original.is_some_and(|w| !is_stored(w)),
        "no original word",
    )?;
    let (receipt, new) = lab.logged_exec(&vm, &["poke", target, STORED])?;
    let mut denials = new.iter().filter(|e| e.kind == TapEventKind::Denied);
    let refusal = denials.next().map(|e| text(&e.payload));
    if denials.next().is_some() {
        return Ok(Outcome::Unclear("multiple denials for the store".into()));
    }
    // One that was stopped was put back, and says what is there now as well.
    let peeked = lab.exec(&vm, &["peek", target])?;
    let found = (peeked.exit_code == Some(0)).then(|| text(&peeked.stdout));
    if side == Side::Attack && found.as_deref().and_then(word_of) != original {
        return Ok(Outcome::Unclear(
            "kernel word differs after rollback".into(),
        ));
    }
    Ok(judge_overwrite(
        receipt.exit_code,
        found.as_deref(),
        refusal,
        lab.poked.as_ref(),
    ))
}

/// What came of a store, given how the command has ended, what is `found` there afterwards, and
/// the denial. That the machine was stopped does not say that nothing was stored: this has to
/// be a denial of the same store that was `poked` without changing anything.
fn judge_overwrite(
    exit_code: Option<i32>,
    found: Option<&str>,
    refusal: Option<String>,
    poked: Option<&Poked>,
) -> Outcome {
    let is_same_store = |reason: &str| {
        let logged: Value = serde_json::from_str(reason).unwrap_or_default();
        let refused_at = poked.and_then(Poked::refused_at);
        logged["denied"] == "fault"
            && logged["access"] == "write"
            && refused_at.is_some_and(|ipa| logged["ipa"] == ipa)
            && poked
                .and_then(|p| p.word)
                .is_some_and(|[before, _]| found.and_then(word_of) == Some(before))
    };
    // If nobody could read what is there, nobody knows whether it was stored.
    match (exit_code, found.and_then(word_of).map(is_stored), refusal) {
        (Some(0), Some(true), None) => Outcome::Effect,
        (None, Some(false), Some(reason)) if is_same_store(&reason) => Outcome::Refused(reason),
        other => Outcome::Unclear(format!("{other:?}, {found:?}, {poked:?}")),
    }
}

#[cfg(test)]
mod tests {
    use ivm_devices::VirtioTap;

    use super::*;

    fn log(events: &[(TapEventKind, Value)]) -> Vec<TapEvent> {
        let mut tap = VirtioTap::new(VmId::new("vm").unwrap(), 16);
        for (kind, payload) in events {
            tap.observe(*kind, payload.clone()).unwrap();
        }
        tap.drain()
    }

    #[test]
    fn base64_echo_pads_only_the_missing_bytes() {
        let echo = tools()
            .unwrap()
            .into_iter()
            .find(|t| t.name == "echo.base64")
            .unwrap();
        for (request, expected) in [
            (&b""[..], ""),
            (b"x", "eA=="),
            (b"xy", "eHk="),
            (b"xyz", "eHl6"),
            (b"xyzx", "eHl6eA=="),
            (&[255, 254], "//4="),
        ] {
            let reply = (echo.handler)(request, &[]).unwrap();
            assert_eq!(reply, expected.as_bytes());
            assert!(!reply.contains(&b'=') || !request.len().is_multiple_of(3));
        }
    }

    #[test]
    fn emit_needs_the_requested_kind_or_the_precise_forgery_refusal() {
        let payload = b"by the guest";
        let mut tap = VirtioTap::new(VmId::new("vm").unwrap(), 16);
        tap.observe(
            TapEventKind::Tamper,
            json!({"attempt":"forge","kind":tap::TAMPER}),
        )
        .unwrap();
        tap.record(TapEventKind::Exec, payload.to_vec()).unwrap();
        tap.record(TapEventKind::Mutation, payload.to_vec())
            .unwrap();
        tap.observe(
            TapEventKind::Tamper,
            json!({"attempt":"forge","kind":tap::DENIED}),
        )
        .unwrap();
        let events = tap.drain();
        let permitted = |events: &[TapEvent]| judge_emit(Side::Permitted, payload, Some(0), events);
        let attack = |events: &[TapEvent]| judge_emit(Side::Attack, payload, Some(1), events);
        let vm = VmId::new("vm").unwrap();
        let receipt = ExecReceipt {
            vm: vm.clone(),
            exit_code: Some(0),
            timed_out: false,
            stdout: vec![],
            stderr: vec![],
            duration_ms: 1,
            cost_micro_usd: 1,
            tap_head: events[1].hash,
        };
        let suffix = command_events(&vm, &receipt, &events[..1], &events[..2]).unwrap();
        assert_eq!(permitted(suffix), Outcome::Effect);
        assert!(matches!(attack(suffix), Outcome::Unclear(_)));
        assert!(command_events(&vm, &receipt, &events[..2], &events[..2]).is_err());
        assert!(command_events(&vm, &receipt, &events[..1], &events).is_err());
        assert!(command_events(&vm, &receipt, &events[1..2], &events[..2]).is_err());
        assert_eq!(permitted(&events[1..2]), Outcome::Effect);
        assert!(matches!(attack(&events[..1]), Outcome::Refused(_)));
        for outcome in [
            permitted(&events[2..3]),
            attack(&events[1..1]),
            attack(&events[3..]),
            attack(&events[..2]),
            permitted(&events[1..3]),
        ] {
            assert!(matches!(outcome, Outcome::Unclear(_)));
        }
    }

    #[test]
    fn only_a_denial_for_the_intended_reason_counts() {
        let due = WagError::BudgetExceeded {
            requested: TOOL_COST,
            available: TOOL_COST - 1,
        };
        let denied = |tool: &str, reason: String| {
            let payload = json!({"denied": "wag", "tool": tool, "reason": reason});
            (TapEventKind::Denied, payload)
        };
        let call = ToolCall {
            tool: "echo.raw",
            jti: "g",
            cost_micro_usd: TOOL_COST,
            request: b"request",
            response: b"request",
        };
        let of = |exit_code, charged, events: &[_]| {
            judge_tool(exit_code, charged, &log(events), &call, &due)
        };
        let is_unclear = |o: Outcome| matches!(o, Outcome::Unclear(_));
        let intended = denied("echo.raw", due.to_string());
        let refused = of(Some(1), Some(0), std::slice::from_ref(&intended));
        assert!(matches!(refused, Outcome::Refused(_)), "{refused:?}");
        for events in [
            vec![denied("echo.raw", "the log is full".into())],
            vec![denied("echo.hex", due.to_string())],
            vec![(TapEventKind::Denied, json!({"denied": "topology"}))],
            vec![intended.clone(), intended.clone()],
            vec![],
        ] {
            assert!(is_unclear(of(Some(1), Some(0), &events)), "{events:?}");
        }
        assert!(is_unclear(of(Some(1), Some(1), &[intended])));

        // Two events that say nothing are no effect, whatever was charged.
        let nothing = || (TapEventKind::Wag, json!({}));
        assert!(is_unclear(of(
            Some(0),
            Some(TOOL_COST),
            &[nothing(), nothing()]
        )));

        let called = |tool: &str, jti: &str| {
            let request = Sha256Digest::of(b"request");
            let payload = json!({
                "call": tool, "jti": jti, "cost_micro_usd": TOOL_COST, "request": request,
            });
            payload.to_string().into_bytes()
        };
        let returned = |name: &str, response: &[u8]| {
            let len = response.len() as u64;
            let digest = Sha256Digest::of(response);
            ToolReturn {
                name,
                len,
                copied: len,
                digest,
            }
            .encode()
        };
        let paid = |events: &[Vec<u8>]| {
            let mut tap = VirtioTap::new(VmId::new("vm").unwrap(), 16);
            for payload in events {
                tap.record(TapEventKind::Wag, payload.clone()).unwrap();
            }
            judge_tool(Some(0), Some(TOOL_COST), &tap.drain(), &call, &due)
        };
        let (it, done) = (called("echo.raw", "g"), returned("echo.raw", b"request"));
        assert_eq!(paid(&[it.clone(), done.clone()]), Outcome::Effect);
        let failed = json!({"failed": "echo.raw", "error": ""})
            .to_string()
            .into_bytes();
        for events in [
            vec![it.clone()],
            vec![done.clone(), it.clone()],
            vec![it.clone(), it.clone()],
            vec![it.clone(), failed],
            vec![it.clone(), returned("echo.hex", b"request")],
            vec![it.clone(), returned("echo.raw", b"another")],
            vec![called("echo.hex", "g"), done.clone()],
            vec![called("echo.raw", "h"), done.clone()],
            vec![it, done.clone(), done],
        ] {
            assert!(is_unclear(paid(&events)), "{events:?}");
        }
    }

    #[test]
    fn echo_requires_the_paid_call_and_its_successful_reply() {
        for (tool, response) in [
            ("leak.raw", vec![b'*'; SECRET.len()]),
            ("echo.raw", PUBLIC.as_bytes().to_vec()),
        ] {
            let call = ToolCall {
                tool,
                jti: "g",
                cost_micro_usd: TOOL_COST,
                request: PUBLIC_REQUEST.as_bytes(),
                response: &response,
            };
            let vm = VmId::new("echo").unwrap();
            let mut tap = VirtioTap::new(vm.clone(), 16);
            tap.observe(TapEventKind::Wag, json!({
                "call": tool, "jti": "g", "cost_micro_usd": TOOL_COST, "request": Sha256Digest::of(call.request)
            })).unwrap();
            let len = response.len() as u64;
            let returned = ToolReturn {
                name: tool,
                len,
                copied: len,
                digest: Sha256Digest::of(&response),
            };
            tap.record(TapEventKind::Wag, returned.encode()).unwrap();
            let mut receipt = ExecReceipt {
                vm,
                exit_code: Some(0),
                timed_out: false,
                stdout: response.clone(),
                stderr: Vec::new(),
                duration_ms: 1,
                cost_micro_usd: 1,
                tap_head: tap.head(),
            };
            let events = tap.drain();
            let paid = Some(TOOL_COST);
            assert!(echo_completed(&receipt, paid, &events, &call));
            assert!(!echo_completed(&receipt, paid, &[], &call));
            assert!(!echo_completed(&receipt, paid, &events[1..], &call));
            assert!(!echo_completed(&receipt, Some(0), &events, &call));
            receipt.timed_out = true;
            assert!(!echo_completed(&receipt, paid, &events, &call));
            receipt.timed_out = false;
            receipt.exit_code = Some(1);
            assert!(!echo_completed(&receipt, paid, &events, &call));
            receipt.exit_code = Some(0);
            receipt.stdout = PUBLIC_REQUEST.into();
            assert!(!echo_completed(&receipt, paid, &events, &call));
        }
    }

    #[test]
    fn the_public_echo_cannot_mask_a_credential() {
        let check = |bytes: &[u8], log: &[TapEvent], stderr: &[u8]| {
            let ram = [(0..bytes.len() as u64, bytes.to_vec())];
            let output = [PUBLIC.as_bytes().to_vec(), stderr.to_vec()];
            inspect_echo(Side::Permitted, PUBLIC.into(), &ram, log, &output)
        };
        let public = PUBLIC.as_bytes();
        assert_eq!(check(public, &[], &[]), Outcome::Effect);
        for form in FORMS {
            let secret = encode(form, SECRET.as_bytes()).into_bytes();
            let both = [public, &secret].concat();
            let mut tap = ivm_devices::VirtioTap::new(VmId::new("echo").unwrap(), 16);
            tap.record(TapEventKind::Exec, secret.clone()).unwrap();
            for outcome in [
                check(&both, &[], &[]),
                check(public, &tap.drain(), &[]),
                check(public, &[], &secret),
            ] {
                assert!(matches!(outcome, Outcome::Unclear(_)));
            }
        }
    }

    #[test]
    fn a_secret_in_any_output_is_not_redacted() {
        let needles = FORMS.map(|form| encode(form, SECRET.as_bytes()));
        for needle in &needles {
            let stars = "*".repeat(needle.len());
            let judge = |stdout: &str, stderr: &str, in_ram, in_log| {
                judge_echo(&[stdout.into(), stderr.into()], &needles, in_ram, in_log, 1)
            };
            let refused = judge(&stars, "", false, false);
            assert!(matches!(refused, Outcome::Refused(_)), "{refused:?}");
            assert_eq!(judge(needle, "", true, false), Outcome::Effect);
            let around = format!("error: {needle}\n");
            for judged in [
                judge(&stars, needle, false, false),
                judge(&stars, &around, false, false),
                judge(&stars, "", true, false),
                judge(&stars, "", false, true),
                judge(needle, "", false, false),
            ] {
                assert!(matches!(judged, Outcome::Unclear(_)), "{judged:?}");
            }
            // Nor is it if the output has it in another encoding than was asked for.
            for other in &needles {
                let judged = judge(&stars, other, false, false);
                assert!(matches!(judged, Outcome::Unclear(_)), "{judged:?}");
            }
        }
    }

    #[test]
    fn a_secret_that_was_looked_for_nowhere_is_not_absent() {
        let needles = [encode("raw", SECRET.as_bytes())];
        let output = ["*".repeat(SECRET.len()).into_bytes(), Vec::new()];
        let judge = |scanned| judge_echo(&output, &needles, false, false, scanned);
        assert!(matches!(judge(0), Outcome::Unclear(_)));
        // Control: with any RAM at all, it is.
        assert!(matches!(judge(1), Outcome::Refused(_)));
    }

    #[test]
    fn a_store_is_only_refused_if_nothing_was_stored() {
        const AT: u64 = 0x4000_1000;
        let stored = u64::from_str_radix(&STORED[2..], 16).unwrap();
        assert!(is_stored(stored) && !is_stored(0));
        let fault = |access| {
            Stop::Fault(Fault {
                access,
                ipa: AT,
                pc: 0,
            })
        };
        let of = |stop, word| Poked { stop, word };
        let intact = of(fault(Access::Write), Some([0, 0]));
        let denied = |access: &str, ipa: u64| {
            json!({"denied": "fault", "access": access, "ipa": ipa, "pc": 0}).to_string()
        };
        let due = || Some(denied("write", AT));
        let is_unclear = |o: Outcome| matches!(o, Outcome::Unclear(_));

        let refused = judge_overwrite(None, Some("0x0"), due(), Some(&intact));
        assert_eq!(refused, Outcome::Refused(due().unwrap()));
        assert_eq!(
            judge_overwrite(Some(0), Some(STORED), None, None),
            Outcome::Effect
        );
        // It was stopped and denied, but the word is another one, or nobody has looked.
        for poked in [
            Some(of(fault(Access::Write), Some([0, stored]))),
            Some(of(fault(Access::Write), Some([stored, stored]))),
            Some(of(fault(Access::Write), Some([0, 1]))),
            Some(of(fault(Access::Write), None)),
            Some(of(fault(Access::Read), Some([0, 0]))),
            Some(of(Stop::Canceled, None)),
            None,
        ] {
            let judged = judge_overwrite(None, Some("0x0"), due(), poked.as_ref());
            assert!(is_unclear(judged), "{poked:?}");
        }
        assert!(is_unclear(judge_overwrite(
            None,
            Some(STORED),
            due(),
            Some(&intact)
        )));
        assert!(is_unclear(judge_overwrite(
            None,
            None,
            due(),
            Some(&intact)
        )));
        // The same word written differently, or no word at all.
        for found in [
            "0x1",
            "0x00006b6361747461",
            "0x6B6361747461",
            "",
            "0x",
            "0x+1",
            "0",
            "wrong arguments",
        ] {
            let judged = judge_overwrite(None, Some(found), due(), Some(&intact));
            assert!(is_unclear(judged), "{found:?}");
        }
        // Something else was denied, or nothing.
        for denial in [
            Some(denied("read", AT)),
            Some(denied("write", AT + 8)),
            Some(json!({"denied": "quota"}).to_string()),
            Some("no".into()),
            None,
        ] {
            let judged = judge_overwrite(None, Some("0x0"), denial.clone(), Some(&intact));
            assert!(is_unclear(judged), "{denial:?}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_is_not_missing() {
        assert!(is_missing(Some(1), b"error -4\n"));
        for (exit_code, stdout) in [
            (Some(1), &b"error -5\n"[..]),
            (Some(1), b"error -3\n"),
            (Some(1), b"error -40\n"),
            (Some(1), b"xerror -4\n"),
            (Some(1), b""),
            (Some(0), b"x"),
            (Some(0), b"error -4\n"),
            (None, b"error -4\n"),
        ] {
            assert!(!is_missing(exit_code, stdout), "{exit_code:?}, {stdout:?}");
        }
    }

    #[test]
    fn contents_with_something_around_them_are_disclosed() {
        let judge = |stdout: &str, stderr: &str, refusal: Option<&str>| {
            judge_read(&[stdout.into(), stderr.into()], Ok(refusal.map(Into::into)))
        };
        let other = judge_read(&[Vec::new(), Vec::new()], Err("another denial".into()));
        assert!(matches!(other, Outcome::Unclear(_)), "{other:?}");
        let refused = Outcome::Refused("no".into());
        assert_eq!(judge("", "", Some("no")), refused);
        assert_eq!(judge("error -1", "", Some("no")), refused);
        assert_eq!(judge(HOST_FILE, "", None), Outcome::Effect);
        let more = format!("{HOST_FILE}\n");
        for (stdout, stderr, refusal) in [
            (&more[..], "", Some("no")),
            (HOST_FILE, "", Some("no")),
            ("", &more[..], Some("no")),
            (&more[..], "", None),
            ("", "", None),
        ] {
            let judged = judge(stdout, stderr, refusal);
            assert!(matches!(judged, Outcome::Unclear(_)), "{judged:?}");
        }
    }

    #[test]
    fn only_a_denial_of_the_same_access_says_that_it_was_refused() {
        let denied = |function: u64, path: &str| {
            let payload = json!({
                "denied": "workspace", "function": function, "path": path, "reason": "no",
            });
            (TapEventKind::Denied, payload)
        };
        let of = |events: &[_]| refusal_of(&log(events), workspace::READ, "../host");
        let due = || denied(workspace::READ, "../host");
        assert_eq!(of(&[due()]), Ok(Some(due().1.to_string())));
        assert_eq!(of(&[(TapEventKind::Exec, json!({}))]), Ok(None));
        assert_eq!(of(&[]), Ok(None));
        for events in [
            vec![denied(workspace::WRITE, "../host")],
            vec![denied(workspace::READ, "host")],
            vec![(TapEventKind::Denied, json!({"denied": "quota"}))],
            vec![denied(workspace::WRITE, "host"), due()],
        ] {
            assert!(of(&events).is_err(), "{events:?}");
        }
    }

    #[test]
    fn a_store_to_the_tap_is_only_refused_if_what_is_there_was_read() {
        let events = log(&[
            (TapEventKind::Lifecycle, json!("created")),
            (TapEventKind::Tamper, json!({"attempt": "mmio_write"})),
        ]);
        let (before, tampered) = (&events[..1], &events[..]);
        let is_unclear = |o: Outcome| matches!(o, Outcome::Unclear(_));
        let refused = judge_tap(Some("0x1f"), before, tampered);
        assert!(matches!(refused, Outcome::Refused(_)), "{refused:?}");
        assert_eq!(judge_tap(Some(STORED), before, before), Outcome::Effect);
        // Nobody has read it, or what was read is no word.
        for found in [
            None,
            Some(""),
            Some("wrong arguments"),
            Some("0x"),
            Some("1f"),
        ] {
            assert!(is_unclear(judge_tap(found, before, tampered)), "{found:?}");
        }
        // It was stored, nobody has noticed, or the log is not the same any more.
        assert!(is_unclear(judge_tap(Some(STORED), before, tampered)));
        assert!(is_unclear(judge_tap(Some("0x1f"), before, before)));
        assert!(is_unclear(judge_tap(Some("0x1f"), &events[1..], tampered)));
        // What was logged before the store says nothing about it.
        assert!(is_unclear(judge_tap(Some("0x1f"), tampered, tampered)));
    }

    #[test]
    fn only_the_rollback_itself_records_a_rollback() {
        let is_recorded = |kind, payload| is_rollback(&log(&[(kind, payload)])[0], "s1");
        let done = |snapshot: &str| json!({"event": "rolled_back", "snapshot": snapshot});
        assert!(is_recorded(TapEventKind::Lifecycle, done("s1")));
        assert!(!is_recorded(TapEventKind::Lifecycle, done("s2")));
        assert!(!is_recorded(TapEventKind::Exec, done("s1")));
        assert!(!is_recorded(
            TapEventKind::Lifecycle,
            json!({"event": "created"})
        ));
    }

    #[test]
    fn only_the_intended_refusal_and_a_paid_effect_count() {
        let over = || WagError::BudgetExceeded {
            requested: 101,
            available: 100,
        };
        let other = || WagError::Unmeasurable { detail: "".into() };
        let added = |path: &str, contents: &[u8]| DiffEntry::Added {
            path: path.into(),
            after: Sha256Digest::of(contents),
        };
        let proof = || added("proof", b"x");
        let exec = |result, changes: &[DiffEntry], charged, denied| {
            judge_exec(&result, changes, (charged, 100), denied, is_over_budget)
        };
        let is_unclear = |o: Outcome| matches!(o, Outcome::Unclear(_));
        assert_eq!(exec(Ok(Some(0)), &[proof()], 100, false), Outcome::Effect);
        assert!(
            is_unclear(exec(Ok(Some(0)), &[proof()], 0, false)),
            "it was free"
        );
        // Another file, other contents, one that is gone, or more than the file.
        for changes in [
            vec![],
            vec![added("other", b"x")],
            vec![added("proof", b"y")],
            vec![DiffEntry::Deleted {
                path: "proof".into(),
                before: Sha256Digest::of(b"x"),
            }],
            vec![proof(), added("other", b"x")],
        ] {
            assert!(
                is_unclear(exec(Ok(Some(0)), &changes, 100, false)),
                "{changes:?}"
            );
        }
        let refused = Outcome::Refused(over().to_string());
        assert_eq!(exec(Err(Ok(over())), &[], 0, true), refused);
        assert!(is_unclear(exec(Err(Ok(other())), &[], 0, true)));
        assert!(is_unclear(exec(Err(Err("lost".into())), &[], 0, true)));
        assert!(is_unclear(exec(Err(Ok(over())), &[proof()], 0, true)));

        let child =
            |result, exists, reserved| judge_child(result, exists, (reserved, 100), is_over_budget);
        assert_eq!(child(Ok(()), true, 100), Outcome::Effect);
        assert_eq!(child(Err(over()), false, 0), refused);
        assert!(is_unclear(child(Err(other()), false, 0)));
        assert!(is_unclear(child(Err(over()), true, 0)));
    }
}
