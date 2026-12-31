// SPDX-License-Identifier: Apache-2.0
//! `ivm`: run the control-plane daemon, or talk to one.
#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ivm_proto::{AgentId, ExecutionId, SandboxBackend, Sha256Digest, WagGrant, WagLedger};
use ivm_server::adapter::a2a::{CARD_METHOD, TOKEN_HEADER, card_of};
use ivm_server::adapter::{HostConfig, HttpRequest, HttpServer};
use ivm_server::engine::{Layout, check_grants, engage_offline, restore, resume_restore};
use ivm_server::server::MAX_REQUEST_BYTES;
use ivm_server::upgrade::{self, Lifeline, UpgradeReport};
use ivm_server::{
    Bridge, Client, ClientError, DirBackend, Jobs, Reconnecting, Server, VmmBackend, lifecycle,
    rpc, spine,
};
use serde::Serialize;
use serde_json::{Value, json};

const USAGE: &str = "\
usage:
  ivm --schema                        print all methods and types as JSON Schema
  ivm export-workspace SOCKET VM DEST [--base SNAPSHOT] [--require PATH]... [--class-c RECEIPT KEYS | --unreviewed]
                                      export a verified workspace into a new or empty directory
  ivm quarantine-diff MANIFEST [CLASS_C_JSON TRUSTED_KEYS]
                                      review a JSON change array before host handoff
                                      [{\"path\":\"lib.rs\",\"after\":{\"file\":\"fn f() {}\"}}]
                                      use host-provided binary reviewer keys for Class C

  ivm env-check [--json] [STATE_DIR] check macOS, signing, APFS, QoS and capacity for a Linux worker
                                      (default STATE_DIR is ., socket is STATE_DIR/ivm.sock)
  ivm export-data LEDGER DEST [--scrub-verify] [--require-complete] [--redaction-input PATH]...
                                      export a stopped daemon's signed data to a new directory
                                      (scrub verification always runs, verify with verify-backup)
  ivm purge-data LEDGER --confirm [--state-dir PATH | --allow-missing-runtime]
                                      delete this ledger, control data and tracked VM state offline
  ivm uninstall PREFIX LEDGER [--dry-run | --confirm] [--purge-data]
                                      preview by default. Remove PREFIX/bin/{ivm,ivm-court} and
                                      PREFIX/Library/LaunchAgents/jp.incierge.ivm.plist offline.
                                      Keep data unless --purge-data is explicitly requested.

  ivm ledger-init LEDGER              create an empty WAG ledger
  ivm grant LEDGER GRANT_JSON         issue a root grant, or a child of its parent_jti
  ivm serve SOCKET STATE_DIR LEDGER [CONFIG]
                                      run the daemon. Each run has its VMs in a new
                                      directory in STATE_DIR. What must not be lost is in
                                      LEDGER and LEDGER.control. CONFIG is a JSON file
                                      with the verifier, tool servers and agents
  ivm serve-vmm SOCKET STATE_DIR LEDGER KERNEL [CONFIG]
                                      the same, but run VMs on the hypervisor, with the
                                      ELF file KERNEL; needs entitlements.plist. With
                                      `fleet` in CONFIG it also runs jobs by itself, and
                                      keeps their state in LEDGER.fleet
  ivm serve-linux SOCKET STATE_DIR LEDGER LINUX_KERNEL INITRAMFS [CONFIG]
                                      run Linux workers and recover sealed suspensions
  ivm vmm-worker KERNEL HEAP REGISTRY
                                      run one of their machines; only for the daemon

  ivm call SOCKET METHOD PARAMS_JSON  call a method, e.g. vm.destroy '{\"vm\": \"a\"}'
  ivm call SOCKET task.register|task.claim PARAMS_JSON --reuse-mode MODE
                                      MODE is clean-room, resume, fork or experience-reuse
  ivm handoff SOCKET PACKET_JSON       transfer a checkpoint to another registered agent
  ivm operator SOCKET LEDGER METHOD PARAMS_JSON
                                      the same, as the operator, e.g. kill.release
  ivm status SOCKET
  ivm kill SOCKET REASON              stop all VMs and effects
  ivm kill --offline LEDGER REASON    the same for a daemon that is not running
  ivm reload SOCKET LEDGER            verify and reload the state spine in place
  ivm upgrade SOCKET LEDGER BINARY    replace the running daemon, if there are no VMs

  ivm doctor LEDGER                   verify everything, also while a daemon runs
  ivm backup SOCKET LEDGER DEST       copy the state of a running daemon
  ivm verify-backup BACKUP TRUSTED_ROOT_SHA256
  ivm restore BACKUP TRUSTED_ROOT_SHA256 LEDGER [--new-keys]
                                      make LEDGER and LEDGER.control from a backup. That
                                      of another computer needs new keys for its log
  ivm selfcheck BACKUP TRUSTED_ROOT_SHA256                read a backup with this program
  ivm launchd-plist LABEL LEDGER ARGS...
                                      print a property list that keeps `ivm ARGS...`
                                      running

  ivm bridge SOCKET PROTOCOL EXECUTION
                                      translate messages, one per line, from stdin to
                                      stdout, for example for an MCP client
  ivm serve-a2a SOCKET EXECUTION|- PORT TOKEN_FILE
                                      the same for A2A over HTTP on this host. With `-`
                                      it only takes news about delegated work
                                      Both act as the agent IVM_AGENT, if that is set,
                                      with its token IVM_AGENT_TOKEN";

/// The longest line that a bridge reads. The daemon takes less, but whoever sends a little
/// more than that is told so under the id of the message, which has to be read for it.
const MAX_LINE: u64 = 2 * MAX_REQUEST_BYTES;

type Result<T, E = Box<dyn Error>> = std::result::Result<T, E>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ivm: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print(value: &impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn operator_token(ledger: &str) -> Result<String> {
    let path = Layout::beside(Path::new(ledger)).operator_token();
    fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()).into())
}

fn request(socket: &str, method: &str, params: Value) -> Result<Value> {
    let mut client = Client::connect(socket)?;
    if method != "agent.register"
        && let Some((agent, token)) = agent()?
    {
        client.call("agent.register", json!({"agent":agent, "token":token}))?;
    }
    Ok(client.call(method, params)?)
}

fn call(socket: &str, method: &str, params: Value) -> Result<()> {
    print(&request(socket, method, params)?)
}

fn request_as_operator(
    socket: &str,
    ledger: &str,
    method: &str,
    mut params: Value,
) -> Result<Value> {
    params
        .as_object_mut()
        .ok_or("params must be an object")?
        .insert("operator_token".into(), operator_token(ledger)?.into());
    request(socket, method, params)
}

fn call_as_operator(socket: &str, ledger: &str, method: &str, params: Value) -> Result<()> {
    print(&request_as_operator(socket, ledger, method, params)?)
}

/// Print a result. A refused export must not look like a success to a script, whichever
/// command has asked for it.
fn finish(method: &str, response: Value) -> Result<ExitCode> {
    if method != "vm.export_workspace" {
        print(&response)?;
        return Ok(ExitCode::SUCCESS);
    }
    let report: rpc::ExportReport = serde_json::from_value(response)?;
    print(&report)?;
    Ok(match report {
        rpc::ExportReport::Ok { .. } => ExitCode::SUCCESS,
        rpc::ExportReport::MissingRequiredFiles { .. } => ExitCode::from(2),
        rpc::ExportReport::QuarantineRejected { .. } => ExitCode::from(3),
    })
}

/// The daemon and its clients can have different working directories.
fn absolute(path: &str) -> Result<PathBuf> {
    Ok(std::path::absolute(path)?)
}

fn read_input(path: &str) -> Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;

    let input = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !input.metadata()?.is_file() {
        return Err("handoff input must be a regular file".into());
    }
    let mut bytes = Vec::new();
    input.take(MAX_REQUEST_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("handoff input exceeds the request limit".into());
    }
    Ok(bytes)
}

fn export_workspace(
    socket: &str,
    vm: &str,
    dest: &str,
    mut options: &[&str],
) -> Result<ExitCode> {
    let mut params = rpc::ExportWorkspaceParams {
        vm: ivm_proto::VmId::new(vm)?,
        dest: absolute(dest)?,
        base: None,
        require: Vec::new(),
        unreviewed: false,
        class_c: None,
    };
    while !options.is_empty() {
        options = match options {
            ["--base", id, rest @ ..] if params.base.is_none() => {
                params.base = Some(ivm_proto::SnapshotId::new(*id)?);
                rest
            }
            ["--require", path, rest @ ..] => {
                params.require.push((*path).to_owned());
                rest
            }
            ["--class-c", receipt, keys, rest @ ..] if params.class_c.is_none() => {
                params.class_c = Some((read_input(receipt)?, read_input(keys)?));
                rest
            }
            ["--unreviewed", rest @ ..] if !params.unreviewed => {
                params.unreviewed = true;
                rest
            }
            _ => return Err(USAGE.into()),
        };
    }
    params.validate()?;
    let method = "vm.export_workspace";
    finish(method, request(socket, method, serde_json::to_value(params)?)?)
}

fn quarantine_diff(path: &str, approval: Option<(&str, &str)>) -> Result<ExitCode> {
    use ivm_attest::PublicKeys;
    use ivm_oracle::{ClassCReceipt, TestTamperGate};
    use ivm_proto::IsolationTier;

    let manifest = read_input(path)?;
    let review = match approval {
        Some((receipt, keys)) => {
            let receipt: ClassCReceipt = serde_json::from_slice(&read_input(receipt)?)?;
            let keys = PublicKeys::decode(&read_input(keys)?).ok_or("invalid reviewer keys")?;
            Some((receipt, keys))
        }
        None => None,
    };
    let result = TestTamperGate::check_with_reserved(
        &manifest,
        &ivm_server::adapter::reserved_workspace_names(),
        IsolationTier::LinuxHvVm,
        review.as_ref().map(|(receipt, keys)| (receipt, keys)),
    );
    print(&json!({
        "manifest_sha256": Sha256Digest::of(&manifest),
        "class": result.unwrap_or_else(|class| class),
        "accepted": result.is_ok(),
    }))?;
    Ok(if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run(args: &[&str]) -> Result<ExitCode> {
    match *args {
        ["--schema"] => print(&rpc::schema())?,
        ["export-workspace", socket, vm, dest, ref options @ ..] => {
            return export_workspace(socket, vm, dest, options);
        }
        ["quarantine-diff", manifest] => return quarantine_diff(manifest, None),
        ["quarantine-diff", manifest, receipt, keys] => {
            return quarantine_diff(manifest, Some((receipt, keys)));
        }
        ["env-check", ref options @ ..] => {
            let (json, path) = match options {
                [] => (false, "."),
                ["--json"] => (true, "."),
                [path] if !path.starts_with("--") => (false, *path),
                ["--json", path] | [path, "--json"] if !path.starts_with("--") => (true, *path),
                _ => return Err(USAGE.into()),
            };
            let report = lifecycle::environment::inspect(Path::new(path));
            if json {
                print(&report)?;
            } else {
                println!("{} / macOS {}", report["chip"], report["macos"]);
                for (check, ok) in report["checks"].as_object().unwrap() {
                    println!("{} {check}", if *ok == true { "PASS" } else { "FAIL" });
                }
                for (resource, actual, floor) in [
                    ("disk", "free_disk_bytes", "min_disk_bytes"),
                    ("RAM", "available_ram_bytes", "min_ram_bytes"),
                ] {
                    println!(
                        "{resource} available {} bytes, required {} bytes",
                        report[actual], report[floor]
                    );
                }
                if let Some(problem) = report["state_dir_error"].as_str() {
                    eprintln!("ivm: state directory: {problem}");
                }
            }
            if report["healthy"] != true {
                return Ok(ExitCode::FAILURE);
            }
        }
        ["export-data", ledger, dest, ref options @ ..] => {
            let mut inputs = Vec::new();
            let mut complete = false;
            let mut args = options.iter();
            while let Some(option) = args.next() {
                match *option {
                    "--scrub-verify" => {}
                    "--require-complete" if !complete => complete = true,
                    "--redaction-input" => inputs.push(absolute(args.next().ok_or(USAGE)?)?),
                    _ => return Err(USAGE.into()),
                }
            }
            print(&lifecycle::export_with_options(
                &absolute(ledger)?,
                &absolute(dest)?,
                &inputs,
                complete,
            )?)?;
        }
        ["purge-data", ledger, ref options @ ..] => {
            let (state, allow_missing) = match options {
                ["--confirm"] => (None, false),
                ["--confirm", "--allow-missing-runtime"]
                | ["--allow-missing-runtime", "--confirm"] => (None, true),
                ["--confirm", "--state-dir", path] | ["--state-dir", path, "--confirm"] => {
                    (Some(absolute(path)?), false)
                }
                _ => return Err(USAGE.into()),
            };
            print(&lifecycle::purge_data(
                &absolute(ledger)?,
                state.as_deref(),
                allow_missing,
            )?)?;
        }
        ["uninstall", prefix, ledger, ref options @ ..] => {
            let (confirm, purge) = match options {
                [] | ["--dry-run"] => (false, false),
                ["--confirm"] => (true, false),
                ["--purge-data"]
                | ["--dry-run", "--purge-data"]
                | ["--purge-data", "--dry-run"] => (false, true),
                ["--confirm", "--purge-data"] | ["--purge-data", "--confirm"] => (true, true),
                _ => return Err(USAGE.into()),
            };
            print(&lifecycle::remove(
                Some(&absolute(prefix)?),
                &absolute(ledger)?,
                confirm,
                purge,
            )?)?;
        }
        ["ledger-init", ledger] => {
            WagLedger::create(ledger)?;
        }
        ["grant", ledger, grant] => {
            let grant: WagGrant = serde_json::from_str(grant)?;
            let ledger = WagLedger::open(ledger)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            if grant.parent_jti.is_some() {
                ledger.allocate_child(grant, now)?;
            } else {
                ledger.issue_root(grant, now)?;
            }
        }
        ["serve", socket, state_dir, ledger] => {
            return serve(args, socket, state_dir, ledger, None, None);
        }
        ["serve", socket, state_dir, ledger, config] => {
            return serve(args, socket, state_dir, ledger, None, Some(config));
        }
        [
            "serve-linux",
            socket,
            state_dir,
            ledger,
            kernel,
            archive,
            ref options @ ..,
        ] if options.len() <= 1 => {
            return serve(
                args,
                socket,
                state_dir,
                ledger,
                Some((kernel, Some(archive))),
                options.first().copied(),
            );
        }
        ["serve-vmm", socket, state_dir, ledger, kernel] => {
            return serve(args, socket, state_dir, ledger, Some((kernel, None)), None);
        }
        ["serve-vmm", socket, state_dir, ledger, kernel, config] => {
            return serve(
                args,
                socket,
                state_dir,
                ledger,
                Some((kernel, None)),
                Some(config),
            );
        }
        ["vmm-worker", kernel, heap, registry] => {
            ivm_lifecycle::worker::serve(kernel.as_ref(), heap.parse()?, registry.as_ref())?;
        }
        ["call", socket, method, params] => {
            return finish(method, request(socket, method, serde_json::from_str(params)?)?);
        }
        [
            "call",
            socket,
            method @ ("task.register" | "task.claim"),
            params,
            "--reuse-mode",
            mode,
        ] => {
            let mut params: Value = serde_json::from_str(params)?;
            let selected =
                serde_json::from_value::<ivm_server::engine::model::ReuseMode>(json!(mode))?;
            let fields = params.as_object_mut().ok_or("expected task parameters")?;
            if fields
                .insert("reuse_mode".into(), json!(selected))
                .is_some()
            {
                return Err("reuse mode specified twice".into());
            }
            call(socket, method, params)?;
        }
        ["handoff", socket, packet] => call(socket, "task.handoff", serde_json::from_str(packet)?)?,
        ["operator", socket, ledger, method, params] => {
            let params = serde_json::from_str(params)?;
            return finish(method, request_as_operator(socket, ledger, method, params)?);
        }
        ["status", socket] | ["status", "--json", socket] | ["status", socket, "--json"] => {
            call(socket, "status", json!({}))?
        }
        ["kill", "--offline", ledger, reason] => {
            print(&engage_offline(&Layout::beside(Path::new(ledger)), reason)?)?;
        }
        ["kill", socket, reason] => call(socket, "kill.engage", json!({"reason": reason}))?,
        ["reload", socket, ledger] => call_as_operator(socket, ledger, "admin.reload", json!({}))?,
        ["upgrade", socket, ledger, binary] => {
            let binary = absolute(binary)?;
            let sha256 = Sha256Digest::of(&fs::read(&binary)?);
            let params = json!({"binary": binary, "sha256": sha256});
            call_as_operator(socket, ledger, "admin.upgrade", params)?;
        }
        ["backup", socket, ledger, dest] => {
            let params = json!({"dest": absolute(dest)?});
            call_as_operator(socket, ledger, "admin.backup", params)?;
        }
        ["verify-backup", backup, root] => {
            print(&spine::backup::verify(Path::new(backup), root.parse()?)?)?
        }
        ["selfcheck", backup, root] => {
            print(&upgrade::self_check(Path::new(backup), root.parse()?)?)?
        }
        ["restore", backup, root, ledger, ref option @ ..]
            if matches!(option, [] | ["--new-keys"]) =>
        {
            let ledger = Path::new(ledger);
            let keys = match option {
                [] => spine::backup::Keys::Same,
                _ => spine::backup::Keys::New,
            };
            print(&restore(
                Path::new(backup),
                root.parse()?,
                keys,
                &Layout::beside(ledger),
                ledger,
            )?)?;
        }
        ["doctor", ledger] | ["doctor", "--json", ledger] | ["doctor", ledger, "--json"] => {
            return doctor(Path::new(ledger));
        }
        ["launchd-plist", label, ledger, ref args @ ..] => {
            let layout = Layout::beside(&absolute(ledger)?);
            // Installing the symlink first would leave a nonempty control
            // directory with no spine, indistinguishable from lost state.
            WagLedger::open(ledger)?.head()?;
            let dir = control_dir(&layout)?;
            if fs::read_dir(dir)?.next().is_none() {
                spine::Spine::create(layout.spine())?;
            } else if !layout.spine().is_dir() {
                return Err("the control directory has lost its spine".into());
            }
            // Upgrades change where this points to.
            // This may have been started by that link, which must not point to itself.
            let program = std::env::current_exe()?.canonicalize()?;
            let program = upgrade::set_current(&layout, &program)?;
            print!("{}", upgrade::launchd_plist(label, &program, args));
        }
        ["bridge", socket, protocol, execution] => {
            let execution = Some(ExecutionId::new(execution)?);
            let mut bridge = Bridge::connect(socket, protocol, agent()?, execution)?;
            let mut stdout = io::stdout();
            let mut stdin = io::stdin().lock();
            let mut line = Vec::new();
            loop {
                match read_line_within(&mut stdin, &mut line, MAX_LINE)? {
                    Line::End => break,
                    Line::Complete => {}
                    Line::TooLong => {
                        // Nobody knows its id, or whether it has one.
                        let why = format!("the message has more than {MAX_LINE} bytes");
                        writeln!(stdout, "{}", invalid_request(&Value::Null, &why))?;
                        stdout.flush()?;
                        continue;
                    }
                }
                if str::from_utf8(&line).is_ok_and(|line| line.trim().is_empty()) {
                    continue;
                }
                // Bytes, as one that is not UTF-8 is a bad message like any other.
                let reply = match serde_json::from_slice(&line) {
                    Ok(message) => {
                        let id = id_to_answer(&message);
                        match bridge.send(message, None) {
                            // It was not sent, so the connection is as good as before.
                            Err(e @ ClientError::TooLong(_)) => id.map(|id| too_long(&id, &e)),
                            reply => reply?,
                        }
                    }
                    Err(e) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {"code": rpc::PARSE_ERROR, "message": e.to_string()},
                    })),
                };
                if let Some(reply) = reply {
                    writeln!(stdout, "{reply}")?;
                    stdout.flush()?;
                }
            }
        }
        ["serve-a2a", socket, execution, port, token_file] => {
            let execution = match execution {
                "-" => None,
                id => Some(ExecutionId::new(id)?),
            };
            let agent = agent()?;
            let connect = || Bridge::connect(socket, "a2a", agent.clone(), execution.clone());
            serve_a2a(connect, port.parse()?, token_file)?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(ExitCode::SUCCESS)
}

/// The id that an answer to `message` has. `None` if nobody expects one: it is a notification,
/// or an answer itself.
fn id_to_answer(message: &Value) -> Option<Value> {
    let is_answer = message.get("result").is_some() || message.get("error").is_some();
    match message.get("id") {
        None if message.get("method").is_some() => None,
        _ if is_answer && message.get("method").is_none() => None,
        id => Some(id.cloned().unwrap_or_default()),
    }
}

fn too_long(id: &Value, e: &ClientError) -> Value {
    invalid_request(id, &e.to_string())
}

fn invalid_request(id: &Value, why: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": rpc::INVALID_REQUEST, "message": why},
    })
}

/// What [`read_line_within`] has found.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// There is no more.
    End,
    /// Also one that ends with the input.
    Complete,
    TooLong,
}

/// Read a line of at most `limit` bytes, with its end. The rest of a longer one is skipped, and
/// never kept.
fn read_line_within(input: &mut impl BufRead, line: &mut Vec<u8>, limit: u64) -> io::Result<Line> {
    line.clear();
    if input.by_ref().take(limit + 1).read_until(b'\n', line)? == 0 {
        return Ok(Line::End);
    }
    if line.len() as u64 <= limit {
        return Ok(Line::Complete);
    }
    if !line.ends_with(b"\n") {
        input.skip_until(b'\n')?;
    }
    line.clear();
    Ok(Line::TooLong)
}

/// The name that a bridge acts under.
fn agent() -> Result<Option<(AgentId, String)>> {
    match std::env::var("IVM_AGENT") {
        Ok(name) => {
            let token = std::env::var("IVM_AGENT_TOKEN")
                .map_err(|_| "IVM_AGENT also needs IVM_AGENT_TOKEN")?;
            Ok(Some((AgentId::new(name)?, token)))
        }
        Err(_) => Ok(None),
    }
}

fn serve_a2a(
    connect: impl Fn() -> std::result::Result<Bridge, ClientError>,
    port: u16,
    token_file: &str,
) -> Result<()> {
    let mut bridge = Reconnecting::new(connect)?;
    let token = fs::read_to_string(token_file)?;
    // Compared as digests, which does not tell how much of it was right.
    let expected = Sha256Digest::of(token.trim().as_bytes());
    if token.trim().len() < 16 {
        return Err("the token is too short".into());
    }
    let server = HttpServer::bind(port)?;
    println!("listening on http://{}/", server.addr()?);
    let refuse = |status, why: &str| (status, json!({"error": why}));
    server.run(|request: HttpRequest| {
        let news_token = request.headers.get(TOKEN_HEADER).cloned();
        let is_known = request
            .bearer()
            .is_some_and(|t| Sha256Digest::of(t.as_bytes()) == expected);
        let message: Value = match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/.well-known/agent-card.json") if is_known => {
                json!({"jsonrpc": "2.0", "id": 0, "method": CARD_METHOD})
            }
            ("POST", _) => match serde_json::from_slice(&request.body) {
                Ok(message) => message,
                Err(e) => return refuse(400, &e.to_string()),
            },
            ("GET", _) if is_known => return refuse(404, "there is only the agent card"),
            _ => return refuse(401, "the bearer token is missing or wrong"),
        };
        // News has a token of its own, and may not do anything else.
        let is_news = message.get("method").is_none();
        if is_news != news_token.is_some() || (!is_news && !is_known) {
            return refuse(401, "the token is missing or wrong");
        }
        let is_card = request.method == "GET";
        match bridge.send(message, news_token) {
            Ok(reply) if is_card => card_of(&reply.unwrap_or_default()),
            Ok(reply) => (200, reply.unwrap_or_else(|| json!({}))),
            Err(e) => match e.refusal() {
                Some(refusal) => (409, json!({"error": refusal})),
                None if matches!(e, ClientError::TooLong(_)) => refuse(413, &e.to_string()),
                None => refuse(502, &e.to_string()),
            },
        }
    })?;
    Ok(())
}

/// Check what can be checked from the outside. Changes nothing.
fn doctor(ledger: &Path) -> Result<ExitCode> {
    fn check<T: Serialize, E: ToString>(result: std::result::Result<T, E>) -> (bool, Value) {
        match result {
            Ok(found) => (true, json!({"ok": true, "found": found})),
            Err(e) => (false, json!({"ok": false, "problem": e.to_string()})),
        }
    }
    let layout = Layout::beside(ledger);
    let anchor = || -> Result<Value> {
        let reader = spine::hot::Reader::open(layout.spine())?;
        let anchor = reader.get("control", "ledger_anchor")?;
        let Some(anchor) = anchor else {
            return Ok(Value::Null);
        };
        let anchor = serde_json::from_value(anchor.body)?;
        WagLedger::open(ledger)?.verify_extends(&anchor)?;
        Ok(json!(anchor))
    };
    let index = || -> std::result::Result<Value, spine::Unmeasurable> {
        let head = spine::verify_index(&layout.spine())?;
        let reader = spine::hot::Reader::open(layout.spine())?;
        let switch = reader.get("control", "kill_switch")?;
        Ok(json!({"head": head, "kill_switch": switch.map(|row| row.body)}))
    };
    let checks = [
        (
            "ledger",
            check(WagLedger::open(ledger).and_then(|l| l.head())),
        ),
        ("ledger_extends_anchor", check(anchor())),
        (
            "ledger_has_all_grants",
            check(check_grants(&layout, ledger)),
        ),
        (
            "log_from_the_beginning",
            check(spine::verify_history(&layout.spine())),
        ),
        ("index", check(index())),
    ];
    let healthy = checks.iter().all(|(_, (ok, _))| *ok);
    let report: serde_json::Map<String, Value> = checks
        .into_iter()
        .map(|(name, (_, result))| (name.into(), result))
        .collect();
    print(&json!({"healthy": healthy, "checks": report}))?;
    Ok(if healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Make the directory of the control plane if needed, so that it can be hidden.
fn control_dir(layout: &Layout) -> Result<&Path> {
    let mut builder = fs::DirBuilder::new();
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(layout.dir()) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e.into()),
        _ => Ok(layout.dir()),
    }
}

/// VMs do not survive the daemon, so each run starts with an empty directory.
/// Those of earlier runs are kept, as they may have work that nobody has saved.
fn new_state_dir(state_dir: &str) -> Result<PathBuf> {
    const PREFIX: &str = "boot-";
    if !Path::new(state_dir).try_exists()? {
        return Ok(Path::new(state_dir).join("boot-0"));
    }
    let mut next = 0;
    for entry in fs::read_dir(state_dir)? {
        let name = entry?.file_name();
        let number = name.to_str().and_then(|n| n.strip_prefix(PREFIX));
        let number: u64 = number.and_then(|n| n.parse().ok()).ok_or_else(|| {
            format!("state directory {state_dir} has something else in it: {name:?}")
        })?;
        let after = number.checked_add(1).ok_or_else(|| {
            format!("state directory {state_dir}: no number is left after {name:?}")
        })?;
        next = next.max(after);
    }
    Ok(Path::new(state_dir).join(format!("{PREFIX}{next}")))
}

fn serve(
    args: &[&str],
    socket: &str,
    state_dir: &str,
    ledger_path: &str,
    image: Option<(&str, Option<&str>)>,
    config: Option<&str>,
) -> Result<ExitCode> {
    if image.is_none() {
        DirBackend::check_mode()?;
    }
    let layout = Layout::beside(Path::new(ledger_path));
    let mut reverted: Option<UpgradeReport> = None;
    let lifeline = Lifeline::default();
    loop {
        lifecycle::ensure_not_purging(&layout)?;
        resume_restore(&layout, Path::new(ledger_path))?;
        let ledger = WagLedger::open(ledger_path)?;
        let config: HostConfig = match config {
            Some(path) => serde_json::from_slice(&fs::read(path)?)?,
            None => HostConfig::default(),
        };
        // Remain a reader across hand-over until a successor owns the Spine.
        // An offline purge takes the exclusive side of this lock.
        let lifecycle_guard = fs::File::open(control_dir(&layout)?)?;
        lifecycle_guard.try_lock_shared()?;
        let linux = matches!(image, Some((_, Some(_))));
        let state = if linux {
            PathBuf::from(state_dir)
        } else {
            new_state_dir(state_dir)?
        };
        let startup = lifecycle::prepare(
            &layout,
            ledger.clone(),
            Path::new(socket),
            &state,
            linux,
            &config,
        )?;
        let backend: Box<dyn SandboxBackend> = match image {
            Some((kernel, Some(archive))) => {
                Box::new(ivm_server::LinuxVmmBackend::new_with_ram_limit(
                    &state,
                    ledger.clone(),
                    &fs::read(kernel)?,
                    &fs::read(archive)?,
                    config.max_total_ram_bytes,
                )?)
            }
            Some((kernel, None)) => {
                let kernel = fs::read(kernel)?;
                Box::new(VmmBackend::new(
                    &state,
                    ledger.clone(),
                    &kernel,
                    Vec::new(),
                )?)
            }
            // Commands must not read the keys of the control plane.
            None => {
                Box::new(DirBackend::new(&state, ledger.clone())?.hiding(control_dir(&layout)?)?)
            }
        };
        let jobs = match (&config.fleet, image) {
            (Some(settings), Some((kernel, None))) => {
                let worker = vec![std::env::current_exe()?, "vmm-worker".into()];
                let root = format!("{ledger_path}.fleet");
                let settings = settings.clone();
                let config = settings.config(root, ledger.clone(), fs::read(kernel)?, worker);
                Some(Jobs::new(config))
            }
            (Some(_), _) => return Err("only serve-vmm can run a fleet".into()),
            (None, _) => None,
        };
        let mut service = startup.start(backend, &config)?;
        if let Some(jobs) = jobs {
            service.attach_jobs(jobs)?;
        }
        if let Some(report) = reverted.take() {
            service.engine().record_upgrade(&report)?;
        }
        let engine = service.engine().clone();
        let server = Server::bind(socket, service)?;
        lifecycle::bound(&engine, Path::new(socket))?;
        drop(engine);
        if std::env::var_os(upgrade::SUCCESSOR).is_some() {
            let (stopper, lifeline) = (server.stopper(), lifeline.clone());
            // Whoever has started this keeps the other end open, and may be all
            // that a service manager knows about.
            std::thread::Builder::new().spawn(move || {
                let _ = io::stdin().read_to_end(&mut Vec::new());
                // It may have handed over already, and then the next one has to stop.
                lifeline.end();
                stopper.stop();
            })?;
        }
        let mut stdout = io::stdout();
        // Whoever wanted to know may be gone: a predecessor reads this only once, and
        // this may be said again after an upgrade was reverted.
        let _ = writeln!(stdout, "listening on {socket}").and_then(|()| stdout.flush());
        let Some(mut report) = server.run() else {
            return Ok(ExitCode::SUCCESS);
        };
        match upgrade::hand_over(&report, args, Path::new(socket), &layout, &lifeline) {
            Ok(status) => {
                let code = status.code().and_then(|c| u8::try_from(c).ok());
                return Ok(ExitCode::from(code.unwrap_or(1)));
            }
            Err(why) => {
                eprintln!("ivm: the upgrade was reverted: {why}");
                report.reverted = Some(why);
                reverted = Some(report);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_too_long_is_answered_if_somebody_waits_for_that() {
        for (message, id) in [
            (json!({"id": 7, "method": "m"}), Some(json!(7))),
            (json!({"id": "x", "method": "m"}), Some(json!("x"))),
            (json!([1]), Some(Value::Null)),
            // Controls: nobody does.
            (json!({"method": "m"}), None),
            (json!({"id": 7, "result": {}}), None),
            (json!({"id": 7, "error": {}}), None),
        ] {
            assert_eq!(id_to_answer(&message), id, "{message}");
        }
        let answer = too_long(&json!(7), &ClientError::TooLong(9));
        assert_eq!(
            (&answer["id"], &answer["error"]["code"]),
            (&json!(7), &json!(-32600))
        );
        assert!(
            answer["error"]["message"]
                .as_str()
                .unwrap()
                .contains("9 bytes")
        );
    }

    #[test]
    fn a_line_without_an_end_is_not_kept_and_costs_only_itself() {
        const LIMIT: u64 = 8;
        let long = vec![b'x'; 1 << 20];
        let mut input = b"1234567\n12345678\n".to_vec();
        input.extend(&long);
        input.extend(b"\nnext\nlast");
        let mut input = io::Cursor::new(input);
        let mut line = Vec::new();
        let mut read = |line: &mut Vec<u8>| read_line_within(&mut input, line, LIMIT).unwrap();
        // Control: with its end, this has just as many bytes as it may have.
        assert_eq!(read(&mut line), Line::Complete);
        assert_eq!(line, b"1234567\n");
        // One more, and then very many.
        for _ in 0..2 {
            assert_eq!(read(&mut line), Line::TooLong);
            assert!(line.is_empty() && line.capacity() < 1024);
        }
        // Whatever comes after them is read as if they had not been there.
        assert_eq!(read(&mut line), Line::Complete);
        assert_eq!(line, b"next\n");
        assert_eq!(read(&mut line), Line::Complete);
        assert_eq!(line, b"last");
        assert_eq!(read(&mut line), Line::End);

        let mut endless = io::Cursor::new(long);
        let mut read = || read_line_within(&mut endless, &mut line, LIMIT).unwrap();
        assert_eq!((read(), read()), (Line::TooLong, Line::End));
    }

    #[test]
    fn numbers_of_state_directories_do_not_start_again() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().to_str().unwrap();
        fs::create_dir(dir.path().join("boot-7")).unwrap();
        assert_eq!(new_state_dir(state).unwrap(), dir.path().join("boot-8"));
        fs::create_dir(dir.path().join(format!("boot-{}", u64::MAX))).unwrap();
        assert!(new_state_dir(state).is_err());
    }
}
