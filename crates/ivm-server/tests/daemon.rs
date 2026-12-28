// SPDX-License-Identifier: Apache-2.0
//! The program `ivm` as others see it: its command line, other processes, tool
//! servers and agents that speak their own protocols, crashes and upgrades.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::time::{Duration, Instant};

use ivm_proto::{RefusalCode, Reversibility, WagGrant, WagLedger};
use ivm_server::Client;
use serde_json::{Value, json};
use tempfile::TempDir;

const IVM: &str = env!("CARGO_BIN_EXE_ivm");
const KEY: &str = "tool-server-key-0123456789abcdef";
const BEARER: &str = "remote-agent-token-0123456789abcdef";

/// A process that ends with the test, whatever becomes of that.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Process {
    /// Start a program, and return what it says first.
    fn start(command: &mut Command) -> (Self, String) {
        let mut child = spawn(command.stdout(Stdio::piped()));
        let mut line = String::new();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        stdout.read_line(&mut line).unwrap();
        // Keep the other end open.
        std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
        (Self(child), line.trim_end().into())
    }
}

/// Start a program whose complaints belong to the output of this test, which shows them only if it
/// fails. An inherited stderr would put them into the middle of what the test harness reports.
fn spawn(command: &mut Command) -> Child {
    let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    std::thread::spawn(move || {
        let mut line = Vec::new();
        while stderr.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            eprint!("{}", String::from_utf8_lossy(&line));
            line.clear();
        }
    });
    child
}

struct Host {
    dir: TempDir,
}

fn ivm(args: &[&str]) -> Output {
    Command::new(IVM).args(args).output().unwrap()
}

#[track_caller]
fn ok(args: &[&str]) -> Value {
    let output = ivm(args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?}: {stderr}");
    serde_json::from_slice(&output.stdout).unwrap_or_default()
}

impl Host {
    fn new() -> Self {
        let host = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        let ledger = WagLedger::create(host.path("wag.jsonl")).unwrap();
        let scopes = ["shell", "mail.send", "mail.whoami", "agent.b"];
        let grant = WagGrant {
            jti: "root".into(),
            parent_jti: None,
            tool_scopes: scopes.map(String::from).into(),
            reversibility: Reversibility::Irreversible,
            exp_unix: 4_102_444_800,
            cost_cap_micro_usd: 100_000,
        };
        ledger.issue_root(grant, 0).unwrap();
        host
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn text(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().into()
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        fs::write(self.path(name), contents).unwrap();
        self.path(name)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(IVM);
        command
            .arg("serve")
            .arg(self.path("s"))
            .arg(self.path("state"))
            .arg(self.path("wag.jsonl"));
        if self.path("config.json").exists() {
            command.arg(self.path("config.json"));
        }
        command
    }

    #[track_caller]
    fn serve(&self) -> Process {
        let (daemon, line) = Process::start(&mut self.command());
        assert_eq!(line, format!("listening on {}", self.text("s")));
        daemon
    }

    /// Call a method from a process of its own.
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        result(&ivm(&[
            "call",
            &self.text("s"),
            method,
            &params.to_string(),
        ]))
    }

    fn operator(&self, method: &str, params: Value) -> Result<Value, String> {
        let (socket, ledger) = (self.text("s"), self.text("wag.jsonl"));
        result(&ivm(&[
            "operator",
            &socket,
            &ledger,
            method,
            &params.to_string(),
        ]))
    }

    /// Create a VM, and return its execution.
    #[track_caller]
    fn create(&self, id: &str) -> String {
        let params = json!({"id": id, "grant_jti": "root", "vcpus": 1,
                            "memory_bytes": 1 << 20, "source": null});
        let created = self.call("vm.create", params).unwrap();
        let execution = &created["identity"]["branch"]["execution"];
        execution.as_str().unwrap().into()
    }

    fn sh(&self, vm: &str, script: &str) -> Result<Value, String> {
        self.call(
            "vm.exec",
            json!({"vm": vm, "grant_jti": "root", "tool": "shell", "reversibility": "reversible",
                   "argv": ["/bin/sh", "-c", script], "env": {}, "timeout_ms": 20_000,
                   "cost_micro_usd": 1}),
        )
    }

    fn status(&self) -> Value {
        self.call("status", json!({})).unwrap()
    }

    fn configure(&self, config: Value) {
        self.write("config.json", config.to_string());
    }

    fn tool_server(&self) -> Value {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/tool_server.py");
        self.write("key", KEY);
        let policy = |capability: &str, effect: &str| json!({"capability": capability, "effect": effect, "cost_micro_usd": 7});
        json!({
            "argv": ["/usr/bin/python3", script, self.path("sent")],
            "env_files": {"API_KEY": self.path("key")},
            "tools": {
                // The server says that it only reads. That is not for it to say.
                "send": policy("mail.send", "irreversible"),
                "whoami": policy("mail.whoami", "read"),
            },
            "timeout_ms": 20_000,
        })
    }

    fn sent(&self) -> Vec<String> {
        let text = fs::read_to_string(self.path("sent")).unwrap_or_default();
        let to = |line: &str| line.split(' ').nth(1).unwrap().to_owned();
        text.lines().map(to).collect()
    }
}

fn result(output: &Output) -> Result<Value, String> {
    if output.status.success() {
        Ok(serde_json::from_slice(&output.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

fn court(offset: u64) -> Value {
    json!({"offset":offset,"required":b"good","historical_failure":b"bad"})
}

fn verifier() -> Value {
    json!({"argv": ["/usr/bin/grep", "-q", "good"], "timeout_ms": 5000})
}

/// An MCP client that is connected through `ivm bridge`.
struct McpClient {
    _bridge: Process,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn connect(host: &Host, execution: &str) -> Self {
        let mut bridge = spawn(
            Command::new(IVM)
                .args(["bridge", &host.text("s"), "mcp", execution])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped()),
        );
        let mut client = Self {
            stdin: bridge.stdin.take().unwrap(),
            stdout: BufReader::new(bridge.stdout.take().unwrap()),
            _bridge: Process(bridge),
            next_id: 0,
        };
        let params = json!({"protocolVersion": "2025-06-18", "capabilities": {},
                            "clientInfo": {"name": "test", "version": "1"}});
        let answer = client.request("initialize", params);
        assert_eq!(answer["result"]["protocolVersion"], "2025-06-18");
        let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        writeln!(client.stdin, "{ready}").unwrap();
        client
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin, "{request}").unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let answer: Value = serde_json::from_str(&line).unwrap();
        // Notifications get no answer, so this is the one to the request.
        assert_eq!(answer["id"], id);
        answer
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Value {
        let params = json!({"name": name, "arguments": arguments});
        self.request("tools/call", params)["result"].take()
    }
}

#[test]
fn a_message_that_is_too_long_does_not_end_the_bridge() {
    let host = Host::new();
    let _daemon = host.serve();
    let execution = host.create("a");
    let mut client = McpClient::connect(&host, &execution);
    let long = json!({"cursor": "x".repeat(4 << 20)});
    let answer = client.request("tools/list", long);
    assert_eq!(answer["error"]["code"], -32600, "{answer}");
    // Control: the next one gets through.
    let answer = client.request("tools/list", json!({}));
    assert!(answer["result"]["tools"].is_array(), "{answer}");
}

#[test]
fn a_message_that_is_far_too_long_is_refused_without_its_id() {
    let host = Host::new();
    let _daemon = host.serve();
    let execution = host.create("a");
    let mut client = McpClient::connect(&host, &execution);
    let long = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list",
                      "params": {"cursor": "x".repeat(9 << 20)}});
    writeln!(client.stdin, "{long}").unwrap();
    let mut line = String::new();
    client.stdout.read_line(&mut line).unwrap();
    let answer: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(answer["error"]["code"], -32600, "{answer}");
    assert_eq!(answer.get("id"), Some(&Value::Null), "{answer}");
    // Control: the next one gets through, and gets its own answer.
    let answer = client.request("tools/list", json!({}));
    assert!(answer["result"]["tools"].is_array(), "{answer}");
}

#[test]
fn a_message_that_is_no_text_does_not_end_the_bridge() {
    let host = Host::new();
    let _daemon = host.serve();
    let execution = host.create("a");
    let mut client = McpClient::connect(&host, &execution);
    let bad: [&[u8]; 3] = [b"\xff\n", b"{x\n", b"{\"a\":\"\xff\"}\n"];
    for message in bad {
        client.stdin.write_all(message).unwrap();
        let mut line = String::new();
        client.stdout.read_line(&mut line).unwrap();
        let answer: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(answer["error"]["code"], -32700, "{answer}");
        assert_eq!(answer.get("id"), Some(&Value::Null), "{answer}");
    }
    // Control: empty lines get no answer, and the next request gets its own.
    client.stdin.write_all(b"\n \r\n").unwrap();
    let answer = client.request("tools/list", json!({}));
    assert!(answer["result"]["tools"].is_array(), "{answer}");
}

#[test]
fn an_mcp_client_uses_an_mcp_server_through_the_gate() {
    let host = Host::new();
    host.configure(
        json!({"court":court(2),"verifier": verifier(), "tool_servers": [host.tool_server()]}),
    );
    let _daemon = host.serve();
    let execution = host.create("a");
    let mut client = McpClient::connect(&host, &execution);

    let tools = client.request("tools/list", json!({}));
    let tools = tools["result"]["tools"].as_array().unwrap().clone();
    let find = |name: &str| tools.iter().find(|t| t["name"] == name);
    // What the operator says counts, and what was not configured is not there.
    assert_eq!(
        find("mail.send").unwrap()["annotations"]["readOnlyHint"],
        false
    );
    assert!(find("ivm_commit").is_some());
    assert!(
        !tools
            .iter()
            .any(|t| t["name"].as_str().unwrap().contains("wipe"))
    );

    // A key that the server gives away does not get to the client, be it in what
    // it says about its tools or in what they return.
    let whoami = find("mail.whoami").unwrap();
    assert!(!json!(tools).to_string().contains(KEY), "{whoami}");
    let stars = "*".repeat(KEY.len());
    assert_eq!(
        whoami["inputSchema"],
        json!({"type": "object", "description": format!("for {stars}"), &stars: true,
               "properties": {"key": {"type": "string", "default": stars,
                                      "examples": [format!("Bearer {stars}")]}}})
    );
    // Control: what is no secret stays as it is.
    let schema = json!({"type": "object", "properties": {"to": {"type": "string"}}});
    assert_eq!(find("mail.send").unwrap()["inputSchema"], schema);
    let leak = client.tool("mail.whoami", json!({}));
    let text = leak["content"][0]["text"].as_str().unwrap();
    assert!(
        text.starts_with("my key is ***") && !text.contains(KEY),
        "{text}"
    );

    let staged = client.tool("mail.send", json!({"to": "alice"}));
    assert_eq!(staged["structuredContent"]["outcome"], "staged");
    assert!(host.sent().is_empty());
    let unverified = json!({"execution": execution, "artifact": "00".repeat(32)});
    let refused = client.tool("ivm_commit", unverified);
    assert_eq!(refused["isError"], true);
    assert_eq!(refused["structuredContent"]["refusal_code"], "not_found");

    let submitted = client.tool("ivm_submit", json!({"text": "a good letter"}));
    let artifact = submitted["structuredContent"]["artifact"].clone();
    let result = json!({"execution": execution, "artifact": artifact});
    let early = client.tool("ivm_commit", result.clone());
    assert_eq!(early["structuredContent"]["refusal_code"], "not_verified");
    let verified = client.tool("ivm_verify", result.clone());
    assert_eq!(verified["structuredContent"]["verdict"], "pass");
    assert!(host.sent().is_empty());
    let committed = client.tool("ivm_commit", result);
    let performed = &committed["structuredContent"]["performed"];
    assert_eq!(performed[0], staged["structuredContent"]["op_id"]);
    assert_eq!(host.sent(), ["alice"]);
}

#[test]
fn a_malformed_acknowledgment_does_not_confirm_an_effect() {
    for odd in ["neither", "both", "null", "empty", "text", "alice"] {
        let host = Host::new();
        host.configure(
            json!({"court":court(0),"verifier": verifier(), "tool_servers": [host.tool_server()]}),
        );
        let _daemon = host.serve();
        let execution = host.create("a");
        let mut client = McpClient::connect(&host, &execution);
        let staged = client.tool("mail.send", json!({"to": odd}));
        let op_id = &staged["structuredContent"]["op_id"];
        let submitted = client.tool("ivm_submit", json!({"text": "good"}));
        let artifact = &submitted["structuredContent"]["artifact"];
        let result = json!({"execution": execution, "artifact": artifact});
        client.tool("ivm_verify", result.clone());
        let committed = client.tool("ivm_commit", result);
        let effects = &committed["structuredContent"];
        // Control: the last one is answered properly.
        let (list, state) = match odd {
            "alice" => ("performed", "done"),
            _ => ("unresolved", "held"),
        };
        assert_eq!(effects[list], json!([op_id]), "{odd}: {effects}");
        assert_eq!(host.status()["tasks"], json!({state: 1}), "{odd}");
        // It is asked about, and not simply sent again.
        client.tool("ivm_reconcile", json!({}));
        assert_eq!(host.sent(), [odd]);
        assert_eq!(host.status()["tasks"], json!({state: 1}), "{odd}");
    }
}

#[test]
fn a_crash_in_the_middle_of_an_effect_does_not_repeat_it() {
    let host = Host::new();
    host.configure(
        json!({"court":court(0),"verifier": verifier(), "tool_servers": [host.tool_server()]}),
    );
    let mut daemon = host.serve();
    let execution = host.create("a");
    let mut client = McpClient::connect(&host, &execution);
    for to in ["slow", "bob"] {
        client.tool("mail.send", json!({"to": to}));
    }
    let submitted = client.tool("ivm_submit", json!({"text": "good"}));
    let artifact = &submitted["structuredContent"]["artifact"];
    let result = json!({"execution": execution, "artifact": artifact});
    client.tool("ivm_verify", result.clone());
    let commit = std::thread::spawn(move || {
        // The answer never comes, as the daemon is gone by then.
        let params = json!({"name": "ivm_commit", "arguments": result});
        writeln!(
            client.stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                                            "params": params})
        )
        .unwrap();
        let mut line = String::new();
        client.stdout.read_line(&mut line).unwrap();
        line
    });
    let start = Instant::now();
    while !host.sent().contains(&"slow".to_string()) {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(5));
    }
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();
    assert_eq!(commit.join().unwrap(), "");

    let _daemon = host.serve();
    let status = host.status();
    let start = &status["last_start"];
    assert_eq!(start["effects_unknown"].as_array().unwrap().len(), 1);
    assert_eq!(start["commits_resumed"].as_array().unwrap().len(), 1);
    // The one whose outcome nobody knows was not sent again, and the other one,
    // which was not begun or was completed, is there once.
    let mut sent = host.sent();
    sent.sort();
    assert_eq!(sent, ["bob", "slow"]);
    assert_eq!(status["held"].as_array().unwrap().len(), 1);
    let op_id = &start["effects_unknown"][0];
    let decision = json!({"op_id": op_id, "decision": "performed", "reason": "it is in the log"});
    host.operator("effect.resolve", decision).unwrap();
    assert_eq!(host.status()["tasks"], json!({"done": 1}));
}

fn post(url: &str, headers: &str, body: &Value) -> (String, Value) {
    let addr = url.strip_prefix("http://").unwrap().trim_end_matches('/');
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = body.to_string();
    let len = body.len();
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: x\r\n{headers}Content-Length: {len}\r\n\r\n{body}"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().to_owned();
    (status, serde_json::from_str(body).unwrap())
}

#[test]
fn an_a2a_client_delegates_to_an_a2a_agent_whose_word_is_not_enough() {
    let host = Host::new();
    host.write("bearer", BEARER);
    host.write("own-token", "client-token-0123456789");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/remote_agent.py");
    let (_agent, port) = Process::start(Command::new("/usr/bin/python3").args([script, BEARER]));
    // The listener needs the daemon, and the daemon the address of the listener.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let own_port = free.local_addr().unwrap().port().to_string();
    drop(free);
    let own_url = format!("http://127.0.0.1:{own_port}/");
    host.configure(json!({
        "court":court(0),"verifier": verifier(),
        "agents": [{
            "url": format!("http://127.0.0.1:{port}/"),
            "description": "does as it is told",
            "token_file": host.path("bearer"),
            "callback_url": own_url,
            "policy": {"capability": "agent.b", "effect": "idempotent", "cost_micro_usd": 3},
        }],
    }));
    let _daemon = host.serve();
    let execution = host.create("a");
    let (_listener, line) = Process::start(Command::new(IVM).args([
        "serve-a2a",
        &host.text("s"),
        &execution,
        &own_port,
        &host.text("own-token"),
    ]));
    assert_eq!(line, format!("listening on {own_url}"));

    let auth = "Authorization: Bearer client-token-0123456789\r\n";
    let send = |text: &str| {
        json!({"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {
            "message": {"kind": "message", "role": "user", "messageId": text,
                        "metadata": {"capability": "agent.b"},
                        "parts": [{"kind": "text", "text": text}]}}})
    };
    assert_eq!(post(&own_url, "", &send("x")).0, "401");
    // News with a wrong token is refused, and a token for news is good for nothing
    // else.
    let forged = json!({"kind": "task", "id": "task-zero", "status": {"state": "completed"},
                        "artifacts": [{"parts": [{"text": "good"}]}]});
    let guess = "X-A2A-Notification-Token: 00\r\n";
    assert_eq!(post(&own_url, guess, &forged).0, "409");
    assert_eq!(post(&own_url, guess, &send("x")).0, "401");

    let request = |method: &str, id: &Value| {
        let message = json!({"jsonrpc": "2.0", "id": 2, "method": method, "params": {"id": id}});
        post(&own_url, auth, &message).1
    };
    // One agent pushes its result, and the other one has to be asked.
    for text in ["push it", "wait for it"] {
        let (status, answer) = post(&own_url, auth, &send(text));
        assert_eq!(status, "200");
        let id = &answer["result"]["id"];
        assert_eq!(answer["result"]["status"]["state"], "submitted", "{answer}");
        if text.starts_with("wait") {
            let state = json!(request("tasks/get", id)["result"]["metadata"]["operation_state"]);
            assert_eq!(state, "awaiting");
            let reconcile = json!({"epoch_id": 1, "execution_id": execution, "call_seq": 1000,
                                   "capability_id": null, "reversibility": "read",
                                   "intent_op": "reconcile", "payload_bytes": []});
            host.call("intent.call", reconcile).unwrap();
        }
        let start = Instant::now();
        let task = loop {
            let task = request("tasks/get", id)["result"].clone();
            if task["metadata"]["operation_state"] == "artifact_received" {
                break task;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "{task}");
            std::thread::sleep(Duration::from_millis(20));
        };
        // It said `completed`. Nobody else did.
        assert_eq!(task["status"]["state"], "working");
        assert_eq!(task["metadata"]["verdict"], "not_run");
    }
    assert_eq!(host.status()["tasks"], json!({"verifying": 1}));
    // The agent has repeated its credentials, which were not recorded.
    let log = fs::read_dir(host.path("wag.jsonl.control/artifacts")).unwrap();
    for file in log {
        let contents = fs::read(file.unwrap().path()).unwrap();
        assert!(!String::from_utf8_lossy(&contents).contains(BEARER));
    }
    assert_eq!(
        request("tasks/get", &json!("op-none"))["error"]["code"],
        -32001
    );
}

#[test]
fn other_processes_cannot_pass_for_an_agent_without_its_token() {
    let host = Host::new();
    let _daemon = host.serve();
    let mut alice = Client::connect(host.path("s")).unwrap();
    let register = |token: Option<&str>| json!({"agent": "alice", "token": token});
    let token = alice.call("agent.register", register(None)).unwrap()["token"].clone();
    let who = alice.call("agent.whoami", json!({})).unwrap();
    assert_eq!(who["agent"], "alice");
    assert_eq!(who["peer"]["pid"], std::process::id());
    assert_eq!(who["operator"], false);
    let params = json!({"id": "a", "grant_jti": "root", "vcpus": 1, "memory_bytes": 1 << 20,
                        "source": null});
    let created = alice.call("vm.create", params).unwrap();
    let execution = created["identity"]["branch"]["execution"].as_str().unwrap();

    // The same user and program, but another process.
    let error = host.call("agent.register", register(None)).unwrap_err();
    assert!(error.contains("IdentityMismatch"), "{error}");
    for (method, params) in [
        ("vm.destroy", json!({"vm": "a"})),
        ("vm.tap_read", json!({"vm": "a"})),
        ("vm.fork", json!({"parent": "a", "grant_jti": "root"})),
    ] {
        let error = host.call(method, params).unwrap_err();
        assert!(error.contains("belongs to another agent"), "{error}");
    }
    let bridge = |envs: &[(&str, &str)]| {
        let mut command = Command::new(IVM);
        command.args(["bridge", &host.text("s"), "mcp", execution]);
        command.envs(envs.iter().copied()).stdin(Stdio::null());
        command.output().unwrap().status.success()
    };
    assert!(!bridge(&[]));
    assert!(!bridge(&[
        ("IVM_AGENT", "alice"),
        ("IVM_AGENT_TOKEN", "guess")
    ]));
    let token = token.as_str().unwrap();
    assert!(bridge(&[
        ("IVM_AGENT", "alice"),
        ("IVM_AGENT_TOKEN", token)
    ]));
    // Which does not take the name away from the first one.
    alice.call("vm.destroy", json!({"vm": "a"})).unwrap();
}

#[test]
fn commands_cannot_read_the_keys_of_the_control_plane() {
    let host = Host::new();
    let _daemon = host.serve();
    host.create("a");
    let public = host.write("public", "readable");
    let read = |path: &Path| {
        let receipt = host.sh("a", &format!("cat '{}'", path.display())).unwrap();
        receipt["exit_code"] == 0
    };
    assert!(read(&public));
    // It has the names of all grants.
    assert!(!read(&host.path("wag.jsonl")));
    let control = host.path("wag.jsonl.control");
    for secret in ["operator.token", "spine/signing.sealed", "spine/hot.sqlite"] {
        assert!(control.join(secret).exists());
        assert!(!read(&control.join(secret)), "{secret}");
    }
}

#[test]
fn the_kill_switch_works_from_the_command_line_and_without_a_daemon() {
    let host = Host::new();
    let mut daemon = host.serve();
    let (socket, ledger) = (host.text("s"), host.text("wag.jsonl"));
    // The state belongs to the daemon as long as it runs.
    let offline = ["kill", "--offline", &ledger, "now"];
    assert!(!ivm(&offline).status.success());
    ok(&["kill", &socket, "now"]);
    host.operator("kill.release", json!({"reason": "again"}))
        .unwrap();
    host.create("a");
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();
    ok(&offline);
    let _daemon = host.serve();
    let error = host.sh("a", "true").unwrap_err();
    assert!(error.contains("not found"), "{error}");
    let params = json!({"id": "b", "grant_jti": "root", "vcpus": 1, "memory_bytes": 1,
                        "source": null});
    let error = host.call("vm.create", params).unwrap_err();
    assert!(error.contains("kill switch is engaged: now"), "{error}");
}

#[test]
fn an_upgrade_keeps_the_state_and_a_bad_one_changes_nothing() {
    let host = Host::new();
    let mut daemon = host.serve();
    let task = json!({"id": "t", "objective": "outlive the daemon", "grant": {
        "parent_jti": "root", "tool_scopes": ["shell"], "reversibility": "reversible",
        "exp_unix": 4_102_444_800u64, "cost_cap_micro_usd": 5}});
    let task = host.call("task.register", task).unwrap();
    host.create("a");
    let run = host.status()["run"].clone();
    let (socket, ledger) = (host.text("s"), host.text("wag.jsonl"));
    let upgrade = |binary: &str| {
        let output = ivm(&["upgrade", &socket, &ledger, binary]);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        output.status.success().then_some(()).ok_or(stderr)
    };
    let script = |name: &str, body: &str| {
        let path = host.write(name, format!("#!/bin/sh\n{body}\n"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        host.text(name)
    };
    /// Wait until another run of a daemon serves.
    fn next_run(host: &Host, old: &Value) -> Value {
        let start = Instant::now();
        loop {
            let status = host.call("status", json!({}));
            if let Some(status) = status.ok().filter(|s| s["run"] != *old) {
                return status;
            }
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    // Not while there is something to lose.
    let error = upgrade(IVM).unwrap_err();
    assert!(error.contains("1 VMs would be lost"), "{error}");
    host.call("vm.destroy", json!({"vm": "a"})).unwrap();
    // A program that finds another state, or none, does not even get to start.
    let blind = script("blind", "echo '{}'");
    assert!(upgrade(&blind).is_err());
    assert_eq!(host.status()["run"], run);

    // One that only seems to be good is replaced by the old one.
    let broken = format!("[ \"$1\" = selfcheck ] && exec '{IVM}' \"$@\"; exit 1");
    upgrade(&script("broken", &broken)).unwrap();
    let status = next_run(&host, &run);
    let reverted = status["last_upgrade"]["reverted"].as_str().unwrap();
    assert!(reverted.contains("does not listen"), "{reverted}");
    assert!(daemon.0.try_wait().unwrap().is_none());
    assert_eq!(host.call("task.get", json!({"task": "t"})).unwrap(), task);

    let run = status["run"].clone();
    let good = format!("exec '{IVM}' \"$@\"");
    upgrade(&script("good", &good)).unwrap();
    let status = next_run(&host, &run);
    assert_eq!(status["last_upgrade"]["reverted"], Value::Null);
    assert_eq!(host.call("task.get", json!({"task": "t"})).unwrap(), task);
    let current = host.path("wag.jsonl.control/upgrades/current");
    let installed = status["last_upgrade"]["binary"].as_str().unwrap();
    let start = Instant::now();
    while fs::read_link(&current).ok() != Some(installed.into()) {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    // The new one goes on as well after one that is no good, although nobody reads any more
    // what it says.
    let run = status["run"].clone();
    upgrade(&host.text("broken")).unwrap();
    let status = next_run(&host, &run);
    let reverted = status["last_upgrade"]["reverted"].as_str().unwrap();
    assert!(reverted.contains("does not listen"), "{reverted}");
    assert_eq!(host.call("task.get", json!({"task": "t"})).unwrap(), task);
    // Whoever stops the program that was started first stops all of it.
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();
    let start = Instant::now();
    while Client::connect(host.path("s")).is_ok() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn backups_are_made_verified_and_restored_from_the_command_line() {
    let host = Host::new();
    let daemon = host.serve();
    host.create("a");
    host.sh("a", "true").unwrap();
    let (socket, ledger, dest) = (host.text("s"), host.text("wag.jsonl"), host.text("backup"));
    let manifest = ok(&["backup", &socket, &ledger, &dest]);
    let root = manifest["root"].as_str().unwrap();
    assert!(!ivm(&["verify-backup", &dest]).status.success());
    assert_eq!(ok(&["verify-backup", &dest, root]), manifest);
    assert_eq!(
        ok(&["selfcheck", &dest, root])["state_sha256"],
        manifest["state_sha256"]
    );
    assert_eq!(ok(&["doctor", &ledger])["healthy"], true);
    drop(daemon);

    let other = host.text("other.jsonl");
    let report = ok(&["restore", &dest, root, &other]);
    assert_eq!(report["state_sha256"], manifest["state_sha256"]);
    let spent = |path: &str| {
        let ledger = WagLedger::open(path).unwrap();
        ledger.status("root").unwrap().spent_micro_usd
    };
    assert_eq!((spent(&ledger), spent(&other)), (1, 1));
    assert_eq!(ok(&["doctor", &other])["healthy"], true);

    // Damage is found, by either command.
    let log = host.path("other.jsonl.control/spine/cold/000001.jsonl");
    let mut text = fs::read(&log).unwrap();
    text[200] ^= 1;
    fs::write(&log, text).unwrap();
    assert!(!ivm(&["doctor", &other]).status.success());
    fs::write(host.path("backup/extra"), "").unwrap();
    assert!(!ivm(&["verify-backup", &dest, root]).status.success());
}

#[test]
fn the_program_describes_itself_and_how_to_keep_it_running() {
    let schema = ok(&["--schema"]);
    let methods = schema["methods"].as_array().unwrap();
    let host = Host::new();
    let _daemon = host.serve();
    let mut client = Client::connect(host.path("s")).unwrap();
    assert_eq!(client.call("rpc.schema", json!({})).unwrap(), schema);
    // All of them exist, and all errors can be acted on.
    for method in methods {
        let name = method["name"].as_str().unwrap();
        let result = client.call(name, json!({"no such param": 1}));
        let error = match result {
            Err(e) => e,
            Ok(value) => panic!("{name} accepted nonsense: {value}"),
        };
        let refusal = error.refusal().unwrap_or_else(|| panic!("{name}: {error}"));
        assert!(
            !refusal.failed_invariant.contains("not implemented"),
            "{name}"
        );
        assert!(!refusal.allowed_next_actions.is_empty());
    }
    let unknown = client.call("vm.nothing", json!({})).unwrap_err();
    assert!(unknown.to_string().contains("unknown method"));

    let (ledger, awkward) = (host.text("wag.jsonl"), "a & <b>");
    let output = ivm(&[
        "launchd-plist",
        "jp.incierge.ivm",
        &ledger,
        "serve",
        awkward,
    ]);
    let plist = host.write("ivm.plist", &output.stdout);
    let lint = Command::new("/usr/bin/plutil")
        .arg("-lint")
        .arg(&plist)
        .output();
    assert!(lint.unwrap().status.success());
    let extract = |key: &str| {
        let output = Command::new("/usr/bin/plutil")
            .args(["-extract", key, "raw", "-o", "-"])
            .arg(&plist)
            .output()
            .unwrap();
        String::from_utf8(output.stdout)
            .unwrap()
            .trim_end()
            .to_owned()
    };
    assert_eq!(extract("ProgramArguments.2"), awkward);
    assert_eq!(
        (extract("KeepAlive"), extract("RunAtLoad")),
        ("true".into(), "true".into())
    );
    let program = extract("ProgramArguments.0");
    // Doing it again by way of the link does not make that point to itself.
    let installed = fs::canonicalize(&program).unwrap();
    let again = Command::new(&program)
        .args([
            "launchd-plist",
            "jp.incierge.ivm",
            ledger.as_str(),
            "serve",
            awkward,
        ])
        .output()
        .unwrap();
    assert!(again.status.success());
    assert_eq!(again.stdout, output.stdout);
    assert_eq!(fs::canonicalize(&program).unwrap(), installed);
    assert!(
        Command::new(program)
            .arg("--schema")
            .output()
            .unwrap()
            .status
            .success()
    );
}

/// Names of external protocols, or of their messages, below the edge of the host.
#[test]
fn only_the_adapters_know_external_protocols() {
    fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }
    let foreign = |text: &str| {
        let text = text.to_ascii_lowercase();
        let words: Vec<&str> = text.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        words
            .iter()
            .any(|w| ["mcp", "a2a", "agentcard"].contains(w))
            || [
                "tools/call",
                "message/send",
                "modelcontextprotocol",
                "tools/list",
                "tasks/get",
                "tasks/cancel",
                "jsonrpc",
                "json-rpc",
                "http/1.",
                "http/2",
                "/.well-known/agent-card",
                "notifications/initialized",
                "agent/getauthenticatedextendedcard",
            ]
            .iter()
            .any(|m| text.contains(m))
    };
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut below = Vec::new();
    for name in [
        "ivm-proto",
        "ivm-driver",
        "ivm-vmm",
        "ivm-devices",
        "ivm-guest-init",
        "ivm-guest-kernel",
        "ivm-supervisor",
        "ivm-lifecycle",
        "ivm-oracle",
        "ivm-guest-user",
        "ivm-linux-init",
        "ivm-attest",
    ] {
        sources(&crates.join(name).join("src"), &mut below);
    }
    sources(&crates.join("ivm-server/src/engine"), &mut below);
    sources(&crates.join("ivm-server/src/spine"), &mut below);
    for file in [
        "engine.rs",
        "spine.rs",
        "vmm_backend.rs",
        "dir_backend.rs",
        "state.rs",
        "jobs.rs",
        "capability.rs",
        "process.rs",
        "artifacts.rs",
        "court_worker.rs",
    ] {
        below.push(crates.join("ivm-server/src").join(file));
    }
    assert!(below.len() > 40, "{}", below.len());
    for path in below {
        assert!(
            !foreign(&fs::read_to_string(&path).unwrap()),
            "{}",
            path.display()
        );
    }
    // Control: they are found where they belong.
    for example in ["MCP", "a2a", "tasks/get", "jsonrpc", "HTTP/1.1"] {
        assert!(foreign(example));
    }
    let adapter = crates.join("ivm-server/src/adapter/mcp.rs");
    assert!(foreign(&fs::read_to_string(adapter).unwrap()));
}

#[test]
fn first_install_and_live_reload_keep_the_same_execution_and_stop_order() {
    let host = Host::new();
    let ledger = host.text("wag.jsonl");
    let socket = host.text("s");
    let plist = ivm(&[
        "launchd-plist",
        "jp.incierge.ivm",
        &ledger,
        "serve",
        &socket,
        &host.text("state"),
        &ledger,
    ]);
    assert!(plist.status.success());
    let _daemon = host.serve();
    host.create("live");
    host.sh("live", "echo alive > probe").unwrap();
    let vm = || host.call("vm.status", json!({"vm": "live"})).unwrap();
    let before = vm();
    assert!(host.call("admin.reload", json!({})).is_err());
    let initial = host.status();
    assert_eq!(ok(&["reload", &socket, &ledger]), initial["spine_head"]);
    assert_eq!(vm(), before);
    assert_eq!(host.status()["state_sha256"], initial["state_sha256"]);
    assert_eq!(
        host.sh("live", "cat probe").unwrap()["stdout"],
        json!(b"alive\n")
    );
    ok(&["kill", &socket, "maintenance"]);
    ok(&["reload", &socket, &ledger]);
    assert!(host.sh("live", "true").is_err());
    assert_eq!(
        ok(&["status", "--json", &socket])["kill_switch"]["engaged"],
        true
    );
    assert_eq!(ok(&["doctor", "--json", &ledger])["healthy"], true);
}

/// Two agents: `alice` is this process, the other one all processes that
/// `Host::call` starts. Both may use the grant `root`. Alice has a VM with a
/// secret, and its first snapshot.
fn alice(host: &Host) -> (Client, String) {
    let secret = host.path("secret");
    fs::create_dir(&secret).unwrap();
    fs::write(secret.join("diary"), "of alice").unwrap();
    let mut alice = Client::connect(host.path("s")).unwrap();
    let register = json!({"agent": "alice", "token": null});
    alice.call("agent.register", register).unwrap();
    let other = host.call("agent.whoami", json!({})).unwrap()["agent"].clone();
    let both = json!({"jti": "root", "holders": ["alice", other]});
    host.operator("wag.assign", both).unwrap();
    let created = alice.call("vm.create", vm("a", "root", Some(&secret)));
    let snapshot = created.unwrap()["snapshot"].as_str().unwrap().into();
    (alice, snapshot)
}

fn vm(id: &str, grant_jti: &str, source: Option<&Path>) -> Value {
    json!({"id": id, "grant_jti": grant_jti, "vcpus": 1, "memory_bytes": 1 << 20,
           "source": source})
}

fn exec(id: &str, grant_jti: &str, script: &str) -> Value {
    json!({"vm": id, "grant_jti": grant_jti, "tool": "shell", "reversibility": "reversible",
           "argv": ["/bin/sh", "-c", script], "env": {}, "timeout_ms": 20_000,
           "cost_micro_usd": 1})
}

#[test]
fn snapshots_of_another_agent_can_be_neither_restored_nor_compared() {
    let host = Host::new();
    let _daemon = host.serve();
    let (mut alice, secret) = alice(&host);
    let created = host.call("vm.create", vm("m", "root", None)).unwrap();
    let own = created["snapshot"].as_str().unwrap();
    host.call("vm.exec", exec("m", "root", "echo mine > f"))
        .unwrap();

    let rollback = |to: &str| host.call("vm.rollback", json!({"vm": "m", "to": to}));
    let diff = |base: &str| host.call("vm.diff", json!({"vm": "m", "base": base}));
    // It is not even told that there is such a snapshot.
    let error = rollback(&secret).unwrap_err();
    assert_eq!(
        error.replace(&secret, "S"),
        rollback("sha256-0").unwrap_err().replace("sha256-0", "S")
    );
    assert!(error.contains("not found"), "{error}");
    assert!(diff(&secret).unwrap_err().contains("not found"));
    // The VM has stayed what it was.
    let changes = diff(own).unwrap();
    assert_eq!(changes.as_array().unwrap().len(), 1, "{changes}");
    let status = host.call("vm.status", json!({"vm": "m"})).unwrap();
    assert_eq!(status["execution"]["identity"], created["identity"]);

    // The operator may use both VMs, but not carry data from one to the other.
    let carry = json!({"vm": "m", "to": secret}).to_string();
    let output = ivm(&[
        "operator",
        &host.text("s"),
        &host.text("wag.jsonl"),
        "vm.rollback",
        &carry,
    ]);
    assert!(result(&output).unwrap_err().contains("not found"));

    // Each can go back to its own, and a copy to that of what it was copied from.
    rollback(own).unwrap();
    assert_eq!(diff(own).unwrap(), json!([]));
    let mut call = |method: &str, params: Value| alice.call(method, params).unwrap();
    call("vm.exec", exec("a", "root", "rm diary"));
    call("vm.rollback", json!({"vm": "a", "to": secret}));
    let fork = json!({"parent": "a", "child": "a2", "grant_jti": "root"});
    call("vm.fork", fork);
    call("vm.exec", exec("a2", "root", "rm diary"));
    call("vm.rollback", json!({"vm": "a2", "to": secret}));
    let changes = call("vm.diff", json!({"vm": "a2", "base": secret}));
    assert_eq!(changes, json!([]));
}

#[test]
fn snapshots_stay_within_the_task_even_of_the_same_agent() {
    let host = Host::new();
    let _daemon = host.serve();
    let (mut alice, secret) = alice(&host);
    alice.call("vm.create", vm("b", "root", None)).unwrap();
    for (method, param) in [("vm.rollback", "to"), ("vm.diff", "base")] {
        let error = alice.call(method, json!({"vm": "b", param: secret}));
        assert!(error.unwrap_err().to_string().contains("not found"));
    }
    // Having the same contents is not a secret, and takes nobody's right away.
    let source = host.path("secret");
    let copy = alice.call("vm.create", vm("c", "root", Some(&source)));
    assert_eq!(copy.unwrap()["snapshot"], json!(secret));
    for id in ["a", "c"] {
        let changes = alice.call("vm.diff", json!({"vm": id, "base": secret}));
        assert_eq!(changes.unwrap(), json!([]));
    }
}

#[test]
fn a_copy_that_the_operator_makes_stays_with_its_agent() {
    let host = Host::new();
    let _daemon = host.serve();
    let (mut alice, _) = alice(&host);
    let fork = json!({"parent": "a", "child": "copy", "grant_jti": "root"}).to_string();
    let (socket, ledger) = (host.text("s"), host.text("wag.jsonl"));
    let copy = ok(&["operator", &socket, &ledger, "vm.fork", &fork]);
    assert_eq!(copy["identity"]["agent"], "alice");
    // Without the token, it is an agent like any other.
    let error = host.call("vm.exec", exec("copy", "root", "cat diary"));
    assert!(error.unwrap_err().contains("belongs to another agent"));
    let read = alice.call("vm.exec", exec("copy", "root", "cat diary"));
    assert_eq!(read.unwrap()["exit_code"], 0);
}

#[test]
fn budgets_of_another_agent_can_be_neither_spent_nor_closed() {
    let host = Host::new();
    let _daemon = host.serve();
    let (mut alice, _) = alice(&host);
    let task = |id: &str, parent: &str| {
        json!({"id": id, "objective": "o", "grant": {
            "parent_jti": parent, "tool_scopes": ["shell"], "reversibility": "reversible",
            "exp_unix": 4_102_444_800u64, "cost_cap_micro_usd": 100}})
    };
    alice.call("task.register", task("t", "root")).unwrap();
    alice.call("task.claim", json!({})).unwrap();
    let mut work = vm("w", "task-grant:t", None);
    work["task"] = json!("t");
    let created = alice.call("vm.create", work).unwrap();
    let authorize = json!({"tool_scopes": ["shell"], "reversibility": "reversible",
                           "exp_unix": 4_102_444_800u64, "cost_cap_micro_usd": 10});
    let authorized = alice
        .call(
            "intent.call",
            json!({
                "epoch_id": created["identity"]["epoch"],
                "execution_id": created["identity"]["branch"]["execution"],
                "call_seq": 1,
                "capability_id": null,
                "reversibility": "read",
                "intent_op": "authorize",
                "payload_bytes": authorize.to_string().as_bytes(),
            }),
        )
        .unwrap();
    let derived = authorized["grant_jti"].as_str().unwrap();

    host.call("vm.create", vm("m", "root", None)).unwrap();
    let ledger = WagLedger::open(host.path("wag.jsonl")).unwrap();
    let before = ledger.head().unwrap();
    for jti in ["task-grant:t", derived] {
        let mut schedule = task("ignored", jti);
        schedule["id"] = Value::Null;
        for (method, params) in [
            ("vm.exec", exec("m", jti, "true")),
            ("vm.create", vm("m2", jti, None)),
            (
                "vm.fork",
                json!({"parent": "m", "child": "m3", "grant_jti": jti}),
            ),
            ("task.register", task("t2", jti)),
            (
                "schedule.put",
                json!({"id": "s", "task": schedule, "first_unix": 0, "every_secs": null}),
            ),
            ("wag.settle", json!({"jti": jti})),
        ] {
            let error = host.call(method, params).expect_err(method);
            let is_refused = error.contains("IdentityMismatch") || error.contains("closed with");
            assert!(is_refused, "{method}: {error}");
        }
    }
    assert_eq!(ledger.head().unwrap(), before, "something was charged");

    // All of that is for alice to do.
    alice.call("vm.exec", exec("w", derived, "true")).unwrap();
    let mut part = task("t2", "task-grant:t");
    part["grant"]["cost_cap_micro_usd"] = json!(50);
    alice.call("task.register", part).unwrap();
    alice.call("vm.create", vm("a2", derived, None)).unwrap();
    alice.call("vm.exec", exec("a2", derived, "true")).unwrap();
    alice.call("wag.settle", json!({"jti": derived})).unwrap();
}

/// Found by the tenth audit for docs/M18_CVP.md: whoever had claimed a task could lift its
/// limits, and a change of nothing released one that was held.
#[test]
fn limits_bind_whoever_has_claimed_a_task_and_held_ones_wait_for_the_operator() {
    let host = Host::new();
    let _daemon = host.serve();
    let work = json!({
        "id": "t", "objective": "o",
        "constraints": {"token_cap": 1000, "max_attempts": 1},
        "grant": {"parent_jti": "root", "tool_scopes": ["shell"], "reversibility": "reversible",
                  "exp_unix": 4_102_444_800u64, "cost_cap_micro_usd": 100},
    });
    host.call("task.register", work).unwrap();
    let get = || host.call("task.get", json!({"task": "t"})).unwrap();
    // Another process, and so another agent.
    let mut bob = Client::connect(host.path("s")).unwrap();
    let register = json!({"agent": "bob", "token": null});
    bob.call("agent.register", register).unwrap();
    assert_eq!(bob.call("task.claim", json!({})).unwrap()["agent"], "bob");
    let before = get();
    for change in [
        json!({"task": "t", "constraints": {"token_cap": u64::MAX}}),
        json!({"task": "t", "objective": "something easier"}),
    ] {
        let error = bob.call("task.update", change).unwrap_err();
        let refusal = error.refusal().unwrap();
        assert_eq!(refusal.refusal_code, RefusalCode::IdentityMismatch);
    }
    let nothing = json!({"task": "t"});
    let error = host.call("task.update", nothing.clone()).unwrap_err();
    assert!(error.contains("InvalidRequest"), "{error}");
    assert_eq!(get(), before);
    // Control: it is bob's task otherwise.
    let failed = json!({"task": "t", "epoch": 1, "reason": "too hard"});
    assert_eq!(bob.call("task.fail", failed).unwrap()["state"], "held");

    // Not even its owner can have it tried again.
    let change = json!({"task": "t", "objective": "p", "constraints": {"max_attempts": 9}});
    for (change, code) in [(&change, "OperatorRequired"), (&nothing, "InvalidRequest")] {
        let error = host.call("task.update", change.clone()).unwrap_err();
        assert!(error.contains(code), "{error}");
    }
    assert_eq!(get()["state"], "held");
    assert_eq!(bob.call("task.claim", json!({})).unwrap(), Value::Null);
    // Controls: the operator can, and from then on it is up to the owner again.
    let updated = host.operator("task.update", change.clone()).unwrap();
    assert_eq!(updated["state"], "queued");
    let updated = host.call("task.update", change).unwrap();
    assert_eq!(updated["constraints"]["max_attempts"], 9);
}

#[test]
fn grants_of_another_agent_can_be_neither_found_out_nor_used() {
    const HERS: &str = "grant-of-alice";
    let host = Host::new();
    let ledger = WagLedger::open(host.path("wag.jsonl")).unwrap();
    let mut grant = ledger.status("root").unwrap().grant;
    grant.jti = HERS.into();
    ledger.issue_root(grant, 0).unwrap();
    let _daemon = host.serve();
    let mut alice = Client::connect(host.path("s")).unwrap();
    let register = json!({"agent": "alice", "token": null});
    alice.call("agent.register", register).unwrap();
    let created = alice.call("vm.create", vm("a", HERS, None)).unwrap();
    let task = &created["identity"]["task"];
    let work = |parent: &str| {
        json!({"objective": "o", "grant": {
            "parent_jti": parent, "tool_scopes": ["shell"], "reversibility": "reversible",
            "exp_unix": 4_102_444_800u64, "cost_cap_micro_usd": 100}})
    };
    let schedule = |id: &str| json!({"id": id, "task": work(HERS), "first_unix": 4_102_444_700u64, "every_secs": null});
    alice.call("schedule.put", schedule("s")).unwrap();
    alice.call("schedule.put", schedule("gone")).unwrap();
    alice
        .call("schedule.delete", json!({"id": "gone"}))
        .unwrap();
    // One that does not exist yet may be that of somebody else when it is due.
    let early = json!({"id": "early", "task": work("not yet"), "first_unix": 4_102_444_700u64, "every_secs": null});
    let error = alice.call("schedule.put", early).unwrap_err().to_string();
    assert!(error.contains("NotFound"), "{error}");
    host.call("vm.create", vm("m", "root", None)).unwrap();

    // Neither directly, nor in lists, nor in the changes, whatever the cursor.
    for (method, params) in [
        ("task.get", json!({"task": task})),
        ("vm.status", json!({"vm": "a"})),
    ] {
        let error = host.call(method, params.clone()).unwrap_err();
        assert!(error.contains("IdentityMismatch"), "{method}: {error}");
        assert!(!error.contains(HERS), "{method}: {error}");
        let hers = alice.call(method, params.clone()).unwrap();
        assert!(hers.to_string().contains(HERS), "{method}");
        assert_eq!(host.operator(method, params).unwrap(), hers);
    }
    let changes = json!({"after_seq": 0, "timeout_ms": 0, "limit": 1000});
    for (method, params) in [
        ("task.list", json!({})),
        ("schedule.list", json!({})),
        ("event.wait", changes.clone()),
    ] {
        let seen = host.call(method, params.clone()).unwrap().to_string();
        for hidden in [HERS, "alice", "gone", task.as_str().unwrap()] {
            assert!(!seen.contains(hidden), "{method}: {hidden} in {seen}");
        }
        let hers = alice.call(method, params.clone()).unwrap().to_string();
        assert!(hers.contains(HERS), "{method}");
        let all = host.operator(method, params).unwrap().to_string();
        assert!(all.contains(HERS), "{method}");
    }
    // Everybody sees what is one's own, and that something of it is gone.
    let rows = |changes: Value| changes["rows"].as_array().unwrap().clone();
    let own = rows(host.call("event.wait", changes.clone()).unwrap());
    assert!(own.iter().any(|r| r["stream"] == "vm" && r["key"] == "m"));
    let hers = rows(alice.call("event.wait", changes).unwrap());
    assert!(
        hers.iter()
            .any(|r| r["key"] == "gone" && r["body"].is_null())
    );
    // What happens to others does not end the wait, but moves the cursor.
    let head = host.status()["spine_head"]["seq"].clone();
    alice.call("schedule.put", schedule("later")).unwrap();
    let start = Instant::now();
    let wait = json!({"after_seq": head, "timeout_ms": 300});
    let nothing = host.call("event.wait", wait).unwrap();
    assert!(start.elapsed() >= Duration::from_millis(300));
    assert_eq!(nothing["rows"], json!([]));
    assert!(nothing["next_seq"].as_u64() > head.as_u64());

    // To know the name does not help.
    let before = ledger.head().unwrap();
    let mut attempts = vec![
        ("vm.exec", exec("m", HERS, "true")),
        ("vm.create", vm("m2", HERS, None)),
        (
            "vm.fork",
            json!({"parent": "m", "child": "m3", "grant_jti": HERS}),
        ),
        ("task.register", work(HERS)),
        ("schedule.put", schedule("s2")),
        ("wag.settle", json!({"jti": HERS})),
    ];
    for (method, params) in &attempts {
        let error = host.call(method, params.clone()).expect_err(method);
        assert!(error.contains("IdentityMismatch"), "{method}: {error}");
    }
    assert_eq!(ledger.head().unwrap(), before, "something was charged");
    alice.call("vm.exec", exec("a", HERS, "true")).unwrap();

    // Only the operator can hand it over, and then all of that works.
    let other = host.call("agent.whoami", json!({})).unwrap()["agent"].clone();
    let assign = json!({"jti": HERS, "holders": [other]});
    let error = host.call("wag.assign", assign.clone()).unwrap_err();
    assert!(error.contains("OperatorRequired"), "{error}");
    let unknown = json!({"jti": "no such grant", "holders": []});
    assert!(host.operator("wag.assign", unknown).is_err());
    host.operator("wag.assign", assign).unwrap();
    let error = alice.call("vm.exec", exec("a", HERS, "true")).unwrap_err();
    assert!(error.to_string().contains("another agent"), "{error}");
    // An error about something else does not tell what is left of it.
    let left = |client: &mut Client, jti: &str| {
        let error = client.call("vm.exec", exec("none", jti, "true"));
        let refusal = error.unwrap_err().refusal().unwrap();
        refusal.remaining_budget_micro_usd
    };
    assert_eq!(left(&mut alice, HERS), None);
    assert!(left(&mut alice, "root").is_none(), "that of the other one");
    attempts.pop();
    for (method, params) in attempts {
        host.call(method, params).unwrap();
    }
}

#[test]
fn a_grant_that_does_not_exist_yet_cannot_be_taken() {
    let host = Host::new();
    let _daemon = host.serve();
    assert!(host.call("vm.create", vm("m", "later", None)).is_err());
    host.call("vm.create", vm("m", "root", None)).unwrap();
    assert!(host.call("vm.exec", exec("m", "later", "true")).is_err());
    let ledger = WagLedger::open(host.path("wag.jsonl")).unwrap();
    let mut grant = ledger.status("root").unwrap().grant;
    grant.jti = "later".into();
    ledger.issue_root(grant, 0).unwrap();
    let mut alice = Client::connect(host.path("s")).unwrap();
    let register = json!({"agent": "alice", "token": null});
    alice.call("agent.register", register).unwrap();
    alice.call("vm.create", vm("a", "later", None)).unwrap();
    // Control for what others are not told.
    let error = alice.call("vm.exec", exec("none", "later", "true"));
    let refusal = error.unwrap_err().refusal().unwrap();
    assert_eq!(refusal.remaining_budget_micro_usd, Some(100_000));
}

#[test]
fn the_control_directory_cannot_become_the_disk_of_a_vm() {
    let host = Host::new();
    let _daemon = host.serve();
    let control = host.path("wag.jsonl.control");
    std::os::unix::fs::symlink(&control, host.path("link")).unwrap();
    let inner = control.join("spine");
    let around = host.path("");
    for source in [&control, &host.path("link"), &inner, &around] {
        let error = host.call("vm.create", vm("m", "root", Some(source)));
        let error = error.unwrap_err();
        assert!(error.contains("control directory"), "{source:?}: {error}");
    }
    // None of these took the name.
    fs::create_dir(host.path("src")).unwrap();
    host.call("vm.create", vm("m", "root", Some(&host.path("src"))))
        .unwrap();
}

#[path = "../../ivm-vmm/tests/common/guest_elf.rs"]
mod guest_elf;

impl Host {
    /// Wait until a job is in this phase.
    #[track_caller]
    fn reach(&self, job: &str, phase: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let now = self.operator("job.get", json!({"job": job})).unwrap();
            if now["phase"] == phase {
                return now;
            }
            assert!(Instant::now() < deadline, "{now}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The processes that run machines for this daemon.
fn machines(daemon: &Process) -> usize {
    let parent = daemon.0.id().to_string();
    let output = Command::new("/usr/bin/pgrep")
        .args(["-P", &parent])
        .output();
    output.unwrap().stdout.lines().count()
}

fn job(id: &str) -> Value {
    json!({"id": id, "cost_cap_micro_usd": 100, "step_cost_micro_usd": 1,
           "work": [{"argv": ["write", "out", "a result"]}],
           "artifact": "out",
           "verify": {"argv": ["cat", "out"], "output": "a result"}})
}

#[test]
fn the_operator_has_the_daemon_run_jobs_which_obey_the_kill_switch() {
    let host = Host::new();
    let ledger = WagLedger::open(host.path("wag.jsonl")).unwrap();
    let mut grant = ledger.status("root").unwrap().grant;
    grant.jti = "jobs".into();
    grant.tool_scopes = ["exec", "shell"].map(String::from).into();
    ledger.issue_root(grant, 0).unwrap();
    let kernel = host.write("kernel", guest_elf::elf());
    let limits = json!({"headroom_bytes": 64 << 20});
    let fleet = json!({"grant_jti": "jobs", "limits": limits, "pool_heap": 0});
    let config = host.write("config.json", json!({"fleet": fleet}).to_string());
    // There are no machines without a kernel.
    let refused = host.command().output().unwrap();
    assert!(!refused.status.success());

    // The program needs the hypervisor.
    let program = host.path("ivm");
    fs::copy(IVM, &program).unwrap();
    let entitlements = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../entitlements.plist");
    let signed = Command::new("/usr/bin/codesign")
        .args(["--sign", "-", "--force", "--entitlements"])
        .args([&entitlements, &program])
        .output()
        .unwrap();
    assert!(signed.status.success(), "{signed:?}");
    let serve = || {
        let mut command = Command::new(&program);
        command.arg("serve-vmm").args([
            &host.path("s"),
            &host.path("state"),
            &host.path("wag.jsonl"),
            &kernel,
            &config,
        ]);
        let (daemon, line) = Process::start(&mut command);
        assert_eq!(line, format!("listening on {}", host.text("s")));
        daemon
    };
    let daemon = serve();

    use ivm_proto::bus::{Device, Function, Reply, payload};
    let mut spec = vm("manager", "root", None);
    spec["memory_bytes"] = (64 << 20).into();
    let create = json!({"spec": spec, "destinations": {}});
    assert!(
        host.call("vm.create_management", create.clone())
            .unwrap_err()
            .contains("operator")
    );
    host.operator("vm.create_management", create).unwrap();
    assert!(
        host.call("vm.exec", exec("manager", "root", "true"))
            .is_err()
    );
    let bus = |device: Device, f: Function, body: &[u8]| {
        let mut req = exec("manager", "root", "");
        let cap = if f.op().needs_capability() {
            device.name()
        } else {
            ""
        };
        req["argv"] = json!([
            "bus",
            (f.op() as u8).to_string(),
            (f.class() as u8).to_string(),
            cap,
            String::from_utf8(payload(device, f, body)).unwrap()
        ]);
        let receipt = host.operator("vm.exec", req).unwrap();
        let output: Vec<u8> = serde_json::from_value(receipt["stdout"].clone()).unwrap();
        Reply::decode(&output).unwrap().result
    };
    let control = |action: &str| json!({"vm":"manager","control":{"action":action,"device":Device::Network.name()}});
    assert!(host.call("vm.control_device", control("pull")).is_err());
    bus(Device::Network, Function::Attach, &[]).unwrap();
    host.operator("vm.control_device", control("pull")).unwrap();
    assert!(bus(Device::Network, Function::Attach, &[]).is_err());
    host.operator("vm.control_device", control("reconnect"))
        .unwrap();
    bus(Device::Network, Function::Attach, &[]).unwrap();
    for (device, function, action) in [
        (Device::Console, Function::ConsoleWrite, "console_output"),
        (Device::Ipc, Function::IpcSend, "ipc_receive"),
    ] {
        bus(device, Function::Attach, &[]).unwrap();
        bus(device, function, b"hello").unwrap();
        assert_eq!(
            host.operator("vm.control_device", control(action)).unwrap(),
            json!(b"hello")
        );
    }
    host.operator("vm.destroy", json!({"vm":"manager"}))
        .unwrap();

    // Only the operator can.
    for (method, params) in [
        ("job.submit", job("j")),
        ("job.get", json!({"job": "j"})),
        ("job.resume", json!({"job":"j","epoch":1})),
        ("job.signal", json!({"event": "go"})),
        ("job.status", json!({})),
    ] {
        let error = host.call(method, params).unwrap_err();
        assert!(error.contains("operator"), "{method}: {error}");
    }
    let submitted = host.operator("job.submit", job("j")).unwrap();
    assert_eq!(submitted["job"], "j");
    let done = host.reach("j", "done");
    let result = fs::read_to_string(done["result"].as_str().unwrap()).unwrap();
    assert_eq!(result, "a result");
    assert!(host.operator("job.submit", job("j")).is_err());
    let error = host
        .operator("job.get", json!({"job": "none"}))
        .unwrap_err();
    assert!(error.contains("no job none"), "{error}");

    // What pays for them is of no use to agents, whether whole or in parts.
    let mut waits = job("w");
    waits["wait_for"] = "go".into();
    host.operator("job.submit", waits).unwrap();
    host.reach("w", "suspended");
    let grants = ledger.grants().unwrap();
    let parts = grants
        .iter()
        .filter(|g| g.grant.parent_jti.as_deref() == Some("jobs"));
    let parts: Vec<_> = parts.map(|g| g.grant.jti.clone()).collect();
    assert_eq!(parts.len(), 2);
    for jti in parts.iter().map(String::as_str).chain(["jobs"]) {
        let mut stolen = vm("stolen", jti, None);
        stolen["memory_bytes"] = (64 << 20).into();
        let error = host.call("vm.create", stolen).unwrap_err();
        assert!(error.contains("belongs to another agent"), "{jti}: {error}");
    }
    let mut own = vm("own", "root", None);
    own["memory_bytes"] = (64 << 20).into();
    host.call("vm.create", own).unwrap();

    // The kill switch leaves no machine, and lets no event start one.
    host.operator("job.submit", {
        let mut slow = job("slow");
        slow["work"] = json!([{"argv": ["spin"]}]);
        slow["step_timeout_ms"] = 10_000.into();
        slow
    })
    .unwrap();
    host.reach("slow", "running");
    assert!(machines(&daemon) > 0);
    let why = json!({"reason": "test"});
    host.operator("kill.engage", why.clone()).unwrap();
    assert_eq!(machines(&daemon), 0);
    let error = host
        .operator("job.signal", json!({"event": "go"}))
        .unwrap_err();
    assert!(error.contains("kill switch"), "{error}");
    // Nor does a new daemon.
    drop(daemon);
    let daemon = serve();
    assert_eq!(machines(&daemon), 0);
    assert!(host.operator("job.status", json!({})).is_err());

    // Afterwards what was waiting still is, and goes on when it may.
    host.operator("kill.release", why).unwrap();
    let waiting = host.operator("job.get", json!({"job": "w"})).unwrap();
    assert_eq!(waiting["phase"], "suspended");
    host.operator("job.signal", json!({"event": "go"})).unwrap();
    host.reach("w", "done");
    let mut manual = job("manual");
    manual["wait_for"] = "separate".into();
    host.operator("job.submit", manual).unwrap();
    host.reach("manual", "suspended");
    assert!(
        host.operator("job.resume", json!({"job":"manual","epoch":2}))
            .is_err()
    );
    host.operator("job.resume", json!({"job":"manual","epoch":1}))
        .unwrap();
    host.reach("manual", "done");

    // Even if the control log cannot be read, every running job must stop.
    let mut active = job("emergency");
    active["work"] = json!([{"argv": ["spin"]}]);
    active["step_timeout_ms"] = 10_000.into();
    host.operator("job.submit", active).unwrap();
    host.reach("emergency", "running");
    assert!(machines(&daemon) > 0);
    let log = host.path("wag.jsonl.control/spine/cold/000001.jsonl");
    let good = fs::read(&log).unwrap();
    let mut bad = good.clone();
    bad[0] ^= 1;
    fs::write(&log, bad).unwrap();
    assert!(host.operator("admin.reload", json!({})).is_err());
    assert!(
        host.call("kill.engage", json!({"reason":"emergency"}))
            .is_err()
    );
    assert_eq!(machines(&daemon), 0);
    fs::write(log, good).unwrap();
    host.operator("admin.reload", json!({})).unwrap();
    assert!(host.operator("job.status", json!({})).is_err());
    host.call("kill.engage", json!({"reason":"emergency"}))
        .unwrap();
}

#[test]
fn command_success_alone_cannot_release_staged_effects() {
    for policy in [Value::Null, court(0)] {
        let host = Host::new();
        host.configure(
            json!({"court":policy,"verifier":verifier(),"tool_servers":[host.tool_server()]}),
        );
        let _daemon = host.serve();
        let execution = host.create("a");
        let mut client = McpClient::connect(&host, &execution);
        let staged = client.tool("mail.send", json!({"to":"alice"}));
        assert!(staged["structuredContent"]["op_id"].is_string());
        let submitted = client.tool("ivm_submit", json!({"text":"bad but contains good"}));
        let result =
            json!({"execution":execution,"artifact":submitted["structuredContent"]["artifact"]});
        let verdict = client.tool("ivm_verify", result.clone());
        assert_eq!(
            verdict["structuredContent"]["verdict"],
            if policy.is_null() {
                "unmeasurable"
            } else {
                "fail"
            },
            "{verdict}"
        );
        assert_eq!(
            client.tool("ivm_commit", result)["structuredContent"]["refusal_code"],
            "not_verified"
        );
        assert!(host.sent().is_empty());
    }
}
