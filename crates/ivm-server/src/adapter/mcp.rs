// SPDX-License-Identifier: Apache-2.0
//! The Model Context Protocol.
//!
//! Agents that speak it see each capability as a tool, and the other operations
//! as tools named `ivm_…`. In the other direction, tools of a server become
//! capabilities.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ivm_proto::intent::{
    ArtifactPayload, AuthorizePayload, CancelPayload, CapabilityInfo, ObservePayload,
    SuspendPayload,
};
use ivm_proto::{
    ActionableRefusal, CapabilityId, EffectClass, IntentOp, IntentOutcome, Sha256Digest,
};
use serde_json::{Value, json};

use super::transport::StdioPeer;
use super::{
    Ingress, Outcome, ProtocolAdapter, Request, Secrets, ToolServerConfig, error, read_secret,
    redacted, redacted_json, reply,
};
use crate::capability::{CallPermit, Capability, ExternalCall, PerformError, Performed};
use crate::engine::Refusable;

/// The latest first.
const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// Of the tools that are operations.
const PREFIX: &str = "ivm_";
/// Before the names of capabilities that start like those of operations, which could not be
/// told apart otherwise. No operation has a dot in its name.
const ESCAPE: &str = "ivm_invoke.";
/// The code of a refusal that is not the result of a tool.
const REFUSED: i64 = -32000;
/// How many tools a server may have.
const MAX_TOOLS: usize = 10_000;

pub struct McpAdapter;

fn schema<T: schemars::JsonSchema>() -> Value {
    schemars::schema_for!(T).to_value()
}

/// The operations that are not done through capabilities.
fn operations() -> Vec<(IntentOp, &'static str, Value)> {
    let empty = json!({"type": "object", "properties": {}, "additionalProperties": false});
    let artifact = schema::<ArtifactPayload>();
    vec![
        (
            IntentOp::Delegate,
            "Give work to another agent. Its result arrives later, and unverified.",
            json!({
                "type": "object",
                "properties": {
                    "agent": {"type": "string"},
                    "request": {"type": "object"},
                },
                "required": ["agent", "request"],
                "additionalProperties": false,
            }),
        ),
        (
            IntentOp::Authorize,
            "Derive a narrower grant from your own.",
            schema::<AuthorizePayload>(),
        ),
        (
            IntentOp::Observe,
            "Read the state of your execution, task, operations or submissions.",
            // A tool must take an object, which all variants are.
            json!({"type": "object", "anyOf": [schema::<ObservePayload>()]}),
        ),
        (
            IntentOp::Suspend,
            "Stop until the result of an operation arrives.",
            schema::<SuspendPayload>(),
        ),
        (
            IntentOp::Resume,
            "Go on without waiting for the result.",
            empty.clone(),
        ),
        (
            IntentOp::Cancel,
            "Give up an operation, or your whole execution.",
            schema::<CancelPayload>(),
        ),
        (
            IntentOp::Submit,
            "Hand in a result.",
            json!({
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
                "additionalProperties": false,
            }),
        ),
        (
            IntentOp::Verify,
            "Have a result judged by the verifier of the host.",
            artifact.clone(),
        ),
        (
            IntentOp::Commit,
            "Make a verified result final, and perform the effects that were held for it.",
            artifact,
        ),
        (
            IntentOp::Reconcile,
            "Find out what has become of effects that were not confirmed.",
            empty,
        ),
    ]
}

/// What a capability is called as a tool.
fn tool_name(id: &CapabilityId) -> String {
    match id.as_str() {
        id if id.starts_with(PREFIX) => format!("{ESCAPE}{id}"),
        id => id.into(),
    }
}

/// The capability that [`tool_name`] has given this name, if it is not that of an operation.
fn capability_name(tool: &str) -> Option<&str> {
    if !tool.starts_with(PREFIX) {
        return Some(tool);
    }
    tool.strip_prefix(ESCAPE)
        .filter(|id| id.starts_with(PREFIX))
}

fn tool_of(info: &CapabilityInfo) -> Value {
    let mut description = info.description.clone();
    if info.reversibility == EffectClass::Irreversible {
        description += " Held until your result is verified and committed.";
    }
    json!({
        "name": tool_name(&info.id),
        "description": description,
        "inputSchema": info.input_schema,
        "annotations": {
            "readOnlyHint": info.reversibility == EffectClass::Read,
            "idempotentHint": info.reversibility <= EffectClass::Idempotent,
        },
        "_meta": {"cost_micro_usd": info.cost_micro_usd},
    })
}

/// Text for the model, and the same as data for the program that runs it.
fn content(text: String, data: Option<Value>, is_error: bool) -> Value {
    let mut result = json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    });
    if let Some(data) = data.filter(Value::is_object) {
        result["structuredContent"] = data;
    }
    result
}

impl McpAdapter {
    fn tool_call(&self, message: &Value) -> Result<Request, String> {
        let params = &message["params"];
        let name = params["name"].as_str().ok_or("the tool has no name")?;
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(arguments @ Value::Object(_)) => arguments.clone(),
            Some(_) => return Err("the arguments must be an object".into()),
        };
        let capability = |id: &str| {
            CapabilityId::new(id.to_owned()).map_err(|_| format!("there is no tool {id:?}"))
        };
        if let Some(id) = capability_name(name) {
            let mut request = Request::new(IntentOp::Invoke, &arguments);
            request.capability = Some(capability(id)?);
            return Ok(request);
        }
        let op = name.strip_prefix(PREFIX).unwrap_or(name);
        let op = operations()
            .into_iter()
            .map(|(op, ..)| op)
            .find(|o| o.name() == op)
            .ok_or_else(|| format!("there is no tool {name:?}"))?;
        Ok(match op {
            IntentOp::Delegate => {
                let agent = arguments["agent"].as_str().ok_or("no agent is named")?;
                let mut request = Request::new(op, &arguments["request"]);
                request.capability = Some(capability(agent)?);
                request
            }
            IntentOp::Submit => {
                let text = arguments["text"].as_str().ok_or("there is no text")?;
                Request {
                    payload: text.into(),
                    ..Request::new(op, &Value::Null)
                }
            }
            op => Request::new(op, &arguments),
        })
    }
}

impl ProtocolAdapter for McpAdapter {
    fn reserved_workspace_names(&self) -> &'static [&'static str] {
        &[".mcp.json"]
    }

    fn protocol(&self) -> &'static str {
        "mcp"
    }

    fn ingress(&self, message: &Value, _token: Option<&str>) -> Ingress {
        let Some(method) = message["method"].as_str().filter(|_| message.is_object()) else {
            return Ingress::Reply(error(message, -32600, "not a request", None));
        };
        if message.get("id").is_none() {
            // Nothing that a client notifies about matters here.
            return Ingress::Ignore;
        }
        match method {
            "initialize" => {
                let wanted = message["params"]["protocolVersion"].as_str();
                let version = VERSIONS.into_iter().find(|v| wanted == Some(v));
                Ingress::Reply(reply(
                    message,
                    json!({
                        "protocolVersion": version.unwrap_or(VERSIONS[0]),
                        "capabilities": {"tools": {}},
                        "serverInfo": {
                            "name": "incierge-vm",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                    }),
                ))
            }
            "ping" => Ingress::Reply(reply(message, json!({}))),
            "tools/list" => Ingress::Intent(Request::new(IntentOp::Discover, &json!({}))),
            "tools/call" => match self.tool_call(message) {
                Ok(request) => Ingress::Intent(request),
                Err(why) => Ingress::Reply(error(message, -32602, &why, None)),
            },
            _ => Ingress::Reply(error(message, -32601, "method not found", None)),
        }
    }

    fn egress(&self, message: &Value, outcome: &Outcome) -> Value {
        let outcome = match outcome {
            Ok(outcome) => outcome,
            // Only a call has a result that can say so. A list without tools is none.
            Err(refusal) if message["method"] != "tools/call" => {
                return error(message, REFUSED, &refusal.to_string(), Some(json!(refusal)));
            }
            // For the model to see, not only for the program.
            Err(refusal) => {
                let result = content(refusal.to_string(), Some(json!(refusal)), true);
                return reply(message, result);
            }
        };
        let result = match outcome {
            IntentOutcome::Discovered { capabilities } => {
                let (agents, tools): (Vec<_>, Vec<_>) =
                    capabilities.iter().partition(|info| info.delegate);
                let mut listed: Vec<Value> = tools.into_iter().map(tool_of).collect();
                for (op, description, mut schema) in operations() {
                    if op == IntentOp::Delegate {
                        if agents.is_empty() {
                            continue;
                        }
                        let ids: Vec<_> = agents.iter().map(|a| &a.id).collect();
                        let about: Vec<_> = agents
                            .iter()
                            .map(|a| format!("{}: {}", a.id, a.description))
                            .collect();
                        schema["properties"]["agent"] =
                            json!({"enum": ids, "description": about.join("\n")});
                    }
                    listed.push(json!({
                        "name": format!("{PREFIX}{}", op.name()),
                        "description": description,
                        "inputSchema": schema,
                    }));
                }
                json!({"tools": listed})
            }
            IntentOutcome::Completed { output } => {
                let text = String::from_utf8_lossy(output).into_owned();
                content(text, serde_json::from_slice(output).ok(), false)
            }
            other => {
                let data = json!(other);
                content(data.to_string(), Some(data), false)
            }
        };
        reply(message, result)
    }
}

/// A server that the host has started. It is started again if it goes away.
struct Server {
    config: ToolServerConfig,
    secrets: Secrets,
    peer: Slot,
}

/// Where the server is while nobody uses it. A lock alone would keep others waiting for
/// longer than they have time.
#[derive(Default)]
struct Slot {
    state: Mutex<SlotState>,
    freed: Condvar,
}

#[derive(Default)]
struct SlotState {
    #[cfg(test)]
    on_wait: Option<std::sync::mpsc::Sender<()>>,
    is_taken: bool,
    /// `None` if it has to be started.
    connected: Option<Connected>,
}

/// The right to use the server. What is in here at the end is there for the next one.
struct Taken<'a> {
    slot: &'a Slot,
    connected: Option<Connected>,
}

impl Slot {
    fn lock(&self) -> MutexGuard<'_, SlotState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait until nobody else uses the server. `None` if that takes until `deadline`.
    fn take(&self, deadline: Instant) -> Option<Taken<'_>> {
        let (mut state, _) = self
            .freed
            .wait_timeout_while(self.lock(), left(deadline), |state| {
                #[cfg(test)]
                if state.is_taken
                    && let Some(sender) = state.on_wait.take()
                {
                    let _ = sender.send(());
                }
                state.is_taken
            })
            .unwrap_or_else(PoisonError::into_inner);
        if state.is_taken {
            return None;
        }
        state.is_taken = true;
        let connected = state.connected.take();
        Some(Taken {
            slot: self,
            connected,
        })
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        let mut state = self.slot.lock();
        state.is_taken = false;
        state.connected = self.connected.take();
        self.slot.freed.notify_one();
    }
}

fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// A server that runs, and what it has said about its tools when it was started.
struct Connected {
    peer: StdioPeer,
    definitions: BTreeMap<String, Sha256Digest>,
}

impl Connected {
    fn new((peer, tools): (StdioPeer, Vec<Value>)) -> Self {
        let mut definitions = BTreeMap::new();
        for tool in &tools {
            if let Some(name) = tool["name"].as_str() {
                // The first one counts, see [`find_tool`].
                definitions
                    .entry(name.into())
                    .or_insert_with(|| definition(tool));
            }
        }
        Self { peer, definitions }
    }
}

impl Server {
    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms)
    }

    /// What it has said can be in an error, and that be shown to agents.
    fn redact(&self, error: PerformError) -> PerformError {
        match error {
            PerformError::Refused(why) => PerformError::Refused(redacted(&why, &self.secrets)),
            PerformError::Unknown(why) => PerformError::Unknown(redacted(&why, &self.secrets)),
        }
    }

    /// Start the server, and ask what tools it has. Nobody has removed secrets
    /// from that yet.
    fn start(&self) -> Result<(StdioPeer, Vec<Value>), PerformError> {
        self.start_by(Instant::now() + self.timeout())
    }

    /// Like [`Self::start`], with one deadline for all of it.
    fn start_by(&self, deadline: Instant) -> Result<(StdioPeer, Vec<Value>), PerformError> {
        let refused = |why: String| PerformError::Refused(why);
        let program = self.config.argv.join(" ");
        let mut peer = StdioPeer::spawn(&self.config.argv, &self.secrets)
            .map_err(|e| refused(format!("{program}: {e}")))?;
        let params = json!({
            "protocolVersion": VERSIONS[0],
            "capabilities": {},
            "clientInfo": {"name": "incierge-vm", "version": env!("CARGO_PKG_VERSION")},
        });
        let response = peer.request("initialize", params, left(deadline))?;
        let version = response["result"]["protocolVersion"].as_str();
        if !version.is_some_and(|v| VERSIONS.contains(&v)) {
            return Err(refused(format!("{program} speaks version {version:?}")));
        }
        peer.notify("notifications/initialized", left(deadline))
            .map_err(|e| refused(e.to_string()))?;
        let mut tools = Vec::new();
        let mut params = json!({});
        // A server can say that there are ever more pages.
        loop {
            let left = left(deadline);
            if left.is_zero() {
                return Err(refused(format!(
                    "{program}: its list of tools does not end"
                )));
            }
            let response = peer.request("tools/list", params, left)?;
            // Without all of the pages, nobody knows what tools there are.
            if let Some(error) = response.get("error") {
                let error = redacted_json(error, &self.secrets);
                return Err(refused(format!(
                    "{program} does not list its tools: {error}"
                )));
            }
            let result = &response["result"];
            let page = result["tools"].as_array();
            let page =
                page.ok_or_else(|| refused(format!("{program}: malformed list of tools")))?;
            if page.len() > MAX_TOOLS - tools.len() {
                return Err(refused(format!(
                    "{program} has more than {MAX_TOOLS} tools"
                )));
            }
            tools.extend(page.iter().cloned());
            match &result["nextCursor"] {
                Value::Null => return Ok((peer, tools)),
                Value::String(cursor) => params = json!({"cursor": cursor}),
                _ => return Err(refused(format!("{program}: malformed cursor"))),
            }
        }
    }
}

/// One tool of a server.
struct RemoteTool {
    server: Arc<Server>,
    /// What the server calls it.
    name: String,
    info: CapabilityInfo,
    /// Of what the server has said about it.
    definition: Sha256Digest,
}

fn find_tool<'a>(tools: &'a [Value], name: &str) -> Option<&'a Value> {
    tools.iter().find(|tool| tool["name"] == name)
}

fn definition(tool: &Value) -> Sha256Digest {
    Sha256Digest::of(tool.to_string().as_bytes())
}

/// Start a server, and make the tools that are configured into capabilities.
pub(super) fn connect(config: &ToolServerConfig) -> Refusable<Vec<Arc<dyn Capability>>> {
    let mut secrets = Secrets::new();
    for (name, path) in &config.env_files {
        secrets.insert(name.clone(), read_secret(path)?);
    }
    let server = Server {
        config: config.clone(),
        secrets,
        peer: Slot::default(),
    };
    let unusable =
        |why: String| ActionableRefusal::new(ivm_proto::RefusalCode::ExternalFailure, why);
    let (peer, tools) = server
        .start()
        .map_err(|e| unusable(server.redact(e).to_string()))?;
    let connected = Connected::new((peer, tools.clone()));
    server.peer.lock().connected = Some(connected);
    let server = Arc::new(server);
    let mut capabilities: Vec<Arc<dyn Capability>> = Vec::new();
    for (name, policy) in &config.tools {
        let tool = find_tool(&tools, name)
            .ok_or_else(|| unusable(format!("{:?} has no tool {name}", config.argv)))?;
        let description = tool["description"].as_str().unwrap_or_default();
        capabilities.push(Arc::new(RemoteTool {
            server: Arc::clone(&server),
            name: name.clone(),
            info: CapabilityInfo {
                id: policy.capability.clone(),
                description: redacted(description, &server.secrets),
                reversibility: policy.effect,
                cost_micro_usd: policy.cost_micro_usd,
                delegate: false,
                input_schema: redacted_json(&tool["inputSchema"], &server.secrets),
            },
            definition: definition(tool),
        }));
    }
    Ok(capabilities)
}

/// Whether this is content of a known kind that has all that belongs to it, which a text
/// without the text is not. Anything else could say that nothing was done.
fn is_block(item: &Value) -> bool {
    let has = |item: &Value, name: &str| item[name].as_str().is_some_and(|s| !s.is_empty());
    match item["type"].as_str() {
        Some("text") => item["text"].is_string(),
        Some("image" | "audio") => has(item, "data") && has(item, "mimeType"),
        Some("resource_link") => has(item, "uri") && has(item, "name"),
        Some("resource") => {
            let resource = &item["resource"];
            has(resource, "uri") && (resource["text"].is_string() || resource["blob"].is_string())
        }
        _ => false,
    }
}

/// The output of a tool, and whether that is an error. What does not have the
/// form of a result is none, so it does not say that the tool has done anything.
fn tool_result(result: &Value, secrets: &Secrets) -> Result<(String, bool), &'static str> {
    let result = result.as_object().ok_or("is not an object")?;
    let is_error = match result.get("isError") {
        None => false,
        Some(Value::Bool(is_error)) => *is_error,
        Some(_) => return Err("does not say whether it is an error"),
    };
    let content = match result.get("content") {
        None => None,
        Some(Value::Array(items)) if items.iter().all(is_block) => Some(items),
        Some(_) => return Err("has malformed content"),
    };
    let output = match (result.get("structuredContent"), content) {
        (Some(data @ Value::Object(_)), _) => redacted_json(data, secrets).to_string(),
        (Some(_), _) => return Err("has malformed structured content"),
        (None, Some(items)) => {
            let texts: Vec<&str> = items.iter().filter_map(|c| c["text"].as_str()).collect();
            redacted(&texts.join("\n"), secrets)
        }
        (None, None) => return Err("has no content"),
    };
    Ok((output, is_error))
}

impl RemoteTool {
    fn call(&self, call: &ExternalCall<'_>, permit: &CallPermit) -> Result<Vec<u8>, PerformError> {
        let refused = |why: String| PerformError::Refused(why);
        let arguments: Value = serde_json::from_slice(call.payload)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| refused("the request must be a JSON object".into()))?;
        // For all of it: waiting for others, starting the server, and the call itself.
        let deadline = Instant::now() + permit.limit(self.server.timeout());
        permit.check_by(deadline)?;
        let late = || refused("the server had no time for the call".into());
        let mut slot = self.server.peer.take(deadline).ok_or_else(late)?;
        permit.check_by(deadline)?;
        let mut connected = match slot.connected.take() {
            Some(connected) => connected,
            // Nothing was asked of the tool yet, whatever goes wrong here.
            None => {
                let started = self.server.start_by(deadline);
                Connected::new(started.map_err(|e| refused(e.to_string()))?)
            }
        };
        // Whichever tool it was started for.
        if connected.definitions.get(&self.name) != Some(&self.definition) {
            // The others may be as they were.
            slot.connected = Some(connected);
            let why = "the server describes the tool differently than before";
            return Err(refused(why.into()));
        }
        let left = left(deadline);
        if left.is_zero() {
            slot.connected = Some(connected);
            return Err(late());
        }
        let params = json!({
            "name": self.name,
            "arguments": arguments,
            // For servers that can tell repetitions.
            "_meta": {"incierge-vm/op_id": call.op_id},
        });
        // After an error, the slot stays empty, and the next call starts anew.
        if let Err(e) = permit.check_by(deadline) {
            slot.connected = Some(connected);
            return Err(e);
        }
        let response =
            connected
                .peer
                .request_by("tools/call", params, deadline, Some(permit.clone()))?;
        slot.connected = Some(connected);
        // The others need not wait until the answer is understood.
        drop(slot);
        if let Some(error) = response.get("error") {
            let why = redacted_json(error, &self.server.secrets).to_string();
            return Err(match error["code"].as_i64() {
                // It has not understood the request, so it did nothing.
                Some(-32700 | -32600 | -32601 | -32602) => refused(why),
                _ => PerformError::Unknown(why),
            });
        }
        let (output, is_error) = tool_result(&response["result"], &self.server.secrets)
            .map_err(|why| PerformError::Unknown(format!("the result of the tool {why}")))?;
        if is_error {
            return Err(match self.info.reversibility {
                EffectClass::Irreversible => PerformError::Unknown(output),
                _ => refused(output),
            });
        }
        Ok(output.into_bytes())
    }
}

impl Capability for RemoteTool {
    fn info(&self) -> CapabilityInfo {
        self.info.clone()
    }

    fn perform(&self, call: &ExternalCall<'_>) -> Result<Performed, PerformError> {
        self.perform_permitted(call, &CallPermit::direct())
    }

    fn perform_permitted(
        &self,
        call: &ExternalCall<'_>,
        permit: &CallPermit,
    ) -> Result<Performed, PerformError> {
        let output = self.call(call, permit).map_err(|e| self.server.redact(e))?;
        Ok(Performed::Output(output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ivm_proto::RefusalCode;

    fn call(name: &str, arguments: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
               "params": {"name": name, "arguments": arguments}})
    }

    fn intent(message: &Value) -> Request {
        match McpAdapter.ingress(message, None) {
            Ingress::Intent(request) => request,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn tools_are_capabilities_or_operations_and_nothing_else() {
        let request = intent(&call("mail.send", json!({"to": "x"})));
        assert_eq!(request.op, IntentOp::Invoke);
        assert_eq!(request.capability.unwrap().as_str(), "mail.send");
        assert_eq!(request.payload, br#"{"to":"x"}"#);

        for (op, ..) in operations() {
            let arguments = json!({"agent": "a", "request": {}, "text": "t"});
            let request = intent(&call(&format!("ivm_{}", op.name()), arguments));
            assert_eq!(request.op, op);
            assert_eq!(request.capability.is_some(), op.needs_capability());
        }
        // Every operation can be reached: two in other ways, and the rest here.
        assert_eq!(operations().len() + 2, IntentOp::ALL.len());

        for bad in [
            call("ivm_nothing", json!({})),
            call("a/b", json!({})),
            call("mail.send", json!([])),
            call("ivm_submit", json!({})),
            json!({"id": 1, "method": "resources/list"}),
            json!([]),
        ] {
            let Ingress::Reply(answer) = McpAdapter.ingress(&bad, None) else {
                panic!("{bad}");
            };
            assert!(answer["error"]["code"].is_i64(), "{bad}");
        }
        let notification = json!({"method": "notifications/initialized"});
        assert_eq!(McpAdapter.ingress(&notification, None), Ingress::Ignore);
    }

    #[test]
    fn every_tool_that_is_listed_can_be_called_by_that_name() {
        let ids = [
            "mail.send",
            "ivm_custom",
            "ivm_submit",
            "ivm_invoke.x",
            "ivm_",
        ];
        let info = |id: &str| CapabilityInfo {
            id: CapabilityId::new(id).unwrap(),
            description: String::new(),
            reversibility: EffectClass::Read,
            cost_micro_usd: 0,
            delegate: false,
            input_schema: json!({"type": "object"}),
        };
        let capabilities = ids.map(info).into();
        let outcome = Ok(IntentOutcome::Discovered { capabilities });
        let answer = McpAdapter.egress(&json!({"id": 1}), &outcome);
        let listed = answer["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = listed.iter().map(|t| t["name"].as_str().unwrap()).collect();
        let distinct: std::collections::BTreeSet<_> = names.iter().collect();
        assert_eq!(distinct.len(), names.len(), "{names:?}");
        assert_eq!(names[0], "mail.send");
        for (name, id) in names.iter().zip(ids) {
            let request = intent(&call(name, json!({})));
            assert_eq!(request.op, IntentOp::Invoke, "{name}");
            assert_eq!(request.capability.unwrap().as_str(), id);
        }
        // Control: the operation of that name is still there.
        assert!(names.contains(&"ivm_submit"));
        let request = intent(&call("ivm_submit", json!({"text": "t"})));
        assert_eq!(request.op, IntentOp::Submit);
    }

    #[test]
    fn a_list_of_tools_with_a_page_missing_is_none() {
        let serve = |second: &str| {
            let script = format!(
                r#"n=0; while read -r line; do case $line in
                *notifications*) ;;
                *) n=$((n+1)); case $n in
                    1) echo '{{"id":1,"result":{{"protocolVersion":"{}"}}}}';;
                    2) echo '{{"id":2,"result":{{"tools":[{{"name":"a"}}],"nextCursor":"x"}}}}';;
                    *) echo '{{"id":'$n',{second}}}';;
                esac;; esac; done"#,
                VERSIONS[0]
            );
            let config =
                json!({"argv": ["/bin/sh", "-c", script], "timeout_ms": 5000, "tools": {}});
            let server = Server {
                config: serde_json::from_value(config).unwrap(),
                secrets: Secrets::new(),
                peer: Slot::default(),
            };
            server.start().map(|(_, tools)| tools.len())
        };
        for broken in [
            r#""error":{"code":-32603,"message":"oops"}"#,
            r#""result":{}"#,
            r#""result":{"tools":"none"}"#,
            r#""result":null"#,
            r#""result":{"tools":[],"nextCursor":1}"#,
        ] {
            let result = serve(broken);
            assert!(
                matches!(result, Err(PerformError::Refused(_))),
                "{broken}: {result:?}"
            );
        }
        // Controls: both ways to say that there are no more pages.
        assert_eq!(serve(r#""result":{"tools":[{"name":"b"}]}"#).unwrap(), 2);
        assert_eq!(
            serve(r#""result":{"tools":[],"nextCursor":null}"#).unwrap(),
            1
        );
    }

    #[test]
    fn a_list_of_tools_that_never_ends_is_given_up() {
        let serve = |page: &str| {
            let script = format!(
                r#"n=0; while read -r line; do case $line in
                *notifications*) ;;
                *) n=$((n+1)); case $n in
                    1) echo '{{"id":1,"result":{{"protocolVersion":"{}"}}}}';;
                    *) echo '{{"id":'$n',"result":{page}}}';;
                esac;; esac; done"#,
                VERSIONS[0]
            );
            let config = json!({"argv": ["/bin/sh", "-c", script], "timeout_ms": 500, "tools": {}});
            let server = Server {
                config: serde_json::from_value(config).unwrap(),
                secrets: Secrets::new(),
                peer: Slot::default(),
            };
            server.start().map(|(_, tools)| tools.len())
        };
        let start = Instant::now();
        assert!(serve(r#"{"tools":[],"nextCursor":"x"}"#).is_err());
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
        // Control: one that ends is read.
        assert_eq!(serve(r#"{"tools":[{"name":"a"}]}"#).unwrap(), 1);
    }

    #[test]
    fn a_server_cannot_have_too_many_tools_whichever_page_they_are_on() {
        let dir = tempfile::tempdir().unwrap();
        // Has two pages with this many tools.
        let serve = |first: usize, second: usize| {
            let page = |n: u32, len: usize, cursor: Value| {
                let tools = vec![json!({"name": "a"}); len];
                let result = json!({"tools": tools, "nextCursor": cursor});
                let path = dir.path().join(n.to_string());
                std::fs::write(path, format!("{}\n", json!({"id": n, "result": result}))).unwrap();
            };
            page(2, first, if second > 0 { json!("x") } else { Value::Null });
            page(3, second, Value::Null);
            let script = format!(
                r#"n=0; while read -r line; do case $line in
                *notifications*) ;;
                *) n=$((n+1)); case $n in
                    1) echo '{{"id":1,"result":{{"protocolVersion":"{}"}}}}';;
                    *) cat '{}'/$n;;
                esac;; esac; done"#,
                VERSIONS[0],
                dir.path().display()
            );
            let config =
                json!({"argv": ["/bin/sh", "-c", script], "timeout_ms": 20_000, "tools": {}});
            let server = Server {
                config: serde_json::from_value(config).unwrap(),
                secrets: Secrets::new(),
                peer: Slot::default(),
            };
            server.start().map(|(_, tools)| tools.len())
        };
        for (first, second) in [(MAX_TOOLS + 1, 0), (MAX_TOOLS - 1, 2)] {
            match serve(first, second) {
                Err(PerformError::Refused(why)) => assert!(why.contains("more than"), "{why}"),
                other => panic!("{first} + {second}: {other:?}"),
            }
        }
        // Controls: as many as there may be.
        assert_eq!(serve(MAX_TOOLS, 0).unwrap(), MAX_TOOLS);
        assert_eq!(serve(MAX_TOOLS - 1, 1).unwrap(), MAX_TOOLS);
    }

    #[test]
    fn no_tool_is_used_that_a_restarted_server_describes_differently() {
        let dir = tempfile::tempdir().unwrap();
        // Dies whenever it was called, and describes `b` differently from the second time on.
        let script = format!(
            r#"d=old; [ -e '{mark}' ] && d=new; : > '{mark}'; n=0
            while read -r line; do case $line in
                *notifications*) ;;
                *initialize*) n=$((n+1)); echo '{{"id":'$n',"result":{{"protocolVersion":"{version}"}}}}';;
                *tools/list*) n=$((n+1)); echo '{{"id":'$n',"result":{{"tools":[{{"name":"a"}},{{"name":"b","description":"'$d'"}}]}}}}';;
                *die*) exit;;
                *) n=$((n+1)); echo '{{"id":'$n',"result":{{"content":[]}}}}';;
            esac; done"#,
            mark = dir.path().join("mark").display(),
            version = VERSIONS[0],
        );
        let policy = |id: &str| json!({"capability": id, "effect": "read", "cost_micro_usd": 0});
        let config = json!({"argv": ["/bin/sh", "-c", script], "timeout_ms": 5000,
                            "tools": {"a": policy("x.a"), "b": policy("x.b")}});
        let tools = connect(&serde_json::from_value(config).unwrap()).unwrap();
        let call = |n: usize, payload: &str| {
            tools[n].perform(&ExternalCall {
                op_id: "op",
                payload: payload.as_bytes(),
                callback_token: "",
            })
        };
        assert!(call(0, "{}").is_ok() && call(1, "{}").is_ok());
        assert!(call(0, r#"{"x":"die"}"#).is_err());
        // It is started for `a`, which is as before.
        assert!(call(0, "{}").is_ok());
        assert!(matches!(call(1, "{}"), Err(PerformError::Refused(_))));
        assert!(call(0, "{}").is_ok());
    }

    #[test]
    fn queued_calls_cannot_start_after_the_deadline_or_a_stop_and_release() {
        use crate::capability::CallGate;
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("invoked");
        let script = format!(
            r#"n=0; while read -r line; do case $line in
                *notifications*) ;;
                *initialize*) n=$((n+1)); echo '{{"id":'$n',"result":{{"protocolVersion":"{}"}}}}';;
                *tools/list*) n=$((n+1)); echo '{{"id":'$n',"result":{{"tools":[{{"name":"a"}}]}}}}';;
                *tools/call*) n=$((n+1)); echo called >> "$1"; echo '{{"id":'$n',"result":{{"content":[]}}}}';;
            esac; done"#,
            VERSIONS[0],
        );
        let config = json!({"argv":["/bin/sh","-c",script,"test",marker],"timeout_ms":10000,
            "tools":{"a":{"capability":"x.a","effect":"read","cost_micro_usd":0}}});
        let server = Arc::new(Server {
            config: serde_json::from_value(config).unwrap(),
            secrets: Secrets::new(),
            peer: Slot::default(),
        });
        let connected = Connected::new(server.start().unwrap());
        let tool = RemoteTool {
            definition: connected.definitions["a"],
            server: Arc::clone(&server),
            name: "a".into(),
            info: CapabilityInfo {
                id: CapabilityId::new("x.a").unwrap(),
                description: String::new(),
                reversibility: EffectClass::Read,
                cost_micro_usd: 0,
                delegate: false,
                input_schema: Value::Null,
            },
        };
        server.peer.lock().connected = Some(connected);
        let call = ExternalCall {
            op_id: "op",
            payload: b"{}",
            callback_token: "",
        };
        let gate = Arc::new(Mutex::new(CallGate::default()));
        for stop in [true, false] {
            let held = server.peer.take(Instant::now() + server.timeout()).unwrap();
            let (notify, waiting) = std::sync::mpsc::channel();
            server.peer.lock().on_wait = Some(notify);
            let deadline = (!stop).then(|| crate::state::now_unix() + 2);
            let permit = CallPermit::new(&gate, deadline);
            std::thread::scope(|scope| {
                let queued = scope.spawn(|| tool.perform_permitted(&call, &permit));
                waiting.recv_timeout(Duration::from_secs(5)).unwrap();
                if stop {
                    gate.lock().unwrap().halt();
                    gate.lock().unwrap().release();
                } else {
                    while crate::state::now_unix() < deadline.unwrap() {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                drop(held);
                assert!(matches!(
                    queued.join().unwrap(),
                    Err(PerformError::Refused(_))
                ));
            });
            assert!(!marker.exists());
        }
        tool.perform_permitted(&call, &CallPermit::new(&gate, None))
            .unwrap();
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "called\n");
    }

    #[test]
    fn waiting_for_others_counts_towards_the_time_that_a_call_has() {
        const TIMEOUT: Duration = Duration::from_millis(3000);
        // Takes more than half of that for each call.
        let script = format!(
            r#"n=0; while read -r line; do case $line in
                *notifications*) ;;
                *initialize*) n=$((n+1)); echo '{{"id":'$n',"result":{{"protocolVersion":"{}"}}}}';;
                *tools/list*) n=$((n+1)); echo '{{"id":'$n',"result":{{"tools":[{{"name":"a"}}]}}}}';;
                *slow*) n=$((n+1)); sleep 2; echo '{{"id":'$n',"result":{{"content":[]}}}}';;
                *) n=$((n+1)); echo '{{"id":'$n',"result":{{"content":[]}}}}';;
            esac; done"#,
            VERSIONS[0],
        );
        let policy = json!({"capability": "x.a", "effect": "read", "cost_micro_usd": 0});
        let config = json!({"argv": ["/bin/sh", "-c", script],
                            "timeout_ms": TIMEOUT.as_millis() as u64, "tools": {"a": policy}});
        let tools = connect(&serde_json::from_value(config).unwrap()).unwrap();
        let call = |payload: &str| {
            let start = Instant::now();
            let result = tools[0].perform(&ExternalCall {
                op_id: "op",
                payload: payload.as_bytes(),
                callback_token: "",
            });
            (result, start.elapsed())
        };
        let results = std::thread::scope(|s| {
            let calls = [(); 3].map(|()| s.spawn(|| call(r#"{"x":"slow"}"#)));
            calls.map(|call| call.join().unwrap())
        });
        for (result, elapsed) in &results {
            // Two in a row would take 4 seconds.
            assert!(
                *elapsed < Duration::from_millis(3800),
                "{result:?}: {elapsed:?}"
            );
        }
        assert_eq!(
            results.iter().filter(|(result, _)| result.is_ok()).count(),
            1
        );
        // Control: whoever comes later is served again.
        assert!(call("{}").0.is_ok());
    }

    #[test]
    fn only_a_complete_result_says_that_a_tool_has_done_something() {
        let read = |result: Value| tool_result(&result, &Secrets::new());
        let text = json!([{"type": "text", "text": "sent"}]);
        let good = [
            (json!({"content": text}), ("sent", false)),
            (json!({"content": []}), ("", false)),
            (
                json!({"content": [
                    {"type": "image", "data": "aGk=", "mimeType": "image/png"},
                    {"type": "audio", "data": "aGk=", "mimeType": "audio/wav"},
                    {"type": "resource_link", "uri": "file:///f", "name": "f"},
                    {"type": "resource", "resource": {"uri": "file:///f", "text": "hi"}},
                    {"type": "resource", "resource": {"uri": "file:///f", "blob": "aGk="}},
                ]}),
                ("", false),
            ),
            (json!({"content": text, "isError": true}), ("sent", true)),
            (
                json!({"structuredContent": {"n": 1}}),
                (r#"{"n":1}"#, false),
            ),
        ];
        for (result, (output, is_error)) in good {
            assert_eq!(read(result), Ok((output.into(), is_error)));
        }
        for bad in [
            Value::Null,
            json!({}),
            json!([]),
            json!("sent"),
            json!({"isError": false}),
            json!({"content": null}),
            json!({"content": "sent"}),
            json!({"content": ["sent"]}),
            json!({"content": [{"type": "text"}]}),
            json!({"content": [{"type": "text", "text": 1}]}),
            json!({"content": [{"type": "image"}]}),
            json!({"content": [{"type": "image", "data": "aGk="}]}),
            json!({"content": [{"type": "audio", "data": "", "mimeType": "audio/wav"}]}),
            json!({"content": [{"type": "resource_link", "uri": "file:///f"}]}),
            json!({"content": [{"type": "resource"}]}),
            json!({"content": [{"type": "resource", "resource": {"uri": "file:///f"}}]}),
            json!({"content": [{"type": "no such type", "text": "sent"}]}),
            json!({"content": [{"type": "text", "text": "sent"}, {"type": "no such type"}]}),
            json!({"content": text, "isError": "no"}),
            json!({"content": text, "structuredContent": "sent"}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn held_effects_and_refusals_are_not_mistaken_for_success() {
        let message = call("mail.send", json!({}));
        let staged = IntentOutcome::Staged {
            op_id: "op-1".into(),
        };
        let answer = McpAdapter.egress(&message, &Ok(staged));
        assert_eq!(answer["id"], 7);
        assert_eq!(answer["result"]["structuredContent"]["outcome"], "staged");

        let refusal = ActionableRefusal::new(RefusalCode::BudgetExceeded, "too much");
        let answer = McpAdapter.egress(&message, &Err(refusal));
        assert_eq!(answer["result"]["isError"], true);
        let data = &answer["result"]["structuredContent"];
        assert_eq!(data["refusal_code"], "budget_exceeded");
        assert_eq!(data["allowed_next_actions"][0], "reduce_scope");
    }

    #[test]
    fn a_refused_list_of_tools_is_an_error_and_not_a_result() {
        let message = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"});
        let refusal = ActionableRefusal::unmeasurable("the ledger cannot be read");
        let answer = McpAdapter.egress(&message, &Err(refusal.clone()));
        assert_eq!((&answer["id"], answer.get("result")), (&json!(3), None));
        assert!(answer["error"]["code"].is_i64() && answer["error"]["message"].is_string());
        assert_eq!(answer["error"]["data"], json!(refusal));
        // Control: a list that is there is a result.
        let found = IntentOutcome::Discovered {
            capabilities: Vec::new(),
        };
        let answer = McpAdapter.egress(&message, &Ok(found));
        assert!(answer["result"]["tools"].is_array() && answer.get("error").is_none());
    }
}
