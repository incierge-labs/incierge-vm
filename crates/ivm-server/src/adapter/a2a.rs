// SPDX-License-Identifier: Apache-2.0
//! The Agent2Agent protocol.
//!
//! Agents that speak it can delegate through the host, and see operations as
//! tasks. In the other direction, an agent becomes a capability.
//!
//! In this protocol an agent says itself that it has completed a task. Here that
//! only means that it has sent something: it becomes an artifact that nobody has
//! verified, and a task is not reported as completed before somebody has.

use std::time::{Duration, Instant};

use ivm_proto::intent::{CancelPayload, CapabilityInfo, ObservePayload};
use ivm_proto::{ActionableRefusal, CapabilityId, IntentOp, IntentOutcome, RefusalCode};
use serde_json::{Value, json};

use super::transport::{LoopbackUrl, post_permitted};
use super::{
    Ingress, Outcome, ProtocolAdapter, RemoteAgentConfig, Request, Secrets, error, read_secret,
    redacted, redacted_json, reply,
};
use crate::capability::{CallPermit, Capability, ExternalCall, News, PerformError, Performed};
use crate::engine::Refusable;

const VERSION: &str = "0.3.0";
/// The method that `GET /.well-known/agent-card.json` stands for.
pub const CARD_METHOD: &str = "agent/getAuthenticatedExtendedCard";
/// The HTTP header that authenticates push messages.
pub const TOKEN_HEADER: &str = "x-a2a-notification-token";

const TASK_NOT_FOUND: i64 = -32001;
const NOT_CANCELABLE: i64 = -32002;
const NO_PUSH: i64 = -32003;
const UNSUPPORTED: i64 = -32004;
const REFUSED: i64 = -32000;

/// The state in one spelling: `TASK_STATE_INPUT_REQUIRED` is `input-required`.
fn state_name(state: &Value) -> String {
    let state = state.as_str().unwrap_or("unknown").to_ascii_lowercase();
    let state = state.strip_prefix("task_state_").unwrap_or(&state);
    match state.replace('_', "-").as_str() {
        "cancelled" => "canceled".into(),
        other => other.into(),
    }
}

/// The text of a message or an artifact, if it is nothing but text.
fn text_of(parts: &Value) -> Option<String> {
    let parts = parts.as_array().filter(|parts| !parts.is_empty())?;
    let texts: Option<Vec<&str>> = parts.iter().map(|p| p["text"].as_str()).collect();
    texts.map(|texts| texts.join("\n"))
}

/// Whether there is anything in an artifact: one part at least that has what it is for.
fn has_content(artifact: &Value) -> bool {
    let has_text = |value: &Value| value.as_str().is_some_and(|text| !text.is_empty());
    // Later versions have `raw` and `url` instead of `file`. In between, what is in a file had
    // longer names in one of the bindings.
    let is_there = |part: &Value| {
        part["text"].is_string()
            || !part["data"].is_null()
            || ["raw", "url"].iter().any(|kind| has_text(&part[kind]))
            || ["bytes", "uri", "fileWithBytes", "fileWithUri"]
                .iter()
                .any(|kind| has_text(&part["file"][kind]))
    };
    let parts = artifact["parts"].as_array();
    parts.is_some_and(|parts| parts.iter().any(is_there))
}

/// What a task says about itself, as news.
fn news_of(task: &Value) -> News {
    let status = &task["status"];
    let said = text_of(&status["message"]["parts"]).unwrap_or_default();
    // If there is nothing in any of them, that is as good as none.
    let artifacts = task["artifacts"].as_array();
    let artifacts = artifacts.filter(|all| all.iter().any(has_content));
    match state_name(&status["state"]).as_str() {
        "completed" => match artifacts.map(Vec::as_slice) {
            None | Some([]) if said.is_empty() => {
                News::Failed("it says that it is done, but has sent nothing".into())
            }
            None | Some([]) => News::Artifact(said.into_bytes()),
            Some([only]) => News::Artifact(match text_of(&only["parts"]) {
                Some(text) => text.into_bytes(),
                None => only["parts"].to_string().into_bytes(),
            }),
            Some(all) => News::Artifact(json!(all).to_string().into_bytes()),
        },
        state @ ("failed" | "rejected" | "canceled") => News::Failed(format!("{state}: {said}")),
        state @ ("input-required" | "auth-required") => {
            News::NeedsInput(format!("{state}: {said}"))
        }
        state => News::Progress(format!("{state}: {said}")),
    }
}

/// Only a known transition can change an operation's input requirement.
fn validated_news(task: &Value, full_task: bool) -> Option<News> {
    match state_name(&task["status"]["state"]).as_str() {
        "completed" if full_task => Some(news_of(task)),
        "working" | "submitted" | "failed" | "rejected" | "canceled" | "input-required"
        | "auth-required" => Some(news_of(task)),
        _ => None,
    }
}

/// Later versions wrap what they send in an object that names its kind.
fn unwrap_kind(value: &Value) -> &Value {
    ["task", "statusUpdate", "artifactUpdate", "message"]
        .iter()
        .find_map(|kind| value.get(kind).filter(|v| v.is_object()))
        .unwrap_or(value)
}

/// The HTTP answer to whoever asks for the agent card, given the [reply](CARD_METHOD) of the
/// adapter. If that is an error, the answer says so, and why.
pub fn card_of(reply: &Value) -> (u16, Value) {
    if let Some(card) = reply.get("result").filter(|card| card.is_object()) {
        return (200, card.clone());
    }
    let error = reply.get("error").cloned().unwrap_or_default();
    match error.get("data").filter(|refusal| refusal.is_object()) {
        Some(refusal) => (409, json!({"error": refusal})),
        None => (502, json!({"error": error})),
    }
}

pub struct A2aAdapter;

/// A push message: a task, or an update of one.
fn event(message: &Value, token: &str) -> Ingress {
    let object = unwrap_kind(message);
    let is_task = object.get("id").is_some() && object["status"].is_object();
    let id = if is_task {
        &object["id"]
    } else {
        &object["taskId"]
    };
    // Without a state, as in the update of an artifact, it does not say how the work goes on. An
    // update can also say that the task is completed, but not with what.
    let news = validated_news(object, is_task);
    Ingress::Event {
        token: token.into(),
        external_ref: id.as_str().map(Into::into),
        news,
    }
}

/// The request to an agent, without the protocol.
fn delegation(message: &Value) -> Result<Request, String> {
    let params = &message["params"];
    let sent = &params["message"];
    let named = [&sent["metadata"], &params["metadata"]]
        .into_iter()
        .find_map(|m| m["capability"].as_str())
        .ok_or("metadata.capability must name the agent")?;
    let capability =
        CapabilityId::new(named.to_owned()).map_err(|_| format!("there is no agent {named:?}"))?;
    let text = text_of(&sent["parts"]).ok_or("only text is supported, and there must be some")?;
    let mut request = Request::new(IntentOp::Delegate, &json!({"text": text}));
    request.capability = Some(capability);
    Ok(request)
}

/// An operation as a task.
fn as_a2a_task(state: &Value) -> Value {
    let op = &state["operation"];
    let verdict = &state["verdict"];
    let name = match (op["state"].as_str().unwrap_or_default(), verdict.as_str()) {
        ("artifact_received" | "performed", Some("pass")) => "completed",
        ("artifact_received", Some("fail")) => "failed",
        ("failed", _) => "failed",
        ("discarded", _) => "canceled",
        ("staged", _) => "submitted",
        // Nothing else comes until somebody has answered.
        ("firing" | "awaiting", _) if op["needs_input"] == true => "input-required",
        _ => "working",
    };
    let mut task = json!({
        "kind": "task",
        "id": op["op_id"],
        // As in the reply to the message that has started it.
        "contextId": op["op_id"],
        "status": {
            "state": name,
            "message": {
                "kind": "message",
                "role": "agent",
                "messageId": op["op_id"],
                "parts": [{"kind": "text", "text": op["note"]}],
            },
        },
        "metadata": {"operation_state": op["state"], "verdict": verdict},
    });
    if op["result"].is_string() {
        task["artifacts"] = json!([{
            "artifactId": op["result"],
            "parts": [{"kind": "data", "data": {"sha256": op["result"]}}],
        }]);
    }
    task
}

impl ProtocolAdapter for A2aAdapter {
    fn protocol(&self) -> &'static str {
        "a2a"
    }

    fn ingress(&self, message: &Value, token: Option<&str>) -> Ingress {
        let Some(method) = message["method"].as_str() else {
            return match token {
                Some(token) if message.is_object() => event(message, token),
                _ => Ingress::Reply(error(message, -32600, "not a request", None)),
            };
        };
        let refuse = |code, why: &str| Ingress::Reply(error(message, code, why, None));
        let id = message["params"]["id"].as_str().map(str::to_owned);
        match method {
            "message/send" | "SendMessage" => match delegation(message) {
                Ok(request) => Ingress::Intent(request),
                Err(why) => refuse(-32602, &why),
            },
            "tasks/get" | "GetTask" => match id {
                Some(op_id) => {
                    let payload = json!(ObservePayload::Operation { op_id });
                    Ingress::Intent(Request::new(IntentOp::Observe, &payload))
                }
                None => refuse(-32602, "the task has no id"),
            },
            "tasks/cancel" | "CancelTask" => match id {
                Some(op_id) => {
                    let payload = json!(CancelPayload {
                        op_id: Some(op_id),
                        reason: "canceled by the client".into(),
                    });
                    Ingress::Intent(Request::new(IntentOp::Cancel, &payload))
                }
                None => refuse(-32602, "the task has no id"),
            },
            CARD_METHOD | "GetExtendedAgentCard" => {
                Ingress::Intent(Request::new(IntentOp::Discover, &json!({})))
            }
            m if m.starts_with("tasks/pushNotificationConfig/") => {
                refuse(NO_PUSH, "push notifications are not supported")
            }
            "message/stream" | "tasks/resubscribe" => {
                refuse(UNSUPPORTED, "streams are not supported")
            }
            _ => refuse(-32601, "method not found"),
        }
    }

    fn egress(&self, message: &Value, outcome: &Outcome) -> Value {
        let result = match outcome {
            Err(refusal) => {
                let code = match (refusal.refusal_code, message["method"].as_str()) {
                    (RefusalCode::NotFound, _) => TASK_NOT_FOUND,
                    (RefusalCode::WrongState, Some("tasks/cancel" | "CancelTask")) => {
                        NOT_CANCELABLE
                    }
                    _ => REFUSED,
                };
                return error(message, code, &refusal.to_string(), Some(json!(refusal)));
            }
            Ok(IntentOutcome::Delegated { op_id }) => json!({
                "kind": "task",
                "id": op_id,
                "contextId": op_id,
                "status": {"state": "submitted"},
            }),
            Ok(IntentOutcome::Observed { state }) => as_a2a_task(state),
            Ok(IntentOutcome::Canceled) => json!({
                "kind": "task",
                "id": message["params"]["id"],
                "contextId": message["params"]["id"],
                "status": {"state": "canceled"},
            }),
            Ok(IntentOutcome::Discovered { capabilities }) => {
                let agents = capabilities.iter().filter(|info| info.delegate);
                let skill = |info: &CapabilityInfo| {
                    json!({
                        "id": info.id,
                        "name": info.id,
                        "description": info.description,
                        "tags": ["delegate"],
                    })
                };
                json!({
                    "protocolVersion": VERSION,
                    "name": "incierge-vm",
                    "description": "Agents that this host can delegate to. Name one in \
                                    metadata.capability of a message.",
                    "version": env!("CARGO_PKG_VERSION"),
                    "preferredTransport": "JSONRPC",
                    "capabilities": {"streaming": false, "pushNotifications": false},
                    "defaultInputModes": ["text/plain"],
                    "defaultOutputModes": ["text/plain"],
                    "skills": agents.map(skill).collect::<Vec<_>>(),
                })
            }
            Ok(other) => json!(other),
        };
        reply(message, result)
    }
}

/// An agent that listens on this host.
pub struct RemoteAgent {
    url: LoopbackUrl,
    callback_url: Option<String>,
    secrets: Secrets,
    timeout: Duration,
    info: CapabilityInfo,
}

const BEARER: &str = "bearer";

impl RemoteAgent {
    pub fn new(config: &RemoteAgentConfig) -> Refusable<Self> {
        let invalid = |why: String| ActionableRefusal::new(RefusalCode::InvalidRequest, why);
        let mut secrets = Secrets::new();
        if let Some(path) = &config.token_file {
            let secret = read_secret(path)?;
            if !secret.bytes().iter().all(u8::is_ascii_graphic) {
                return Err(invalid(format!("{}: not a token", path.display())));
            }
            secrets.insert(BEARER.into(), secret);
        }
        if let Some(url) = &config.callback_url {
            LoopbackUrl::parse(url).map_err(invalid)?;
        }
        let policy = &config.policy;
        Ok(Self {
            url: LoopbackUrl::parse(&config.url).map_err(invalid)?,
            callback_url: config.callback_url.clone(),
            secrets,
            timeout: Duration::from_millis(config.timeout_ms),
            info: CapabilityInfo {
                id: policy.capability.clone(),
                description: config.description.clone(),
                reversibility: policy.effect,
                cost_micro_usd: policy.cost_micro_usd,
                delegate: true,
                input_schema: json!({
                    "type": "object",
                    "properties": {"text": {"type": "string"}},
                    "required": ["text"],
                }),
            },
        })
    }

    fn request(&self, id: &str, method: &str, params: Value) -> Result<Value, PerformError> {
        self.request_with(id, method, params, None)
    }

    fn request_with(
        &self,
        id: &str,
        method: &str,
        params: Value,
        permit: Option<&CallPermit>,
    ) -> Result<Value, PerformError> {
        let bearer = self.secrets.get(BEARER);
        let bearer = bearer.map(|s| String::from_utf8_lossy(s.bytes()));
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let response =
            post_permitted(&self.url, bearer.as_deref(), &message, self.timeout, permit)?;
        // An error may not name the request, if the other side could not read that.
        let is_ours = match response.get("id") {
            Some(Value::Null) | None => response.get("error").is_some(),
            Some(found) => found == id,
        };
        if !is_ours {
            return Err(PerformError::Unknown(
                "a response to another request".into(),
            ));
        }
        // Whatever it repeats of its credentials ends here.
        let mut response = redacted_json(&response, &self.secrets);
        if response.get("error").is_some() && response.get("result").is_some() {
            return Err(PerformError::Unknown("both result and error".into()));
        }
        if let Some(error) = response.get("error") {
            return Err(match error["code"].as_i64() {
                // Any other code can come after it has begun.
                Some(-32700 | -32600 | -32601 | -32602 | -32005 | -32004) => {
                    PerformError::Refused(error.to_string())
                }
                _ => PerformError::Unknown(error.to_string()),
            });
        }
        match response.get_mut("result") {
            Some(result) => Ok(result.take()),
            None => Err(PerformError::Unknown("neither result nor error".into())),
        }
    }
}

/// The same as the answer to a question would have, whichever way the artifact has come. If
/// it is JSON, that can hide a secret behind the way it is written. Only then it is written
/// anew.
fn redacted_artifact(contents: &[u8], secrets: &Secrets) -> String {
    let plain = redacted(&String::from_utf8_lossy(contents), secrets);
    let json = serde_json::from_slice::<Value>(contents).ok();
    let Some(json) = json.filter(|v| v.is_object() || v.is_array()) else {
        return plain;
    };
    let cleared = redacted_json(&json, secrets);
    let is_clear = serde_json::from_str::<Value>(&plain).is_ok_and(|v| v == cleared);
    if is_clear && !hides_secret(&plain, secrets) {
        plain
    } else {
        cleared.to_string()
    }
}

/// Whether a string of this JSON text is a secret that is only written differently. The parsed
/// value does not tell: of fields with the same name, it only has the last one.
fn hides_secret(json: &str, secrets: &Secrets) -> bool {
    let mut rest = json;
    while let Some(start) = rest.find('"') {
        let mut is_escaped = false;
        let end = rest[start + 1..].find(|c: char| {
            let is_end = c == '"' && !is_escaped;
            is_escaped = c == '\\' && !is_escaped;
            is_end
        });
        let Some(end) = end else {
            return true;
        };
        let end = start + 1 + end + 1;
        match serde_json::from_str::<String>(&rest[start..end]) {
            Ok(text) if redacted(&text, secrets) == text => rest = &rest[end..],
            _ => return true,
        }
    }
    false
}

impl Capability for RemoteAgent {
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
        permit.check_by(Instant::now() + permit.limit(self.timeout))?;
        let payload: Value = serde_json::from_slice(call.payload).unwrap_or_default();
        let text = payload["text"].as_str().ok_or_else(|| {
            PerformError::Refused("the request must be an object with a text".into())
        })?;
        let mut configuration = json!({
            "acceptedOutputModes": ["text/plain", "application/json"],
            "blocking": false,
        });
        if let Some(url) = &self.callback_url {
            configuration["pushNotificationConfig"] =
                json!({"url": url, "token": call.callback_token});
        }
        let params = json!({
            "message": {
                "kind": "message",
                "role": "user",
                // The same for each repetition.
                "messageId": call.op_id,
                "parts": [{"kind": "text", "text": text}],
            },
            "configuration": configuration,
        });
        let result = self.request_with(call.op_id, "message/send", params, Some(permit))?;
        let result = unwrap_kind(&result);
        if result["status"].is_object() {
            let id = result["id"].as_str().filter(|id| !id.is_empty());
            let id = id.ok_or_else(|| PerformError::Unknown("the task has no id".into()))?;
            return Ok(Performed::Accepted {
                external_ref: id.into(),
                news: validated_news(result, true),
            });
        }
        // It has answered at once, without a task.
        let answer = text_of(&result["parts"])
            .ok_or_else(|| PerformError::Unknown("neither a task nor a text".into()))?;
        Ok(Performed::Output(answer.into_bytes()))
    }

    fn poll(&self, external_ref: &str) -> Option<News> {
        let params = json!({"id": external_ref});
        let result = self.request(external_ref, "tasks/get", params).ok()?;
        let task = unwrap_kind(&result);
        // Not that of somebody else.
        if task["id"] != external_ref {
            return None;
        }
        validated_news(task, true)
    }

    fn redact(&self, news: News) -> News {
        let text = |text: String| redacted(&text, &self.secrets);
        match news {
            News::Progress(what) => News::Progress(text(what)),
            News::NeedsInput(what) => News::NeedsInput(text(what)),
            News::Failed(why) => News::Failed(text(why)),
            News::Artifact(contents) => {
                News::Artifact(redacted_artifact(&contents, &self.secrets).into_bytes())
            }
        }
    }

    fn cancel(&self, external_ref: &str) {
        let _ = self.request(external_ref, "tasks/cancel", json!({"id": external_ref}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(state: &str, artifacts: Value) -> Value {
        json!({"kind": "task", "id": "t1", "contextId": "c", "status": {"state": state},
               "artifacts": artifacts})
    }

    fn text(text: &str) -> Value {
        json!([{"artifactId": "a", "parts": [{"kind": "text", "text": text}]}])
    }

    #[test]
    fn both_spellings_of_completed_are_only_claims() {
        for state in ["completed", "TASK_STATE_COMPLETED"] {
            let news = news_of(&task(state, text("result")));
            assert_eq!(news, News::Artifact(b"result".to_vec()));
            let empty = news_of(&task(state, json!([])));
            assert!(matches!(empty, News::Failed(_)), "{empty:?}");
        }
        for state in [
            "working",
            "submitted",
            "TASK_STATE_WORKING",
            "no-such-state",
        ] {
            let news = news_of(&task(state, text("so far")));
            assert!(matches!(news, News::Progress(_)), "{news:?}");
        }
        for state in ["failed", "rejected", "canceled", "TASK_STATE_CANCELLED"] {
            assert!(matches!(
                news_of(&task(state, Value::Null)),
                News::Failed(_)
            ));
        }
        for state in ["input-required", "TASK_STATE_INPUT_REQUIRED"] {
            assert!(matches!(
                news_of(&task(state, Value::Null)),
                News::NeedsInput(_)
            ));
        }
    }

    #[test]
    fn an_artifact_without_content_is_not_a_result() {
        let empty = [
            json!({}),
            json!(null),
            json!({"artifactId": "a"}),
            json!({"parts": null}),
            json!({"parts": []}),
            json!({"parts": [{}]}),
            json!({"parts": [{"kind": "text"}]}),
            // Neither is what does not have the type that it should have.
            json!({"parts": [{"kind": "file", "file": false}]}),
            json!({"parts": [{"kind": "file", "file": "aGk="}]}),
            json!({"parts": [{"kind": "file", "file": {}}]}),
            json!({"parts": [{"kind": "file", "file": {"bytes": 1}}]}),
            json!({"parts": [{"kind": "file", "file": {"bytes": ""}}]}),
            json!({"parts": [{"kind": "file", "file": {"uri": null}}]}),
            json!({"parts": [{"raw": 1}]}),
            json!({"parts": [{"raw": ""}]}),
            json!({"parts": [{"url": false}]}),
            json!({"parts": [{"url": ""}]}),
        ];
        for artifact in &empty {
            let news = news_of(&task("completed", json!([artifact])));
            assert!(matches!(news, News::Failed(_)), "{artifact}: {news:?}");
            // What it says besides is all that there is then.
            let mut said = task("completed", json!([artifact]));
            said["status"]["message"] = json!({"parts": [{"kind": "text", "text": "42"}]});
            assert_eq!(news_of(&said), News::Artifact(b"42".to_vec()));
        }
        let news = news_of(&task("completed", json!(empty)));
        assert!(matches!(news, News::Failed(_)), "{news:?}");
        // Controls: whatever kind of content there is counts.
        for part in [
            json!({"kind": "data", "data": {"n": 1}}),
            json!({"kind": "file", "file": {"bytes": "aGk="}}),
            json!({"raw": "aGk="}),
            json!({"kind": "file", "file": {"uri": "http://127.0.0.1/x"}}),
            json!({"file": {"fileWithBytes": "aGk="}}),
            json!({"file": {"fileWithUri": "http://127.0.0.1/x"}}),
            json!({"url": "http://127.0.0.1/x"}),
        ] {
            let news = news_of(&task("completed", json!([{"parts": [part]}])));
            let expected = json!([part]).to_string().into_bytes();
            assert_eq!(news, News::Artifact(expected));
        }
    }

    #[test]
    fn artifacts_keep_their_bytes_unless_there_is_a_secret_in_them() {
        let secret = ivm_devices::Secret::new(b"tok-0123456789abcdef").unwrap();
        let secrets = Secrets::from([(BEARER.to_owned(), secret)]);
        for same in [
            "{\n  \"b\": 1.50,\n  \"a\": \"x\\n\\\"y\\\"\"\n}\n",
            "[ 1, 2 ]",
            "no JSON",
        ] {
            assert_eq!(redacted_artifact(same.as_bytes(), &secrets), same);
            assert_eq!(redacted_artifact(same.as_bytes(), &Secrets::new()), same);
        }
        // Where it can be removed from the text, nothing else changes.
        let formatted = "{ \"a\": \"tok-0123456789abcdef\" }";
        let cleared = redacted_artifact(formatted.as_bytes(), &secrets);
        assert_eq!(cleared, "{ \"a\": \"********************\" }");
        // Written in another way, also where a later field has the same name.
        for hidden in [
            r#"{ "a": "\u0074ok-0123456789abcdef" }"#,
            r#"{ "a": "\u0074ok-0123456789abcdef", "a": "x" }"#,
        ] {
            let cleared = redacted_artifact(hidden.as_bytes(), &secrets);
            assert!(!cleared.contains("ok-0123456789"), "{cleared}");
        }
    }

    #[test]
    fn push_messages_need_a_token_and_do_not_replace_the_result() {
        let done = task("completed", text("result"));
        assert!(matches!(A2aAdapter.ingress(&done, None), Ingress::Reply(_)));
        let event = |message: &Value| match A2aAdapter.ingress(message, Some("secret")) {
            Ingress::Event {
                token,
                external_ref,
                news,
            } => {
                assert_eq!(token, "secret");
                assert_eq!(external_ref.as_deref(), Some("t1"));
                news
            }
            other => panic!("{other:?}"),
        };
        let artifact = Some(News::Artifact(b"result".to_vec()));
        assert_eq!(event(&done), artifact);
        assert_eq!(event(&json!({"task": done})), artifact);
        // Without the result, the agent has to be asked for it.
        let update = |state| {
            json!({"kind": "status-update", "taskId": "t1",
                                    "status": {"state": state}, "final": true})
        };
        assert_eq!(event(&update("completed")), None);
        assert_eq!(
            event(&json!({"statusUpdate": update("TASK_STATE_COMPLETED")})),
            None
        );
        assert!(matches!(event(&update("failed")), Some(News::Failed(_))));
    }

    #[test]
    fn an_update_without_a_state_does_not_say_that_the_work_goes_on() {
        let news = |message: &Value| match A2aAdapter.ingress(message, Some("secret")) {
            Ingress::Event {
                external_ref, news, ..
            } => {
                assert_eq!(external_ref.as_deref(), Some("t1"));
                news
            }
            other => panic!("{other:?}"),
        };
        let artifact = json!({"kind": "artifact-update", "taskId": "t1",
                              "artifact": {"parts": [{"kind": "text", "text": "so far"}]}});
        assert_eq!(news(&artifact), None);
        assert_eq!(news(&json!({"artifactUpdate": artifact})), None);
        assert_eq!(news(&json!({"taskId": "t1", "status": {}})), None);
        // Control: one that says so does.
        let working = json!({"taskId": "t1", "status": {"state": "working"}});
        assert!(matches!(news(&working), Some(News::Progress(_))));
    }

    #[test]
    fn polling_needs_a_known_state_to_resume_work() {
        use crate::adapter::transport::HttpServer;
        let server = HttpServer::bind(0).unwrap();
        let url = format!("http://{}/", server.addr().unwrap());
        let statuses = [
            json!({"state":"input-required"}),
            json!({}),
            json!({"state":1}),
            json!({"state":"unknown"}),
            json!({"state":"other"}),
            json!({"state":"working"}),
        ];
        std::thread::spawn(move || {
            let mut statuses = statuses.into_iter();
            server.run(move |_| {
                let task = json!({"id":"t1", "status":statuses.next().unwrap()});
                (200, json!({"id":"t1", "result":task}))
            })
        });
        let policy = json!({"capability":"a", "effect":"read", "cost_micro_usd":0});
        let config = json!({"url":url, "description":"d", "policy":policy});
        let agent = RemoteAgent::new(&serde_json::from_value(config).unwrap()).unwrap();
        assert!(matches!(agent.poll("t1"), Some(News::NeedsInput(_))));
        for _ in 0..4 {
            assert_eq!(agent.poll("t1"), None);
        }
        assert!(matches!(agent.poll("t1"), Some(News::Progress(_))));
    }

    #[test]
    fn only_the_response_to_a_request_is_its_result() {
        use crate::adapter::transport::HttpServer;
        let server = HttpServer::bind(0).unwrap();
        let url = format!("http://{}/", server.addr().unwrap());
        // Says which id the response is to have.
        std::thread::spawn(move || {
            server.run(|request| {
                let message: Value = serde_json::from_slice(&request.body).unwrap();
                let text = &message["params"]["message"]["parts"][0]["text"];
                let id = if text == "ours" {
                    message["id"].clone()
                } else {
                    json!("op-2")
                };
                (
                    200,
                    json!({"jsonrpc": "2.0", "id": id, "result": task("working", json!([]))}),
                )
            })
        });
        let policy = json!({"capability": "a", "effect": "read", "cost_micro_usd": 0});
        let config = json!({"url": url, "description": "d", "policy": policy});
        let agent = RemoteAgent::new(&serde_json::from_value(config).unwrap()).unwrap();
        let perform = |text: &str| {
            agent.perform(&ExternalCall {
                op_id: "op-1",
                payload: json!({"text": text}).to_string().as_bytes(),
                callback_token: "t",
            })
        };
        assert!(matches!(perform("ours"), Ok(Performed::Accepted { .. })));
        assert!(matches!(perform("other"), Err(PerformError::Unknown(_))));
    }

    #[test]
    fn unverified_results_are_not_reported_as_completed() {
        let state = |state, verdict: Value| {
            let op = json!({"op_id": "op-1", "task": "t", "state": state, "note": "",
                            "result": "00"});
            let outcome = IntentOutcome::Observed {
                state: json!({"operation": op, "verdict": verdict}),
            };
            let answer = A2aAdapter.egress(&json!({"id": 1, "method": "tasks/get"}), &Ok(outcome));
            assert_eq!(answer["result"]["contextId"], "op-1");
            answer["result"]["status"]["state"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        for verdict in [json!("not_run"), json!("unmeasurable"), Value::Null] {
            assert_eq!(state("artifact_received", verdict), "working");
        }
        assert_eq!(state("artifact_received", json!("fail")), "failed");
        assert_eq!(state("awaiting", Value::Null), "working");
        assert_eq!(state("artifact_received", json!("pass")), "completed");
        assert_eq!(state("unknown", Value::Null), "working");
    }

    #[test]
    fn a_task_that_waits_for_input_says_so_until_it_is_over() {
        let state = |state: &str, needs_input: bool| {
            let op = json!({"op_id": "op-1", "state": state, "note": "which one?",
                            "needs_input": needs_input});
            as_a2a_task(&json!({"operation": op, "verdict": null}))["status"]["state"].clone()
        };
        assert_eq!(state("awaiting", true), "input-required");
        assert_eq!(state("firing", true), "input-required");
        // Controls: it goes on, or nobody waits for input any more.
        assert_eq!(state("awaiting", false), "working");
        assert_eq!(state("artifact_received", true), "working");
        assert_eq!(state("failed", true), "failed");
        assert_eq!(state("discarded", true), "canceled");
    }

    #[test]
    fn a_refused_agent_card_is_not_an_empty_one() {
        let message = json!({"jsonrpc": "2.0", "id": 0, "method": CARD_METHOD});
        let refusal = ActionableRefusal::unmeasurable("the ledger cannot be read");
        let (status, body) = card_of(&A2aAdapter.egress(&message, &Err(refusal.clone())));
        assert_eq!((status, &body["error"]), (409, &json!(refusal)));
        let (status, body) = card_of(&error(&message, -32600, "not a request", None));
        assert_eq!(
            (status, &body["error"]["message"]),
            (502, &json!("not a request"))
        );
        assert_eq!(card_of(&Value::Null).0, 502);
        // Control: the card itself.
        let found = IntentOutcome::Discovered {
            capabilities: Vec::new(),
        };
        let (status, card) = card_of(&A2aAdapter.egress(&message, &Ok(found)));
        assert_eq!((status, &card["name"]), (200, &json!("incierge-vm")));
    }
}
