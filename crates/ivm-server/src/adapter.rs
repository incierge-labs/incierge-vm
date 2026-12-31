// SPDX-License-Identifier: Apache-2.0
//! Where external protocols end.
//!
//! In one direction, a [`ProtocolAdapter`] turns messages of agents into the 12
//! operations, and what comes of those into messages. In the other, [`mcp`] and
//! [`a2a`] have [`Capability`]s that are performed by servers and agents that
//! speak these protocols. Nothing else knows either of them.
//!
//! What the other side says about itself, such as that a tool only reads, is
//! never relied on. The [`HostConfig`] says what an effect is.

pub mod a2a;
pub mod mcp;
mod transport;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ivm_devices::{Secret, redact};
use ivm_proto::{ActionableRefusal, CapabilityId, EffectClass, IntentOp, IntentOutcome};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::capability::{Capability, CommandVerifier, News, Verifier};
use crate::engine::{Config, Refusable};
#[doc(hidden)]
pub use transport::read_http;
pub use transport::{HttpRequest, HttpServer, LoopbackUrl};
pub(crate) use transport::{read_egress_response, write_until, write_within};

/// What a message asks for.
#[derive(Debug, Clone, PartialEq)]
pub enum Ingress {
    /// The adapter can answer by itself.
    Reply(Value),
    /// There is no answer.
    Ignore,
    Intent(Request),
    /// News about work that was delegated.
    Event {
        /// The callback token of the operation.
        token: String,
        external_ref: Option<String>,
        /// `None` if the sender has to be asked.
        news: Option<News>,
    },
}

/// The part of an [`IntentFrame`](ivm_proto::IntentFrame) that depends on the
/// message. Who sends it, and in which epoch, does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub op: IntentOp,
    pub capability: Option<CapabilityId>,
    pub payload: Vec<u8>,
}

impl Request {
    /// These protocols have no way to say what effect the sender expects, so the
    /// worst is assumed. The host knows what it is.
    pub const REVERSIBILITY: EffectClass = EffectClass::Irreversible;

    fn new(op: IntentOp, payload: &Value) -> Self {
        Self {
            op,
            capability: None,
            payload: payload.to_string().into_bytes(),
        }
    }
}

pub type Outcome = Result<IntentOutcome, ActionableRefusal>;

/// Translates between a protocol and the operations. It keeps no state, and
/// decides nothing.
pub trait ProtocolAdapter: Send + Sync {
    /// The name that messages are marked with.
    fn protocol(&self) -> &'static str;

    /// Workspace components interpreted as configuration by this protocol.
    fn reserved_workspace_names(&self) -> &'static [&'static str] {
        &[]
    }

    /// `token` is what the transport has authenticated a push message with.
    fn ingress(&self, message: &Value, token: Option<&str>) -> Ingress;

    /// The answer to `message`, for which [`Self::ingress`] was an intent.
    fn egress(&self, message: &Value, outcome: &Outcome) -> Value;
}

/// All protocols that the host speaks.
pub fn adapters() -> Vec<Arc<dyn ProtocolAdapter>> {
    vec![Arc::new(mcp::McpAdapter), Arc::new(a2a::A2aAdapter)]
}

/// Configuration names reserved by all built-in adapters.
pub fn reserved_workspace_names() -> Vec<&'static str> {
    adapters()
        .into_iter()
        .flat_map(|adapter| adapter.reserved_workspace_names().iter().copied())
        .collect()
}

fn reply(message: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": message["id"], "result": result})
}

fn error(message: &Value, code: i64, why: &str, data: Option<Value>) -> Value {
    let mut error = json!({"code": code, "message": why});
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({"jsonrpc": "2.0", "id": message["id"], "error": error})
}

/// Secrets of one connection, by the names that they are used under.
type Secrets = BTreeMap<String, Secret>;

fn read_secret(path: &Path) -> Refusable<Secret> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ActionableRefusal::unmeasurable(format!("{}: {e}", path.display())))?;
    Secret::new(text.trim().as_bytes())
        .map_err(|e| ActionableRefusal::unmeasurable(format!("{}: {e}", path.display())))
}

/// Remove what the other side was given to authenticate, in case it repeats it.
fn redacted(text: &str, secrets: &Secrets) -> String {
    let mut bytes = text.as_bytes().to_vec();
    redact(&mut bytes, secrets.values());
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The same for JSON, before it is encoded: that escapes characters, which would
/// hide a secret that has any of them.
fn redacted_json(value: &Value, secrets: &Secrets) -> Value {
    match value {
        Value::String(text) => redacted(text, secrets).into(),
        Value::Array(items) => items.iter().map(|v| redacted_json(v, secrets)).collect(),
        Value::Object(fields) => fields
            .iter()
            .map(|(name, v)| (redacted(name, secrets), redacted_json(v, secrets)))
            .collect(),
        // Of digits, a secret could also be a number.
        Value::Number(number) => {
            let text = number.to_string();
            let cleared = redacted(&text, secrets);
            if cleared == text {
                value.clone()
            } else {
                cleared.into()
            }
        }
        Value::Null | Value::Bool(_) => value.clone(),
    }
}

/// What the operator says about a tool or an agent of somebody else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EffectPolicy {
    /// The name that agents and grants use.
    pub capability: CapabilityId,
    pub effect: EffectClass,
    pub cost_micro_usd: u64,
}

fn default_timeout_ms() -> u64 {
    30_000
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifierConfig {
    pub argv: Vec<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

/// A tool server that the host starts, and talks to on its standard streams.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolServerConfig {
    pub argv: Vec<String>,
    /// Environment variables, and the files that have their values.
    #[serde(default)]
    pub env_files: BTreeMap<String, PathBuf>,
    /// By the name that the server uses. Its other tools are not available.
    pub tools: BTreeMap<String, EffectPolicy>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

/// An agent that listens on this host.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAgentConfig {
    /// `http`, and a loopback address. Encryption is up to a proxy.
    pub url: String,
    pub description: String,
    /// Has the bearer token.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Where it can send news to, see `ivm serve-a2a`.
    #[serde(default)]
    pub callback_url: Option<String>,
    pub policy: EffectPolicy,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

/// The configuration file of the daemon.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct HostConfig {
    pub cas_max_bytes: Option<u64>,
    /// Aggregate guest RAM available to resident serve-linux workers.
    pub max_total_ram_bytes: Option<u64>,
    pub flight_retention_ms: Option<u64>,
    /// Judges artifacts.
    pub verifier: Option<VerifierConfig>,
    pub court: Option<crate::engine::CourtPolicy>,
    /// Worker services, indexed by the suffix of their `net.<service>` scope.
    pub egress: BTreeMap<String, crate::egress_proxy::EndpointRule>,
    pub tool_servers: Vec<ToolServerConfig>,
    pub agents: Vec<RemoteAgentConfig>,
    /// Run jobs in the background, see `job.submit`. Only `serve-vmm` can.
    pub fleet: Option<ivm_lifecycle::fleet::Settings>,
}

/// The worker of the Court that belongs to this program. This may have been started through
/// the link that an upgrade has made, beside which there is none.
pub(crate) fn own_court() -> std::io::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    Ok(exe.with_file_name("ivm-court"))
}

impl HostConfig {
    /// Connect to everything. Fails if anything is not as configured, so that
    /// the daemon does not run with less than it should.
    pub fn connect(&self) -> Refusable<Config> {
        let mut capabilities: Vec<Arc<dyn Capability>> = Vec::new();
        for server in &self.tool_servers {
            capabilities.extend(mcp::connect(server)?);
        }
        for agent in &self.agents {
            capabilities.push(Arc::new(a2a::RemoteAgent::new(agent)?));
        }
        let verifier = self.verifier.as_ref().map(|v| {
            Arc::new(CommandVerifier {
                argv: v.argv.clone(),
                timeout: Duration::from_millis(v.timeout_ms),
            }) as Arc<dyn Verifier>
        });
        let court = if let Some(policy) = self.court.clone() {
            let executable =
                own_court().map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))?;
            Some(crate::engine::CourtRunner { executable, policy })
        } else {
            None
        };
        let recording_secrets = self
            .tool_servers
            .iter()
            .flat_map(|s| s.env_files.values())
            .chain(self.agents.iter().filter_map(|a| a.token_file.as_ref()))
            .map(|p| read_secret(p))
            .collect::<Refusable<_>>()?;
        let mut egress = crate::egress_proxy::EgressProxy::default();
        for (service, rule) in &self.egress {
            egress.attach(
                ivm_devices::VmRole::Worker,
                service,
                rule.clone(),
                read_secret(&rule.credential_file)?,
            )?;
        }
        Ok(Config {
            egress,
            flight_retention_ms: self
                .flight_retention_ms
                .unwrap_or(crate::cas::DEFAULT_FLIGHT_RETENTION_MS),
            cas_max_bytes: self.cas_max_bytes.unwrap_or(crate::cas::DEFAULT_MAX_BYTES),
            recording_secrets,
            court,
            capabilities,
            verifier,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_found_wherever_they_are_in_json() {
        let quoted = r#"key"with\quotes-0123"#;
        let secrets: Secrets = [("A", quoted), ("B", "12345678901234567")]
            .map(|(name, secret)| (name.into(), Secret::new(secret).unwrap()))
            .into();
        let value = json!({
            "default": quoted,
            "examples": [{"deep": format!("Bearer {quoted}!")}],
            quoted: true,
            "maximum": 12345678901234567u64,
            "minimum": 1234567890123456u64,
            "description": "harmless",
        });
        let stars = |secret: &str| "*".repeat(secret.len());
        let expected = json!({
            "default": stars(quoted),
            "examples": [{"deep": format!("Bearer {}!", stars(quoted))}],
            stars(quoted): true,
            "maximum": stars("12345678901234567"),
            "minimum": 1234567890123456u64,
            "description": "harmless",
        });
        assert_eq!(redacted_json(&value, &secrets), expected);
        // Control: encoded first, the quotes would have hidden it.
        let encoded = redacted(&json!(quoted).to_string(), &secrets);
        assert_eq!(encoded, json!(quoted).to_string());
    }
}
