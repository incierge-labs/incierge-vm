// SPDX-License-Identifier: Apache-2.0
//! Host-mediated worker egress. Each rule registers one irreversible Invoke
//! capability, `net.<service>`. Only the engine's paid, released outbox can
//! dispatch it. The worker supplies {"body":"..."} and never a URL or headers.
//! Observe the operation from that execution to read its scrubbed `output`.
//! Endpoints accept HTTPS POST with text/plain input and a bounded, framed
//! text or JSON response. There are no redirects or automatic retries.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ivm_devices::{Secret, VmRole, is_exposed, redact};
use ivm_proto::intent::CapabilityInfo;
use ivm_proto::{
    ActionableRefusal, AgentId, CapabilityId, EffectClass, ExecutionIdentity, RefusalCode,
    Reversibility, WagLedger,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::capability::{CallPermit, Capability, ExternalCall, PerformError, Performed};
use crate::engine::Refusable;
use crate::engine::model::{Operation, OperationState, Origin};
use crate::state::now_unix;

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 256 * 1024;
const MAX_HEADERS: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthHeader {
    Bearer,
    ApiKey,
}

/// Host configuration. The credential file is read only by the host adapter.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndpointRule {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub header: AuthHeader,
    pub credential_file: PathBuf,
    pub cost_micro_usd: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    body: String,
}

struct Binding {
    id: CapabilityId,
    rule: EndpointRule,
    secret: Secret,
    role: VmRole,
}

impl Capability for Binding {
    fn info(&self) -> CapabilityInfo {
        CapabilityInfo {
            id: self.id.clone(),
            description: "Host-mediated HTTPS POST".into(),
            reversibility: EffectClass::Irreversible,
            cost_micro_usd: self.rule.cost_micro_usd,
            delegate: false,
            input_schema: json!({
                "type":"object","additionalProperties":false,"required":["body"],
                "properties":{"body":{"type":"string","maxLength":MAX_BODY}}
            }),
        }
    }

    fn perform(&self, _: &ExternalCall<'_>) -> Result<Performed, PerformError> {
        Err(refused("egress requires a paid engine operation"))
    }
}

/// Empty by default. Neither the proxy nor a credential is serializable.
#[derive(Default, Clone)]
pub struct EgressProxy {
    bindings: BTreeMap<CapabilityId, Arc<Binding>>,
    #[cfg(test)]
    allow_test_loopback: bool,
}

fn denied() -> ActionableRefusal {
    ActionableRefusal::new(RefusalCode::PermissionDenied, "egress requires a worker")
}

fn invalid() -> ActionableRefusal {
    ActionableRefusal::new(
        RefusalCode::InvalidRequest,
        "invalid egress rule or request",
    )
}

fn refused(why: &'static str) -> PerformError {
    PerformError::Refused(why.into())
}

fn unknown() -> PerformError {
    PerformError::Unknown("no confirmed egress response".into())
}

fn check_file(path: &Path) -> Refusable<()> {
    let meta = path
        .symlink_metadata()
        .map_err(|_| ActionableRefusal::unmeasurable("cannot check host credential"))?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(invalid());
    }
    Ok(())
}

impl EgressProxy {
    pub fn attach(
        &mut self,
        role: VmRole,
        service: &str,
        mut rule: EndpointRule,
        secret: Secret,
    ) -> Refusable<()> {
        if role != VmRole::Worker {
            return Err(denied());
        }
        let id = CapabilityId::new(format!("net.{service}")).map_err(|_| invalid())?;
        if service.is_empty()
            || self.bindings.contains_key(&id)
            || rule.port == 0
            || rule.cost_micro_usd == 0
            || rule.host.len() > 253
            || rustls::pki_types::ServerName::try_from(rule.host.as_str()).is_err()
            || !rule.path.starts_with('/')
            || rule.path.starts_with("//")
            || rule.path.len() > 2048
            || !rule
                .path
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
            || secret.bytes().len() > 4096
            || !secret
                .bytes()
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(b))
        {
            return Err(invalid());
        }
        // Keep only canonical file names for the source and directory
        // backend checks. A second hard link would make a path check ambiguous.
        rule.credential_file = rule.credential_file.canonicalize().map_err(|_| invalid())?;
        check_file(&rule.credential_file)?;
        let binding = Binding {
            id: id.clone(),
            rule,
            secret,
            role,
        };
        self.bindings.insert(id, Arc::new(binding));
        Ok(())
    }

    pub(crate) fn capabilities(&self) -> impl Iterator<Item = Arc<dyn Capability>> + '_ {
        self.bindings
            .values()
            .map(|b| Arc::clone(b) as Arc<dyn Capability>)
    }

    pub(crate) fn credential_files(&self) -> impl Iterator<Item = &Path> {
        self.bindings
            .values()
            .map(|b| b.rule.credential_file.as_path())
    }

    pub(crate) fn check_source(&self, source: &Path) -> Refusable<()> {
        for path in self.credential_files() {
            check_file(path)?;
            if path.starts_with(source) {
                return Err(ActionableRefusal::new(
                    RefusalCode::PermissionDenied,
                    "source includes host credentials",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn secrets(&self) -> impl Iterator<Item = &Secret> {
        self.bindings.values().map(|b| &b.secret)
    }

    pub(crate) fn contains(&self, id: &CapabilityId) -> bool {
        self.bindings.contains_key(id)
    }

    pub(crate) fn check_request(
        &self,
        identity: &ExecutionIdentity,
        caller: &AgentId,
        payload: &[u8],
    ) -> Refusable<String> {
        // Court runs separately without an engine or a capability device.
        // Also reserve the verifier identity on the agent-facing path.
        if identity.agent.as_str() == "host"
            || [
                caller.as_str(),
                identity.agent.as_str(),
                identity.branch.vm().as_str(),
            ]
            .contains(&"ivm-court")
        {
            return Err(denied());
        }
        if payload.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(invalid());
        }
        let request: Request = serde_json::from_slice(payload).map_err(|_| invalid())?;
        if request.body.len() > MAX_BODY || is_exposed(request.body.as_bytes(), self.secrets()) {
            return Err(invalid());
        }
        Ok(request.body)
    }

    fn address(&self, rule: &EndpointRule, end: Instant) -> Result<SocketAddr, PerformError> {
        #[cfg(test)]
        if self.allow_test_loopback && rule.host == "127.0.0.1" {
            return Ok(SocketAddr::from(([127, 0, 0, 1], rule.port)));
        }
        ivm_devices::io::resolve_public(&rule.host, rule.port, end)
            .map_err(|_| refused("egress address unavailable or outside policy"))
    }

    /// Called by Engine::attempt only after Engine::pay has charged the
    /// reservation and anchored its ledger head. Check it again here, including
    /// any rule cost change since the operation was staged.
    pub(crate) fn dispatch(
        &self,
        identity: &ExecutionIdentity,
        op: &Operation,
        payload: &[u8],
        ledger: &WagLedger,
        permit: &CallPermit,
    ) -> Result<Vec<u8>, PerformError> {
        let binding = self
            .bindings
            .get(&op.capability)
            .ok_or_else(|| refused("unknown service"))?;
        let rule = &binding.rule;
        let unpaid = || refused("egress needs a paid worker reservation");
        if binding.role != VmRole::Worker
            || op.origin != Origin::Agent
            || op.state != OperationState::Firing
            || op.reversibility != EffectClass::Irreversible
            || op.reserved_jti.as_ref() != Some(&op.op_id)
            || op.execution != *identity.branch.execution()
            || op.task != identity.task
            || op.epoch != identity.epoch
            || op.cost_micro_usd != rule.cost_micro_usd
        {
            return Err(unpaid());
        }
        let body = self
            .check_request(identity, &identity.agent, payload)
            .map_err(|_| refused("invalid worker egress request"))?;
        let end = Instant::now() + permit.limit(TIMEOUT);
        permit.check_by(end)?;
        let address = self.address(rule, end)?;
        let status = ledger.status(&op.op_id).map_err(|_| unpaid())?;
        status.check_usable(now_unix()).map_err(|_| unpaid())?;
        status
            .grant
            .check_permits(binding.id.as_str(), Reversibility::Irreversible)
            .map_err(|_| unpaid())?;
        if status.spent_micro_usd != rule.cost_micro_usd
            || status.grant.parent_jti.as_ref() != Some(&op.grant_jti)
        {
            return Err(unpaid());
        }
        permit.check_by(end)?;
        // Bind the connection to the exact vetted address. TLS checks the
        // configured hostname independently and never re-resolves it.
        let socket =
            TcpStream::connect_timeout(&address, end.saturating_duration_since(Instant::now()))
                .map_err(|_| refused("egress connection unavailable"))?;
        let mut socket = TimedSocket {
            socket,
            end,
            permit,
        };
        #[cfg(test)]
        if self.allow_test_loopback && address.ip().is_loopback() {
            return self.exchange(binding, &body, &mut socket);
        }
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| refused("TLS unavailable"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(rule.host.clone())
            .map_err(|_| refused("invalid TLS name"))?;
        let mut session = rustls::ClientConnection::new(Arc::new(tls), name)
            .map_err(|_| refused("TLS unavailable"))?;
        session
            .complete_io(&mut socket)
            .map_err(|_| refused("TLS authentication failed"))?;
        self.exchange(
            binding,
            &body,
            &mut rustls::Stream::new(&mut session, &mut socket),
        )
    }

    fn exchange(
        &self,
        binding: &Binding,
        body: &str,
        stream: &mut (impl Read + Write),
    ) -> Result<Vec<u8>, PerformError> {
        let rule = &binding.rule;
        let host = if rule.host.contains(':') {
            format!("[{}]", rule.host)
        } else {
            rule.host.clone()
        };
        let auth = match rule.header {
            AuthHeader::Bearer => "Authorization: Bearer ",
            AuthHeader::ApiKey => "X-API-Key: ",
        };
        // No credential in any durable request, environment or error.
        write!(stream, "POST {} HTTP/1.1\r\nHost: {host}:{}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n{auth}", rule.path, rule.port, body.len())
            .and_then(|()| stream.write_all(binding.secret.bytes()))
            .and_then(|()| stream.write_all(b"\r\n\r\n"))
            .and_then(|()| stream.write_all(body.as_bytes()))
            .and_then(|()| stream.flush())
            .map_err(|_| unknown())?;
        let mut output = read_response(stream)?;
        redact(&mut output, self.secrets());
        if is_exposed(&output, self.secrets()) {
            return Err(unknown());
        }
        Ok(output)
    }
}

fn read_response(stream: &mut impl Read) -> Result<Vec<u8>, PerformError> {
    let (media, body) =
        crate::adapter::read_egress_response(stream.take((MAX_BODY + MAX_HEADERS) as u64))
            .map_err(|_| unknown())?;
    if body.len() > MAX_BODY {
        return Err(unknown());
    }
    match media.as_str() {
        "application/json" => {
            // Normalize JSON escapes before checking for token reflections.
            let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| unknown())?;
            serde_json::to_vec(&value).map_err(|_| unknown())
        }
        "text/plain" if std::str::from_utf8(&body).is_ok() => Ok(body),
        _ => Err(unknown()),
    }
}

/// Bound the complete transfer, including the TLS handshake and short reads.
struct TimedSocket<'a> {
    socket: TcpStream,
    end: Instant,
    permit: &'a CallPermit,
}

impl TimedSocket<'_> {
    fn remaining(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
}

impl Read for TimedSocket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buf)
    }
}

impl Write for TimedSocket<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        crate::adapter::write_within(&self.socket, buf, self.end, Some(self.permit))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

#[cfg(test)]
mod tests;
