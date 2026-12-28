// SPDX-License-Identifier: Apache-2.0
//! The guest's port to tools and services that it has no credentials for.
//!
//! The guest names a tool and passes a request. The host checks the grant of
//! the VM, charges it, performs the call with credentials that only the host
//! has, and copies the response into guest RAM.
//!
//! To make a call, the guest executes `HVC #`[`HVC_IMM`] with [`CALL`] in `X0`
//! and in `X1` the guest physical address of a descriptor in RAM. That is six
//! 64-bit words: the addresses and lengths of the name of the tool, of the
//! request, and of the buffer for the response. `X0` returns the length of the
//! response or, as a negative number, one of the errors below. A response that
//! is longer than the buffer is cut off, but its full length is returned.
//!
//! The guest is not trusted with anything that matters to the decision. Which
//! grant applies, what a call costs and whether it can be undone is up to the
//! host: see [`Policy`]. The device copies all inputs before it looks at them,
//! while the guest is stopped.
//!
//! A request that is not text is refused, as nobody can say what is in there, unless the
//! host has [said](VirtioWag::accept) that the tool takes this type, and how to inspect
//! it. So is one with a credential of the host in it.
//!
//! Every call is logged to the [`VirtioTap`] before it is made, as
//! [`TapEventKind::Wag`], and so is its outcome. If the log has no room for
//! that, the call is refused. Calls that are not permitted are logged as
//! [`TapEventKind::Denied`].

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use ivm_proto::{
    GrantStatus, MediaType, Reversibility, Sha256Digest, TapEventKind, WagError, WagLedger,
};
use serde_json::json;

use crate::egress::{MediaPolicy, guess};
use crate::secret::{Secret, redact};
use crate::{GuestMemoryMut, VirtioTap};

/// The immediate of the `HVC` instruction that reaches this device.
pub const HVC_IMM: u16 = 0x3a9;
/// The only function there is.
pub const CALL: u64 = 1;

/// Error: there is no such function.
pub const NOT_SUPPORTED: u64 = -1i64 as u64;
/// Error: the descriptor, or something it refers to, is too long, not in RAM,
/// or, for the response, not in RAM the guest can write to.
pub const INVALID: u64 = -2i64 as u64;
/// Error: the host has no tool of this name.
pub const UNKNOWN_TOOL: u64 = -3i64 as u64;
/// Error: the grant does not include this tool.
pub const SCOPE_DENIED: u64 = -4i64 as u64;
/// Error: the tool is irreversible, and the grant is for reversible ones only, or the VM is a
/// branch without the right to such calls and nobody [holds](VirtioWag::hold_irreversible) them.
pub const IRREVERSIBLE_DENIED: u64 = -5i64 as u64;
/// Error: the grant has expired or is settled.
pub const EXPIRED: u64 = -6i64 as u64;
/// Error: the call costs more than what is left of the budget.
pub const BUDGET_EXCEEDED: u64 = -7i64 as u64;
/// Error: the host cannot tell whether the call is permitted, so it is not.
pub const UNMEASURABLE: u64 = -8i64 as u64;
/// Error: the host has to drain the log first.
pub const LOG_FULL: u64 = -9i64 as u64;
/// Error: the call was made, and charged for, but failed.
pub const FAILED: u64 = -10i64 as u64;

/// Not made, but not lost either: the tool is irreversible, and the VM a branch
/// that nobody has accepted yet. The call is charged for, and the host makes it
/// if and when the branch is accepted. See [`VirtioWag::hold_irreversible`].
pub const HELD: u64 = -11i64 as u64;

/// Error: the request is of a type that may not leave.
pub const MEDIA_DENIED: u64 = -12i64 as u64;

/// Error: somebody has stopped the task, or the VM is not on the execution, or in the epoch,
/// that works for it now.
pub const FENCED: u64 = -13i64 as u64;

/// Size of a descriptor, in bytes.
pub const DESCRIPTOR_LEN: usize = 48;
/// The longest name of a tool, in bytes.
pub const MAX_TOOL_NAME: u64 = 128;
/// The longest request, in bytes.
pub const MAX_REQUEST: u64 = 64 << 10;

/// What the host decides about all calls of a tool, whatever the guest says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub reversibility: Reversibility,
    /// Charged for each call, also if it fails.
    pub cost_micro_usd: u64,
}

/// Performs a call, given the request and the secret of the tool.
type ToolHandler = Box<dyn FnMut(&[u8], &[u8]) -> Result<Vec<u8>, String>>;

/// An irreversible call that was permitted and charged for, but not made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldCall {
    pub tool: String,
    pub jti: String,
    pub cost_micro_usd: u64,
    pub request: Vec<u8>,
}

/// Takes responsibility for a call, or says why it cannot.
type Hold = Box<dyn FnMut(HeldCall) -> Result<(), String>>;

struct Tool {
    policy: Policy,
    secret: Option<Secret>,
    media: MediaPolicy,
    handler: ToolHandler,
}

/// Why a call has no response.
pub(crate) enum NoResponse {
    UnknownTool,
    LogFull,
    Media(String),
    NotPermitted(WagError),
    Held,
    Failed,
}

impl NoResponse {
    fn code(&self) -> u64 {
        match self {
            Self::UnknownTool => UNKNOWN_TOOL,
            Self::LogFull => LOG_FULL,
            Self::Media(_) => MEDIA_DENIED,
            Self::NotPermitted(error) => error_code(error),
            Self::Held => HELD,
            Self::Failed => FAILED,
        }
    }
}

/// The tools of one VM, and the grant that it uses them under.
///
/// Everything here is ordinary host memory, which is never mapped into a guest.
/// It is not part of checkpoints either, and neither is the ledger: rewinding a
/// VM does not refund what it spent.
pub struct VirtioWag {
    ledger: WagLedger,
    jti: String,
    tools: BTreeMap<String, Tool>,
    /// If set, irreversible calls go here instead of to their tool.
    hold: Option<Hold>,
}

struct Request {
    tool: String,
    body: Vec<u8>,
    response: u64,
    capacity: usize,
}

impl VirtioWag {
    /// A device without tools. Calls are charged to the grant `jti`.
    pub fn new(ledger: WagLedger, jti: impl Into<String>) -> Self {
        Self {
            ledger,
            jti: jti.into(),
            tools: BTreeMap::new(),
            hold: None,
        }
    }

    /// From now on, give permitted calls of irreversible tools to `hold` instead
    /// of making them. The guest gets [`HELD`], or [`FAILED`] if `hold` fails.
    ///
    /// This is for VMs that are one of several branches, or that were rewound:
    /// both may repeat a call that was already made.
    pub fn hold_irreversible(
        &mut self,
        hold: impl FnMut(HeldCall) -> Result<(), String> + 'static,
    ) {
        self.hold = Some(Box::new(hold));
    }

    /// Whether irreversible calls are held instead of made.
    pub(crate) fn holds_irreversible(&self) -> bool {
        self.hold.is_some()
    }

    /// Add a tool that needs no credentials. Its name is also the scope that
    /// the grant must include. See [`Self::register_with_secret`].
    ///
    /// # Panics
    /// If there already is a tool of this name, or it is longer than [`MAX_TOOL_NAME`].
    pub fn register(
        &mut self,
        name: impl Into<String>,
        policy: Policy,
        mut handler: impl FnMut(&[u8]) -> Result<Vec<u8>, String> + 'static,
    ) {
        let handler = Box::new(move |request: &[u8], _: &[u8]| handler(request));
        self.insert(name.into(), policy, None, handler);
    }

    /// Add a tool whose `handler` gets the request and `secret`.
    ///
    /// Secrets of all tools are redacted from what the handler returns, as some
    /// services echo what they are sent. That is a safety net for complete
    /// secrets, verbatim, in hexadecimal or in Base64. It is up to the handler
    /// not to return parts of a secret, other encodings, or secrets the device
    /// does not know of.
    ///
    /// The guest is stopped while the handler runs, and nothing interrupts it,
    /// so it has to limit its own time.
    ///
    /// # Panics
    /// If there already is a tool of this name, or it is longer than [`MAX_TOOL_NAME`].
    pub fn register_with_secret(
        &mut self,
        name: impl Into<String>,
        policy: Policy,
        secret: Secret,
        handler: impl FnMut(&[u8], &[u8]) -> Result<Vec<u8>, String> + 'static,
    ) {
        self.insert(name.into(), policy, Some(secret), Box::new(handler));
    }

    fn insert(
        &mut self,
        name: String,
        policy: Policy,
        secret: Option<Secret>,
        handler: ToolHandler,
    ) {
        // The guest could see it in the list, but never name it.
        assert!(
            name.len() as u64 <= MAX_TOOL_NAME,
            "the name of a tool is too long"
        );
        // Before anything is changed: somebody may catch the panic, and go on.
        assert!(
            !self.tools.contains_key(&name),
            "a tool of this name exists"
        );
        let tool = Tool {
            policy,
            secret,
            media: MediaPolicy::default(),
            handler,
        };
        self.tools.insert(name, tool);
    }

    /// Let requests to the tool `name` be of the binary type `media`, if `inspect` has no
    /// objections.
    ///
    /// # Panics
    /// If there is no such tool.
    pub fn accept(
        &mut self,
        name: &str,
        media: MediaType,
        inspect: impl Fn(&[u8]) -> Result<(), String> + Send + Sync + 'static,
    ) {
        let tool = self.tools.get_mut(name).expect("there is such a tool");
        tool.media = std::mem::take(&mut tool.media).permit(media, inspect);
    }

    /// All tools, whether the grant covers them or not.
    pub fn tools(&self) -> impl Iterator<Item = (&str, Policy)> {
        self.tools.iter().map(|(name, t)| (name.as_str(), t.policy))
    }

    /// What is left of the grant, among other things.
    pub fn grant(&self) -> Result<GrantStatus, WagError> {
        self.ledger.status(&self.jti)
    }

    /// Whether a call of `name` would be permitted now. `None` if there is no such tool.
    pub fn check(&self, name: &str) -> Option<Result<(), WagError>> {
        let policy = self.tools.get(name)?.policy;
        Some(self.grant().and_then(|status| {
            status.check_usable(now_unix())?;
            status.grant.check_permits(name, policy.reversibility)?;
            let available = status.available_micro_usd();
            if policy.cost_micro_usd > available {
                return Err(WagError::BudgetExceeded {
                    requested: policy.cost_micro_usd,
                    available,
                });
            }
            Ok(())
        }))
    }

    /// Serve `HVC #`[`HVC_IMM`]. `args` are `X0` to `X7`; the result is for
    /// `X0`. The VM must have the right to act irreversibly. For one that may be a branch,
    /// there is [`Self::hypercall_of`].
    pub fn hypercall(
        &mut self,
        memory: &impl GuestMemoryMut,
        tap: &mut VirtioTap,
        args: &[u64; 8],
    ) -> u64 {
        self.hypercall_of(true, memory, tap, args)
    }

    /// The same for a VM that only `may_act_irreversibly` if that is true. If not, calls of
    /// irreversible tools are held, or refused if there is nobody to do that.
    pub fn hypercall_of(
        &mut self,
        may_act_irreversibly: bool,
        memory: &impl GuestMemoryMut,
        tap: &mut VirtioTap,
        args: &[u64; 8],
    ) -> u64 {
        let [function, descriptor, ..] = *args;
        if function != CALL {
            return deny(tap, None, "there is no such function", NOT_SUPPORTED);
        }
        match Request::read(memory, descriptor) {
            Ok(request) => {
                let is_irreversible = self
                    .tools
                    .get(&request.tool)
                    .is_some_and(|t| t.policy.reversibility == Reversibility::Irreversible);
                if is_irreversible && !may_act_irreversibly && !self.holds_irreversible() {
                    let why = "this machine is a branch, and nobody holds the call for it";
                    return deny(tap, Some(&request.tool), why, IRREVERSIBLE_DENIED);
                }
                self.call(memory, tap, &request)
            }
            Err(reason) => deny(tap, None, reason, INVALID),
        }
    }

    fn call(
        &mut self,
        memory: &impl GuestMemoryMut,
        tap: &mut VirtioTap,
        request: &Request,
    ) -> u64 {
        let media = guess(&request.body);
        let deliver = |len, bytes: &[u8]| {
            (bytes.is_empty() || memory.write(request.response, bytes)).then_some(len)
        };
        match self.invoke(
            tap,
            &request.tool,
            &media,
            &request.body,
            request.capacity,
            deliver,
        ) {
            Ok(len) => len,
            Err(why) => why.code(),
        }
    }

    /// Record a return only after the caller has accepted the full length and
    /// the prefix that fits its destination.
    pub(crate) fn invoke<T>(
        &mut self,
        tap: &mut VirtioTap,
        name: &str,
        media: &MediaType,
        body: &[u8],
        capacity: usize,
        deliver: impl FnOnce(u64, &[u8]) -> Option<T>,
    ) -> Result<T, NoResponse> {
        let refuse = |tap: &mut VirtioTap, reason: &str, why: NoResponse| {
            deny(tap, Some(name), reason, 0);
            Err(why)
        };
        let secrets = self.tools.values().filter_map(|t| t.secret.as_ref());
        let Some(tool) = self.tools.get(name) else {
            return refuse(tap, "there is no such tool", NoResponse::UnknownTool);
        };
        if let Err(why) = tool.media.check(media, body, secrets) {
            return refuse(tap, &why, NoResponse::Media(why.clone()));
        }
        // One event for the call and one for its outcome.
        if tap.room() < 2 {
            return refuse(tap, "the log is full", NoResponse::LogFull);
        }
        let Policy {
            reversibility,
            cost_micro_usd,
        } = tool.policy;
        let now = now_unix();
        let authorized = self
            .ledger
            .authorize(&self.jti, name, reversibility, cost_micro_usd, now);
        if let Err(error) = authorized {
            let reason = error.to_string();
            return refuse(tap, &reason, NoResponse::NotPermitted(error));
        }
        tap.observe(
            TapEventKind::Wag,
            json!({
                "call": name,
                "jti": self.jti,
                "cost_micro_usd": cost_micro_usd,
                "request": Sha256Digest::of(body),
            }),
        );

        if reversibility == Reversibility::Irreversible
            && let Some(hold) = &mut self.hold
        {
            let held = hold(HeldCall {
                tool: name.into(),
                jti: self.jti.clone(),
                cost_micro_usd,
                request: body.to_vec(),
            });
            return Err(match held {
                Ok(()) => {
                    tap.observe(TapEventKind::Wag, json!({"held": name}));
                    NoResponse::Held
                }
                Err(error) => {
                    tap.observe(TapEventKind::Wag, json!({"failed": name, "error": error}));
                    NoResponse::Failed
                }
            });
        }

        let tool = self.tools.get_mut(name).expect("it was there");
        let secret = tool.secret.as_ref().map_or(&[][..], Secret::bytes);
        let result = (tool.handler)(body, secret);
        let secrets = self.tools.values().filter_map(|t| t.secret.as_ref());
        let failed = |tap: &mut VirtioTap, error: &str| {
            tap.observe(TapEventKind::Wag, json!({"failed": name, "error": error}));
            NoResponse::Failed
        };
        let mut response = match result {
            Ok(response) => response,
            Err(error) => {
                let mut error = error.into_bytes();
                redact(&mut error, secrets);
                let error = String::from_utf8_lossy(&error);
                return Err(failed(tap, &error));
            }
        };
        // Before it is cut off, which could hide the end of a secret.
        redact(&mut response, secrets);
        let copied = response.len().min(capacity);
        // The tool ran and remains charged even if delivery fails.
        let delivered = deliver(response.len() as u64, &response[..copied])
            .ok_or_else(|| failed(tap, "guest response write failed"))?;
        let returned = ToolReturn {
            name,
            len: response.len() as u64,
            copied: copied as u64,
            digest: Sha256Digest::of(&response),
        };
        tap.record(TapEventKind::Wag, returned.encode());
        Ok(delivered)
    }
}

/// Host-only completion witness. Distinguish a response from a request or denial.
pub struct ToolReturn<'a> {
    pub name: &'a str,
    pub len: u64,
    pub copied: u64,
    pub digest: Sha256Digest,
}

impl<'a> ToolReturn<'a> {
    pub fn encode(&self) -> Vec<u8> {
        ivm_proto::wire::Writer::new()
            .raw(b"IVWR\x01")
            .text(self.name)
            .u64(self.len)
            .u64(self.copied)
            .digest(&self.digest)
            .finish()
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut from = ivm_proto::wire::Reader::new(bytes.strip_prefix(b"IVWR\x01")?);
        let record = Self {
            name: from.text(MAX_TOOL_NAME as usize).ok()?,
            len: from.u64().ok()?,
            copied: from.u64().ok()?,
            digest: from.digest().ok()?,
        };
        from.finish().ok()?;
        (record.copied <= record.len).then_some(record)
    }
}

impl Request {
    fn read(memory: &impl GuestMemoryMut, descriptor: u64) -> Result<Self, &'static str> {
        let mut bytes = [0; DESCRIPTOR_LEN];
        if !memory.read(descriptor, &mut bytes) {
            return Err("the descriptor is not in RAM");
        }
        let mut words = [0; DESCRIPTOR_LEN / 8];
        for (word, bytes) in words.iter_mut().zip(bytes.as_chunks().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        let [tool, tool_len, body, body_len, response, capacity] = words;

        if tool_len > MAX_TOOL_NAME || body_len > MAX_REQUEST {
            return Err("the name or the request is too long");
        }
        let read = |ipa, len| {
            let mut bytes = vec![0; len as usize];
            (bytes.is_empty() || memory.read(ipa, &mut bytes)).then_some(bytes)
        };
        let (Some(tool), Some(body)) = (read(tool, tool_len), read(body, body_len)) else {
            return Err("the name or the request is not in RAM");
        };
        let tool = String::from_utf8(tool).map_err(|_| "the name is not UTF-8")?;
        // Checked now, as it is too late once the call is made.
        let capacity = usize::try_from(capacity).map_err(|_| "the buffer is too long")?;
        if capacity > 0 && !memory.is_writable(response, capacity) {
            return Err("the buffer is not in writable RAM");
        }
        Ok(Self {
            tool,
            body,
            response,
            capacity,
        })
    }
}

fn deny(tap: &mut VirtioTap, tool: Option<&str>, reason: &str, code: u64) -> u64 {
    tap.observe(
        TapEventKind::Denied,
        json!({"denied": "wag", "tool": tool, "reason": reason}),
    );
    code
}

fn error_code(error: &WagError) -> u64 {
    match error {
        WagError::ScopeDenied { .. } => SCOPE_DENIED,
        WagError::IrreversibleDenied { .. } => IRREVERSIBLE_DENIED,
        WagError::Expired { .. } | WagError::AlreadySettled { .. } => EXPIRED,
        WagError::BudgetExceeded { .. } => BUDGET_EXCEEDED,
        _ => UNMEASURABLE,
    }
}

fn now_unix() -> u64 {
    // With a clock before 1970, every grant counts as expired.
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(u64::MAX, |d| d.as_secs())
}

#[cfg(test)]
mod tests;
