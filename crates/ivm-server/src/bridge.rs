// SPDX-License-Identifier: Apache-2.0
//! Lets programs that only speak an external protocol use the daemon.

use std::path::Path;

use ivm_proto::{AgentId, EffectClass, Epoch, ExecutionId, IntentFrame, IntentOp, IntentOutcome};
use serde_json::Value;

use crate::client::{Client, ClientError};
use crate::engine::model::Execution;
use crate::rpc::{AdapterParams, AdapterReply, FrameParams, RegisterParams, Registered};

/// The execution that messages act for.
struct Session {
    execution: ExecutionId,
    /// Stays what it was when this connected. If the task gets another, whoever
    /// is behind this has to look again.
    epoch: Epoch,
    last_seq: u64,
}

impl Session {
    fn next_frame(&mut self) -> Result<FrameParams, ClientError> {
        let next = self.last_seq.checked_add(1).ok_or_else(|| {
            ClientError::Protocol("the execution has no numbers left for calls".into())
        })?;
        self.last_seq = next;
        Ok(FrameParams {
            epoch_id: self.epoch,
            execution_id: self.execution.clone(),
            call_seq: next,
        })
    }
}

/// Whether a message is news about delegated work, which may arrive twice. That it comes with
/// a token is not enough: one that names a method asks for something, and doing that again
/// could have another effect.
fn is_news(message: &Value, token: Option<&str>) -> bool {
    token.is_some() && message.get("method").is_none()
}

/// A [`Bridge`] that is replaced after the connection has failed.
pub struct Reconnecting<F> {
    connect: F,
    bridge: Option<Bridge>,
}

impl<F: Fn() -> Result<Bridge, ClientError>> Reconnecting<F> {
    /// Fails if there is nobody to connect to yet.
    pub fn new(connect: F) -> Result<Self, ClientError> {
        let bridge = Some(connect()?);
        Ok(Self { connect, bridge })
    }

    fn try_send(
        &mut self,
        message: Value,
        token: Option<String>,
    ) -> Result<Option<Value>, ClientError> {
        let bridge = match &mut self.bridge {
            Some(bridge) => bridge,
            none => none.insert((self.connect)()?),
        };
        let result = bridge.send(message, token);
        if let Err(ClientError::Io(_) | ClientError::Protocol(_)) = result {
            self.bridge = None;
        }
        result
    }

    /// See [`Bridge::send`]. Nobody knows whether what was sent when the connection failed
    /// has been done, so that is only sent again if it is news, which may arrive twice.
    pub fn send(
        &mut self,
        message: Value,
        token: Option<String>,
    ) -> Result<Option<Value>, ClientError> {
        let again = is_news(&message, token.as_deref()).then(|| message.clone());
        match (self.try_send(message, token.clone()), again) {
            (Err(ClientError::Io(_)), Some(message)) => self.try_send(message, token),
            (result, _) => result,
        }
    }
}

/// A connection for messages of one protocol.
pub struct Bridge {
    client: Client,
    protocol: String,
    session: Option<Session>,
}

impl Bridge {
    /// `agent` is a name and the token that its registration has returned.
    /// Without `execution`, only news about delegated work is accepted.
    /// The same path limit as [`Client::connect`] applies on every reconnect.
    pub fn connect(
        socket: impl AsRef<Path>,
        protocol: &str,
        agent: Option<(AgentId, String)>,
        execution: Option<ExecutionId>,
    ) -> Result<Self, ClientError> {
        let mut client = Client::connect(socket)?;
        if let Some((agent, token)) = agent {
            let token = Some(token);
            client.typed::<Registered>("agent.register", RegisterParams { agent, token })?;
        }
        let session = match execution {
            None => None,
            Some(execution_id) => {
                let outcome = client.intent(&IntentFrame {
                    epoch_id: Epoch::FIRST,
                    execution_id: execution_id.clone(),
                    call_seq: 0,
                    capability_id: None,
                    reversibility: EffectClass::Read,
                    intent_op: IntentOp::Observe,
                    payload_bytes: br#"{"of":"execution"}"#.to_vec(),
                })?;
                let IntentOutcome::Observed { state } = outcome else {
                    return Err(ClientError::Protocol("not what was asked for".into()));
                };
                let state: Execution = serde_json::from_value(state)
                    .map_err(|e| ClientError::Protocol(e.to_string()))?;
                Some(Session {
                    execution: execution_id,
                    epoch: state.identity.epoch,
                    last_seq: state.last_seq,
                })
            }
        };
        Ok(Self {
            client,
            protocol: protocol.into(),
            session,
        })
    }

    /// Returns the answer, if the message needs one. `token` is what news came
    /// with.
    pub fn send(
        &mut self,
        message: Value,
        token: Option<String>,
    ) -> Result<Option<Value>, ClientError> {
        let frame = match &mut self.session {
            // It acts for nobody, so whatever it is taken for, it cannot become a call.
            _ if is_news(&message, token.as_deref()) => None,
            Some(session) => Some(session.next_frame()?),
            None => None,
        };
        let params = AdapterParams {
            protocol: self.protocol.clone(),
            message,
            frame,
            token,
        };
        let reply: AdapterReply = self.client.typed("adapter.message", params)?;
        Ok(reply.reply)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;

    use serde_json::json;

    use super::*;

    #[test]
    fn numbers_of_calls_end_and_do_not_start_again() {
        let mut session = Session {
            execution: ExecutionId::new("x").unwrap(),
            epoch: Epoch::FIRST,
            last_seq: u64::MAX - 1,
        };
        assert_eq!(session.next_frame().unwrap().call_seq, u64::MAX);
        for _ in 0..2 {
            assert!(session.next_frame().is_err());
        }
    }

    #[test]
    fn responses_to_other_requests_are_not_taken_for_ours() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let ask = |id: Value| {
            let mut client = Client::connect(&socket).unwrap();
            let (stream, _) = listener.accept().unwrap();
            let error = json!({"code": -32600, "message": "no"});
            writeln!(
                &stream,
                "{}",
                json!({"jsonrpc": "2.0", "id": id, "error": error})
            )
            .unwrap();
            client.call("m", json!({})).unwrap_err()
        };
        assert!(matches!(ask(json!(2)), ClientError::Protocol(_)));
        assert!(matches!(ask(json!(0)), ClientError::Rpc(_)));
        assert!(matches!(ask(Value::Null), ClientError::Rpc(_)));
    }

    #[test]
    fn a_daemon_that_was_restarted_is_found_again() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        // Answers one request for each connection, and then is gone.
        let daemon = thread::spawn(move || {
            let mut seen = Vec::new();
            for stream in listener.incoming().take(4) {
                let mut stream = BufReader::new(stream.unwrap());
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let reply = json!({"jsonrpc": "2.0", "id": request["id"], "result": {"reply": 1}});
                writeln!(stream.get_mut(), "{reply}").unwrap();
                seen.push(request["params"]["message"].clone());
            }
            seen
        });
        let connect = || Bridge::connect(&socket, "p", None, None);
        let mut bridge = Reconnecting::new(connect).unwrap();
        let news = Some("token".to_owned());
        assert_eq!(
            bridge.send(json!("a"), news.clone()).unwrap(),
            Some(json!(1))
        );
        // News is sent again at once.
        assert_eq!(bridge.send(json!("b"), news).unwrap(), Some(json!(1)));
        // Anything else is not, as it may have been done. But the next one gets there.
        assert!(matches!(
            bridge.send(json!("c"), None),
            Err(ClientError::Io(_))
        ));
        assert_eq!(bridge.send(json!("d"), None).unwrap(), Some(json!(1)));
        // Nor is a request, whatever it comes with.
        let request = json!({"method": "tools/call", "id": 1});
        assert!(matches!(
            bridge.send(request.clone(), Some("token".into())),
            Err(ClientError::Io(_))
        ));
        assert_eq!(bridge.send(json!("e"), None).unwrap(), Some(json!(1)));
        let seen = daemon.join().unwrap();
        assert_eq!(seen, [json!("a"), json!("b"), json!("d"), json!("e")]);
    }
}
