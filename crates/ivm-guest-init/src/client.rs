// SPDX-License-Identifier: Apache-2.0
//! The host's side of a connection.

use std::collections::BTreeSet;
use std::io::{Read, Write};

use crate::env;
use crate::frame::{FrameError, read_frame, write_frame};
use crate::protocol::{ErrorCode, ExecCommand, ExitReceipt, PROTOCOL_VERSION, Request, Response};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The supervisor answered with an error. The connection remains usable
    /// unless the code is [`ErrorCode::Desynchronized`].
    #[error("guest: {message} ({code:?})")]
    Guest { code: ErrorCode, message: String },
    /// The guest is not trusted to follow the protocol.
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("the guest closed the connection")]
    Closed,
    #[error(transparent)]
    Frame(#[from] FrameError),
}

/// A connection to a supervisor.
///
/// Calls block until the guest answers. A guest that never does is dealt with by
/// stopping its machine, which closes the connection.
#[derive(Debug)]
pub struct Client<R, W> {
    reader: R,
    writer: W,
    next_id: u64,
}

impl<R: Read, W: Write> Client<R, W> {
    /// Wait for the supervisor to announce itself.
    pub fn connect(reader: R, writer: W) -> Result<Self, ClientError> {
        let mut client = Self {
            reader,
            writer,
            next_id: 0,
        };
        match client.receive()? {
            Response::Ready {
                protocol: PROTOCOL_VERSION,
            } => Ok(client),
            other => Err(violation(&other)),
        }
    }

    pub fn ping(&mut self) -> Result<(), ClientError> {
        let id = self.next_id();
        match self.call(id, &Request::Ping { id })? {
            Response::Pong { id: answered } if answered == id => Ok(()),
            other => Err(violation(&other)),
        }
    }

    /// Run a command in the guest.
    ///
    /// Variables that [`env::withhold`] rejects never leave the host, neither
    /// their names nor their values. The receipt lists them as scrubbed. Nothing
    /// else in `command` is checked for secrets.
    ///
    /// A guest that claims to have withheld what it was never sent violates the protocol.
    pub fn exec(&mut self, mut command: ExecCommand) -> Result<ExitReceipt, ClientError> {
        let withheld;
        (command.env, withheld) = env::withhold(command.env);
        let sent: BTreeSet<String> = command.env.keys().cloned().collect();
        let id = self.next_id();
        match self.call(id, &Request::Exec { id, command })? {
            Response::Exit {
                id: answered,
                mut receipt,
            } if answered == id => {
                // The guest may have rules of its own, but only for what it was sent.
                if !receipt.scrubbed_env.iter().all(|name| sent.contains(name)) {
                    let why = "the receipt lists variables that were not requested";
                    return Err(ClientError::Protocol(why.into()));
                }
                receipt.scrubbed_env.extend(withheld);
                receipt.scrubbed_env.sort_unstable();
                receipt.scrubbed_env.dedup();
                Ok(receipt)
            }
            other => Err(violation(&other)),
        }
    }

    pub fn shutdown(mut self) -> Result<(), ClientError> {
        let id = self.next_id();
        match self.call(id, &Request::Shutdown { id })? {
            Response::ShuttingDown { id: answered } if answered == id => Ok(()),
            other => Err(violation(&other)),
        }
    }

    fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn call(&mut self, id: u64, request: &Request) -> Result<Response, ClientError> {
        write_frame(&mut self.writer, request)?;
        match self.receive()? {
            Response::Error {
                id: answered,
                code,
                message,
            } if answered.map_or(can_lack_id(code), |answered| answered == id) => {
                Err(ClientError::Guest { code, message })
            }
            // An error that belongs to no request, or to another one, is no answer either.
            response => Ok(response),
        }
    }

    fn receive(&mut self) -> Result<Response, ClientError> {
        let payload = read_frame(&mut self.reader)?.ok_or(ClientError::Closed)?;
        Response::decode(&payload).map_err(|e| ClientError::Protocol(e.to_string()))
    }
}

/// Whether the guest can fail like this before it knows which request it is about. All other
/// errors are about a request that it has understood, so it has to say which one.
fn can_lack_id(code: ErrorCode) -> bool {
    matches!(code, ErrorCode::Malformed | ErrorCode::Desynchronized)
}

fn violation(response: &Response) -> ClientError {
    ClientError::Protocol(format!("unexpected {response:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Exit, Output};
    use ivm_proto::Sha256Digest;

    /// Connect to a guest that sends `responses` whatever it is asked.
    fn scripted(responses: &[Response]) -> Result<Client<impl Read + use<>, Vec<u8>>, ClientError> {
        let mut wire = Vec::new();
        for response in responses {
            write_frame(&mut wire, response).unwrap();
        }
        Client::connect(std::io::Cursor::new(wire), Vec::new())
    }

    const READY: Response = Response::Ready {
        protocol: PROTOCOL_VERSION,
    };

    #[test]
    fn answers_to_other_requests_are_not_accepted() {
        let mut client =
            scripted(&[READY, Response::Pong { id: 1 }, Response::Pong { id: 1 }]).unwrap();
        client.ping().unwrap();
        // The second request has another id.
        assert!(matches!(client.ping(), Err(ClientError::Protocol(_))));
        assert!(matches!(client.ping(), Err(ClientError::Closed)));
    }

    #[test]
    fn a_receipt_lists_only_variables_that_were_requested() {
        let output = || Output {
            bytes: Vec::new(),
            total_len: 0,
            sha256: Sha256Digest::of(b""),
        };
        let exec = |requested: &[&str], scrubbed: &[&str]| {
            let receipt = ExitReceipt {
                exit: Exit::Exited { code: 0 },
                duration_ms: 1,
                stdout: output(),
                stderr: output(),
                scrubbed_env: scrubbed.iter().map(|&name| name.into()).collect(),
            };
            let mut client = scripted(&[READY, Response::Exit { id: 1, receipt }]).unwrap();
            let env = requested
                .iter()
                .map(|&name| (name.to_owned(), "x".to_owned()));
            let command = ExecCommand {
                argv: vec!["true".into()],
                env: env.collect(),
                cwd: None,
                timeout_ms: 1000,
            };
            client.exec(command).map(|receipt| receipt.scrubbed_env)
        };
        let requests: [&[&str]; 3] = [&[], &["LANG"], &["DB_PASSWORD"]];
        for requested in requests {
            let result = exec(requested, &["OTHER"]);
            assert!(matches!(result, Err(ClientError::Protocol(_))));
        }
        // What never left the host cannot have been withheld by the guest.
        let result = exec(&["DB_PASSWORD"], &["DB_PASSWORD"]);
        assert!(matches!(result, Err(ClientError::Protocol(_))));
        // Control: the guest may withhold what it was sent, and the host has its own.
        assert!(exec(&[], &[]).unwrap().is_empty());
        let both = exec(&["LANG", "DB_PASSWORD"], &["LANG"]).unwrap();
        assert_eq!(both, ["DB_PASSWORD", "LANG"]);
    }

    #[test]
    fn only_errors_from_before_the_request_was_understood_can_lack_its_id() {
        for (code, can_lack) in [
            (ErrorCode::Malformed, true),
            (ErrorCode::Desynchronized, true),
            (ErrorCode::InvalidCommand, false),
            (ErrorCode::SpawnFailed, false),
            (ErrorCode::Internal, false),
            (ErrorCode::ResponseTooLong, false),
        ] {
            for (id, is_accepted) in [(None, can_lack), (Some(1), true), (Some(2), false)] {
                let message = "why".to_owned();
                let mut client = scripted(&[READY, Response::Error { id, code, message }]).unwrap();
                match client.ping().unwrap_err() {
                    ClientError::Guest { code: seen, .. } => {
                        assert!(is_accepted, "{code:?} {id:?}");
                        assert_eq!(seen, code);
                    }
                    ClientError::Protocol(_) => assert!(!is_accepted, "{code:?} {id:?}"),
                    other => panic!("{other}"),
                }
            }
        }
    }

    #[test]
    fn connecting_requires_a_greeting_of_the_same_version() {
        let other = Response::Ready {
            protocol: PROTOCOL_VERSION + 1,
        };
        assert!(scripted(&[READY]).is_ok());
        assert!(matches!(scripted(&[other]), Err(ClientError::Protocol(_))));
        assert!(matches!(
            scripted(&[Response::Pong { id: 1 }]),
            Err(ClientError::Protocol(_))
        ));
        assert!(matches!(scripted(&[]), Err(ClientError::Closed)));
    }
}
