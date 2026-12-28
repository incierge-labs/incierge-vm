// SPDX-License-Identifier: Apache-2.0
//! The guest's side of a connection.

use std::io::{Read, Write};

use crate::frame::{FrameError, read_frame, write_frame};
use crate::process::{self, ExecError};
use crate::protocol::{ErrorCode, PROTOCOL_VERSION, Request, Response};

/// Serve requests until the host asks for a shutdown or closes the connection.
///
/// Requests are handled strictly in order, so a command's effects are complete
/// before the next one starts. An unusable request is answered with an error. A
/// broken frame is too, but then ends the connection.
pub fn serve(reader: &mut impl Read, writer: &mut impl Write) -> Result<(), FrameError> {
    let ready = Response::Ready {
        protocol: PROTOCOL_VERSION,
    };
    write_frame(writer, &ready)?;
    loop {
        let payload = match read_frame(reader) {
            Ok(Some(payload)) => payload,
            Ok(None) => return Ok(()),
            Err(error) => {
                let farewell = Response::Error {
                    id: None,
                    code: ErrorCode::Desynchronized,
                    message: error.to_string(),
                };
                // The first error is the interesting one.
                let _ = write_frame(writer, &farewell);
                return Err(error);
            }
        };
        let response = handle(&payload);
        match write_frame(writer, &response) {
            // Nothing was written. The request's own strings, which some
            // responses repeat, can be long enough for this.
            Err(error @ FrameError::BadLength(_)) => {
                let substitute = Response::Error {
                    id: response.id(),
                    code: ErrorCode::ResponseTooLong,
                    message: error.to_string(),
                };
                write_frame(writer, &substitute)?;
            }
            result => result?,
        }
        if matches!(response, Response::ShuttingDown { .. }) {
            return Ok(());
        }
    }
}

fn handle(payload: &[u8]) -> Response {
    let request = match Request::decode(payload) {
        Ok(request) => request,
        Err(error) => {
            // Let the host match the answer to its request if at all possible.
            return Response::Error {
                id: Request::id_of(payload),
                code: ErrorCode::Malformed,
                message: error.to_string(),
            };
        }
    };
    match request {
        Request::Ping { id } => Response::Pong { id },
        Request::Shutdown { id } => Response::ShuttingDown { id },
        Request::Exec { id, command } => match process::run(&command) {
            Ok(receipt) => Response::Exit { id, receipt },
            Err(error) => Response::Error {
                id: Some(id),
                code: match error {
                    ExecError::Invalid(_) => ErrorCode::InvalidCommand,
                    ExecError::Spawn { .. } => ErrorCode::SpawnFailed,
                    ExecError::Io(_) => ErrorCode::Internal,
                },
                message: error.to_string(),
            },
        },
    }
}
