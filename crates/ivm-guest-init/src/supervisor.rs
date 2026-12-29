// SPDX-License-Identifier: Apache-2.0
//! The guest's side of a connection.

use std::io::{Read, Write};
use std::path::Path;

use ivm_proto::Sha256Digest;

use crate::frame::{
    FrameError, MAX_FRAME_LEN, MAX_SERIAL_FRAME_LEN, read_limited, write_frame, write_limited,
};
use crate::process::{self, ExecError};
use crate::protocol::{ErrorCode, PROTOCOL_VERSION, Request, Response};
use crate::{pid1, workspace};

pub const SERIAL_READY: &[u8] = b"IVM-SERIAL-READY\n";
pub const SERIAL_CHUNK: usize = 1024;
pub const SERIAL_ACK: u8 = 6;

/// Serve requests until the host asks for a shutdown or closes the connection.
///
/// Requests are handled strictly in order, so a command's effects are complete
/// before the next one starts. An unusable request is answered with an error. A
/// broken frame is too, but then ends the connection.
pub fn serve(reader: &mut impl Read, writer: &mut impl Write) -> Result<(), FrameError> {
    session(reader, writer, false)
}

/// The ttyS0 guest uses a distinct greeting and flow control. Without it the
/// UART can outrun Linux's terminal queue while PID 1 is not scheduled.
pub fn serve_serial(reader: &mut impl Read, writer: &mut impl Write) -> Result<(), FrameError> {
    writer.write_all(SERIAL_READY)?;
    session(reader, writer, true)
}

fn session(
    reader: &mut impl Read,
    writer: &mut impl Write,
    serial: bool,
) -> Result<(), FrameError> {
    let frame_limit = if serial {
        MAX_SERIAL_FRAME_LEN
    } else {
        MAX_FRAME_LEN
    };
    let ready = Response::Ready {
        protocol: PROTOCOL_VERSION,
    };
    write_frame(writer, &ready)?;
    loop {
        let ack = serial.then_some(&mut *writer as &mut dyn Write);
        let payload = match read_limited(reader, frame_limit, ack) {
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
        let response = handle(&payload, serial);
        drop(payload);
        match write_limited(writer, &response, frame_limit) {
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

fn handle(payload: &[u8], serial: bool) -> Response {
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
    let limit = if serial {
        process::SERIAL_OUTPUT_LIMIT
    } else {
        process::OUTPUT_LIMIT
    };
    let workspace = Path::new("/workspace");
    fn operation(
        serial: bool,
        id: u64,
        action: impl FnOnce() -> std::io::Result<Response>,
    ) -> Response {
        if !serial || !pid1::is_pid1() {
            return Response::Error {
                id: Some(id),
                code: ErrorCode::InvalidCommand,
                message: "developer guest required".into(),
            };
        }
        action().unwrap_or_else(|error| Response::Error {
            id: Some(id),
            code: ErrorCode::Internal,
            message: error.to_string(),
        })
    }
    match request {
        Request::Ping { id } => Response::Pong { id },
        Request::Shutdown { id } => Response::ShuttingDown { id },
        Request::Import { id, tree } => operation(serial, id, || {
            workspace::unpack(workspace, &tree)?;
            Ok(Response::Imported {
                id,
                sha256: Sha256Digest::of(&tree),
            })
        }),
        Request::Export { id } => operation(serial, id, || {
            Ok(Response::Tree {
                id,
                tree: workspace::pack(workspace)?,
            })
        }),
        Request::SyncClock { id, unix_ns } => operation(serial, id, || {
            let (realtime_ns, monotonic_ns) = pid1::sync_clock(unix_ns)?;
            Ok(Response::Clock {
                id,
                realtime_ns,
                monotonic_ns,
            })
        }),
        Request::Exec { id, command } => match process::run_limited(&command, limit) {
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
