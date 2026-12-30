// SPDX-License-Identifier: Apache-2.0
//! Messages between the host and the supervisor.
//!
//! The supervisor sends [`Response::Ready`] first. The host must wait for it,
//! since a console may mangle or drop what arrives earlier. After that there is
//! exactly one response per request, in order.

use std::collections::BTreeMap;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use ivm_proto::Sha256Digest;

use crate::codec::{DecodeError, Encode, Reader, put_bytes, put_len, put_texts};
use crate::process::{OUTPUT_LIMIT, SERIAL_OUTPUT_LIMIT};

/// Incremented for incompatible changes.
pub const PROTOCOL_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Ping {
        id: u64,
    },
    Exec {
        id: u64,
        command: ExecCommand,
    },
    /// Replace /workspace as one verified unit.
    Import {
        id: u64,
        tree: Vec<u8>,
    },
    Export {
        id: u64,
    },
    /// Provision the immutable dependency mount once, before any command.
    SeedReadOnly {
        id: u64,
        tree: Vec<u8>,
    },
    ImportDelta {
        id: u64,
        base_sha256: Sha256Digest,
        target_sha256: Sha256Digest,
        delta: Vec<u8>,
    },
    /// Returns a Delta, or a full Tree if the edits exceed the frame limit.
    ExportDelta {
        id: u64,
    },
    /// Set the wall clock from the host's sample before releasing work.
    SyncClock {
        id: u64,
        unix_ns: u64,
    },
    /// Stop serving. As PID 1, power the machine off.
    Shutdown {
        id: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecCommand {
    /// Program and arguments. A program without a slash is looked up in the
    /// command's `PATH`.
    pub argv: Vec<String>,
    /// Added to the base environment, after [scrubbing](crate::env). Encoding
    /// a command does not scrub it; [`Client::exec`](crate::Client::exec) does.
    pub env: BTreeMap<String, String>,
    /// Defaults to `/`.
    pub cwd: Option<PathBuf>,
    /// Must be positive.
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Ready {
        protocol: u32,
    },
    Pong {
        id: u64,
    },
    /// The command ran, whatever became of it.
    Exit {
        id: u64,
        receipt: ExitReceipt,
    },
    Imported {
        id: u64,
        sha256: Sha256Digest,
    },
    Tree {
        id: u64,
        tree: Vec<u8>,
    },
    Delta {
        id: u64,
        base_sha256: Sha256Digest,
        target_sha256: Sha256Digest,
        delta: Vec<u8>,
    },
    Clock {
        id: u64,
        realtime_ns: u64,
        monotonic_ns: u64,
    },
    ShuttingDown {
        id: u64,
    },
    Error {
        /// `None` if the request was too malformed to have one.
        id: Option<u64>,
        code: ErrorCode,
        message: String,
    },
}

impl Response {
    /// The request that this answers, if known.
    pub fn id(&self) -> Option<u64> {
        match *self {
            Self::Ready { .. } => None,
            Self::Pong { id }
            | Self::Exit { id, .. }
            | Self::ShuttingDown { id }
            | Self::Imported { id, .. }
            | Self::Tree { id, .. }
            | Self::Delta { id, .. }
            | Self::Clock { id, .. } => Some(id),
            Self::Error { id, .. } => id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorCode {
    /// The frame did not contain a valid request.
    Malformed = 1,
    /// The command cannot be run as described.
    InvalidCommand = 2,
    /// The program could not be started.
    SpawnFailed = 3,
    /// The supervisor lost track of a command. It was killed.
    Internal = 4,
    /// The request was carried out, but its response does not fit into a frame.
    ResponseTooLong = 5,
    /// The framing is broken. This is the last response.
    Desynchronized = 6,
}

/// What became of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitReceipt {
    pub exit: Exit,
    pub duration_ms: u64,
    pub stdout: Output,
    pub stderr: Output,
    /// Names of requested variables that were withheld from the command, sorted, each once.
    pub scrubbed_env: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Exited {
        code: i32,
    },
    /// Killed by a signal that did not come from the supervisor.
    Signaled {
        signal: i32,
    },
    /// Killed by the supervisor for exceeding its timeout.
    TimedOut,
}

/// One output stream of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The first [`OUTPUT_LIMIT`] bytes or [`SERIAL_OUTPUT_LIMIT`] on ttyS0.
    pub bytes: Vec<u8>,
    /// Length and digest of everything that was written.
    pub total_len: u64,
    pub sha256: Sha256Digest,
}

const PING: u8 = 1;
const EXEC: u8 = 2;
const SHUTDOWN: u8 = 3;
const IMPORT: u8 = 4;
const EXPORT: u8 = 5;
const SYNC_CLOCK: u8 = 6;
const SEED_READ_ONLY: u8 = 7;
const IMPORT_DELTA: u8 = 8;
const EXPORT_DELTA: u8 = 9;

/// The variant, the id, and for [`Request::Exec`] the command.
impl Encode for Request {
    fn encode(&self, into: &mut Vec<u8>) {
        let (kind, id) = match self {
            Self::Ping { id } => (PING, id),
            Self::Exec { id, .. } => (EXEC, id),
            Self::Shutdown { id } => (SHUTDOWN, id),
            Self::Import { id, .. } => (IMPORT, id),
            Self::Export { id } => (EXPORT, id),
            Self::SeedReadOnly { id, .. } => (SEED_READ_ONLY, id),
            Self::ImportDelta { id, .. } => (IMPORT_DELTA, id),
            Self::ExportDelta { id } => (EXPORT_DELTA, id),
            Self::SyncClock { id, .. } => (SYNC_CLOCK, id),
        };
        into.push(kind);
        into.extend(id.to_be_bytes());
        if let Self::ImportDelta {
            base_sha256,
            target_sha256,
            delta,
            ..
        } = self
        {
            into.extend(base_sha256.0);
            into.extend(target_sha256.0);
            put_bytes(into, delta);
        }
        if let Self::Import { tree, .. } | Self::SeedReadOnly { tree, .. } = self {
            put_bytes(into, tree);
        }
        if let Self::SyncClock { unix_ns, .. } = self {
            into.extend(unix_ns.to_be_bytes());
        }
        if let Self::Exec { command, .. } = self {
            into.extend(command.timeout_ms.to_be_bytes());
            put_texts(into, &command.argv);
            put_len(into, command.env.len());
            for (name, value) in &command.env {
                put_bytes(into, name.as_bytes());
                put_bytes(into, value.as_bytes());
            }
            into.push(command.cwd.is_some().into());
            if let Some(cwd) = &command.cwd {
                put_bytes(into, cwd.as_os_str().as_bytes());
            }
        }
    }
}

impl Request {
    pub fn decode(payload: &[u8]) -> Result<Self, DecodeError> {
        Reader::all(payload, |reader| {
            let (kind, id) = (reader.u8()?, reader.u64()?);
            match kind {
                PING => Ok(Self::Ping { id }),
                EXEC => Ok(Self::Exec {
                    id,
                    command: ExecCommand {
                        timeout_ms: reader.u64()?,
                        argv: reader.texts()?,
                        env: reader.variables()?,
                        cwd: reader.option(|reader| {
                            let path = reader.bytes()?.to_vec();
                            Ok(std::ffi::OsString::from_vec(path).into())
                        })?,
                    },
                }),
                SHUTDOWN => Ok(Self::Shutdown { id }),
                IMPORT => Ok(Self::Import {
                    id,
                    tree: reader.bytes()?.to_vec(),
                }),
                SEED_READ_ONLY => Ok(Self::SeedReadOnly {
                    id,
                    tree: reader.bytes()?.to_vec(),
                }),
                IMPORT_DELTA => Ok(Self::ImportDelta {
                    id,
                    base_sha256: Sha256Digest(reader.array()?),
                    target_sha256: Sha256Digest(reader.array()?),
                    delta: reader.bytes()?.to_vec(),
                }),
                EXPORT_DELTA => Ok(Self::ExportDelta { id }),
                EXPORT => Ok(Self::Export { id }),
                SYNC_CLOCK => Ok(Self::SyncClock {
                    id,
                    unix_ns: reader.u64()?,
                }),
                _ => Err(DecodeError::Unknown("request")),
            }
        })
    }

    /// The id of what may not be a valid request otherwise.
    pub fn id_of(payload: &[u8]) -> Option<u64> {
        let id = payload.get(1..)?.first_chunk()?;
        Some(u64::from_be_bytes(*id))
    }
}

const READY: u8 = 1;
const PONG: u8 = 2;
const EXIT: u8 = 3;
const SHUTTING_DOWN: u8 = 4;
const ERROR: u8 = 5;
const IMPORTED: u8 = 6;
const TREE: u8 = 7;
const CLOCK: u8 = 8;
const DELTA: u8 = 9;

impl Encode for Response {
    fn encode(&self, into: &mut Vec<u8>) {
        match self {
            Self::Ready { protocol } => {
                into.push(READY);
                into.extend(protocol.to_be_bytes());
            }
            Self::Pong { id } => {
                into.push(PONG);
                into.extend(id.to_be_bytes());
            }
            Self::Exit { id, receipt } => {
                into.push(EXIT);
                into.extend(id.to_be_bytes());
                receipt.exit.encode(into);
                into.extend(receipt.duration_ms.to_be_bytes());
                for output in [&receipt.stdout, &receipt.stderr] {
                    put_bytes(into, &output.bytes);
                    into.extend(output.total_len.to_be_bytes());
                    into.extend(output.sha256.0);
                }
                put_texts(into, &receipt.scrubbed_env);
            }
            Self::Imported { id, sha256 } => {
                into.push(IMPORTED);
                into.extend(id.to_be_bytes());
                into.extend(sha256.0);
            }
            Self::Delta {
                id,
                base_sha256,
                target_sha256,
                delta,
            } => {
                into.push(DELTA);
                into.extend(id.to_be_bytes());
                into.extend(base_sha256.0);
                into.extend(target_sha256.0);
                put_bytes(into, delta);
            }
            Self::Tree { id, tree } => {
                into.push(TREE);
                into.extend(id.to_be_bytes());
                put_bytes(into, tree);
            }
            Self::Clock {
                id,
                realtime_ns,
                monotonic_ns,
            } => {
                into.push(CLOCK);
                into.extend(id.to_be_bytes());
                into.extend(realtime_ns.to_be_bytes());
                into.extend(monotonic_ns.to_be_bytes());
            }
            Self::ShuttingDown { id } => {
                into.push(SHUTTING_DOWN);
                into.extend(id.to_be_bytes());
            }
            Self::Error { id, code, message } => {
                into.push(ERROR);
                into.push(id.is_some().into());
                into.extend(id.iter().flat_map(|id| id.to_be_bytes()));
                into.push(*code as u8);
                put_bytes(into, message.as_bytes());
            }
        }
    }
}

impl Response {
    pub fn decode(payload: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_limited(payload, OUTPUT_LIMIT)
    }

    /// Check the larger capture contract of the developer guest.
    pub fn decode_serial(payload: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_limited(payload, SERIAL_OUTPUT_LIMIT)
    }

    fn decode_limited(payload: &[u8], limit: usize) -> Result<Self, DecodeError> {
        Reader::all(payload, |reader| match reader.u8()? {
            READY => Ok(Self::Ready {
                protocol: reader.u32()?,
            }),
            PONG => Ok(Self::Pong { id: reader.u64()? }),
            EXIT => Ok(Self::Exit {
                id: reader.u64()?,
                receipt: ExitReceipt {
                    exit: Exit::decode(reader)?,
                    duration_ms: reader.u64()?,
                    stdout: Output::decode(reader, limit)?,
                    stderr: Output::decode(reader, limit)?,
                    scrubbed_env: reader.names()?,
                },
            }),
            SHUTTING_DOWN => Ok(Self::ShuttingDown { id: reader.u64()? }),
            IMPORTED => Ok(Self::Imported {
                id: reader.u64()?,
                sha256: Sha256Digest(reader.array()?),
            }),
            DELTA => Ok(Self::Delta {
                id: reader.u64()?,
                base_sha256: Sha256Digest(reader.array()?),
                target_sha256: Sha256Digest(reader.array()?),
                delta: reader.bytes()?.to_vec(),
            }),
            TREE => Ok(Self::Tree {
                id: reader.u64()?,
                tree: reader.bytes()?.to_vec(),
            }),
            CLOCK => Ok(Self::Clock {
                id: reader.u64()?,
                realtime_ns: reader.u64()?,
                monotonic_ns: reader.u64()?,
            }),
            ERROR => Ok(Self::Error {
                id: reader.option(Reader::u64)?,
                code: ErrorCode::decode(reader)?,
                message: reader.text()?,
            }),
            _ => Err(DecodeError::Unknown("response")),
        })
    }
}

impl ErrorCode {
    fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let code = reader.u8()?;
        [
            Self::Malformed,
            Self::InvalidCommand,
            Self::SpawnFailed,
            Self::Internal,
            Self::ResponseTooLong,
            Self::Desynchronized,
        ]
        .into_iter()
        .find(|&known| known as u8 == code)
        .ok_or(DecodeError::Unknown("error code"))
    }
}

impl Encode for Exit {
    fn encode(&self, into: &mut Vec<u8>) {
        let (kind, number) = match *self {
            Self::Exited { code } => (1, Some(code)),
            Self::Signaled { signal } => (2, Some(signal)),
            Self::TimedOut => (3, None),
        };
        into.push(kind);
        into.extend(number.iter().flat_map(|number| number.to_be_bytes()));
    }
}

impl Exit {
    fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match reader.u8()? {
            1 => Ok(Self::Exited {
                code: reader.i32()?,
            }),
            2 => Ok(Self::Signaled {
                signal: reader.i32()?,
            }),
            3 => Ok(Self::TimedOut),
            _ => Err(DecodeError::Unknown("exit")),
        }
    }
}

impl Output {
    fn decode(reader: &mut Reader<'_>, limit: usize) -> Result<Self, DecodeError> {
        let output = Self {
            bytes: reader.bytes()?.to_vec(),
            total_len: reader.u64()?,
            sha256: Sha256Digest(reader.array()?),
        };
        // The guest is not trusted to have counted, cut or hashed correctly.
        let len = output.bytes.len() as u64;
        if len != output.total_len.min(limit as u64)
            || (len == output.total_len && output.sha256 != Sha256Digest::of(&output.bytes))
        {
            return Err(DecodeError::Inconsistent("output"));
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(message: &impl Encode) -> Vec<u8> {
        let mut bytes = Vec::new();
        message.encode(&mut bytes);
        bytes
    }

    fn full_exec() -> Request {
        let command = ExecCommand {
            argv: vec!["a".into(), String::new()],
            env: [("K", "v"), ("L", "")]
                .map(|(k, v)| (k.into(), v.into()))
                .into(),
            cwd: Some("/w".into()),
            timeout_ms: 5,
        };
        Request::Exec { id: 7, command }
    }

    #[test]
    fn exec_wire_format() {
        let bytes = b"\x02\0\0\0\0\0\0\0\x07\0\0\0\0\0\0\0\x05\
            \0\0\0\x02\0\0\0\x01a\0\0\0\0\
            \0\0\0\x02\0\0\0\x01K\0\0\0\x01v\0\0\0\x01L\0\0\0\0\
            \x01\0\0\0\x02/w";
        assert_eq!(wire(&full_exec()), bytes);
        assert_eq!(Request::decode(bytes), Ok(full_exec()));
    }

    #[test]
    fn requests_with_missing_or_unknown_parts_are_rejected() {
        let ping = Request::Ping { id: 1 };
        assert_eq!(Request::decode(&wire(&ping)), Ok(ping));
        let valid = wire(&full_exec());
        for len in 0..valid.len() {
            let result = Request::decode(&valid[..len]);
            assert_eq!(result, Err(DecodeError::Truncated), "cut at {len}");
        }
        let extended = [&valid[..], b"\0"].concat();
        assert_eq!(Request::decode(&extended), Err(DecodeError::Trailing(1)));
        let changed = |at: usize, byte: u8| {
            let mut bytes = valid.clone();
            bytes[at] = byte;
            Request::decode(&bytes).unwrap_err()
        };
        assert_eq!(changed(0, 10), DecodeError::Unknown("request"));
        // Far more arguments, or a far longer one, than there can be.
        assert_eq!(changed(17, 0xff), DecodeError::Truncated);
        assert_eq!(changed(21, 0xff), DecodeError::Truncated);
        assert_eq!(changed(25, 0xff), DecodeError::NotUtf8);
        // Both variables are called K.
        assert_eq!(changed(48, b'K'), DecodeError::Unsorted);
        assert_eq!(changed(53, 2), DecodeError::Unknown("option"));
        // The id is still known if the rest makes no sense.
        assert_eq!(Request::id_of(&valid[..9]), Some(7));
        assert_eq!(Request::id_of(&valid[..8]), None);
        assert_eq!(Request::id_of(b""), None);
    }

    #[test]
    fn exit_kinds_are_distinguishable_on_the_wire() {
        let output = |bytes: &[u8]| Output {
            bytes: bytes.into(),
            total_len: bytes.len() as u64,
            sha256: Sha256Digest::of(bytes),
        };
        let mut seen = std::collections::BTreeSet::new();
        for exit in [
            Exit::Exited { code: 9 },
            Exit::Exited { code: -1 },
            Exit::Signaled { signal: 9 },
            Exit::TimedOut,
        ] {
            let receipt = ExitReceipt {
                exit,
                duration_ms: 3,
                stdout: output(b"o\xff"),
                stderr: output(b""),
                scrubbed_env: vec!["LD_X".into()],
            };
            let response = Response::Exit { id: 2, receipt };
            let bytes = wire(&response);
            assert_eq!(Response::decode(&bytes), Ok(response));
            for len in 0..bytes.len() {
                let result = Response::decode(&bytes[..len]);
                assert_eq!(result, Err(DecodeError::Truncated), "cut at {len}");
            }
            assert!(seen.insert(bytes));
        }
    }

    #[test]
    fn names_of_withheld_variables_have_to_be_sorted() {
        let decode = |names: &[&str]| {
            let output = Output {
                bytes: Vec::new(),
                total_len: 0,
                sha256: Sha256Digest::of(b""),
            };
            let receipt = ExitReceipt {
                exit: Exit::Exited { code: 0 },
                duration_ms: 3,
                stdout: output.clone(),
                stderr: output,
                scrubbed_env: names.iter().map(|&name| name.into()).collect(),
            };
            let response = Response::Exit { id: 2, receipt };
            let decoded = Response::decode(&wire(&response));
            decoded.map(|decoded| assert_eq!(decoded, response))
        };
        for good in [&[][..], &["A"], &["A", "Z"]] {
            assert_eq!(decode(good), Ok(()), "{good:?}");
        }
        for bad in [["Z", "A"], ["A", "A"]] {
            assert_eq!(decode(&bad), Err(DecodeError::Unsorted), "{bad:?}");
        }
    }

    #[test]
    fn outputs_that_contradict_themselves_are_rejected() {
        let decode = |bytes: &[u8], total_len: u64, sha256: Sha256Digest| {
            let output = |bytes: &[u8], total_len, sha256| Output {
                bytes: bytes.into(),
                total_len,
                sha256,
            };
            let good = output(b"", 0, Sha256Digest::of(b""));
            let bad = output(bytes, total_len, sha256);
            // Either stream is checked.
            let results = [(bad.clone(), good.clone()), (good, bad)].map(|(stdout, stderr)| {
                let receipt = ExitReceipt {
                    exit: Exit::Exited { code: 0 },
                    duration_ms: 3,
                    stdout,
                    stderr,
                    scrubbed_env: Vec::new(),
                };
                let response = Response::Exit { id: 2, receipt };
                let decoded = Response::decode(&wire(&response));
                decoded.map(|decoded| assert_eq!(decoded, response))
            });
            assert_eq!(results[0], results[1]);
            results[0]
        };
        let full = vec![b'x'; OUTPUT_LIMIT + 1];
        let limit = OUTPUT_LIMIT as u64;
        let of = Sha256Digest::of;
        assert_eq!(decode(b"o", 1, of(b"o")), Ok(()));
        assert_eq!(decode(&full[1..], limit, of(&full[1..])), Ok(()));
        assert_eq!(decode(&full[1..], limit + 1, of(&full)), Ok(()));

        let inconsistent = Err(DecodeError::Inconsistent("output"));
        // More than there was, less than would have been kept, and more than is ever kept.
        assert_eq!(decode(b"o", 0, of(b"")), inconsistent);
        assert_eq!(decode(b"o", 2, of(b"oo")), inconsistent);
        assert_eq!(decode(&full, limit + 1, of(&full)), inconsistent);
        // The digest of something else.
        assert_eq!(decode(b"o", 1, of(b"x")), inconsistent);
    }

    #[test]
    fn every_error_arrives_as_it_was_sent() {
        for id in [None, Some(4)] {
            for code in [
                ErrorCode::Malformed,
                ErrorCode::InvalidCommand,
                ErrorCode::SpawnFailed,
                ErrorCode::Internal,
                ErrorCode::ResponseTooLong,
                ErrorCode::Desynchronized,
            ] {
                let message = "why".to_owned();
                let error = Response::Error { id, code, message };
                assert_eq!(Response::decode(&wire(&error)), Ok(error));
            }
        }
        for (bad, what) in [
            (b"\x05\0\x07\0\0\0\0", "error code"),
            (b"\x0a\0\0\0\0\0\0", "response"),
        ] {
            assert_eq!(Response::decode(bad), Err(DecodeError::Unknown(what)));
        }
    }
}
