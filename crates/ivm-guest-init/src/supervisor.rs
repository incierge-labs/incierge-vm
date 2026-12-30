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

#[derive(Default)]
struct Session {
    vendor: crate::vendor::Vendor,
    execution_started: bool,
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
    let mut state = Session::default();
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
        let response = handle(&payload, serial, &mut state);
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

fn handle(payload: &[u8], serial: bool, state: &mut Session) -> Response {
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
    let base = Path::new("/run/ivm-ws-base");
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
        Request::SeedReadOnly { id, .. } if state.execution_started => Response::Error {
            id: Some(id),
            code: ErrorCode::InvalidCommand,
            message: "dependencies must be seeded before execution".into(),
        },
        Request::SeedReadOnly { id, tree } => operation(serial, id, || {
            Ok(Response::Imported {
                id,
                sha256: state.vendor.seed(&tree)?,
            })
        }),
        Request::Import { id, tree } => operation(serial, id, || {
            import(workspace, base, &tree)?;
            Ok(Response::Imported {
                id,
                sha256: Sha256Digest::of(&tree),
            })
        }),
        Request::ImportDelta {
            id,
            base_sha256,
            target_sha256,
            delta,
        } => operation(serial, id, || {
            import_delta(workspace, base, base_sha256, target_sha256, &delta)?;
            Ok(Response::Imported {
                id,
                sha256: target_sha256,
            })
        }),
        Request::Export { id } => operation(serial, id, || {
            state.vendor.verify()?;
            let tree = workspace::pack(workspace)?;
            workspace::unpack(base, &tree)?;
            Ok(Response::Tree { id, tree })
        }),
        Request::ExportDelta { id } => operation(serial, id, || {
            state.vendor.verify()?;
            export_delta(id, base, workspace)
        }),
        Request::SyncClock { id, unix_ns } => operation(serial, id, || {
            let (realtime_ns, monotonic_ns) = pid1::sync_clock(unix_ns)?;
            Ok(Response::Clock {
                id,
                realtime_ns,
                monotonic_ns,
            })
        }),
        Request::Exec { id, command } => {
            // A run can return an error after starting a child.
            state.execution_started = true;
            match process::run_limited(&command, limit) {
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
            }
        }
    }
}

fn import(workspace: &Path, base: &Path, tree: &[u8]) -> std::io::Result<()> {
    let baseline = workspace::stage(base, tree)?;
    let live = workspace::stage(workspace, tree)?;
    baseline.publish_then(|| live.publish())
}

fn import_delta(
    workspace: &Path,
    base: &Path,
    before: Sha256Digest,
    after: Sha256Digest,
    delta: &[u8],
) -> std::io::Result<()> {
    let target = workspace::delta_target(base, before, after, delta)?;
    if Sha256Digest::of(&workspace::pack(workspace)?) != before {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "delta base mismatch",
        ));
    }
    if let Some(tree) = target {
        import(workspace, base, &tree)?;
    }
    Ok(())
}

fn export_delta(id: u64, base: &Path, workspace: &Path) -> std::io::Result<Response> {
    let (base_sha256, target_sha256, update) = workspace::pack_update(base, workspace)?;
    match update {
        workspace::Update::Delta(delta) => {
            workspace::apply_delta(base, base_sha256, target_sha256, &delta)?;
            Ok(Response::Delta {
                id,
                base_sha256,
                target_sha256,
                delta,
            })
        }
        workspace::Update::Tree(tree) => {
            workspace::unpack(base, &tree)?;
            Ok(Response::Tree { id, tree })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn execution_closes_seeding_for_the_session() {
        use crate::codec::Encode;

        let mut state = Session::default();
        let mut exec = Vec::new();
        Request::Exec {
            id: 1,
            command: crate::ExecCommand {
                argv: vec!["/bin/sh".into(), "-c".into(), "exit 7".into()],
                env: Default::default(),
                cwd: None,
                timeout_ms: 5000,
            },
        }
        .encode(&mut exec);
        let mut seed = Vec::new();
        Request::SeedReadOnly {
            id: 2,
            tree: Vec::new(),
        }
        .encode(&mut seed);
        assert!(
            matches!(handle(&exec, true, &mut state), Response::Exit { receipt, .. }
            if receipt.exit == crate::Exit::Exited { code: 7 })
        );
        for _ in 0..2 {
            assert!(matches!(handle(&seed, true, &mut state), Response::Error {
                id: Some(2), code: ErrorCode::InvalidCommand, message
            } if message == "dependencies must be seeded before execution"));
        }
        assert!(
            matches!(handle(&seed, true, &mut Session::default()), Response::Error {
            message, ..
        } if message == "developer guest required")
        );
    }

    #[test]
    fn imports_validate_both_roots_before_advancing_either() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        let base = dir.path().join("base");
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file"), "old").unwrap();
        let old = workspace::pack(&source).unwrap();
        import(&work, &base, &old).unwrap();
        fs::write(source.join("file"), "new").unwrap();
        let new = workspace::pack(&source).unwrap();
        let (before, after, delta) = workspace::pack_delta(&work, &source).unwrap();

        fs::write(base.join("file"), "stale").unwrap();
        assert!(import_delta(&work, &base, before, after, &delta).is_err());
        assert_eq!(workspace::pack(&work).unwrap(), old);
        assert_eq!(fs::read(base.join("file")).unwrap(), b"stale");

        let blocked = dir.path().join("blocked");
        fs::write(&blocked, "not a directory").unwrap();
        assert!(import(&work, &blocked, &new).is_err());
        assert_eq!(workspace::pack(&work).unwrap(), old);

        import(&work, &base, &old).unwrap();
        fs::write(work.join("file"), "unsaved").unwrap();
        assert!(import_delta(&work, &base, before, after, &delta).is_err());
        assert_eq!(workspace::pack(&base).unwrap(), old);
        assert_eq!(fs::read(work.join("file")).unwrap(), b"unsaved");
        import(&work, &base, &old).unwrap();
        import_delta(&work, &base, before, after, &delta).unwrap();
        assert_eq!(workspace::pack(&work).unwrap(), new);
        assert_eq!(workspace::pack(&base).unwrap(), new);
    }

    #[test]
    fn last_rename_failure_restores_existing_or_absent_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        let base = dir.path().join("base");
        let tree = workspace::pack(dir.path()).unwrap();
        for exists in [false, true] {
            if exists {
                fs::create_dir(&base).unwrap();
                fs::write(base.join("old"), "saved").unwrap();
            }
            let baseline = workspace::stage(&base, &tree).unwrap();
            let live = workspace::stage(&work, &tree).unwrap();
            // The live stage was prepared with NOREPLACE.
            fs::create_dir(&work).unwrap();
            assert!(baseline.publish_then(|| live.publish()).is_err());
            fs::remove_dir(&work).unwrap();
            assert_eq!(base.exists(), exists);
            if exists {
                assert_eq!(fs::read(base.join("old")).unwrap(), b"saved");
            }
            assert_eq!(
                fs::read_dir(dir.path()).unwrap().count(),
                usize::from(exists)
            );
        }
    }

    #[test]
    fn export_delta_at_frame_limit_updates_base_and_resumes_incremental_sync() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let work = temp.path().join("work");
        fs::create_dir(&base).unwrap();
        fs::create_dir(&work).unwrap();
        // One single-byte filename, with a tree ending exactly at the limit.
        let file = fs::File::create(work.join("x")).unwrap();
        let size = (MAX_SERIAL_FRAME_LEN - 13 - (1 + 4 + 1 + 4 + 4 + 1 + 32)) as u64;
        file.set_len(size).unwrap();
        let reply = export_delta(4, &base, &work).unwrap();
        let Response::Tree { id: 4, ref tree } = reply else {
            panic!("oversized edits should yield a complete tree")
        };
        assert_eq!(tree, &workspace::pack(&base).unwrap());
        let digest = Sha256Digest::of(tree);
        let mut wire = Vec::new();
        write_limited(&mut wire, &reply, MAX_SERIAL_FRAME_LEN).unwrap();
        assert_eq!(wire.len(), MAX_SERIAL_FRAME_LEN + 4);
        drop(wire);
        drop(reply);
        assert!(matches!(
            export_delta(5, &base, &work).unwrap(),
            Response::Delta { id: 5, base_sha256, target_sha256, delta }
                if base_sha256 == digest && target_sha256 == digest && delta.len() == 36
        ));

        file.set_len(size + 1).unwrap();
        assert_eq!(
            export_delta(6, &base, &work).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(Sha256Digest::of(&workspace::pack(&base).unwrap()), digest);
    }
}
