// SPDX-License-Identifier: Apache-2.0
//! Developer guest transport and workspace invariants shared with the host.

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};

use ivm_guest_init::frame::{self, MAX_SERIAL_FRAME_LEN, read_serial_frame, write_serial_frame};
use ivm_guest_init::protocol::{ErrorCode, PROTOCOL_VERSION};
use ivm_guest_init::supervisor::{SERIAL_ACK, SERIAL_CHUNK, SERIAL_READY, serve_serial};
use ivm_guest_init::workspace::{pack, unpack};
use ivm_guest_init::{ExecCommand, Exit, Request, Response};
use ivm_proto::Sha256Digest;

#[test]
fn workspace_round_trip_preserves_bytes_modes_links_and_deletions() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let destination = dir.path().join("destination");
    fs::create_dir_all(source.join("src/empty")).unwrap();
    fs::set_permissions(source.join("src/empty"), Permissions::from_mode(0o555)).unwrap();
    let bytes: Vec<u8> = (0..(2 << 20) + 31).map(|n| (n % 251) as u8).collect();
    fs::write(source.join("src/run"), &bytes).unwrap();
    fs::set_permissions(source.join("src/run"), Permissions::from_mode(0o751)).unwrap();
    symlink("src/run", source.join("current")).unwrap();
    let tree = pack(&source).unwrap();
    assert_eq!(tree, pack(&source).unwrap());
    unpack(&destination, &tree).unwrap();
    assert_eq!(fs::read(destination.join("src/run")).unwrap(), bytes);
    assert_eq!(
        fs::read_link(destination.join("current")).unwrap().to_str(),
        Some("src/run")
    );
    for (name, mode) in [("src/run", 0o751), ("src/empty", 0o555)] {
        assert_eq!(
            fs::metadata(destination.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            mode
        );
    }
    assert_eq!(pack(&destination).unwrap(), tree);
    fs::remove_file(source.join("current")).unwrap();
    fs::remove_file(source.join("src/run")).unwrap();
    let update = pack(&source).unwrap();
    unpack(&destination, &update).unwrap();
    assert!(fs::symlink_metadata(destination.join("current")).is_err());
    assert!(!destination.join("src/run").exists());
    assert_eq!(pack(&destination).unwrap(), update);
}

#[test]
fn rejected_read_only_tree_leaves_no_stage() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("live");
    fs::create_dir_all(live.join("ro")).unwrap();
    fs::write(live.join("ro/kept"), "before").unwrap();
    fs::set_permissions(live.join("ro"), Permissions::from_mode(0o555)).unwrap();
    let tree = pack(&live).unwrap();
    for extra in [&[99][..], &[0, 1]] {
        let mut bad = tree[..tree.len() - 33].to_vec();
        bad.extend(extra);
        bad.extend(Sha256Digest::of(&bad).0);
        assert!(unpack(&live, &bad).is_err());
        assert_eq!(pack(&live).unwrap(), tree);
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
    let mut empty = vec![0];
    empty.extend(Sha256Digest::of(&empty).0);
    unpack(&live, &empty).unwrap();
    assert_eq!(pack(&live).unwrap(), empty);
    assert_eq!(dir.path().read_dir().unwrap().count(), 1);
}

#[test]
fn corrupt_or_escaping_workspace_never_replaces_the_live_root() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let destination = dir.path().join("destination");
    let outside = dir.path().join("outside");
    fs::create_dir_all(source.join("sub")).unwrap();
    fs::create_dir_all(&destination).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(destination.join("kept"), b"old").unwrap();
    fs::write(source.join("sub/file"), b"new").unwrap();
    symlink(&outside, destination.join("sub")).unwrap();
    let before = pack(&destination).unwrap();
    let tree = pack(&source).unwrap();
    let mut corrupt = tree.clone();
    corrupt[0] ^= 1;
    assert!(unpack(&destination, &corrupt).is_err());
    assert!(unpack(&destination, &tree[..tree.len() - 1]).is_err());
    // A valid digest cannot authorize an entry containing a path.
    let mut invalid = tree[..tree.len() - 32].to_vec();
    let index = invalid.windows(4).position(|w| w == b"file").unwrap();
    invalid[index..index + 4].copy_from_slice(b"../x");
    invalid.extend(Sha256Digest::of(&invalid).0);
    assert!(unpack(&destination, &invalid).is_err());
    assert_eq!(pack(&destination).unwrap(), before);
    // An old symlink must never become an ancestor during import.
    assert!(unpack(&destination.join("sub"), &tree).is_err());
    unpack(&destination, &tree).unwrap();
    assert!(outside.read_dir().unwrap().next().is_none());
    assert_eq!(pack(&destination).unwrap(), tree);
    fs::File::create(source.join("large"))
        .unwrap()
        .set_len(MAX_SERIAL_FRAME_LEN as u64)
        .unwrap();
    assert!(pack(&source).is_err());
}

#[test]
fn workspace_export_identifies_special_files_and_the_entry_over_budget() {
    use rustix::fs::{CWD, Mode, mkfifoat};
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    let check = |kind: &str| {
        let message = pack(dir.path()).unwrap_err().to_string();
        assert!(message.contains(&format!("{path:?}")), "{message}");
        assert!(message.contains(kind), "{message}");
        assert!(message.contains("bytes"), "{message}");
    };
    mkfifoat(CWD, &path, Mode::from_raw_mode(0o600)).unwrap();
    check("FIFO");
    fs::remove_file(&path).unwrap();
    let socket = UnixListener::bind(&path).unwrap();
    check("socket");
    drop(socket);
    fs::remove_file(&path).unwrap();

    // One-byte name, 14 bytes of entry metadata, one terminator, 32 bytes
    // of digest and 13 bytes of framing. Exceed the payload by just one byte.
    let size = MAX_SERIAL_FRAME_LEN as u64 - 59;
    let file = fs::File::create(&path).unwrap();
    file.set_len(size).unwrap();
    check(&format!("{size} bytes"));
    check("64 MiB");
    file.set_len(10).unwrap();
    assert_eq!(pack(dir.path()).unwrap().len() + 13, 70);
}

#[test]
fn serial_flow_control_and_large_binary_receipts() {
    let mut input = Vec::new();
    let len = (2 << 20) + 119;
    let script = format!("head -c {len} /dev/zero | tee /dev/stderr");
    let command = ExecCommand {
        argv: vec!["/bin/sh".into(), "-c".into(), script],
        cwd: None,
        timeout_ms: 20_000,
        env: [("PAD".into(), "x".repeat(3 * SERIAL_CHUNK))].into(),
    };
    write_serial_frame(&mut input, &Request::Exec { id: 5, command }).unwrap();
    let ack_count = (input.len() - 1) / SERIAL_CHUNK;
    assert_eq!(ack_count, 3);
    let mut output = Vec::new();
    serve_serial(&mut input.as_slice(), &mut output).unwrap();
    let mut wire = output.strip_prefix(SERIAL_READY).unwrap();
    let ready = read_serial_frame(&mut wire).unwrap().unwrap();
    assert_eq!(
        Response::decode_serial(&ready).unwrap(),
        Response::Ready {
            protocol: PROTOCOL_VERSION
        }
    );
    let mut wire = wire.strip_prefix(&[SERIAL_ACK; 3]).unwrap();
    let payload = read_serial_frame(&mut wire).unwrap().unwrap();
    assert!(wire.is_empty());
    // The original connection is still bounded to its smaller allowance.
    assert!(frame::write_frame(&mut Vec::new(), payload.as_slice()).is_err());
    assert!(Response::decode(&payload).is_err());
    let Response::Exit { id: 5, receipt } = Response::decode_serial(&payload).unwrap() else {
        panic!("no receipt")
    };
    assert_eq!(receipt.exit, Exit::Exited { code: 0 });
    let expected = vec![0; len];
    for stream in [receipt.stdout, receipt.stderr] {
        assert_eq!(stream.bytes, expected);
        assert_eq!(stream.total_len, len as u64);
        assert_eq!(stream.sha256, Sha256Digest::of(&expected));
    }
    let mut changed = payload;
    let middle = changed.len() / 2;
    changed[middle] ^= 1;
    assert!(Response::decode_serial(&changed).is_err());
}

#[test]
fn clock_and_workspace_requests_are_exclusive_to_guest_pid_one() {
    let mut input = Vec::new();
    for request in [
        Request::SyncClock {
            id: 1,
            unix_ns: 123,
        },
        Request::Import {
            id: 2,
            tree: vec![0; SERIAL_CHUNK - 17],
        },
        Request::Export { id: 3 },
        Request::SeedReadOnly {
            id: 4,
            tree: vec![0, 1, 2],
        },
        Request::ImportDelta {
            id: 5,
            base_sha256: Sha256Digest::of(b"base"),
            target_sha256: Sha256Digest::of(b"target"),
            delta: vec![3, 4],
        },
        Request::ExportDelta { id: 6 },
    ] {
        let start = input.len();
        write_serial_frame(&mut input, &request).unwrap();
        let payload = read_serial_frame(&mut &input[start..]).unwrap().unwrap();
        assert_eq!(Request::decode(&payload).unwrap(), request);
        assert!(Request::decode(&payload[..payload.len() - 1]).is_err());
    }
    let mut output = Vec::new();
    serve_serial(&mut input.as_slice(), &mut output).unwrap();
    let mut wire = output.strip_prefix(SERIAL_READY).unwrap();
    read_serial_frame(&mut wire).unwrap().unwrap();
    for id in 1..=6 {
        let payload = read_serial_frame(&mut wire).unwrap().unwrap();
        assert!(
            matches!(Response::decode_serial(&payload), Ok(Response::Error{id:Some(received),code:ErrorCode::InvalidCommand,..}) if received==id)
        );
    }
    assert!(wire.is_empty());
    for response in [
        Response::Clock {
            id: 1,
            realtime_ns: 20,
            monotonic_ns: 5,
        },
        Response::Imported {
            id: 2,
            sha256: Sha256Digest::of(b"tree"),
        },
        Response::Delta {
            id: 5,
            base_sha256: Sha256Digest::of(b"base"),
            target_sha256: Sha256Digest::of(b"target"),
            delta: vec![3, 4],
        },
        Response::Tree {
            id: 3,
            tree: b"tree".to_vec(),
        },
    ] {
        let mut wire = Vec::new();
        write_serial_frame(&mut wire, &response).unwrap();
        let payload = read_serial_frame(&mut wire.as_slice()).unwrap().unwrap();
        assert_eq!(Response::decode_serial(&payload).unwrap(), response);
        assert!(Response::decode_serial(&payload[..payload.len() - 1]).is_err());
    }
}
