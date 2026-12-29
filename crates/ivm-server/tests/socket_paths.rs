// SPDX-License-Identifier: Apache-2.0
//! Count the bytes passed to AF_UNIX independently of the state directory.

use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use ivm_proto::WagLedger;
use ivm_server::engine::{Config, Layout};
use ivm_server::{Bridge, Client, ClientError, DirBackend, Server, Service};
use serde_json::json;

fn service(root: &Path) -> Service {
    let ledger = WagLedger::create(root.join("wag.jsonl")).unwrap();
    let backend = DirBackend::new(root.join("state"), ledger.clone()).unwrap();
    let layout = Layout::new(root.join("control".repeat(20)));
    Service::open(Box::new(backend), ledger, layout, Config::default()).unwrap()
}

fn socket(root: &Path, bytes: usize) -> PathBuf {
    let padding = bytes - root.as_os_str().len() - 1 - "é".len();
    let path = root.join(format!("{}é", "a".repeat(padding)));
    assert_eq!(path.as_os_str().len(), bytes);
    path
}

#[test]
fn a_short_socket_serves_a_long_layout() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let path = socket(dir.path(), 95);
    let server = Server::bind(&path, service(dir.path())).unwrap().spawn();
    let mut client = Client::connect(&path).unwrap();
    client.call("status", json!({})).unwrap();
    Bridge::connect(&path, "p", None, None).unwrap();
    server.stop();
    assert!(!path.exists());
}

#[test]
fn invalid_socket_names_are_refused_before_connect_or_stale_socket_removal() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let path = socket(dir.path(), 96);
    // This still fits in Darwin's sockaddr_un. A call to the OS would succeed.
    let listener = UnixListener::bind(&path).unwrap();
    for name in [
        &path,
        &socket(dir.path(), 128),
        &dir.path().join(std::ffi::OsStr::from_bytes(b"\xff")),
    ] {
        assert!(matches!(Client::connect(name), Err(e) if e.kind() == ErrorKind::InvalidInput));
        assert!(matches!(Bridge::connect(name, "p", None, None),
            Err(ClientError::Io(e)) if e.kind() == ErrorKind::InvalidInput));
    }
    drop(listener);
    assert!(
        matches!(Server::bind(&path, service(dir.path())), Err(e) if e.kind() == ErrorKind::InvalidInput)
    );
    assert!(path.exists());
}
