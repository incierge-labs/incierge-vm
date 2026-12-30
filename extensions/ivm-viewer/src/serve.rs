// SPDX-License-Identifier: Apache-2.0
//! A small HTTP server for one reader on this computer.
//!
//! It only answers GET and HEAD, only on a loopback address, and only to requests that
//! were meant for such an address, so that no web site can read a ledger through the
//! browser of the person who has it open.

use crate::api;
use crate::model::Model;
use crate::page::{Mode, Page};
use crate::store::{Store, is_digest};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_CONNECTIONS: usize = 64;
const POLL: Duration = Duration::from_millis(1000);

pub struct Reply {
    pub status: &'static str,
    pub kind: &'static str,
    pub body: Vec<u8>,
}

impl Reply {
    fn text(status: &'static str, body: &str) -> Self {
        Self {
            status,
            kind: "text/plain; charset=utf-8",
            body: body.into(),
        }
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn render(store: &Store, mode: Mode) -> String {
    // Taken before reading, so that whatever changes meanwhile counts as news.
    let revision = store.fingerprint();
    let model = Model::read(store);
    Page {
        model: &model,
        mode,
        revision: &revision,
        now_ms: now_ms(),
    }
    .html()
}

/// Whether the name that the browser has asked for is one of this computer's own.
pub fn is_local(host: &str) -> bool {
    host == "localhost"
        || host == "[::1]"
        || host
            .strip_prefix("localhost:")
            .is_some_and(|port| port.parse::<u16>().is_ok())
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
        || host
            .parse::<SocketAddr>()
            .is_ok_and(|addr| addr.ip().is_loopback())
}

/// Everything but the stream of events. Bodies are hashed again for each request.
pub fn answer(store: &Store, method: &str, path: &str, host: Option<&str>) -> Reply {
    if !host.is_some_and(is_local) {
        return Reply::text(
            "403 Forbidden",
            "Open this viewer by its loopback address.\n",
        );
    }
    if !matches!(method, "GET" | "HEAD") {
        return Reply::text("405 Method Not Allowed", "This viewer only reads.\n");
    }
    let (path, params) = path.split_once('?').unwrap_or((path, ""));
    match path {
        "/" => Reply {
            status: "200 OK",
            kind: "text/html; charset=utf-8",
            body: render(store, Mode::Live).into_bytes(),
        },
        "/healthz" => Reply::text("200 OK", "ok\n"),
        "/events" => Reply {
            status: "200 OK",
            kind: "text/event-stream",
            body: Vec::new(),
        },
        "/api/agent/query" => {
            let (status, value) = match crate::protocol::http(store, params) {
                Ok(v) => ("200 OK", v),
                Err(e) => ("400 Bad Request", serde_json::json!({"error":e})),
            };
            Reply {
                status,
                kind: "application/json",
                body: format!("{value}\n").into_bytes(),
            }
        }
        "/api/ledger.json" => {
            let revision = store.fingerprint();
            let mut body = api::summary(&Model::read(store), &revision).to_string();
            body.push('\n');
            Reply {
                status: "200 OK",
                kind: "application/json",
                body: body.into_bytes(),
            }
        }
        _ => match path.strip_prefix("/blob/").filter(|d| is_digest(d)) {
            Some(digest) => blob(store, digest),
            None => Reply::text("404 Not Found", "There is no such page.\n"),
        },
    }
}

fn blob(store: &Store, digest: &str) -> Reply {
    // Only what the log names. Other files in that directory are nobody's evidence.
    let model = Model::read(store);
    let Some((_, _, known)) = model.references().find(|(_, _, b)| b.sha256 == digest) else {
        return Reply::text("404 Not Found", "No record names this body.\n");
    };
    match model.verified(digest) {
        Some(body) => Reply {
            status: "200 OK",
            // Never as a page, whatever it claims to be.
            kind: "text/plain; charset=utf-8",
            body,
        },
        None => Reply {
            status: "409 Conflict",
            kind: "text/plain; charset=utf-8",
            body: format!("{}\n", crate::judge::damage(known)).into_bytes(),
        },
    }
}

/// One look at the files for all readers, at most once a second.
struct Watch {
    store: Store,
    last: Mutex<Option<(Instant, String)>>,
}

impl Watch {
    fn revision(&self) -> String {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, revision)) = last.as_ref().filter(|(at, _)| at.elapsed() < POLL / 2) {
            return revision.clone();
        }
        let revision = self.store.fingerprint();
        *last = Some((Instant::now(), revision.clone()));
        revision
    }
}

fn head(status: &str, kind: &str, length: Option<usize>) -> String {
    let length = length.map_or_else(String::new, |n| format!("Content-Length: {n}\r\n"));
    let policy = crate::page::policy(true);
    format!(
        "HTTP/1.1 {status}\r\nContent-Security-Policy: {policy}; frame-ancestors 'none'\r\nContent-Type: {kind}\r\n{length}Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nConnection: close\r\n\r\n"
    )
}

fn events(stream: &mut TcpStream, watch: &Watch) -> io::Result<()> {
    stream.write_all(head("200 OK", "text/event-stream", None).as_bytes())?;
    let mut told = String::new();
    let mut quiet = 0;
    loop {
        let revision = watch.revision();
        if revision != told {
            write!(stream, "event: revision\ndata: {revision}\n\n")?;
            told = revision;
            quiet = 0;
        } else if quiet >= 15 {
            // Finds out whether the reader is still there.
            stream.write_all(b": still here\n\n")?;
            quiet = 0;
        }
        stream.flush()?;
        std::thread::sleep(POLL);
        quiet += 1;
    }
}

fn handle(mut stream: TcpStream, watch: &Watch) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut lines = BufReader::new(stream.try_clone()?.take(16 << 10));
    let mut first = String::new();
    lines.read_line(&mut first)?;
    let mut words = first.split_whitespace();
    let (Some(method), Some(path)) = (words.next(), words.next()) else {
        return Ok(());
    };
    let mut host = None;
    loop {
        let mut line = String::new();
        if lines.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("host")
        {
            if host.is_some() {
                return Ok(());
            }
            host = Some(value.trim().to_owned());
        }
    }
    if method == "GET"
        && path.split('?').next() == Some("/events")
        && host.as_deref().is_some_and(is_local)
    {
        return events(&mut stream, watch);
    }
    let reply = answer(&watch.store, method, path, host.as_deref());
    stream.write_all(head(reply.status, reply.kind, Some(reply.body.len())).as_bytes())?;
    if method != "HEAD" {
        stream.write_all(&reply.body)?;
    }
    stream.flush()
}

pub fn serve(store: Store, bind: SocketAddr) -> io::Result<()> {
    if !bind.ip().is_loopback() {
        return Err(io::Error::other(
            "a ledger is private, so only a loopback address such as 127.0.0.1 can be bound",
        ));
    }
    let listener = TcpListener::bind(bind)?;
    println!("Reading {}", store.ledger.display());
    println!("Open http://{}/", listener.local_addr()?);
    io::stdout().flush()?;
    let watch = Arc::new(Watch {
        store,
        last: Mutex::new(None),
    });
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            let _ =
                stream.write_all(head("503 Service Unavailable", "text/plain", Some(0)).as_bytes());
            continue;
        }
        let (watch, open) = (watch.clone(), open.clone());
        std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // Readers come and go. There is nobody to tell about it.
                let _ = handle(stream, &watch);
            }));
            open.fetch_sub(1, Ordering::SeqCst);
            if result.is_err() {
                eprintln!("a request could not be answered");
            }
        });
    }
    Ok(())
}
