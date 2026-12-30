// SPDX-License-Identifier: Apache-2.0
//! How messages get to others and back: the standard streams of a process, and
//! HTTP/1.1 between processes of this host.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use serde_json::{Value, json};

use super::Secrets;
use crate::capability::{CallPermit, PerformError};
use crate::process::kill_group;

/// The longest message, in bytes.
const MAX_MESSAGE: u64 = 4 << 20;
const MAX_HEADERS: u64 = 64 << 10;
/// How many messages of a process can wait. It has to wait itself with any more.
const MAX_WAITING: usize = 16;

fn unknown(e: impl ToString) -> PerformError {
    PerformError::Unknown(e.to_string())
}

/// What to write, until when, and where to say how that went.
type Outgoing = (
    String,
    Instant,
    Option<CallPermit>,
    mpsc::Sender<Result<(), PerformError>>,
);

struct PeerProcess(Child);

/// A process that is sent one JSON-RPC message per line. It ends with this, and so does
/// what it has started.
pub(super) struct StdioPeer {
    _child: PeerProcess,
    stdin: mpsc::Sender<Outgoing>,
    lines: mpsc::Receiver<String>,
    next_id: u64,
    /// Goes away with this, for the thread that reads.
    _listening: Arc<()>,
}

/// Whether nobody expects anything to be done about this line.
fn is_notification(line: &str) -> bool {
    serde_json::from_str::<Value>(line)
        .is_ok_and(|m| m.get("method").is_some() && m.get("id").is_none())
}

fn in_time(deadline: Instant) -> io::Result<()> {
    if Instant::now() < deadline {
        Ok(())
    } else {
        Err(io::ErrorKind::TimedOut.into())
    }
}

impl StdioPeer {
    pub(super) fn spawn(argv: &[String], secrets: &Secrets) -> io::Result<Self> {
        Self::spawn_with(argv, secrets, |_, worker| {
            thread::Builder::new().spawn(worker).map(drop)
        })
    }

    fn spawn_with(
        argv: &[String],
        secrets: &Secrets,
        mut launch: impl FnMut(u32, Box<dyn FnOnce() + Send>) -> io::Result<()>,
    ) -> io::Result<Self> {
        let (program, args) = argv
            .split_first()
            .ok_or_else(|| io::Error::other("no program is named"))?;
        let mut command = Command::new(program);
        command
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        for (name, secret) in secrets {
            command.env(name, String::from_utf8_lossy(secret.bytes()).as_ref());
        }
        let mut child = PeerProcess(command.spawn()?);
        let pid = child.0.id();
        let mut pipe = child
            .0
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing input pipe"))?;
        rustix::fs::fcntl_setfl(&pipe, rustix::fs::OFlags::NONBLOCK)?;
        let (stdin, outgoing) = mpsc::channel::<Outgoing>();
        launch(
            pid,
            Box::new(move || {
                for (line, deadline, permit, done) in outgoing {
                    let written =
                        write_until(&mut pipe, line.as_bytes(), deadline, permit.as_ref());
                    let _ = done.send(written);
                }
            }),
        )?;
        let mut stdout = BufReader::new(
            child
                .0
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("missing output pipe"))?,
        );
        let (sender, lines) = mpsc::sync_channel(MAX_WAITING);
        let listening = Arc::new(());
        let is_heard = Arc::downgrade(&listening);
        // Ends with the process, or when nobody listens any more.
        launch(
            pid,
            Box::new(move || {
                loop {
                    let mut line = String::new();
                    let read = stdout.by_ref().take(MAX_MESSAGE).read_line(&mut line);
                    let is_complete = line.ends_with('\n');
                    if read.is_err() || !is_complete || is_heard.strong_count() == 0 {
                        return;
                    }
                    // These come at any time, and must not keep the process waiting.
                    if !is_notification(&line) && sender.send(line).is_err() {
                        return;
                    }
                }
            }),
        )?;
        Ok(Self {
            _child: child,
            stdin,
            lines,
            next_id: 0,
            _listening: listening,
        })
    }

    fn send(
        &mut self,
        message: &Value,
        deadline: Instant,
        permit: Option<CallPermit>,
    ) -> Result<(), PerformError> {
        let gone = || io::Error::from(io::ErrorKind::BrokenPipe);
        let (done, written) = mpsc::channel();
        let line = format!("{message}\n");
        in_time(deadline).map_err(unknown)?;
        self.stdin
            .send((line, deadline, permit, done))
            .map_err(|_| unknown(gone()))?;
        let left = deadline.saturating_duration_since(Instant::now());
        written
            .recv_timeout(left)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => io::Error::from(io::ErrorKind::TimedOut),
                mpsc::RecvTimeoutError::Disconnected => gone(),
            })
            .map_err(unknown)?
    }

    /// After an error, the connection is of no use.
    pub(super) fn notify(&mut self, method: &str, timeout: Duration) -> io::Result<()> {
        let message = json!({"jsonrpc": "2.0", "method": method});
        self.send(&message, Instant::now() + timeout, None)
            .map_err(io::Error::other)
    }

    /// Returns the whole response, which has either a result or an error. After an
    /// error of this function, the connection is of no use.
    pub(super) fn request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, PerformError> {
        self.request_by(method, params, Instant::now() + timeout, None)
    }

    pub(super) fn request_by(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        permit: Option<CallPermit>,
    ) -> Result<Value, PerformError> {
        self.next_id += 1;
        let id = self.next_id;
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.send(&request, deadline, permit)?;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            // Even then, a message that has already arrived would be returned.
            if left.is_zero() {
                return Err(unknown(format!("no response to {method} in time")));
            }
            let line = self
                .lines
                .recv_timeout(left)
                .map_err(|e| unknown(format!("no response to {method}: {e}")))?;
            let message: Value = serde_json::from_str(&line)
                .map_err(|e| unknown(format!("malformed response to {method}: {e}")))?;
            if message.get("method").is_some() {
                // It asks something itself. All it gets is a sign of life.
                if let Some(id) = message.get("id") {
                    let answer = if message["method"] == "ping" {
                        json!({"jsonrpc": "2.0", "id": id, "result": {}})
                    } else {
                        let error = json!({"code": -32601, "message": "not supported"});
                        json!({"jsonrpc": "2.0", "id": id, "error": error})
                    };
                    self.send(&answer, deadline, None)?;
                }
            } else if message["id"] == id {
                // Anything else says nothing about what it has done.
                return match (message.get("result"), message.get("error")) {
                    (Some(_), None) | (None, Some(_)) => Ok(message),
                    (None, None) => Err(unknown(format!(
                        "the response to {method} has neither result nor error"
                    ))),
                    (Some(_), Some(_)) => Err(unknown(format!(
                        "the response to {method} has both result and error"
                    ))),
                };
            }
        }
    }
}

impl Drop for PeerProcess {
    fn drop(&mut self) {
        // Whatever has inherited its streams would keep the threads waiting. Before it is
        // reaped, as until then the group id cannot be reused.
        kill_group(&self.0);
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An `http` URL of this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackUrl {
    addr: SocketAddr,
    path: String,
}

impl LoopbackUrl {
    pub fn parse(url: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("{url}: {why}");
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| bad("only http is supported, and only on this host"))?;
        let (host, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        if !path.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(bad("the path is malformed"));
        }
        // Not resolved, as others may decide what a name means.
        let host = host.strip_prefix("localhost:").map_or_else(
            || host.to_owned(),
            |port| format!("{}:{port}", Ipv4Addr::LOCALHOST),
        );
        let addr: SocketAddr = host.parse().map_err(|_| bad("no address and port"))?;
        if !addr.ip().is_loopback() {
            return Err(bad("not a loopback address, and the connection is plain"));
        }
        Ok(Self {
            addr,
            path: path.into(),
        })
    }
}

/// Reads and writes until a point in time, however slow the other side is.
struct Until<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        (&mut &*self.stream).read(buf)
    }
}

/// The descriptor must be nonblocking. Never wait for a peer under the stop lock.
pub(crate) fn write_until(
    stream: &mut (impl Write + std::os::fd::AsFd),
    mut bytes: &[u8],
    deadline: Instant,
    permit: Option<&CallPermit>,
) -> Result<(), PerformError> {
    let mut started = false;
    while !bytes.is_empty() {
        let written = {
            let _guard = permit
                .map(|permit| permit.admit_by(Some(deadline)))
                .transpose()
                .map_err(|e| if started { unknown(e) } else { e })?;
            in_time(deadline).map_err(unknown)?;
            stream.write(bytes)
        };
        match written {
            Ok(0) => return Err(unknown("short write")),
            Ok(n) => {
                bytes = &bytes[n..];
                started = true;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let left = deadline.saturating_duration_since(Instant::now());
                let left = Timespec::try_from(left).map_err(unknown)?;
                match poll(&mut [PollFd::new(&*stream, PollFlags::OUT)], Some(&left)) {
                    Ok(_) | Err(Errno::INTR) => {}
                    Err(e) => return Err(unknown(e)),
                }
            }
            Err(e) => return Err(unknown(e)),
        }
    }
    Ok(())
}

/// Write all of it, but only until `deadline`.
pub(crate) fn write_within(
    stream: &TcpStream,
    bytes: &[u8],
    deadline: Instant,
    permit: Option<&CallPermit>,
) -> Result<(), PerformError> {
    // `MSG_DONTWAIT` would be simpler, but macOS ignores it here.
    stream.set_nonblocking(true).map_err(unknown)?;
    let written = write_until(&mut &*stream, bytes, deadline, permit);
    // Whoever reads from it next does wait.
    stream.set_nonblocking(false).map_err(unknown)?;
    written
}

/// A request or a response.
struct Message {
    first_line: String,
    /// Names are in lower case.
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn malformed(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("HTTP: {why}"))
}

fn read_line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    reader.by_ref().take(MAX_HEADERS).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(malformed("a line is cut off"));
    }
    // Nothing but the end of the line: what else is there may not belong there.
    line.pop();
    if line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

fn read_exactly(reader: &mut impl Read, len: u64, body: &mut Vec<u8>) -> io::Result<()> {
    // The length is whatever the other side says, up to the largest number there is.
    if len > MAX_MESSAGE.saturating_sub(body.len() as u64) {
        return Err(malformed("the body is too long"));
    }
    if reader.take(len).read_to_end(body)? as u64 != len {
        return Err(malformed("the body is cut off"));
    }
    Ok(())
}

/// A length in digits only: the parsers of the standard library also take a sign.
fn length(digits: &str, radix: u32) -> io::Result<u64> {
    let is_plain = digits.chars().all(|c| c.is_digit(radix));
    let len = u64::from_str_radix(digits, radix).ok().filter(|_| is_plain);
    len.ok_or_else(|| malformed("a length"))
}

/// Read a message, and return its body. For `fuzz/`.
#[doc(hidden)]
pub fn read_http(bytes: &[u8], is_response: bool) -> io::Result<Vec<u8>> {
    Message::parse(bytes, is_response).map(|m| m.body)
}

impl Message {
    fn read(stream: &TcpStream, deadline: Instant, is_response: bool) -> io::Result<Self> {
        Self::parse(BufReader::new(Until { stream, deadline }), is_response)
    }

    fn parse(mut reader: impl BufRead, is_response: bool) -> io::Result<Self> {
        let first_line = read_line(&mut reader)?;
        let mut headers = BTreeMap::new();
        loop {
            let line = read_line(&mut reader)?;
            if line.is_empty() {
                break;
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| malformed("a header has no name"))?;
            let name = name.to_ascii_lowercase();
            if headers.len() >= 100 || headers.insert(name, value.trim().to_owned()).is_some() {
                return Err(malformed("too many headers, or one is there twice"));
            }
        }
        let mut body = Vec::new();
        let encoding = headers.get("transfer-encoding");
        if encoding.is_some_and(|e| e.eq_ignore_ascii_case("chunked")) {
            'chunks: loop {
                let line = read_line(&mut reader)?;
                let size = line.split(';').next().unwrap_or_default().trim();
                let size = length(size, 16)?;
                if size == 0 {
                    // Then there can be more headers, which say nothing here, and an empty line.
                    for _ in 0..100 {
                        let line = read_line(&mut reader)?;
                        if line.is_empty() {
                            break 'chunks;
                        }
                        if !line.contains(':') {
                            return Err(malformed("a trailer has no name"));
                        }
                    }
                    return Err(malformed("too many trailers"));
                }
                read_exactly(&mut reader, size, &mut body)?;
                if !read_line(&mut reader)?.is_empty() {
                    return Err(malformed("a chunk is longer than it says"));
                }
            }
        } else if encoding.is_some() {
            return Err(malformed("the encoding is not supported"));
        } else if let Some(len) = headers.get("content-length") {
            let len = length(len, 10)?;
            read_exactly(&mut reader, len, &mut body)?;
        } else if is_response {
            reader.take(MAX_MESSAGE + 1).read_to_end(&mut body)?;
            if body.len() as u64 > MAX_MESSAGE {
                return Err(malformed("the body is too long"));
            }
        }
        Ok(Self {
            first_line,
            headers,
            body,
        })
    }
}

/// A single response to a worker request. Discard headers except for the
/// media type, and refuse ambiguous framing, compression and redirects.
pub(crate) fn read_egress_response(stream: impl Read) -> io::Result<(String, Vec<u8>)> {
    let message = Message::parse(BufReader::new(stream), true)?;
    if !status_of(&message.first_line).is_some_and(|status| status.starts_with('2'))
        || message.headers.contains_key("content-encoding")
        || message.headers.contains_key("transfer-encoding")
            == message.headers.contains_key("content-length")
    {
        return Err(malformed("unconfirmed response"));
    }
    let media = message
        .headers
        .get("content-type")
        .and_then(|v| v.split(';').next())
        .ok_or_else(|| malformed("no media type"))?;
    Ok((media.trim().to_ascii_lowercase(), message.body))
}

/// The status in the first line of a response, if that is one of HTTP/1.
fn status_of(first_line: &str) -> Option<&str> {
    let is_number = |s: &str, len| s.len() == len && s.bytes().all(|b| b.is_ascii_digit());
    let (version, rest) = first_line.split_once(' ')?;
    let minor = version.strip_prefix("HTTP/1.")?;
    let status = rest.split(' ').next()?;
    (is_number(minor, 1) && is_number(status, 3)).then_some(status)
}

/// Post a JSON message. `bearer` must not contain control characters. All of it together, from
/// connecting to the end of the response, takes no longer than `timeout`.
#[cfg(test)]
fn post(
    url: &LoopbackUrl,
    bearer: Option<&str>,
    message: &Value,
    timeout: Duration,
) -> Result<Value, PerformError> {
    post_permitted(url, bearer, message, timeout, None)
}

pub(super) fn post_permitted(
    url: &LoopbackUrl,
    bearer: Option<&str>,
    message: &Value,
    timeout: Duration,
    permit: Option<&CallPermit>,
) -> Result<Value, PerformError> {
    let timeout = permit.map_or(timeout, |permit| permit.limit(timeout));
    let deadline = Instant::now() + timeout;
    let refused = |e: io::Error| PerformError::Refused(format!("cannot connect: {e}"));
    let stream = TcpStream::connect_timeout(&url.addr, timeout).map_err(refused)?;
    let body = message.to_string();
    let authorization = match bearer {
        Some(token) => format!("Authorization: Bearer {token}\r\n"),
        None => String::new(),
    };
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\n{authorization}Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        url.path,
        url.addr,
        body.len()
    );
    // From here on, it may have arrived.
    write_within(&stream, request.as_bytes(), deadline, permit)?;
    let response = Message::read(&stream, deadline, true).map_err(unknown)?;
    // Anything else than a number may be what we have sent, with the token in it.
    let status = status_of(&response.first_line);
    let status = status.ok_or_else(|| unknown("the answer has no HTTP status"))?;
    match status.as_bytes() {
        [b'2', ..] => serde_json::from_slice(&response.body).map_err(unknown),
        [b'4', ..] => Err(PerformError::Refused(format!("HTTP status {status}"))),
        _ => Err(unknown(format!("HTTP status {status}"))),
    }
}

/// What an [`HttpServer`] was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    /// Names are in lower case.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn bearer(&self) -> Option<&str> {
        self.headers.get("authorization")?.strip_prefix("Bearer ")
    }
}

/// A server for processes of this host.
pub struct HttpServer(TcpListener);

impl HttpServer {
    /// Port 0 stands for any that is free.
    pub fn bind(port: u16) -> io::Result<Self> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        Ok(Self(TcpListener::bind(addr)?))
    }

    pub fn addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// Answer requests, each with a status and JSON, one after the other. They are read at
    /// the same time, so that who is slow or says nothing keeps nobody else waiting.
    pub fn run(&self, mut answer: impl FnMut(HttpRequest) -> (u16, Value)) -> io::Result<()> {
        let connections = Arc::new(Connections::default());
        let listener = self.0.try_clone()?;
        let (requests, received) = mpsc::channel::<Received>();
        // These threads belong to nobody, so that a panic of `answer` still ends the process.
        thread::Builder::new().spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                };
                let Some(connection) = connections.admit(&stream) else {
                    continue;
                };
                let requests = requests.clone();
                // Without a thread for it, the connection is closed.
                let _ = thread::Builder::new().spawn(move || connection.serve(stream, &requests));
            }
        })?;
        for (request, reply) in received {
            // If this fails, the client is gone.
            let _ = reply.send(answer(request));
        }
        Ok(())
    }
}

/// A request, and where the answer goes.
type Received = (HttpRequest, mpsc::Sender<(u16, Value)>);

/// How many connections may be open whose request is not complete. For one more, the
/// oldest is closed: real clients send theirs at once.
const MAX_READING: usize = 32;
/// How many there may be at all.
const MAX_OPEN: usize = 64;
/// How long a client may take to send its request, and again to read the answer.
const SERVE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Connections(Mutex<Open>);

#[derive(Default)]
struct Open {
    next: u64,
    count: usize,
    reading: BTreeMap<u64, TcpStream>,
}

/// One of [`Connections`], until this is dropped.
struct Connection {
    all: Arc<Connections>,
    number: u64,
}

impl Connections {
    fn lock(&self) -> MutexGuard<'_, Open> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` if there are too many.
    fn admit(self: &Arc<Self>, stream: &TcpStream) -> Option<Connection> {
        let handle = stream.try_clone().ok()?;
        let mut open = self.lock();
        if open.reading.len() >= MAX_READING
            && let Some((_, oldest)) = open.reading.pop_first()
        {
            // Whoever reads from it notices.
            let _ = oldest.shutdown(Shutdown::Both);
        }
        if open.count >= MAX_OPEN {
            return None;
        }
        let number = open.next;
        open.next += 1;
        open.count += 1;
        open.reading.insert(number, handle);
        Some(Connection {
            all: Arc::clone(self),
            number,
        })
    }
}

impl Connection {
    fn serve(&self, stream: TcpStream, requests: &mpsc::Sender<Received>) {
        let message = Message::read(&stream, Instant::now() + SERVE_TIMEOUT, false);
        self.all.lock().reading.remove(&self.number);
        let (status, body) = match message {
            Ok(message) => {
                let mut first = message.first_line.split(' ');
                let request = HttpRequest {
                    method: first.next().unwrap_or_default().into(),
                    path: first.next().unwrap_or_default().into(),
                    headers: message.headers,
                    body: message.body,
                };
                let (reply, answer) = mpsc::channel();
                if requests.send((request, reply)).is_err() {
                    return;
                }
                let Ok(answer) = answer.recv() else {
                    return;
                };
                answer
            }
            Err(e) => (400, json!({"error": e.to_string()})),
        };
        let body = body.to_string();
        let response = format!(
            "HTTP/1.1 {status} \r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        // If this fails, the client is gone.
        let deadline = Instant::now() + SERVE_TIMEOUT;
        let _ = write_within(&stream, response.as_bytes(), deadline, None);
        let _ = stream.shutdown(Shutdown::Write);
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut open = self.all.lock();
        open.count -= 1;
        open.reading.remove(&self.number);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn either_pipe_worker_can_fail_without_leaving_a_child() {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        let argv = ["/bin/sleep", "60"].map(String::from);
        for fail in [1, 2] {
            let mut count = 0;
            let mut child = None;
            let result = StdioPeer::spawn_with(&argv, &Secrets::new(), |pid, worker| {
                child = Pid::from_raw(pid as i32);
                count += 1;
                if count == fail {
                    return Err(io::Error::other("worker unavailable"));
                }
                thread::Builder::new().spawn(worker).map(drop)
            });
            assert_eq!(result.err().unwrap().to_string(), "worker unavailable");
            assert_eq!(count, fail);
            let flags = WaitIdOptions::EXITED | WaitIdOptions::NOHANG;
            assert!(matches!(
                waitid(WaitId::Pid(child.unwrap()), flags),
                Err(Errno::CHILD)
            ));
        }
    }

    #[test]
    fn clients_that_say_nothing_keep_nobody_waiting() {
        let server = HttpServer::bind(0).unwrap();
        let addr = server.addr().unwrap();
        // It runs until the process ends.
        thread::spawn(move || server.run(|request| (200, json!(request.body.len()))));
        // More than are kept, half of them in the middle of a request.
        let silent: Vec<_> = (0..3 * MAX_READING)
            .map(|n| {
                let mut stream = TcpStream::connect(addr).unwrap();
                if n % 2 == 0 {
                    // The server may have closed it already.
                    let _ = stream.write_all(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc");
                }
                stream
            })
            .collect();
        let url = LoopbackUrl::parse(&format!("http://{addr}/")).unwrap();
        let start = Instant::now();
        for _ in 0..5 {
            let answer = post(&url, None, &json!("four"), Duration::from_secs(4)).unwrap();
            assert_eq!(answer, 6);
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        // Control: those were really open all the time, except for the oldest ones.
        let last = silent.last().unwrap();
        last.set_nonblocking(true).unwrap();
        let error = (&mut &*last).read(&mut [0]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn who_reads_slowly_or_not_at_all_cannot_get_around_the_timeout() {
        const TIMEOUT: Duration = Duration::from_millis(500);
        let long = "x".repeat(16 << 20);
        // Takes a little now and then, so that no single wait is too long.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut taken = vec![0; 64 << 10];
            while stream.read(&mut taken).is_ok_and(|len| len > 0) {
                thread::sleep(Duration::from_millis(50));
            }
        });
        let url = LoopbackUrl::parse(&format!("http://{addr}/")).unwrap();
        let start = Instant::now();
        let error = post(&url, None, &json!(long), TIMEOUT).unwrap_err();
        assert!(
            matches!(error, PerformError::Unknown(_)),
            "it may have arrived"
        );
        assert!(start.elapsed() < 4 * TIMEOUT, "{:?}", start.elapsed());

        let run = |script: &str, params: Value| {
            let argv = ["/bin/sh", "-c", script].map(str::to_owned);
            let mut peer = StdioPeer::spawn(&argv, &Secrets::new()).unwrap();
            peer.request("m", params, TIMEOUT)
        };
        let start = Instant::now();
        assert!(run("exec sleep 5", json!(long)).is_err());
        assert!(start.elapsed() < 4 * TIMEOUT, "{:?}", start.elapsed());
        // Control: one that reads gets all of it.
        let answer = r#"read -r line; echo '{"id": 1, "result": 2}'; exec sleep 5"#;
        assert_eq!(run(answer, json!("short")).unwrap()["result"], 2);
    }

    #[test]
    fn a_process_gets_nothing_once_the_time_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let got = dir.path().join("got");
        let script =
            r#"while read -r line; do echo "$line" >> "$0"; echo '{"id": 2, "result": 1}'; done"#;
        let argv = ["/bin/sh", "-c", script, got.to_str().unwrap()].map(str::to_owned);
        let mut peer = StdioPeer::spawn(&argv, &Secrets::new()).unwrap();
        assert!(peer.request("late", json!({}), Duration::ZERO).is_err());
        // Control: the same process gets what is sent in time, and it is the first that it gets.
        peer.request("early", json!({}), Duration::from_secs(5))
            .unwrap();
        let got = std::fs::read_to_string(got).unwrap();
        assert_eq!(got.lines().count(), 1, "{got}");
        assert!(got.contains("early") && !got.contains("late"), "{got}");
    }

    #[test]
    fn connecting_writing_and_reading_share_one_timeout() {
        const PAUSE: Duration = Duration::from_millis(700);
        let long = json!("x".repeat(16 << 20));
        let post = |timeout| {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            // Pauses before it reads, which keeps the client writing, and before it answers.
            thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                thread::sleep(PAUSE);
                let (mut taken, mut buf) = (0, vec![0; 64 << 10]);
                loop {
                    let len = stream.read(&mut buf).unwrap_or(0);
                    taken += len;
                    if len == 0 || (taken > 16 << 20 && buf[len - 1] == b'"') {
                        break;
                    }
                }
                thread::sleep(PAUSE);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            });
            post(&LoopbackUrl::parse(&url).unwrap(), None, &long, timeout)
        };
        // Enough for either pause, but not for both.
        let late = post(Duration::from_millis(1100));
        assert!(matches!(late, Err(PerformError::Unknown(_))), "{late:?}");
        // Control: with enough time, it is answered.
        assert_eq!(post(Duration::from_secs(20)), Ok(json!({})));
    }

    #[test]
    fn a_process_that_nobody_asks_anything_cannot_fill_the_memory() {
        let dir = tempfile::tempdir().unwrap();
        let count = dir.path().join("count");
        let start = |message: &str| {
            let script = format!(
                r#"n=0; while [ $n -lt 1000 ]; do echo '{message}'; n=$((n+1)); echo $n >'{}'; done
                   read -r line; echo '{{"id": 1, "result": 2}}'; exec sleep 5"#,
                count.display()
            );
            let argv = ["/bin/sh", "-c", &script].map(str::to_owned);
            StdioPeer::spawn(&argv, &Secrets::new()).unwrap()
        };
        let written = || {
            let text = std::fs::read_to_string(&count).unwrap_or_default();
            text.trim().parse().unwrap_or(0)
        };
        let long = "x".repeat(1000);
        let limit = Duration::from_secs(30);
        // Answers that nobody has asked for: in the channel and the pipe is room for far
        // less than all of them, so the process has to wait.
        let mut peer = start(&format!(r#"{{"id": 7, "result": "{long}"}}"#));
        let (mut last, mut same) = (0, 0);
        let start_of_wait = Instant::now();
        while same < 10 {
            // It may have ended without writing anything.
            assert!(
                start_of_wait.elapsed() < limit,
                "it does not come to rest: {last}"
            );
            thread::sleep(Duration::from_millis(50));
            let now = written();
            same = if now > 0 && now == last { same + 1 } else { 0 };
            last = now;
        }
        assert!(last < 500, "{last}");
        // None was lost, and it goes on.
        assert_eq!(peer.request("m", json!({}), limit).unwrap()["result"], 2);
        assert_eq!(written(), 1000);
        drop(peer);

        // Notifications are of no interest, so they do not keep it from its work.
        std::fs::remove_file(&count).unwrap();
        let mut peer = start(&format!(r#"{{"method": "log", "p": "{long}"}}"#));
        let start = Instant::now();
        while written() < 1000 {
            assert!(start.elapsed() < limit, "{}", written());
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(peer.request("m", json!({}), limit).unwrap()["result"], 2);
    }

    #[test]
    fn what_a_process_has_started_ends_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let alive = dir.path().join("alive");
        // It has the streams of its parent, and says all the time that it is still there.
        let script = format!(
            r#"(while :; do echo x >>'{}'; sleep 0.02; done) & read -r line; exec sleep 60"#,
            alive.display()
        );
        let argv = ["/bin/sh", "-c", &script].map(String::from);
        let mut peer = StdioPeer::spawn(&argv, &Secrets::new()).unwrap();
        let written = || std::fs::metadata(&alive).map_or(0, |m| m.len());
        let start = Instant::now();
        while written() == 0 {
            assert!(start.elapsed() < Duration::from_secs(10));
            thread::sleep(Duration::from_millis(5));
        }
        let error = peer.request("m", json!({}), Duration::from_millis(100));
        assert!(matches!(error, Err(PerformError::Unknown(_))));
        // Control: running out of time alone does not end it.
        let before = written();
        let start = Instant::now();
        while written() == before {
            assert!(start.elapsed() < Duration::from_secs(10));
            thread::sleep(Duration::from_millis(5));
        }
        drop(peer);
        let left = written();
        thread::sleep(Duration::from_millis(300));
        assert_eq!(written(), left);
    }

    #[test]
    fn a_flood_of_other_responses_does_not_extend_the_deadline() {
        // Each of them is read before the next one can be waited for.
        let script = r#"read -r line; while :; do echo '{"id": "other", "result": 1}'; done"#;
        let argv = ["/bin/sh", "-c", script].map(String::from);
        let mut peer = StdioPeer::spawn(&argv, &Secrets::new()).unwrap();
        let start = Instant::now();
        let error = peer.request("m", json!({}), Duration::from_millis(200));
        assert!(matches!(error, Err(PerformError::Unknown(_))));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn lengths_of_others_neither_overflow_nor_have_a_sign() {
        let chunks = |chunks: &str| {
            let text = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}");
            read_http(text.as_bytes(), true)
        };
        assert_eq!(chunks("2\r\nab\r\n1\r\nc\r\n0\r\n\r\n").unwrap(), b"abc");
        chunks("2\r\nabc\r\n0\r\n\r\n").expect_err("there is more than it says");
        for more in [" ", "\t", "\r"] {
            let refused = chunks(&format!("1\r\na{more}\r\n0\r\n\r\n"));
            refused.expect_err("white space counts as well");
        }
        // It ends with an empty line, before which there can be trailers.
        assert_eq!(chunks("1\r\na\r\n0\r\nx: y\r\n\r\n").unwrap(), b"a");
        let many = format!("0\r\n{}\r\n", "x: y\r\n".repeat(101));
        for cut in ["0\r\n", "0\r\nx: y\r\n", "0\r\nx\r\n\r\n", &many] {
            chunks(cut).expect_err(cut);
        }
        // Added to the 2 bytes that are there, the first of these is 1, and so not too long.
        for size in [
            "ffffffffffffffff",
            "fffffffffffffffe",
            "400000",
            "+1",
            "-1",
            "",
        ] {
            let refused = chunks(&format!("2\r\nab\r\n{size}\r\nc\r\n0\r\n\r\n"));
            let error = refused.expect_err(size);
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{size}: {error}");
            assert!(!error.to_string().contains("cut off"), "{size}: {error}");
        }
        let sized = |len: &str| {
            let text = format!("POST / HTTP/1.1\r\nContent-Length: {len}\r\n\r\nabc");
            read_http(text.as_bytes(), false)
        };
        assert_eq!(sized("3").unwrap(), b"abc");
        for len in ["+3", "18446744073709551615", "18446744073709551616", "0x3"] {
            assert!(sized(len).is_err(), "{len}");
        }
    }

    #[test]
    fn only_urls_of_this_host_are_accepted() {
        for good in [
            "http://127.0.0.1:80/a?b",
            "http://localhost:1",
            "http://[::1]:9/",
        ] {
            LoopbackUrl::parse(good).unwrap();
        }
        for bad in [
            "https://127.0.0.1:1/",
            "http://192.0.2.1:80/",
            "http://example.com:80/",
            "http://localhost.example.com:80/",
            "http://127.0.0.1/",
            "http://127.0.0.1:1/a\r\nX: y",
        ] {
            assert!(LoopbackUrl::parse(bad).is_err(), "{bad}");
        }
    }

    /// Answer one connection with exactly `response`.
    fn server(response: &'static str) -> LoopbackUrl {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            Message::read(&stream, Instant::now() + SERVE_TIMEOUT, false).unwrap();
            stream.write_all(response.as_bytes()).unwrap();
        });
        LoopbackUrl::parse(&url).unwrap()
    }

    #[test]
    fn a_remote_cannot_have_its_token_shown_as_a_status() {
        const TOKEN: &str = "tok-0123456789";
        let post = |response| {
            let limit = Duration::from_secs(5);
            post(&server(response), Some(TOKEN), &json!({}), limit).unwrap_err()
        };
        for echo in [
            "HTTP/1.1 tok-0123456789 x\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 400tok-0123456789 x\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 500tok-0123456789 x\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 500 x\r\nContent-Length: tok-0123456789\r\n\r\n",
            "HTTP/1.1 200 x\r\nContent-Length: 14\r\n\r\ntok-0123456789",
            "tok-0123456789\r\n\r\n",
        ] {
            let error = post(echo);
            assert!(!format!("{error:?}").contains(TOKEN), "{error:?}");
            // Nobody knows what a remote has done that answers like this.
            assert!(!matches!(error, PerformError::Refused(_)), "{error:?}");
        }
        let denied = post("HTTP/1.1 400 tok-0123456789\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(denied, PerformError::Refused("HTTP status 400".into()));
    }

    #[test]
    fn whether_a_request_had_an_effect_is_told_apart() {
        let post = |url: &LoopbackUrl| post(url, None, &json!({}), Duration::from_secs(5));
        let json = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(post(&server(json)), Ok(json!({})));
        let chunked =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n[\r\n2\r\n1]\r\n0\r\n\r\n";
        assert_eq!(post(&server(chunked)), Ok(json!([1])));

        // Nobody listens there, so nobody has got it.
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", free.local_addr().unwrap());
        drop(free);
        let nobody = post(&LoopbackUrl::parse(&url).unwrap());
        assert!(matches!(nobody, Err(PerformError::Refused(_))));
        let denied = post(&server("HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n"));
        assert!(matches!(denied, Err(PerformError::Refused(_))));

        // Controls: an older version, and no reason.
        let denied = post(&server("HTTP/1.0 403\r\nContent-Length: 0\r\n\r\n"));
        assert!(matches!(denied, Err(PerformError::Refused(_))));

        // These may have done it before they failed.
        for broken in [
            "",
            "HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{]",
            // Whatever these are, they are not HTTP.
            "garbage 400 failure\r\nContent-Length: 0\r\n\r\n",
            "garbage 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1. 400 No\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1  400 No\r\nContent-Length: 0\r\n\r\n",
        ] {
            let result = post(&server(broken));
            assert!(matches!(result, Err(PerformError::Unknown(_))), "{broken}");
        }
    }
}
