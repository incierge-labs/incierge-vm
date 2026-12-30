// SPDX-License-Identifier: Apache-2.0
//! Connections to destinations that the host has named, and to no others.

mod dns;
use ivm_proto::backend::EndpointAddress;
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ivm_proto::bus::{Device, Function};
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{ActionableRefusal, RefusalCode, Reversibility, WagLedger};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, FdFlags, fcntl_setfd};
use rustix::net::{self, AddressFamily, SocketType};

use crate::blobs::Shelf;
use crate::bus::{BusDevice, Context, Refusable, invalid, refuse, time_until};
use crate::egress::MediaPolicy;
use crate::secret::{Secret, redact};

/// Resolve once, without a cached answer or local override. Reject the whole
/// answer if any address is local. Callers must connect to this socket address.
pub fn resolve_public(host: &str, port: u16, end: Instant) -> Refusable<SocketAddr> {
    let endpoint = EndpointAddress::Dns {
        host: host.into(),
        port,
        ttl: Duration::ZERO,
        allow_local: false,
    };
    dns::Dns::default().address(host, &endpoint, end, false, &|| false)
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Absolute cap for a bounded transfer on a synchronous host.
const TRANSFER_TIMEOUT: Duration = Duration::from_millis(200);
/// Check cancellation between poll calls on a synchronous host.
const SLICE: Duration = Duration::from_millis(5);
const MAX_CONNECTIONS: usize = 16;
const MAX_NAME: usize = 128;

/// The guest selects a host-defined service. Its grant covers neither
/// choosing addresses nor changing the resolver's local address policy.
#[derive(Clone)]
pub struct Destination {
    pub address: EndpointAddress,
    /// Charged for each connection.
    pub cost_micro_usd: u64,
    pub media: MediaPolicy,
}

/// [`Device::Network`]. A connection to the destination `a` takes a grant for the scope
/// `net.a`, which has to permit what cannot be undone, as nobody can take back what was
/// sent.
pub struct Network {
    ledger: WagLedger,
    jti: String,
    destinations: BTreeMap<String, Destination>,
    /// Of the host, which must not get out.
    secrets: Vec<Secret>,
    shelf: Shelf,
    connections: BTreeMap<u32, Connection>,
    next: u32,
    dns: dns::Dns,
    polling: bool,
    connecting: BTreeMap<String, (Instant, TcpStream)>,
}

struct Connection {
    stream: BufReader<TcpStream>,
    policy: MediaPolicy,
    scope: String,
    sent: Vec<u8>,
    // Keep the raw suffix for matching overlapping credentials, and a
    // separate masked copy for bytes already known to be sensitive.
    incoming: Vec<u8>,
    masked: Vec<u8>,
    ready: Vec<u8>,
}

impl Network {
    pub fn new(
        ledger: WagLedger,
        jti: impl Into<String>,
        destinations: BTreeMap<String, Destination>,
        secrets: Vec<Secret>,
        shelf: Shelf,
    ) -> Self {
        Self {
            ledger,
            jti: jti.into(),
            destinations,
            secrets,
            shelf,
            connections: BTreeMap::new(),
            next: 1,
            dns: dns::Dns::default(),
            polling: false,
            connecting: BTreeMap::new(),
        }
    }

    /// Yield to the guest while waiting for DNS or socket readiness.
    /// A partially sent message finishes within the original transfer window.
    /// A later request for the same service finishes its connection attempt.
    pub fn polling(mut self) -> Self {
        self.polling = true;
        self
    }

    /// Supply the host resolver. It never receives guest bytes.
    pub fn with_resolver(
        mut self,
        resolver: impl Fn(&str) -> io::Result<Vec<std::net::IpAddr>> + Send + Sync + 'static,
    ) -> Self {
        self.dns.set_resolver(resolver);
        self
    }

    fn connect(
        &mut self,
        name: &str,
        deadline: Option<Instant>,
        is_over: &dyn Fn() -> bool,
    ) -> Refusable<Vec<u8>> {
        let Some(destination) = self.destinations.get(name) else {
            return refuse(RefusalCode::ScopeDenied, "there is no such destination");
        };
        let cap = Instant::now() + CONNECT_TIMEOUT;
        let end = deadline.map_or(cap, |run| run.min(cap));
        if is_over() || time_until(Some(end), CONNECT_TIMEOUT).is_none() {
            self.connecting.remove(name);
            return Err(no_time());
        }
        let external =
            |e: io::Error| ActionableRefusal::new(RefusalCode::ExternalFailure, e.to_string());
        let scope = format!("net.{name}");
        let check = || {
            self.ledger
                .status(&self.jti)
                .and_then(|status| {
                    status.check_usable(now_unix())?;
                    status
                        .grant
                        .check_permits(&scope, Reversibility::Irreversible)
                })
                .map_err(|e| ActionableRefusal::from(&e))
        };
        let (end, stream) = if let Some((started_end, stream)) = self.connecting.remove(name) {
            // A different call, possibly after the grant expired.
            check()?;
            (started_end.min(end), stream)
        } else {
            self.connecting
                .retain(|_, (until, _)| *until > Instant::now());
            if self.connections.len() + self.connecting.len() >= MAX_CONNECTIONS {
                return refuse(RefusalCode::ResourceLimit, "there are too many connections");
            }
            if matches!(destination.address, EndpointAddress::Dns { .. }) {
                check()?;
            }
            let address =
                self.dns
                    .address(name, &destination.address, end, self.polling, is_over)?;
            if is_over() || Instant::now() >= end {
                return Err(no_time());
            }
            // Charge once, immediately before starting the irreversible action.
            self.ledger
                .authorize(
                    &self.jti,
                    &scope,
                    Reversibility::Irreversible,
                    destination.cost_micro_usd,
                    now_unix(),
                )
                .map_err(|e| ActionableRefusal::from(&e))?;
            let stream = start_connect(address, end, is_over).map_err(external)?;
            (end, stream)
        };
        if !connected(&stream, end, self.polling, is_over).map_err(external)? {
            self.connecting.insert(name.to_owned(), (end, stream));
            return refuse(RefusalCode::InProgress, "connection awaiting readiness");
        }
        let id = self.next;
        self.next = id.wrapping_add(1);
        self.connections.insert(
            id,
            Connection {
                stream: BufReader::new(stream),
                policy: destination.media.clone(),
                scope,
                sent: vec![],
                incoming: vec![],
                masked: vec![],
                ready: vec![],
            },
        );
        Ok(Writer::new().u32(id).finish())
    }

    fn send(
        &mut self,
        id: u32,
        from: &mut Reader<'_>,
        deadline: Option<Instant>,
        is_over: &dyn Fn() -> bool,
    ) -> Refusable<Vec<u8>> {
        let (media, contents) = self.shelf.contents(from)?;
        std::mem::replace(from, Reader::new(&[])).finish()?;
        let c = connection(&mut self.connections, id)?;
        c.policy
            .check(&media, &contents, self.secrets.iter())
            .map_err(|why| ActionableRefusal::new(RefusalCode::MediaDenied, why))?;
        let mut window = c.sent.clone();
        window.extend_from_slice(&contents);
        if crate::secret::is_exposed(&window, self.secrets.iter()) {
            return refuse(RefusalCode::MediaDenied, "credential across sends");
        }
        let keep = self
            .secrets
            .iter()
            .map(|s| s.pending(&window))
            .max()
            .unwrap_or(0);
        let now = now_unix();
        let end = transfer_end(Instant::now(), deadline)?;
        if is_over() || Instant::now() >= end {
            return Err(no_time());
        }
        self.ledger
            .authorize(&self.jti, &c.scope, Reversibility::Irreversible, 0, now)
            .map_err(|e| ActionableRefusal::from(&e))?;
        // Nothing was sent yet, so the connection stays as it is.
        if is_over() || Instant::now() >= end {
            return Err(no_time());
        }
        let pending = window[window.len() - keep..].to_vec();
        if let Err(e) = write_within(c.stream.get_mut(), &contents, end, is_over, self.polling) {
            if e.kind() == ErrorKind::WouldBlock {
                return refuse(RefusalCode::InProgress, "waiting for send space");
            }
            // Part of it may have been sent, so what follows would make no sense.
            self.connections.remove(&id);
            return refuse(RefusalCode::OutcomeUnknown, e.to_string());
        }
        c.sent = pending;
        Ok(Vec::new())
    }

    fn receive(
        &mut self,
        id: u32,
        max: usize,
        deadline: Option<Instant>,
        is_over: &dyn Fn() -> bool,
    ) -> Refusable<Vec<u8>> {
        let c = connection(&mut self.connections, id)?;
        let receive_end = transfer_end(Instant::now(), deadline)?;
        if is_over() {
            return Err(no_time());
        }
        if max == 0 || !c.ready.is_empty() {
            return Ok(c.ready.drain(..max.min(c.ready.len())).collect());
        }
        let mut data = vec![0; max];
        match read_within(
            &mut c.stream,
            &mut data,
            Some(receive_end),
            is_over,
            self.polling,
            TcpStream::set_read_timeout,
        )? {
            Ok(len) => {
                c.incoming.extend_from_slice(&data[..len]);
                let keep = if len == 0 {
                    0
                } else {
                    self.secrets
                        .iter()
                        .map(|s| s.pending(&c.incoming))
                        .max()
                        .unwrap_or(0)
                };
                let end = c.incoming.len() - keep;
                let mut safe = c.incoming.clone();
                redact(&mut safe, self.secrets.iter());
                for (byte, prior) in safe.iter_mut().zip(&c.masked) {
                    if *prior == b'*' {
                        *byte = b'*';
                    }
                }
                c.ready.extend(safe.drain(..end));
                c.masked = safe;
                c.incoming.drain(..end);
                if is_over() || Instant::now() >= receive_end {
                    return Err(no_time());
                }
                if len > 0 && c.ready.is_empty() {
                    return refuse(
                        RefusalCode::InProgress,
                        "waiting for the end of a possible credential",
                    );
                }
                Ok(c.ready.drain(..max.min(c.ready.len())).collect())
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                refuse(RefusalCode::InProgress, "nothing has arrived yet")
            }
            Err(e) => {
                self.connections.remove(&id);
                refuse(RefusalCode::ExternalFailure, e.to_string())
            }
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |t| t.as_secs())
}

fn remaining(end: Instant, is_over: &dyn Fn() -> bool) -> io::Result<Duration> {
    let left = end.saturating_duration_since(Instant::now());
    if is_over() || left.is_zero() {
        return Err(ErrorKind::TimedOut.into());
    }
    Ok(left)
}

fn ready(stream: &TcpStream, flags: PollFlags, wait: Duration) -> io::Result<bool> {
    let mut fds = [PollFd::new(stream, flags)];
    let timeout = Timespec::try_from(wait).expect("at most five milliseconds");
    match poll(&mut fds, Some(&timeout)) {
        Ok(0) | Err(Errno::INTR) => Ok(false),
        Err(error) => Err(error.into()),
        Ok(_) => Ok(true),
    }
}

fn start_connect(
    address: SocketAddr,
    end: Instant,
    is_over: &dyn Fn() -> bool,
) -> io::Result<TcpStream> {
    let family = match address {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = net::socket(family, SocketType::STREAM, None)?;
    fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
    #[cfg(target_vendor = "apple")]
    net::sockopt::set_socket_nosigpipe(&fd, true)?;
    let stream = TcpStream::from(fd);
    stream.set_nonblocking(true)?;
    remaining(end, is_over)?;
    match net::connect(&stream, &address) {
        Ok(()) | Err(Errno::INPROGRESS) => Ok(stream),
        Err(error) => Err(error.into()),
    }
}

fn connected(
    stream: &TcpStream,
    end: Instant,
    polling: bool,
    is_over: &dyn Fn() -> bool,
) -> io::Result<bool> {
    loop {
        let left = remaining(end, is_over)?;
        let slice = if polling {
            Duration::ZERO
        } else {
            left.min(SLICE)
        };
        if ready(stream, PollFlags::OUT, slice)? {
            if let Some(error) = stream.take_error()? {
                return Err(error);
            }
            stream.peer_addr()?;
            stream.set_nodelay(true)?;
            remaining(end, is_over)?;
            return Ok(true);
        }
        if polling {
            remaining(end, is_over)?;
            return Ok(false);
        }
    }
}

// A failed timeout update consumes no bytes. Every retry must install its own limit.
fn read_within(
    stream: &mut BufReader<TcpStream>,
    data: &mut [u8],
    deadline: Option<Instant>,
    is_over: &dyn Fn() -> bool,
    polling: bool,
    install: impl FnOnce(&TcpStream, Option<Duration>) -> io::Result<()>,
) -> Refusable<io::Result<usize>> {
    let start = Instant::now();
    let end = transfer_end(start, deadline)?;
    let socket = stream.get_ref();
    install(socket, Some(end - start))
        .and_then(|()| socket.set_nonblocking(true))
        .map_err(|e| ActionableRefusal::new(RefusalCode::ExternalFailure, e.to_string()))?;
    // A relative socket timeout alone would grant setup time a second time.
    // Leave bytes buffered for the next request if this one runs out of time.
    while !is_over() && Instant::now() < end {
        match stream.fill_buf() {
            Ok(bytes) => {
                let n = data.len().min(bytes.len());
                if is_over() || Instant::now() >= end {
                    return Err(no_time());
                }
                data[..n].copy_from_slice(&bytes[..n]);
                stream.consume(n);
                return Ok(Ok(n));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if polling {
                    return Ok(Err(e));
                }
                let slice = SLICE.min(end.saturating_duration_since(Instant::now()));
                if let Err(e) = ready(stream.get_ref(), PollFlags::IN, slice) {
                    return Ok(Err(e));
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Ok(Err(e)),
        }
    }
    Err(no_time())
}

/// Cap the transfer once. Scheduling delays and socket setup consume the same window.
fn transfer_end(start: Instant, deadline: Option<Instant>) -> Refusable<Instant> {
    let cap = start + TRANSFER_TIMEOUT;
    let end = deadline.map_or(cap, |run| run.min(cap));
    (start < end).then_some(end).ok_or_else(no_time)
}

/// Socket timeouts restart whenever the peer takes a few bytes.
fn write_within(
    stream: &mut TcpStream,
    data: &[u8],
    end: Instant,
    is_over: &dyn Fn() -> bool,
    polling: bool,
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    write_until(stream, data, end, is_over, |stream, sent| {
        // A caller retry would duplicate a prefix already on the wire. Once
        // started, poll only for the unsent suffix under the same deadline.
        if polling && !sent {
            return Err(ErrorKind::WouldBlock.into());
        }
        let slice = remaining(end, is_over)?.min(SLICE);
        ready(stream, PollFlags::OUT, slice).map(drop)
    })
}

/// Write all of `data` to something that never waits, before `end`. Nothing is written after
/// that, and what was only complete by then has failed as well: this thread can have been
/// suspended at any point.
fn write_until<W: Write>(
    to: &mut W,
    mut data: &[u8],
    end: Instant,
    is_over: &dyn Fn() -> bool,
    wait: impl Fn(&W, bool) -> io::Result<()>,
) -> io::Result<()> {
    let initial = data.len();
    let check_time = || {
        if is_over() || Instant::now() >= end {
            return Err(io::Error::from(ErrorKind::TimedOut));
        }
        Ok(())
    };
    while !data.is_empty() {
        check_time()?;
        match to.write(data) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(len) => data = &data[len..],
            Err(e) if e.kind() == ErrorKind::WouldBlock => wait(to, data.len() != initial)?,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    check_time()
}

/// The run of the guest is over, and nothing was done. It can ask again when it goes on.
fn no_time() -> ActionableRefusal {
    ActionableRefusal::new(RefusalCode::InProgress, "there is no time left in this run")
}

/// Nobody can take back a connection, or what was sent over it.
fn check_may_act(context: &Context<'_>) -> Refusable<()> {
    if !context.identity.branch.may_act_irreversibly() {
        let why = "what a branch sends could be sent by another one, too";
        return refuse(RefusalCode::UncommittedBranch, why);
    }
    Ok(())
}

fn connection(connections: &mut BTreeMap<u32, Connection>, id: u32) -> Refusable<&mut Connection> {
    let missing = || ActionableRefusal::new(RefusalCode::NotFound, "there is no such connection");
    connections.get_mut(&id).ok_or_else(missing)
}

impl BusDevice for Network {
    fn device(&self) -> Device {
        Device::Network
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        self.call_while(function, body, context, &|| false)
    }

    fn call_while(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
        is_over: &dyn Fn() -> bool,
    ) -> Refusable<Vec<u8>> {
        let mut from = Reader::new(body);
        match function {
            Function::NetworkConnect => {
                let name = from.text(MAX_NAME)?;
                from.finish()?;
                check_may_act(context)?;
                self.connect(name, context.deadline, is_over)
            }
            Function::NetworkSend => {
                let id = from.u32()?;
                check_may_act(context)?;
                self.send(id, &mut from, context.deadline, is_over)
            }
            Function::NetworkReceive => {
                let (id, max) = (from.u32()?, from.u32()?);
                from.finish()?;
                if context.reply_space == 0 {
                    return refuse(RefusalCode::ResourceLimit, "no room for network reply");
                }
                self.receive(
                    id,
                    (max as usize).min(ivm_proto::bus::MAX_DATA.min(context.reply_space)),
                    context.deadline,
                    is_over,
                )
            }
            Function::NetworkClose => {
                let id = from.u32()?;
                from.finish()?;
                let c = connection(&mut self.connections, id)?;
                if is_over() {
                    return Err(no_time());
                }
                let _ = c.stream.get_ref().shutdown(Shutdown::Both);
                self.connections.remove(&id);
                Ok(Vec::new())
            }
            _ => invalid("this device has no such function"),
        }
    }

    /// A copy of a machine must not go on with the connections of the original.
    fn reset(&mut self) {
        self.connections.clear();
        self.connecting.clear();
        self.dns.reset();
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::thread;

    use super::*;

    /// Takes up to `most` bytes at a time, and is suspended for `pause` after each.
    struct Peer {
        most: usize,
        pause: Duration,
        taken: Vec<u8>,
    }

    impl Write for Peer {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let len = data.len().min(self.most);
            self.taken.extend(&data[..len]);
            thread::sleep(self.pause);
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn polling_finishes_a_partial_send_once_and_keeps_the_socket_open() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        stream.set_nodelay(true).unwrap();
        net::sockopt::set_socket_send_buffer_size(&stream, 16 << 10).unwrap();
        let bytes: Vec<_> = (0..=255).cycle().take(1 << 20).collect();
        let reader = thread::spawn(move || {
            let mut first = [0];
            peer.read_exact(&mut first).unwrap();
            // Let the initial prefix fill the socket before accepting the suffix.
            thread::sleep(Duration::from_millis(10));
            let mut got = first.to_vec();
            peer.read_to_end(&mut got).unwrap();
            got
        });
        let end = Instant::now() + TRANSFER_TIMEOUT;
        write_within(&mut stream, &bytes, end, &|| false, true).unwrap();
        while let Err(e) = write_within(&mut stream, b"next", end, &|| false, true) {
            assert_eq!(e.kind(), ErrorKind::WouldBlock);
            thread::yield_now();
        }
        stream.shutdown(Shutdown::Write).unwrap();
        let got = reader.join().unwrap();
        assert_eq!(got.len(), bytes.len() + 4);
        assert_eq!(&got[..bytes.len()], bytes);
        assert_eq!(&got[bytes.len()..], b"next");
    }

    #[test]
    fn polling_never_restarts_the_deadline_or_replays_a_partial_send() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        net::sockopt::set_socket_send_buffer_size(&stream, 4096).unwrap();
        net::sockopt::set_socket_recv_buffer_size(&peer, 4096).unwrap();
        let bytes = vec![1; 4 << 20];
        let end = Instant::now() + Duration::from_millis(35);
        let err = write_within(&mut stream, &bytes, end, &|| false, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(Instant::now() >= end);
        stream.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        peer.read_to_end(&mut got).unwrap();
        assert!(!got.is_empty() && got.len() < bytes.len());
        assert_eq!(got, &bytes[..got.len()]);
    }

    #[test]
    fn stalled_socket_honors_the_shared_transfer_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        net::sockopt::set_socket_send_buffer_size(&stream, 4096).unwrap();
        net::sockopt::set_socket_recv_buffer_size(&peer, 4096).unwrap();
        let limit = Duration::from_millis(35);
        let start = Instant::now();
        write_within(
            &mut stream,
            b"ok",
            start + TRANSFER_TIMEOUT,
            &|| false,
            false,
        )
        .unwrap();
        let mut got = [0; 2];
        peer.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ok");
        let bytes = vec![1; 4 << 20];
        let start = Instant::now();
        let send = write_within(&mut stream, &bytes, start + limit, &|| false, false);
        assert_eq!(send.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!((limit..TRANSFER_TIMEOUT).contains(&start.elapsed()));
        let start = Instant::now();
        let read = read_within(
            &mut BufReader::new(stream),
            &mut got,
            Some(start + limit),
            &|| false,
            false,
            TcpStream::set_read_timeout,
        );
        assert_eq!(read.unwrap_err().refusal_code, RefusalCode::InProgress);
        assert!((limit..TRANSFER_TIMEOUT).contains(&start.elapsed()));
        assert_eq!(&got, b"ok");
    }

    #[test]
    fn receive_installs_the_remaining_timeout_before_consuming_bytes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream =
            BufReader::new(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(b"x").unwrap();
        let mut data = [0];
        let allowance = Duration::from_millis(100);
        let end = Instant::now() + allowance;
        let failed = read_within(
            &mut stream,
            &mut data,
            Some(end),
            &|| false,
            false,
            |_, limit| {
                let limit = limit.unwrap();
                assert!(
                    limit <= allowance && limit >= end.saturating_duration_since(Instant::now())
                );
                Err(ErrorKind::InvalidInput.into())
            },
        );
        assert_eq!(
            failed.unwrap_err().refusal_code,
            RefusalCode::ExternalFailure
        );
        assert_eq!(data, [0]);
        let got = read_within(
            &mut stream,
            &mut data,
            None,
            &|| false,
            false,
            |socket, limit| {
                assert_eq!(limit, Some(TRANSFER_TIMEOUT));
                socket.set_read_timeout(limit)
            },
        );
        assert_eq!(got.unwrap().unwrap(), 1);
        assert_eq!(data, *b"x");
        drop(peer);
        let eof = read_within(
            &mut stream,
            &mut data,
            None,
            &|| false,
            false,
            TcpStream::set_read_timeout,
        );
        assert_eq!(eof.unwrap().unwrap(), 0);
    }

    #[test]
    fn a_partial_setup_delay_does_not_grant_a_second_receive_window() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream =
            BufReader::new(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        let (mut peer, _) = listener.accept().unwrap();
        let mut data = [0];
        let end = Instant::now() + Duration::from_millis(100);
        let sender = thread::spawn(move || {
            thread::sleep(
                (end + Duration::from_millis(40)).saturating_duration_since(Instant::now()),
            );
            peer.write_all(b"x").unwrap();
        });
        let late = read_within(
            &mut stream,
            &mut data,
            Some(end),
            &|| false,
            false,
            |socket, limit| {
                socket.set_read_timeout(limit)?;
                thread::sleep(Duration::from_millis(80));
                Ok(())
            },
        );
        sender.join().unwrap();
        assert_eq!(late.unwrap_err().refusal_code, RefusalCode::InProgress);
        assert_eq!(data, [0]);
        assert_eq!(
            read_within(
                &mut stream,
                &mut data,
                None,
                &|| false,
                false,
                TcpStream::set_read_timeout
            )
            .unwrap()
            .unwrap(),
            1
        );
        assert_eq!(data, *b"x");
    }

    #[test]
    fn delayed_socket_setup_cannot_restart_the_run_window() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        // The thread selected a still-live deadline, then resumed after it.
        let deadline = Instant::now();
        let start = deadline - TRANSFER_TIMEOUT / 2;
        let end = transfer_end(start, Some(deadline)).unwrap();
        assert_eq!(end, deadline);
        assert_eq!(transfer_end(start, None).unwrap(), start + TRANSFER_TIMEOUT);
        assert_eq!(
            transfer_end(start, Some(deadline + TRANSFER_TIMEOUT)).unwrap(),
            start + TRANSFER_TIMEOUT
        );
        assert_eq!(
            transfer_end(deadline, Some(deadline))
                .unwrap_err()
                .refusal_code,
            RefusalCode::InProgress
        );
        assert_eq!(
            write_within(&mut stream, b"late", end, &|| false, false)
                .unwrap_err()
                .kind(),
            ErrorKind::TimedOut
        );
        let next = transfer_end(Instant::now(), None).unwrap();
        write_within(&mut stream, b"live", next, &|| false, false).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"live");
    }

    #[test]
    fn cancellation_stops_a_partial_write_before_the_next_chunk() {
        let mut peer = Peer {
            most: 2,
            pause: Duration::ZERO,
            taken: Vec::new(),
        };
        let checked = std::cell::Cell::new(false);
        let end = Instant::now() + Duration::from_secs(10);
        let result = write_until(
            &mut peer,
            b"abcd",
            end,
            &|| checked.replace(true),
            |_, _| unreachable!(),
        );
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(peer.taken, b"ab");
        write_until(&mut peer, b"cd", end, &|| false, |_, _| unreachable!()).unwrap();
        assert_eq!(peer.taken, b"abcd");
    }

    #[test]
    fn nothing_is_sent_or_has_succeeded_after_the_deadline() {
        const LIMIT: Duration = Duration::from_millis(100);
        let send = |most, pause, limit| {
            let mut peer = Peer {
                most,
                pause,
                taken: Vec::new(),
            };
            let result = write_until(
                &mut peer,
                b"all of it",
                Instant::now() + limit,
                &|| false,
                |_, _| unreachable!(),
            );
            (result.map_err(|e| e.kind()), peer.taken)
        };
        // The rest would fit into the next write, which comes too late.
        let (result, taken) = send(8, 2 * LIMIT, LIMIT);
        assert_eq!(
            (result, &taken[..]),
            (Err(ErrorKind::TimedOut), &b"all of i"[..])
        );
        // The only write is complete too late.
        let (result, _) = send(9, 2 * LIMIT, LIMIT);
        assert_eq!(result, Err(ErrorKind::TimedOut));
        // Control: in time, all of it is sent, in however many parts.
        for most in [1, 8, 9] {
            let (result, taken) = send(most, Duration::ZERO, Duration::from_secs(60));
            assert_eq!((result, &taken[..]), (Ok(()), &b"all of it"[..]));
        }
    }
}
