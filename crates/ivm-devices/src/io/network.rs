// SPDX-License-Identifier: Apache-2.0
//! Connections to destinations that the host has named, and to no others.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::thread;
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

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// For all of a transfer. The guest is stopped meanwhile, so it had better come back.
const TRANSFER_TIMEOUT: Duration = Duration::from_millis(200);
/// How long to wait before looking again whether the peer has made room.
const RETRY: Duration = Duration::from_micros(200);
const MAX_CONNECTIONS: usize = 16;
const MAX_NAME: usize = 128;

/// Where a machine may connect to. There are no names to look up: the guest says which
/// destination it means, and the host knows where that is.
#[derive(Clone)]
pub struct Destination {
    pub address: SocketAddr,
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
        }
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
        if self.connections.len() >= MAX_CONNECTIONS {
            return refuse(RefusalCode::ResourceLimit, "there are too many connections");
        }
        // Before anything is charged.
        if is_over() || time_until(deadline, CONNECT_TIMEOUT).is_none() {
            return Err(no_time());
        }
        // With a clock before 1970, every grant counts as expired.
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(u64::MAX, |t| t.as_secs());
        let cost = destination.cost_micro_usd;
        self.ledger
            .authorize(
                &self.jti,
                &format!("net.{name}"),
                Reversibility::Irreversible,
                cost,
                now,
            )
            .map_err(|e| ActionableRefusal::from(&e))?;
        let cap = Instant::now() + CONNECT_TIMEOUT;
        let end = deadline.map_or(cap, |run| run.min(cap));
        // The charge stands even if cancellation interrupts the connection attempt.
        let stream = connect_within(destination.address, end, is_over)
            .map_err(|e| ActionableRefusal::new(RefusalCode::ExternalFailure, e.to_string()))?;
        let id = self.next;
        self.next = id.wrapping_add(1);
        self.connections.insert(
            id,
            Connection {
                stream: BufReader::new(stream),
                policy: destination.media.clone(),
                scope: format!("net.{name}"),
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
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(u64::MAX, |d| d.as_secs());
        if is_over() {
            return Err(no_time());
        }
        self.ledger
            .authorize(&self.jti, &c.scope, Reversibility::Irreversible, 0, now)
            .map_err(|e| ActionableRefusal::from(&e))?;
        // Nothing was sent yet, so the connection stays as it is.
        if is_over() {
            return Err(no_time());
        }
        let end = transfer_end(Instant::now(), deadline)?;
        let pending = window[window.len() - keep..].to_vec();
        if let Err(e) = write_within(c.stream.get_mut(), &contents, end, is_over) {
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
        if max == 0 {
            return Ok(Vec::new());
        }
        let receive_end = transfer_end(Instant::now(), deadline)?;
        if is_over() {
            return Err(no_time());
        }
        if !c.ready.is_empty() {
            return Ok(c.ready.drain(..max.min(c.ready.len())).collect());
        }
        let mut data = vec![0; max];
        match read_within(
            &mut c.stream,
            &mut data,
            Some(receive_end),
            is_over,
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

/// Start one connection and wait in short slices so cancellation can interrupt the wait.
fn connect_within(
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
    let remaining = || {
        let left = end.saturating_duration_since(Instant::now());
        if is_over() || left.is_zero() {
            return Err(io::Error::from(ErrorKind::TimedOut));
        }
        Ok(left)
    };
    remaining()?;
    match net::connect(&stream, &address) {
        Ok(()) => {}
        Err(Errno::INPROGRESS) => {
            let mut fds = [PollFd::new(&stream, PollFlags::OUT)];
            loop {
                let slice = remaining()?.min(Duration::from_millis(10));
                let timeout = Timespec::try_from(slice).expect("at most ten milliseconds");
                match poll(&mut fds, Some(&timeout)) {
                    Ok(0) | Err(Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                    Ok(_) => {
                        if let Some(error) = stream.take_error()? {
                            return Err(error);
                        }
                        if !fds[0].revents().contains(PollFlags::OUT) {
                            return Err(ErrorKind::NotConnected.into());
                        }
                        break;
                    }
                }
            }
        }
        Err(error) => return Err(error.into()),
    }
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(TRANSFER_TIMEOUT))?;
    remaining()?;
    Ok(stream)
}

// A failed timeout update consumes no bytes. Every retry must install its own limit.
fn read_within(
    stream: &mut BufReader<TcpStream>,
    data: &mut [u8],
    deadline: Option<Instant>,
    is_over: &dyn Fn() -> bool,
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
                thread::sleep(RETRY.min(end.saturating_duration_since(Instant::now())));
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
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let result = write_until(stream, data, end, is_over);
    result.and(stream.set_nonblocking(false))
}

/// Write all of `data` to something that never waits, before `end`. Nothing is written after
/// that, and what was only complete by then has failed as well: this thread can have been
/// suspended at any point.
fn write_until(
    to: &mut impl Write,
    mut data: &[u8],
    end: Instant,
    is_over: &dyn Fn() -> bool,
) -> io::Result<()> {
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
            Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(RETRY),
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
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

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
    fn receive_installs_the_remaining_timeout_before_consuming_bytes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream =
            BufReader::new(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(b"x").unwrap();
        let mut data = [0];
        let allowance = Duration::from_millis(100);
        let end = Instant::now() + allowance;
        let failed = read_within(&mut stream, &mut data, Some(end), &|| false, |_, limit| {
            let limit = limit.unwrap();
            assert!(limit <= allowance && limit >= end.saturating_duration_since(Instant::now()));
            Err(ErrorKind::InvalidInput.into())
        });
        assert_eq!(
            failed.unwrap_err().refusal_code,
            RefusalCode::ExternalFailure
        );
        assert_eq!(data, [0]);
        let got = read_within(&mut stream, &mut data, None, &|| false, |socket, limit| {
            assert_eq!(limit, Some(TRANSFER_TIMEOUT));
            socket.set_read_timeout(limit)
        });
        assert_eq!(got.unwrap().unwrap(), 1);
        assert_eq!(data, *b"x");
        drop(peer);
        let eof = read_within(
            &mut stream,
            &mut data,
            None,
            &|| false,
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
            write_within(&mut stream, b"late", end, &|| false)
                .unwrap_err()
                .kind(),
            ErrorKind::TimedOut
        );
        let next = transfer_end(Instant::now(), None).unwrap();
        write_within(&mut stream, b"live", next, &|| false).unwrap();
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
        let result = write_until(&mut peer, b"abcd", end, &|| checked.replace(true));
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(peer.taken, b"ab");
        write_until(&mut peer, b"cd", end, &|| false).unwrap();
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
            let result = write_until(&mut peer, b"all of it", Instant::now() + limit, &|| false);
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
