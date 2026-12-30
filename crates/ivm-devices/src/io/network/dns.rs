// SPDX-License-Identifier: Apache-2.0
//! Host-only resolver. A late answer can never open a socket. At most one
//! lookup per destination, four per Network and sixteen per process.
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

use super::no_time;
use crate::bus::{Refusable, refuse};
use ivm_proto::{ActionableRefusal, RefusalCode, backend::EndpointAddress};

type Resolver = dyn Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync;
type Answer = (Instant, io::Result<Vec<IpAddr>>);
const PER_NETWORK: usize = 4;
const PER_PROCESS: usize = 16;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Lookup {
    deadline: Instant,
    cancelled: bool,
    rx: mpsc::Receiver<Answer>,
}

impl Lookup {
    // Only discard an obsolete lookup once the resolver has finished.
    fn reap(&self) -> bool {
        (self.cancelled || self.deadline <= Instant::now())
            && !matches!(self.rx.try_recv(), Err(mpsc::TryRecvError::Empty))
    }
}

enum Resolution {
    Pending(Lookup),
    Ready(Instant, SocketAddr),
}

pub(super) struct Dns {
    resolver: Arc<Resolver>,
    entries: BTreeMap<String, Resolution>,
    active: Arc<AtomicUsize>,
}

impl Default for Dns {
    fn default() -> Self {
        Self::new(|host| Ok((host, 0).to_socket_addrs()?.map(|a| a.ip()).collect()))
    }
}

fn external(error: impl ToString) -> ActionableRefusal {
    ActionableRefusal::new(RefusalCode::ExternalFailure, error.to_string())
}

fn local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || matches!(
                    v4.octets(),
                    [0 | 240..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, _] | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || matches!(v6.segments(),
                    [0x64, 0xff9b, 0, 0, 0, 0, ..] // NAT64
                    | [0x64, 0xff9b, 1, ..]
                    | [0x2002, ..] // 6to4
                    | [0x2001, 0, ..] // Teredo
                    | [0xfec0..=0xfeff, ..]) // site-local
                || v6.to_ipv4().is_some()
        }
    }
}

impl Dns {
    pub(super) fn new(
        resolver: impl Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            resolver: Arc::new(resolver),
            entries: BTreeMap::new(),
            active: Arc::default(),
        }
    }

    pub(super) fn set_resolver(
        &mut self,
        resolver: impl Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync + 'static,
    ) {
        self.reset();
        self.resolver = Arc::new(resolver);
    }

    pub(super) fn reset(&mut self) {
        // A reset invalidates every answer, but cannot stop a host resolver.
        let now = Instant::now();
        self.entries.retain(|_, entry| match entry {
            Resolution::Pending(lookup) => {
                lookup.deadline = now;
                !lookup.reap()
            }
            Resolution::Ready(..) => false,
        });
    }

    fn start(&mut self, host: &str, deadline: Instant) -> Refusable<Lookup> {
        // Only this Network can add to its own count. Other Networks
        // compete for slots in the shared process limit.
        if self.active.load(Ordering::Relaxed) >= PER_NETWORK {
            return refuse(RefusalCode::ResourceLimit, "network lookup limit reached");
        }
        self.active.fetch_add(1, Ordering::Relaxed);
        let slot = Slot(self.active.clone());
        if ACTIVE.fetch_add(1, Ordering::Relaxed) >= PER_PROCESS {
            return refuse(
                RefusalCode::ResourceLimit,
                "too many unresolved destinations",
            );
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let resolve = self.resolver.clone();
        let host = host.to_owned();
        std::thread::Builder::new()
            .name("ivm-resolver".into())
            .spawn(move || {
                let _slot = slot;
                let answer = resolve(&host);
                let _ = tx.send((Instant::now(), answer));
            })
            .map_err(external)?;
        Ok(Lookup {
            deadline,
            cancelled: false,
            rx,
        })
    }

    pub(super) fn address(
        &mut self,
        name: &str,
        endpoint: &EndpointAddress,
        end: Instant,
        polling: bool,
        is_over: &dyn Fn() -> bool,
    ) -> Refusable<SocketAddr> {
        let (host, port, ttl, allow_local) = match endpoint {
            EndpointAddress::Fixed(address) => return Ok(*address),
            EndpointAddress::Dns {
                host,
                port,
                ttl,
                allow_local,
            } => (host, *port, *ttl, *allow_local),
        };
        if host.is_empty() || host.len() > 253 || host.contains('\0') || port == 0 {
            return refuse(RefusalCode::InvalidRequest, "invalid destination");
        }
        if is_over() || Instant::now() >= end {
            return Err(no_time());
        }
        if let Some(Resolution::Ready(at, addr)) = self.entries.get(name)
            && at.elapsed() < ttl
        {
            return Ok(*addr);
        }
        let mut lookup = match self.entries.remove(name) {
            Some(Resolution::Pending(lookup)) if !lookup.reap() => lookup,
            _ => self.start(host, end)?,
        };
        lookup.deadline = end.min(lookup.deadline);
        loop {
            let left = lookup.deadline.saturating_duration_since(Instant::now());
            if is_over() || left.is_zero() {
                lookup.cancelled = true;
                self.entries
                    .insert(name.into(), Resolution::Pending(lookup));
                return Err(no_time());
            }
            let slice = if polling {
                Duration::ZERO
            } else {
                left.min(Duration::from_millis(5))
            };
            match lookup.rx.recv_timeout(slice) {
                Ok((at, answer)) => {
                    if lookup.cancelled || is_over() || Instant::now() >= lookup.deadline {
                        return Err(no_time());
                    }
                    let ips = answer.map_err(external)?;
                    // Reject the whole answer if any alternative is outside policy.
                    if !allow_local && ips.iter().copied().any(local) {
                        return refuse(
                            RefusalCode::ScopeDenied,
                            "destination resolves outside its allowed IP range",
                        );
                    }
                    let ip = ips.first().ok_or_else(|| external("empty DNS answer"))?;
                    if !ttl.is_zero() && at.elapsed() >= ttl {
                        return refuse(
                            RefusalCode::InProgress,
                            "DNS answer expired before delivery",
                        );
                    }
                    let address = SocketAddr::new(*ip, port);
                    self.entries
                        .insert(name.into(), Resolution::Ready(at, address));
                    return Ok(address);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(external("resolver stopped"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) if polling => {
                    self.entries
                        .insert(name.into(), Resolution::Pending(lookup));
                    return refuse(RefusalCode::InProgress, "waiting for host resolution");
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn expired_lookups_remain_unique_and_bounded_until_the_resolver_returns() {
        use std::sync::{Condvar, Mutex};

        let endpoint = EndpointAddress::Dns {
            host: "service.example".into(),
            port: 443,
            ttl: Duration::from_secs(60),
            allow_local: false,
        };
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let held = gate.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let mut dns = Dns::new(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            let (lock, wake) = &*held;
            let (open, _) = wake
                .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(5), |open| !*open)
                .unwrap();
            assert!(*open);
            Ok(vec!["1.1.1.1".parse().unwrap()])
        });
        let end = Instant::now() + Duration::from_secs(3);
        let poll = |dns: &mut Dns, name: &str| {
            dns.address(name, &endpoint, end, true, &|| false)
                .unwrap_err()
                .refusal_code
        };
        let timed_out = dns.address(
            "first",
            &endpoint,
            Instant::now() + Duration::from_millis(10),
            false,
            &|| false,
        );
        assert_eq!(timed_out.unwrap_err().refusal_code, RefusalCode::InProgress);
        for _ in 0..PER_PROCESS {
            assert_eq!(poll(&mut dns, "first"), RefusalCode::InProgress);
        }
        assert_eq!(dns.active.load(Ordering::Relaxed), 1);
        for i in 1..PER_NETWORK {
            assert_eq!(poll(&mut dns, &i.to_string()), RefusalCode::InProgress);
        }
        assert_eq!(poll(&mut dns, "extra"), RefusalCode::ResourceLimit);
        let fresh: IpAddr = "8.8.8.8".parse().unwrap();
        dns.set_resolver(move |_| Ok(vec![fresh]));
        assert_eq!(poll(&mut dns, "first"), RefusalCode::InProgress);
        assert_eq!(poll(&mut dns, "extra"), RefusalCode::ResourceLimit);
        let mut other = Dns::new(move |_| Ok(vec![fresh]));
        assert_eq!(
            other
                .address("extra", &endpoint, end, false, &|| false)
                .unwrap()
                .ip(),
            fresh
        );
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        while dns.active.load(Ordering::Relaxed) != 0 {
            assert!(Instant::now() < end);
            thread::yield_now();
        }
        assert_eq!(calls.load(Ordering::Relaxed), PER_NETWORK);
        for name in ["first", "extra"] {
            assert_eq!(
                dns.address(name, &endpoint, end, false, &|| false)
                    .unwrap()
                    .ip(),
                fresh
            );
        }
    }

    #[test]
    fn special_use_addresses_require_local_approval() {
        for ip in [
            "64:ff9b::7f00:1",
            "64:ff9b:1:ffff::1",
            "2002:0a00:1::1",
            "2001:0:abcd::1",
            "fec0::1",
            "feff:ffff::1",
            "192.0.0.0",
            "192.0.0.255",
            "198.18.0.0",
            "198.19.255.255",
            "240.0.0.0",
            "255.255.255.254",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            let mut dns = Dns::new(move |_| Ok(vec![ip]));
            for allow_local in [false, true] {
                let endpoint = EndpointAddress::Dns {
                    host: "service.example".into(),
                    port: 443,
                    ttl: Duration::ZERO,
                    allow_local,
                };
                let answer = dns.address(
                    "service",
                    &endpoint,
                    Instant::now() + Duration::from_secs(1),
                    false,
                    &|| false,
                );
                if allow_local {
                    assert_eq!(answer.unwrap().ip(), ip);
                } else {
                    assert_eq!(
                        answer.unwrap_err().refusal_code,
                        RefusalCode::ScopeDenied,
                        "{ip}"
                    );
                }
            }
        }
        for ip in ["1.1.1.1", "2001:4860:4860::8888"] {
            assert!(!local(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn dns_rebinding_cannot_reuse_stale_approval() {
        let public = "192.0.2.1".parse::<IpAddr>().unwrap();
        let endpoint: EndpointAddress = serde_json::from_value(serde_json::json!({
            "host": "service.example", "port": 443, "ttl": {"secs": 0, "nanos": 100_000_000}
        }))
        .unwrap();
        let mut blocked: Vec<_> = [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "::ffff:169.254.169.254",
        ]
        .map(|s| s.parse::<IpAddr>().unwrap())
        .into();
        // Sample both boundaries of each private IPv4 prefix as well as its interior.
        for (base, bits) in [
            ([10, 0, 0, 0], 8),
            ([172, 16, 0, 0], 12),
            ([192, 168, 0, 0], 16),
        ] {
            let start = u32::from_be_bytes(base);
            for offset in [0, 1, 258, (1 << (32 - bits)) - 1] {
                blocked.push(IpAddr::V4((start + offset).into()));
            }
        }
        let count = blocked.len();
        let next = AtomicUsize::new(0);
        let mut dns = Dns::new(move |_| {
            let n = next.fetch_add(1, Ordering::Relaxed);
            Ok(if n == 0 {
                vec![public]
            } else {
                vec![public, blocked[n - 1]]
            })
        });
        let mut resolve = || {
            dns.address(
                "peer",
                &endpoint,
                Instant::now() + Duration::from_secs(1),
                false,
                &|| false,
            )
        };
        assert_eq!(resolve().unwrap(), SocketAddr::new(public, 443));
        assert_eq!(resolve().unwrap(), SocketAddr::new(public, 443));
        thread::sleep(Duration::from_millis(110));
        for _ in 0..count {
            assert_eq!(
                resolve().unwrap_err().refusal_code,
                RefusalCode::ScopeDenied
            );
        }
    }

    #[test]
    fn a_stalled_lookup_observes_both_deadline_and_cancellation() {
        let mut dns = Dns::new(|_| {
            thread::sleep(Duration::from_millis(400));
            Ok(vec!["::1".parse().unwrap()])
        });
        let endpoint = EndpointAddress::Dns {
            host: "localhost".into(),
            port: 1234,
            ttl: Duration::ZERO,
            allow_local: true,
        };
        for early in [true, false] {
            let start = Instant::now();
            let limit = if early {
                Duration::from_secs(1)
            } else {
                Duration::from_millis(25)
            };
            let error = dns
                .address("peer", &endpoint, start + limit, false, &|| {
                    early && start.elapsed() >= Duration::from_millis(25)
                })
                .unwrap_err();
            assert_eq!(error.refusal_code, RefusalCode::InProgress);
            assert!(
                (Duration::from_millis(25)..Duration::from_millis(150)).contains(&start.elapsed())
            );
        }
        let mut system = Dns::default();
        let end = Instant::now() + Duration::from_secs(1);
        assert!(
            system
                .address("peer", &endpoint, end, false, &|| false)
                .unwrap()
                .ip()
                .is_loopback()
        );
    }
}
