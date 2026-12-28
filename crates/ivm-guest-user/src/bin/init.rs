// SPDX-License-Identifier: Apache-2.0
//! `init`: starts services, and starts those again that crash.
//!
//! The arguments are, for each service, a name, the path, the workspace, the rights as a
//! number, how often it may be started again, how many shares of the resources it gets, its
//! own arguments, and `;`. All of what `init` has is divided by the sum of the shares.
//!
//! A service is done once it exits with 0. If it crashes, uses up its quota or fails, it is
//! started again, until it has been too often. The others do not notice. The exit code is
//! the number of services that have failed for good, or 255 if `init` itself cannot go on.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;

use ivm_guest_user::abi::{CONSOLE, Ended, Error, Quota, Reason, Usage};
use ivm_guest_user::sys::{self, Args, Command};
use ivm_guest_user::{main, println};

struct Service {
    name: &'static [u8],
    path: &'static [u8],
    workspace: &'static [u8],
    rights: u64,
    starts_left: u64,
    shares: u64,
    args: Vec<u8>,
    /// While it runs.
    id: Option<u64>,
    /// The storage that is reserved for it while it runs.
    storage_bytes: u64,
}

fn number(text: &[u8]) -> Option<u64> {
    str::from_utf8(text).ok()?.parse().ok()
}

impl Service {
    fn parse(args: &mut dyn Iterator<Item = &'static [u8]>) -> Option<Self> {
        let mut service = Self {
            name: args.next()?,
            path: args.next()?,
            workspace: args.next()?,
            rights: number(args.next()?)?,
            starts_left: number(args.next()?)?,
            shares: number(args.next()?)?,
            args: Vec::new(),
            id: None,
            storage_bytes: 0,
        };
        loop {
            // Without an end, some of it may be missing.
            let arg = args.next()?;
            if arg == b";" {
                return Some(service);
            }
            service.args.extend(arg);
            service.args.push(0);
        }
    }

    fn start(&mut self, quota: &Quota) -> bool {
        let command = Command {
            path: self.path,
            args: &self.args,
            workspace: self.workspace,
            rights: self.rights,
            quota: *quota,
            stdin: CONSOLE,
            stdout: CONSOLE,
        };
        let name = self.name.escape_ascii();
        match command.spawn() {
            Ok(id) => {
                println!("init: {name} is process {id}");
                self.id = Some(id);
                self.storage_bytes = quota.storage_bytes;
                true
            }
            Err(error) => {
                println!("init: {name} cannot be started: {error:?}");
                false
            }
        }
    }
}

main!(run);

/// The storage that is reserved for services at this moment. One that has ended has none,
/// also if nobody has collected it yet: what it has used is charged to init by then.
fn reserved(services: &[Service]) -> i128 {
    // The kernel answers this only for children that have not ended.
    let is_alive = |s: &&Service| s.id.is_some_and(|id| sys::usage(id).is_ok());
    let alive = services.iter().filter(is_alive);
    alive.map(|s| i128::from(s.storage_bytes)).sum()
}

/// What init has used, and what is reserved for services at the same time. One could end
/// between the two questions, and would count twice or not at all. Only init starts any, so
/// this looks again at most once for each of them.
fn storage(services: &[Service]) -> Result<(Usage, i128), Error> {
    let mut before = reserved(services);
    loop {
        let all = sys::usage(0)?;
        let after = reserved(services);
        if after == before {
            return Ok((all, after));
        }
        before = after;
    }
}

/// The quota to start a service again with. What earlier instances have left on the disk is
/// charged to init, so there may be less room than at first.
fn quota_again(first: &Quota, services: &[Service]) -> Quota {
    let mut quota = *first;
    if let Ok((all, reserved)) = storage(services) {
        // Less than zero if more was deleted than written.
        let used = i128::from(all.storage_bytes.cast_signed());
        let left = i128::from(all.storage_limit_bytes) - used - reserved;
        let left = u64::try_from(left.max(0)).unwrap_or(u64::MAX);
        quota.storage_bytes = quota.storage_bytes.min(left);
    }
    quota
}

fn run(args: Args) -> u64 {
    let mut args = args.iter().peekable();
    let mut services = Vec::new();
    while args.peek().is_some() {
        let Some(service) = Service::parse(&mut args) else {
            println!("init: the arguments are malformed");
            return 255;
        };
        services.push(service);
    }
    let Ok(all) = sys::usage(0) else { return 255 };
    let shares: u128 = services.iter().map(|s| u128::from(s.shares)).sum();
    // No more than `total`, as nobody has more shares than there are.
    let divide = |total: u64, shares_of: u64| {
        (u128::from(total) * u128::from(shares_of) / shares.max(1)) as u64
    };
    // A part for init itself, and as much again for the time that crashed ones have used.
    let part = |total: u64, shares_of: u64| divide(total / 4 * 3, shares_of);
    // The services themselves need places, too. Those of crashed ones are free again.
    let processes = all.processes_limit.saturating_sub(services.len() as u64);
    let quota = |s: &Service| {
        let cpu = all.cpu_limit_ns.min(1 << 60) / s.starts_left.saturating_add(1);
        Quota {
            cpu_ns: part(cpu, s.shares),
            memory_bytes: part(
                all.memory_limit_bytes.saturating_sub(all.memory_bytes),
                s.shares,
            ),
            storage_bytes: part(all.storage_limit_bytes, s.shares),
            processes: divide(processes, s.shares),
        }
    };
    let quotas: Vec<Quota> = services.iter().map(quota).collect();

    let mut failed = 0;
    for (service, quota) in services.iter_mut().zip(&quotas) {
        failed += u64::from(!service.start(quota));
    }
    while services.iter().any(|s| s.id.is_some()) {
        let (id, ended) = match sys::wait(0) {
            Ok(ended) => ended,
            // Nobody knows what becomes of those that still run, so this is no success.
            Err(error) => {
                println!("init: cannot wait for the services: {error:?}");
                return 255;
            }
        };
        let found = services.iter().position(|s| s.id == Some(id));
        let Some(n) = found else { continue };
        services[n].id = None;
        let quota = quota_again(&quotas[n], &services);
        let service = &mut services[n];
        if ended.reason == Reason::Exited as u64 && ended.code == 0 {
            println!("init: {} is done", service.name.escape_ascii());
            continue;
        }
        println!("init: {} {}", service.name.escape_ascii(), why(&ended));
        if service.starts_left == 0 || !service.start(&quota) {
            println!("init: {} has failed", service.name.escape_ascii());
            failed += 1;
        } else {
            service.starts_left -= 1;
        }
    }
    failed
}

fn why(ended: &Ended) -> alloc::string::String {
    let code = ended.code;
    if ended.reason == Reason::Fault as u64 {
        let address = ended.address;
        alloc::format!("has crashed: exception {code:#x}, address {address:#x}")
    } else if ended.reason == Reason::OverQuota as u64 {
        "has used up its time".into()
    } else if ended.reason == Reason::Killed as u64 {
        "was killed".into()
    } else {
        alloc::format!("has failed with {code}")
    }
}
