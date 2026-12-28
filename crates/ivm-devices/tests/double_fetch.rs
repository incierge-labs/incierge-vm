// SPDX-License-Identifier: Apache-2.0
//! Guest RAM that somebody rewrites while the host reads it (double fetch, TOCTOU).
//!
//! What a device acts on has to be what it has checked, so it may look at each byte once.
//! The same rewriting is applied to a reader that looks twice, and has to catch it.
//!
//! RAM is made of atomics here, so that the race is one of the protocol and not undefined
//! behaviour of the test.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};
use std::thread;
use std::time::{Duration, Instant};

use ivm_devices::bus::{CALL, DESCRIPTOR_LEN, Doorbell, INVALID, MAX_FRAME};
use ivm_devices::{GuestMemory, GuestMemoryMut, VirtioTap, tap};
use ivm_proto::{TapEventKind, VmId, verify_tap_events};

const RAM: u64 = 0x1000;
const LEN: usize = 0x8000;
const DESCRIPTOR: u64 = RAM;
const FRAME: u64 = RAM + 0x100;
/// The only place that a reply may go to. All after it belongs to somebody else.
const REPLY: u64 = RAM + 0x4000;
const REPLY_LEN: usize = 0x100;

struct Ram {
    bytes: Vec<AtomicU8>,
    /// Replies outside of [`REPLY`], which only a check that was got around lets happen.
    strays: Cell<usize>,
}

/// What the second thread sees of it.
fn put(bytes: &[AtomicU8], ipa: u64, data: &[u8]) {
    for (to, from) in bytes[(ipa - RAM) as usize..].iter().zip(data) {
        to.store(*from, Relaxed);
    }
}

impl Ram {
    fn new() -> Self {
        Self {
            bytes: (0..LEN).map(|_| AtomicU8::new(0)).collect(),
            strays: Cell::new(0),
        }
    }
}

impl GuestMemory for Ram {
    fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
        let start = ipa.checked_sub(RAM).and_then(|at| usize::try_from(at).ok());
        let Some(source) = start.and_then(|at| self.bytes.get(at..)?.get(..buf.len())) else {
            return false;
        };
        for (to, from) in buf.iter_mut().zip(source) {
            *to = from.load(Relaxed);
        }
        true
    }
}

impl GuestMemoryMut for Ram {
    fn bus_reply(&self, ipa: u64, len: usize) -> bool {
        ipa == REPLY && len <= REPLY_LEN
    }

    fn is_writable(&self, ipa: u64, len: usize) -> bool {
        self.bus_reply(ipa, len)
    }

    fn write(&self, ipa: u64, data: &[u8]) -> bool {
        if !self.bus_reply(ipa, data.len()) {
            self.strays.set(self.strays.get() + 1);
        }
        true
    }
}

fn descriptor(words: [u64; 4]) -> [u8; DESCRIPTOR_LEN] {
    let mut bytes = [0; DESCRIPTOR_LEN];
    for (to, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *to = word.to_le_bytes();
    }
    bytes
}

/// One that is permitted, and one with too long a frame and a buffer that is not the guest's.
fn descriptors() -> [[u8; DESCRIPTOR_LEN]; 2] {
    [
        descriptor([FRAME, 64, REPLY, REPLY_LEN as u64]),
        descriptor([FRAME, MAX_FRAME + 1, REPLY + 0x800, 0x1000]),
    ]
}

const CALL_ARGS: [u64; 8] = [CALL, DESCRIPTOR, 0, 0, 0, 0, 0, 0];

/// What a reader makes of the descriptor: the frame, and where a reply goes.
type Fetch = fn(&Ram) -> Option<usize>;

/// The bus itself.
fn once(ram: &Ram) -> Option<usize> {
    let bell = Doorbell::read(ram, &CALL_ARGS).ok()?;
    bell.deliver(ram, &vec![1; bell.capacity]);
    Some(bell.frame.len())
}

/// The defect: it checks one copy and uses another.
fn twice(ram: &Ram) -> Option<usize> {
    Doorbell::read(ram, &CALL_ARGS).ok()?;
    let mut bytes = [0; DESCRIPTOR_LEN];
    assert!(ram.read(DESCRIPTOR, &mut bytes));
    let word = |n: usize| u64::from_le_bytes(*bytes[8 * n..].first_chunk().unwrap());
    assert!(ram.write(word(2), &vec![1; word(3) as usize]));
    Some(word(1) as usize)
}

/// Calls while a second thread keeps exchanging the descriptors.
#[derive(Clone, Copy, Debug, Default)]
struct Race {
    served: usize,
    /// It was the descriptor that is not permitted, so the second thread was at work.
    refused: usize,
    /// Served, although what was acted upon is not permitted.
    wrong: usize,
}

struct StopWriter<'a>(&'a AtomicBool);

impl Drop for StopWriter<'_> {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

fn race(fetch: Fetch, is_enough: impl Fn(Race) -> bool) -> Race {
    let ram = Ram::new();
    let done = AtomicBool::new(false);
    let mut race = Race::default();
    let deadline = Instant::now() + Duration::from_secs(20);
    thread::scope(|scope| {
        let (bytes, done) = (&ram.bytes, &done);
        scope.spawn(move || {
            while !done.load(Relaxed) {
                for descriptor in descriptors() {
                    put(bytes, DESCRIPTOR, &descriptor);
                    // Long enough for a call to see all of it, now and then.
                    for _ in 0..64 {
                        std::hint::spin_loop();
                    }
                }
            }
        });
        let _stop = StopWriter(done);
        while !is_enough(race) && Instant::now() < deadline {
            let strays = ram.strays.get();
            if let Some(len) = fetch(&ram) {
                race.served += 1;
                let is_wrong = len as u64 > MAX_FRAME || ram.strays.get() > strays;
                race.wrong += usize::from(is_wrong);
            } else {
                race.refused += 1;
            }
        }
    });
    race
}

#[test]
fn panicking_fetch_stops_and_joins_the_writer() {
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        let result = std::panic::catch_unwind(|| race(|_| panic!("fetch"), |_| false));
        tx.send(result.is_err()).unwrap();
    });
    assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap());
    worker.join().unwrap();
}

#[test]
fn a_descriptor_that_another_thread_rewrites_cannot_get_around_the_checks() {
    const ENOUGH: usize = 200_000;
    let race = race(once, |race| race.served.min(race.refused) >= ENOUGH);
    assert!(race.served.min(race.refused) >= ENOUGH, "{race:?}");
    assert_eq!(race.wrong, 0);
}

#[test]
fn control_the_same_race_catches_a_reader_that_fetches_twice() {
    let race = race(twice, |race| race.wrong >= 10);
    assert!(race.wrong >= 10, "{race:?}");
}

/// RAM in which the descriptor changes after each time that it was read: the worst case of
/// the race, and always the same.
struct Shifting {
    ram: Ram,
    reads: Cell<usize>,
}

impl GuestMemory for Shifting {
    fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
        let is_read = self.ram.read(ipa, buf);
        if ipa == DESCRIPTOR {
            self.reads.set(self.reads.get() + 1);
            put(
                &self.ram.bytes,
                DESCRIPTOR,
                &descriptors()[self.reads.get() % 2],
            );
        }
        is_read
    }
}

impl GuestMemoryMut for Shifting {
    fn is_writable(&self, ipa: u64, len: usize) -> bool {
        self.ram.is_writable(ipa, len)
    }
    fn bus_reply(&self, ipa: u64, len: usize) -> bool {
        self.ram.bus_reply(ipa, len)
    }
    fn write(&self, ipa: u64, data: &[u8]) -> bool {
        self.ram.write(ipa, data)
    }
}

#[test]
fn the_bus_reads_a_descriptor_exactly_once() {
    let shifting = Shifting {
        ram: Ram::new(),
        reads: Cell::new(0),
    };
    put(&shifting.ram.bytes, DESCRIPTOR, &descriptors()[0]);
    let bell = Doorbell::read(&shifting, &CALL_ARGS).unwrap();
    assert_eq!((bell.frame.len(), bell.capacity), (64, REPLY_LEN));
    assert_eq!(shifting.reads.get(), 1);
    // By now there is the other one, and the reply goes where it was permitted to go.
    bell.deliver(&shifting, &[1; REPLY_LEN]);
    assert_eq!(shifting.ram.strays.get(), 0);
    // Control: the one that is there now is refused.
    assert_eq!(Doorbell::read(&shifting, &CALL_ARGS).unwrap_err(), INVALID);
}

#[test]
fn what_is_logged_stays_as_it_was_hashed_while_the_guest_rewrites_it() {
    let ram = Ram::new();
    let done = AtomicBool::new(false);
    let mut tap = VirtioTap::new(VmId::new("vm").unwrap(), 4096);
    let mut log = Vec::new();
    thread::scope(|scope| {
        let (bytes, done) = (&ram.bytes, &done);
        scope.spawn(move || {
            let mut byte = 0_u8;
            while !done.load(Relaxed) {
                put(bytes, FRAME, &[byte; 512]);
                byte = byte.wrapping_add(1);
            }
        });
        let _stop = StopWriter(done);
        for n in 0..3000 {
            let args = [tap::EMIT, tap::EXEC, FRAME, 512, 0, 0, 0, 0];
            assert_eq!(tap.hypercall(&ram, &args), n);
        }
        log.extend(tap.drain());
    });
    assert_eq!(log.len(), 3000);
    assert_eq!(verify_tap_events(&log), Ok(()));
    assert!(
        log.iter()
            .all(|e| e.kind == TapEventKind::Exec && e.payload.len() == 512)
    );
    // Without different contents there was no race, and this would show nothing.
    assert!(
        log.windows(2)
            .any(|pair| pair[0].payload != pair[1].payload)
    );
    // Control: hashed once and fetched again later is noticed.
    let mut now = [0; 512];
    assert!(ram.read(FRAME, &mut now));
    // Even if the guest is back at the same contents by chance.
    now[0] = log[0].payload[0] ^ 1;
    log[0].payload = now.to_vec();
    assert!(verify_tap_events(&log).is_err());
}
