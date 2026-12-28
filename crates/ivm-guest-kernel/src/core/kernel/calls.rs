// SPDX-License-Identifier: Apache-2.0
//! The system calls, see [`abi`].

use super::memory::Launch;
use super::process::{MAX_WAITING, Message, State, Wait, deadline_after};
use super::{EVENTS_OF_A_CALL, Kernel, LOG_INTERVAL_NS, LOG_PATIENCE_NS, MAX_MESSAGES};
use crate::abi::{self, Error, MAX_ARGS, MAX_MESSAGE, Reason, Spawn, Usage, rights};
use crate::fs::MAX_WRITES;
use crate::hal::{Context, PlatformHal};

type Answer = Result<[u64; 2], Error>;

fn one(result: Result<u64, Error>) -> Answer {
    result.map(|value| [value, 0])
}

impl<H: PlatformHal> Kernel<'_, H> {
    /// Serve the call that the process has made. Returns whether it can go on at once.
    pub(super) fn call(&mut self, slot: usize) -> bool {
        let (number, args) = self.processes[slot].context.call();
        let [a, b, c, d, ..] = args;
        if self.has_to_wait_for_room(slot, number, a) {
            return false;
        }
        let result = match number {
            abi::ABI_INFO => Ok([abi::VERSION, abi::PAGE as u64]),
            abi::EXIT => {
                self.end(slot, Reason::Exited, a, 0);
                return false;
            }
            abi::SPAWN => self.spawn(slot, a),
            abi::WAIT => match self.wait_for(slot, a, b, c) {
                Some(result) => result,
                None => return false,
            },
            abi::KILL => self.alive_child(slot, a).map(|child| {
                self.end(child, Reason::Killed, 0, 0);
                [0, 0]
            }),
            abi::SUSPEND | abi::RESUME => self.alive_child(slot, a).map(|child| {
                self.processes[child].is_suspended = number == abi::SUSPEND;
                [0, 0]
            }),
            abi::YIELD => {
                self.processes[slot].set_result(Ok([0, 0]));
                return false;
            }
            abi::SLEEP => {
                let until = deadline_after(self.hal.now(), a);
                self.processes[slot].state = State::Waiting(Wait::Until(until));
                return false;
            }
            abi::GETPID => {
                let process = &self.processes[slot];
                Ok([process.id.into(), process.parent.into()])
            }
            abi::MEM_MAP => one(self.map_memory(slot, a, b)),
            abi::MEM_UNMAP => self.unmap_checked(slot, a, b).map(|()| [0, 0]),
            abi::MEM_PROTECT => self.protect_memory(slot, a, b, c).map(|()| [0, 0]),

            abi::OPEN => one(self.open(slot, (a, b), c)),
            abi::CLOSE => self.close(slot, a).map(|()| [0, 0]),
            abi::READ => one(self.read(slot, a, b, c)),
            abi::WRITE => one(self.write(slot, a, b, c)),
            abi::SEEK => one(self.seek(slot, a, b)),
            abi::FSYNC => one(self.fsync(slot, a)),
            abi::TRUNCATE => one(self.truncate(slot, a, b)),
            abi::UNLINK => one(self.unlink(slot, (a, b))),
            abi::MKDIR => one(self.mkdir(slot, (a, b))),
            abi::RENAME => one(self.rename(slot, (a, b), (c, d))),
            abi::STAT => one(self.stat(slot, (a, b), c)),
            abi::READDIR => one(self.read_directory(slot, a, b, c)),

            abi::IPC_SEND => self.send(slot, a, b, c).map(|()| [0, 0]),
            abi::IPC_RECEIVE => match self.receive(slot, a, b, c) {
                Some(result) => result,
                None => return false,
            },

            abi::DEVICE_CALL => self.device_call(slot, a),
            abi::BLOB_PUT => one(self.blob_put(slot, a, (b, c), d)),
            abi::BLOB_GET => one(self.blob_get(slot, a, b)),

            abi::RESOURCE_QUERY => self.usage(slot, a, b).map(|()| [0, 0]),
            abi::CLOCK => {
                let since_boot = self.hal.now().saturating_sub(self.boot);
                Ok([since_boot, self.hal.unix_time().unwrap_or(0)])
            }
            abi::RANDOM => self.random(slot, a, b).map(|()| [b, 0]),
            abi::IDENTITY => self.identity(slot, a, b),
            _ => Err(Error::NoSuchCall),
        };
        // It may have ended itself, by ending a child that it is not. It cannot, but a dead
        // process must not get results.
        if self.processes[slot].is_alive() {
            self.processes[slot].set_result(result);
        }
        true
    }

    /// Whether a call cannot be made yet, as what it does could not be logged.
    fn has_to_wait_for_room(&mut self, slot: usize, number: u64, first: u64) -> bool {
        let events = match number {
            abi::SPAWN => 2,
            abi::WRITE | abi::FSYNC | abi::TRUNCATE if self.is_on_disk(slot, first) => MAX_WRITES,
            abi::OPEN | abi::UNLINK | abi::MKDIR | abi::RENAME if self.fs.is_some() => MAX_WRITES,
            abi::DEVICE_CALL | abi::BLOB_PUT | abi::BLOB_GET => EVENTS_OF_A_CALL,
            _ => return false,
        };
        let asked = self.hal.now();
        // It may have taken long until it was its turn again, or until the host has said how
        // much room there is. Then it is too late, even if there is room by now. The last
        // deadline of the clock also ends this.
        let is_late = |since: u64, now: u64| now >= deadline_after(since, LOG_PATIENCE_NS);
        // The first time counts from now on, also if the host takes all of the time at once.
        let since = self.processes[slot].waits_since.unwrap_or(asked);
        let has_room = !is_late(since, asked) && self.check_log(events).is_ok();
        let now = self.hal.now();
        let process = &mut self.processes[slot];
        if is_late(since, now) {
            process.waits_since = None;
            process.set_result(Err(Error::NoEvidence));
            return true;
        }
        if has_room {
            process.waits_since = None;
            return false;
        }
        process.waits_since = Some(since);
        process.context.repeat_call();
        let again = deadline_after(now, LOG_INTERVAL_NS);
        process.state = State::Waiting(Wait::Room(again));
        true
    }

    fn alive_child(&self, slot: usize, id: u64) -> Result<usize, Error> {
        let child = self.child(slot, id)?;
        let is_alive = self.processes[child].is_alive();
        is_alive.then_some(child).ok_or(Error::NoChild)
    }

    fn spawn(&mut self, slot: usize, address: u64) -> Answer {
        if !self.processes[slot].has(rights::SPAWN) {
            return Err(Error::Denied);
        }
        let mut bytes = [0; Spawn::LEN];
        self.copy_in(slot, address, &mut bytes)?;
        let wanted = Spawn::decode(&bytes);
        let path = self.path(slot, (wanted.path, wanted.path_len))?;
        let workspace = if wanted.workspace_len == 0 {
            self.processes[slot].workspace
        } else {
            self.path(slot, (wanted.workspace, wanted.workspace_len))?
        };
        self.check_workspace(slot, &workspace)?;
        let mut args = [0; MAX_ARGS];
        let args_len = usize::try_from(wanted.args_len).map_err(|_| Error::TooLong)?;
        let args = args.get_mut(..args_len).ok_or(Error::TooLong)?;
        self.copy_in(slot, wanted.args, args)?;

        let process = &self.processes[slot];
        if wanted.rights & !process.rights != 0 {
            return Err(Error::Denied);
        }
        let quota = wanted.quota();
        // Whoever has no time left is ended, with all children. So some of it has to stay.
        if quota.cpu_ns >= process.cpu_left()
            || quota.memory_bytes > process.memory_left()
            || quota.storage_bytes > process.storage_left()
            || quota.processes >= process.processes_left()
        {
            return Err(Error::Quota);
        }
        let launch = Launch {
            path: path.as_bytes(),
            args,
            workspace,
            rights: wanted.rights,
            quota,
            input: self.inherit(slot, wanted.stdin)?,
            output: self.inherit(slot, wanted.stdout)?,
        };
        self.launch(Some(slot), launch).map(|id| [id.into(), 0])
    }

    /// `None` if the process has to wait.
    fn wait_for(&mut self, slot: usize, id: u64, into: u64, no_wait: u64) -> Option<Answer> {
        if let Err(error) =
            self.check_writable(slot, into, if into == 0 { 0 } else { abi::Ended::LEN })
        {
            return Some(Err(error));
        }
        if id != 0 && self.child(slot, id).is_err() {
            return Some(Err(Error::NoChild));
        }
        let parent = self.processes[slot].id;
        let mut has_children = false;
        for child in 0..self.processes.len() {
            let process = &self.processes[child];
            if process.parent != parent || matches!(process.state, State::None) {
                continue;
            }
            has_children = true;
            let is_wanted = id == 0 || id == u64::from(process.id);
            if is_wanted && matches!(process.state, State::Ended(_)) {
                return Some(self.collect(slot, child, into));
            }
        }
        if !has_children {
            return Some(Err(Error::NoChild));
        }
        if no_wait != 0 {
            return Some(Ok([0, 0]));
        }
        self.processes[slot].state = State::Waiting(Wait::Child { id, into });
        None
    }

    // Messages.

    fn is_related(&self, one: usize, other: usize) -> bool {
        let (one, other) = (&self.processes[one], &self.processes[other]);
        one.id == other.parent
            || other.id == one.parent
            || (one.parent == other.parent && one.parent != 0 && one.id != other.id)
    }

    fn send(&mut self, slot: usize, to: u64, at: u64, len: u64) -> Result<(), Error> {
        let len = usize::try_from(len).map_err(|_| Error::TooLong)?;
        let mut contents = [0; MAX_MESSAGE];
        let message = contents.get_mut(..len).ok_or(Error::TooLong)?;
        self.copy_in(slot, at, message)?;
        let receiver = u32::try_from(to).ok().and_then(|id| self.find(id));
        let receiver = receiver.ok_or(Error::NotFound)?;
        let may = |s: usize| self.processes[s].has(rights::IPC);
        if !may(slot) || !may(receiver) || !self.is_related(slot, receiver) {
            return Err(Error::Denied);
        }
        if !self.processes[receiver].is_alive() {
            return Err(Error::NotFound);
        }
        let (from, to) = (self.processes[slot].id, self.processes[receiver].id);
        // Whoever has waited for too long does not get it any more, but can ask again.
        let now = self.hal.now();
        if let State::Waiting(wait @ Wait::Message { .. }) = self.processes[receiver].state
            && wait.deadline().is_some_and(|deadline| deadline <= now)
        {
            self.resume_with(receiver, Err(Error::TimedOut));
        }
        if let State::Waiting(Wait::Message {
            into, len: room, ..
        }) = self.processes[receiver].state
        {
            // It was looked at when the process began to wait, but may be gone since.
            let result = deliver_len(len, room).and_then(|()| {
                self.copy_out(receiver, into, &contents[..len])?;
                Ok([len as u64, from.into()])
            });
            self.resume_with(receiver, result);
            if result.is_ok() {
                return Ok(());
            }
            // It did not get there, but can be read with another buffer.
        }
        let waiting = self.messages.iter().flatten().filter(|m| m.to == to);
        if waiting.count() >= MAX_WAITING {
            return Err(Error::TooMany);
        }
        let numbers = self.messages.iter().flatten().map(|m| m.number);
        let number = numbers.max().map_or(0, |n| n + 1);
        let place = self.messages.iter_mut().find(|m| m.is_none());
        *place.ok_or(Error::TooMany)? = Some(Message {
            to,
            from,
            number,
            len,
            contents,
        });
        Ok(())
    }

    /// `None` if the process has to wait.
    fn receive(&mut self, slot: usize, into: u64, room: u64, wait: u64) -> Option<Answer> {
        if !self.processes[slot].has(rights::IPC) {
            return Some(Err(Error::Denied));
        }
        let room = room.min(MAX_MESSAGE as u64);
        if let Err(error) = self.check_writable(slot, into, room as usize) {
            return Some(Err(error));
        }
        let id = self.processes[slot].id;
        let mine = (0..MAX_MESSAGES).filter_map(|n| Some((n, self.messages[n].as_ref()?)));
        let first = mine
            .filter(|(_, m)| m.to == id)
            .min_by_key(|(_, m)| m.number);
        if let Some((n, message)) = first {
            let (len, from, contents) = (message.len, message.from, message.contents);
            // One that does not fit stays, and can be read with a larger buffer.
            let result = deliver_len(len, room).and_then(|()| {
                self.copy_out(slot, into, &contents[..len])?;
                self.messages[n] = None;
                Ok([len as u64, from.into()])
            });
            return Some(result);
        }
        if wait == 0 {
            return Some(Err(Error::TimedOut));
        }
        let until = deadline_after(self.hal.now(), wait);
        let len = room;
        self.processes[slot].state = State::Waiting(Wait::Message { into, len, until });
        None
    }

    // Queries.

    fn usage(&mut self, slot: usize, id: u64, into: u64) -> Result<(), Error> {
        let whose = if id == 0 {
            slot
        } else {
            self.alive_child(slot, id)?
        };
        let process = &self.processes[whose];
        let usage = Usage {
            cpu_ns: process.used.cpu_ns,
            cpu_limit_ns: process.limit.cpu_ns,
            memory_bytes: process.used.memory_bytes,
            memory_limit_bytes: process.limit.memory_bytes,
            storage_bytes: process.used.storage_bytes.cast_unsigned(),
            storage_limit_bytes: process.limit.storage_bytes,
            processes: process.reserved.processes,
            processes_limit: process.limit.processes,
            rights: process.rights,
            preemptions: process.preemptions,
            calls: process.calls,
        };
        self.copy_out(slot, into, &usage.encode())
    }

    fn identity(&mut self, slot: usize, into: u64, room: u64) -> Answer {
        if !self.processes[slot].has(rights::OBSERVE) {
            return Err(Error::Denied);
        }
        if room < abi::MAX_IDENTITY as u64 {
            return Err(Error::TooLong);
        }
        let (name, len, epoch) = self.hal.identity().ok_or(Error::NoDevice)?;
        self.copy_out(slot, into, &name[..len])?;
        Ok([len as u64, epoch])
    }

    fn random(&mut self, slot: usize, into: u64, len: u64) -> Result<(), Error> {
        let mut bytes = [0; 256];
        let len = usize::try_from(len).map_err(|_| Error::TooLong)?;
        let wanted = bytes.get_mut(..len).ok_or(Error::TooLong)?;
        // The process has bytes that another machine may have, too.
        let mut is_shared = false;
        loop {
            let generation = self.hal.generation();
            if !self.fill_random(wanted) {
                // It only gets to know of an error, and must not find them when it looks.
                if is_shared {
                    wanted.fill(0);
                    self.copy_out(slot, into, wanted)?;
                }
                return Err(Error::NoDevice);
            }
            // If this machine was copied meanwhile, the other one has the first parts, too.
            // The process does not get any of them, but new ones for all of it.
            if self.hal.generation() != generation {
                continue;
            }
            self.copy_out(slot, into, wanted)?;
            // The same, if that has happened since. The process has not run yet.
            if self.hal.generation() == generation {
                return Ok(());
            }
            is_shared = true;
        }
    }

    /// Returns whether there were random bytes for all of `wanted`.
    fn fill_random(&mut self, wanted: &mut [u8]) -> bool {
        wanted.chunks_mut(32).all(|part| {
            let random = self.hal.random();
            random.is_some_and(|random| {
                part.copy_from_slice(&random[..part.len()]);
                true
            })
        })
    }
}

fn deliver_len(len: usize, room: u64) -> Result<(), Error> {
    if len as u64 > room {
        return Err(Error::TooLong);
    }
    Ok(())
}
