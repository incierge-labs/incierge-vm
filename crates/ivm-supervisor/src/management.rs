// SPDX-License-Identifier: Apache-2.0
//! The management machine: who is in charge, and what happens when that one is gone.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use ivm_devices::bus::{BusEvent, Refusable};
use ivm_devices::{Bus, GuestMemoryMut, VmRole};
use ivm_proto::bus::{Device, Function};
use ivm_proto::{
    ActionableRefusal, AgentId, BranchIdentity, EffectClass, Epoch, ExecutionIdentity, RefusalCode,
    TapEvent,
};

use crate::channel::{Command, Stopped, millis};
use crate::domain::{Domain, Killer};
use crate::machine::{encode, new_vm};
use crate::ports::ControlPort;
use crate::supervisor::{
    Core, Listed, MAX_BARREN, Management, Supervisor, SupervisorError, background,
};
use crate::work::Host;

/// How long the vCPU of a controller may run. It is meant to run forever.
const FOREVER_MS: u64 = 365 * 24 * 3600 * 1000;

/// A management machine that somebody else than the controller gives commands to. It has
/// exactly the rights of the controller, and loses them in the same way.
pub struct Console {
    core: Arc<Core>,
    instance: u64,
    domain: Domain,
    host: Host,
    _listed: Listed,
}

/// Serve a call, and count it if it was an order of a machine that is not in charge.
fn serve(
    core: &Core,
    host: &mut Host,
    memory: &dyn GuestMemoryMut,
    frame: &[u8],
    capacity: usize,
) -> Result<Vec<u8>, u64> {
    let seen = host.events.len();
    let reply = host.serve(memory, frame, capacity);
    let is_superseded = |event: &TapEvent| {
        let event = BusEvent::decode(&event.payload);
        event.is_ok_and(|e| {
            let is_order = |(device, f): (Device, Function)| {
                device == Device::Control && f.class() != EffectClass::Read
            };
            e.status == RefusalCode::StaleEpoch.code() && e.function.is_some_and(is_order)
        })
    };
    let refused = host.events[seen..].iter().any(is_superseded);
    // The task that an order is about can be in another epoch, too.
    if refused && core.management.state().epoch != host.bus.identity().epoch {
        core.books().management.superseded_orders += 1;
    }
    reply
}

impl Console {
    /// Fails if the kill switch was pulled since there were `kills`.
    fn start(core: &Arc<Core>, instance: u64, kills: u64) -> io::Result<Self> {
        let (listed, mut domain) = core.start(VmRole::Management, None, kills)?;
        // Whoever has replaced this one before it was in the list did not find it there, and
        // kills it neither now nor later. If it is replaced from here on, it is found.
        core.check_instance(&core.books(), instance)
            .map_err(io::Error::other)?;
        let branch = BranchIdentity::root(new_vm(VmRole::Management));
        domain.assume(branch.clone(), Epoch(instance))?;
        let me = ExecutionIdentity {
            agent: AgentId::new("controller").expect("it is well-formed"),
            task: core.management.state().purpose.task,
            epoch: Epoch(instance),
            branch,
        };
        let mut bus = Bus::new(VmRole::Management, me, core.management.clone());
        bus.set_quota(ivm_devices::bus::Quota {
            calls: u64::MAX,
            bytes: u64::MAX,
        });
        bus.insert(ControlPort {
            core: core.clone(),
            instance,
            kills,
        })
        .map_err(io::Error::other)?;
        Ok(Self {
            core: core.clone(),
            instance,
            domain,
            host: Host::new(bus, None),
            _listed: listed,
        })
    }

    pub fn instance(&self) -> u64 {
        self.instance
    }

    pub fn killer(&self) -> &Killer {
        self.domain.killer()
    }

    /// The name of the execution, which frames have to have in them.
    pub fn execution(&self) -> &str {
        self.host.bus.identity().branch.execution().as_str()
    }

    /// Have the guest run a command.
    pub fn exec(&mut self, argv: &[impl AsRef<[u8]>], timeout: Duration) -> io::Result<Stopped> {
        let command = Command::Run {
            command: encode(argv)?,
            timeout_ms: millis(timeout),
        };
        let (core, host) = (&self.core, &mut self.host);
        self.domain
            .run(&command, timeout, &mut |memory, frame, capacity| {
                (serve(core, host, memory, frame, capacity), false)
            })
    }

    /// What the supervisor has seen it do since the last call of this.
    pub fn events(&mut self) -> Vec<TapEvent> {
        std::mem::take(&mut self.host.events)
    }

    /// Be the controller, until the guest ends or says nothing for too long.
    fn control(&mut self, on_silence: &mut dyn FnMut() -> Option<Duration>) -> io::Result<Stopped> {
        let command = Command::Run {
            command: encode(&["manage"])?,
            timeout_ms: FOREVER_MS,
        };
        let (core, host) = (self.core.clone(), &mut self.host);
        let silence = core.config.limits.silence;
        self.domain.attend(
            &command,
            silence,
            on_silence,
            &mut |memory, frame, capacity| {
                let reply = serve(&core, host, memory, frame, capacity);
                // It runs for as long as there is work, and nobody reads all of this.
                if host.events.len() > 4096 {
                    host.events.drain(..2048);
                }
                (reply, false)
            },
        )
    }
}

impl Supervisor {
    /// Put a new management machine in charge, and run the controller in it. If it crashes
    /// or hangs, another one takes its place, until [`Self::kill`].
    pub fn start_management(&self) -> Result<u64, SupervisorError> {
        let core = &self.0;
        let (last, kills) = {
            let books = core.books();
            core.check_running()?;
            (books.canon.state().instance, core.kills())
        };
        // Until another machine is in charge, it stays noted why there is none, and that none
        // is wanted: nobody has begun anything that would change that.
        self.replace(last, kills, |management| {
            management.is_wanted = true;
            management.barren = 0;
            management.failure = None;
        })
    }

    /// Put another management machine in charge at once. The last one is not told, and
    /// killed after [a while](crate::Limits::grace).
    pub fn replace_management(&self) -> Result<u64, SupervisorError> {
        let (last, kills) = {
            let books = self.0.books();
            (books.canon.state().instance, self.0.kills())
        };
        self.replace(last, kills, |_| {})
    }

    /// Replace machine `last`, unless somebody else has done so, or the kill switch was pulled
    /// since there were `kills`. Only once the next one is in charge, `begin` changes what is
    /// known about these machines, before anybody else can.
    fn replace(
        &self,
        last: u64,
        kills: u64,
        begin: impl FnOnce(&mut Management),
    ) -> Result<u64, SupervisorError> {
        let core = &self.0;
        // First the thread: once another machine is in charge, somebody has to run it.
        let thread = core.attendant(kills)?;
        let Some((number, earlier)) = core.fence_and(last, kills, begin)? else {
            return Err(superseded());
        };
        // It waits for this, so it is there to take it.
        let _ = thread.send(number);
        core.retire(earlier);
        Ok(number)
    }

    /// Put a management machine in charge that runs no controller, but what it is told.
    pub fn console(&self) -> Result<Console, SupervisorError> {
        let core = &self.0;
        let (number, earlier, kills) = {
            // At once, so nobody else can take charge in between. If this one does not either,
            // whoever is in charge is still replaced when it ends.
            let mut books = core.books();
            let last = books.canon.state().instance;
            let fenced = core.fence_all_in(&mut books, last)?;
            let (number, earlier) = fenced.ok_or_else(superseded)?;
            books.management.is_wanted = false;
            (number, earlier, core.kills())
        };
        core.changed.notify_all();
        core.retire(earlier);
        Ok(Console::start(core, number, kills)?)
    }
}

fn superseded() -> SupervisorError {
    let why = "somebody else has just replaced it";
    ActionableRefusal::new(RefusalCode::InProgress, why).into()
}

impl Core {
    /// Kill machines that were replaced, after a while.
    fn retire(&self, killers: Vec<Killer>) {
        if killers.is_empty() {
            return;
        }
        let grace = self.config.limits.grace;
        let later = background(move |killers: Vec<Killer>| {
            std::thread::sleep(grace);
            killers.iter().for_each(Killer::kill);
        });
        match later {
            Ok(thread) => {
                let _ = thread.send(killers);
            }
            // They have no rights any more. Without a thread, they do not get that while.
            Err(_) => killers.iter().for_each(Killer::kill),
        }
    }

    /// A thread that runs the management machine whose number it is given, and those after it.
    /// It has to be there before that machine is put in charge: the host may have no threads
    /// left, and nobody would run or replace the machine then.
    fn attendant(self: &Arc<Self>, kills: u64) -> Refusable<mpsc::Sender<u64>> {
        let core = self.clone();
        background(move |number| core.run_instances(number, kills))
    }

    /// Run management machine `number`, which is in charge already, and see to it that there
    /// is another one after it. Neither happens if the kill switch was pulled since there were
    /// `kills`, even if it was released again.
    ///
    /// Whoever follows one that has ended is run here, too, so that takes no other thread.
    pub(crate) fn run_instances(self: &Arc<Self>, number: u64, kills: u64) {
        let mut next = Some(number);
        while let Some(number) = next {
            // How it has ended does not matter: a controller also ends in order if it is
            // refused an answer. Whether somebody has to follow it is for the books to say,
            // which know of its successor and of the kill switch.
            next = match self.run_instance(number, kills) {
                true => self.succeed_instance(number, kills),
                false => None,
            };
        }
    }

    /// Run one management machine to its end. Returns whether it still has to be replaced,
    /// which was done already if it hung.
    fn run_instance(self: &Arc<Self>, number: u64, kills: u64) -> bool {
        let replaced = AtomicU64::new(0);
        let ended = Console::start(self, number, kills).and_then(|mut console| {
            let killer = console.killer().clone();
            console.control(&mut || {
                if replaced.load(SeqCst) == 1 {
                    return None;
                }
                // It hangs. The next one starts first, and whatever this one still wants is
                // refused, for as long as it is left to try. If there is no thread for the
                // next one, this one ends at once, and leaves it its own.
                let thread = self.attendant(kills).ok()?;
                replaced.store(1, SeqCst);
                if let Some(next) = self.succeed_instance(number, kills) {
                    let _ = thread.send(next);
                }
                let grace = self.config.limits.grace;
                self.retire(vec![killer.clone()]);
                Some(grace.saturating_add(Duration::from_secs(1)))
            })
        });
        let output = match &ended {
            Ok(stopped) => String::from_utf8_lossy(&stopped.output).into_owned(),
            Err(error) => error.to_string(),
        };
        {
            let mut books = self.books();
            let outputs = &mut books.management.outputs;
            outputs.insert(number, output);
            while outputs.len() > 64 {
                outputs.pop_first();
            }
        }
        self.changed.notify_all();
        replaced.load(SeqCst) == 0
    }

    /// Replace machine `number`, if it is in charge and somebody has to be.
    ///
    /// All of that is decided while the books are locked, so the kill switch either comes
    /// before it, and there is no other one, or finds the other one. Returns the number of the
    /// other one, which the caller has to run.
    fn succeed_instance(&self, number: u64, kills: u64) -> Option<u64> {
        let next = {
            let mut books = self.books();
            let is_current = books.canon.state().instance == number && self.kills() == kills;
            if !is_current || !books.management.is_wanted || self.check_running().is_err() {
                return None;
            }
            books.management.barren += 1;
            if books.management.barren > MAX_BARREN {
                let why = "too many in a row have ended without having got an answer";
                books.management.failure = Some(why.into());
                books.management.is_wanted = false;
                drop(books);
                self.changed.notify_all();
                return None;
            }
            let fenced = self.fence_in(&mut books, number);
            match &fenced {
                Ok(Some(_)) => books.management.replaced += 1,
                Ok(None) => {}
                Err(error) => books.management.failure = Some(error.to_string()),
            }
            fenced.ok().flatten()
        };
        self.changed.notify_all();
        next
    }
}
