// SPDX-License-Identifier: Apache-2.0
//! The manager in a process of its own, for whoever has started that process.
//!
//! The two exchange [`Order`]s and [`Report`]s in the bounded binary frames that workers
//! are given their requests in as well. Jobs from outside, in whatever format, come in
//! through an adapter of Lv.1, which has made a [`JobSpec`] of them by then.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use ivm_proto::{TaskId, WagLedger};
use serde::{Deserialize, Serialize};

use crate::fleet::{Fleet, Reconciled, Settings};
use crate::model::{Counters, Phase, State};
use crate::spec::JobSpec;
use crate::worker::{WorkerError, read_frame, write_frame};

const ORDER: &[u8; 4] = b"IVMO";
const REPORT: &[u8; 4] = b"IVMR";

/// What a manager is to work on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// See [`Config::root`](crate::fleet::Config::root).
    pub root: PathBuf,
    pub ledger: PathBuf,
    pub kernel: PathBuf,
    pub settings: Settings,
    /// Those that are known already are skipped.
    pub jobs: Vec<JobSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Order {
    /// The first one, and only that.
    Open(Box<Plan>),
    /// An event has arrived.
    Signal(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Report {
    /// The first one: what the manager has found.
    Reconciled(Reconciled),
    /// Of all jobs, whenever one has changed.
    Phases(BTreeMap<TaskId, Phase>),
    /// The last one: no job can go on by itself, or the orders have ended, and the rest waits
    /// for events that only the next manager can be told of, or for the budget of jobs that do.
    Ended(Counters),
}

impl Order {
    pub fn write(&self, out: &mut impl Write) -> Result<(), WorkerError> {
        write_frame(out, ORDER, self)
    }

    pub fn read(input: &mut impl Read) -> Result<Self, WorkerError> {
        read_frame(input, ORDER)
    }
}

impl Report {
    pub fn write(&self, out: &mut impl Write) -> Result<(), WorkerError> {
        write_frame(out, REPORT, self)
    }

    pub fn read(input: &mut impl Read) -> Result<Self, WorkerError> {
        read_frame(input, REPORT)
    }
}

/// The next order, or `None` if the orders have ended. An end in the middle of one is an
/// error: it was not followed, and whoever has sent it does not know.
fn next_order(input: &mut impl Read) -> Result<Option<Order>, WorkerError> {
    let mut first = [0];
    loop {
        match input.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => return Order::read(&mut (&first[..]).chain(input)).map(Some),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Be a manager, until no job can go on by itself. It goes on where the last one has
/// stopped. Once the orders have ended, it does not wait for events any more. Fails if there
/// is anything but events among them after the first. For `worker` see [`Launcher::command`](crate::worker::Launcher::command).
pub fn serve(
    mut input: impl Read + Send + 'static,
    out: &mut impl Write,
    worker: Vec<PathBuf>,
) -> Result<(), Box<dyn Error>> {
    let Order::Open(plan) = Order::read(&mut input)? else {
        return Err("the first order has to open a directory".into());
    };
    let config = plan.settings.config(
        plan.root,
        WagLedger::open(plan.ledger)?,
        fs::read(plan.kernel)?,
        worker,
    );
    let fleet = Arc::new(Fleet::open(config)?);
    Report::Reconciled(fleet.reconciled().clone()).write(out)?;

    let known: BTreeSet<_> = fleet.state().jobs.into_keys().collect();
    for job in plan.jobs.into_iter().filter(|j| !known.contains(&j.id)) {
        fleet.submit(job)?;
    }
    let listener = Arc::downgrade(&fleet);
    // How the orders have ended, once they have, and all before that were followed.
    let orders_end = Arc::new(OnceLock::<Result<(), String>>::new());
    let end = Arc::clone(&orders_end);
    // Ends with the process. If the host has no thread left, the manager ends in order.
    let thread = thread::Builder::new().name("ivm-orders".into());
    thread.spawn(move || {
        let ended = loop {
            let name = match next_order(&mut input) {
                Ok(Some(Order::Signal(name))) => name,
                Ok(Some(Order::Open(_))) => break Err("a directory is open already".into()),
                Ok(None) => break Ok(()),
                Err(e) => break Err(format!("an order is not readable: {e}")),
            };
            let Some(fleet) = listener.upgrade() else {
                return;
            };
            if let Err(e) = fleet.signal(&name) {
                eprintln!("ivm-fleet: {name}: {e}");
            }
        };
        let _ = end.set(ended);
    })?;

    let phases = |state: &State| -> BTreeMap<TaskId, Phase> {
        let jobs = state.jobs.values();
        jobs.map(|j| (j.spec.id.clone(), j.phase)).collect()
    };
    let mut last = BTreeMap::new();
    loop {
        fleet.wait(Duration::from_secs(1), |state| phases(state) != last);
        // Before looking at the state, which has all events from before the end then.
        let ended = orders_end.get();
        if let Some(Err(why)) = ended {
            return Err(why.clone().into());
        }
        let moment = fleet.shared().moment();
        let now = phases(&moment.state);
        if now != last {
            Report::Phases(now.clone()).write(out)?;
            last = now;
        }
        let status = fleet.status();
        if let Some(fatal) = status.fatal {
            return Err(fatal.into());
        }
        // About the state that was reported, and only if nothing has happened since.
        if fleet.shared().is_over(&moment, ended.is_some())? {
            Report::Ended(status.counters).write(out)?;
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Knob, Range};
    use crate::spec::Verify;

    #[test]
    fn orders_and_reports_arrive_as_they_were_and_are_not_taken_for_each_other() {
        let id = TaskId::new("a").unwrap();
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let settings = Settings {
            grant_jti: "fleet".into(),
            limits: Default::default(),
            models: Vec::new(),
            rules: [(Knob::WarmPool, Range::exactly(3))].into(),
            pool_heap: 0,
            lease_ms: None,
        };
        let open = Order::Open(Box::new(Plan {
            root: "/r".into(),
            ledger: "/l".into(),
            kernel: "/k".into(),
            settings,
            jobs: vec![JobSpec::new(id.clone(), "out", verify)],
        }));
        let signal = Order::Signal("go".into());
        let mut orders = Vec::new();
        open.write(&mut orders).unwrap();
        signal.write(&mut orders).unwrap();
        assert!(Report::read(&mut &orders[..]).is_err());
        let mut input = &orders[..];
        assert_eq!(Order::read(&mut input).unwrap(), open);
        assert_eq!(Order::read(&mut input).unwrap(), signal);
        assert!(Order::read(&mut input).is_err(), "there are no more");

        for report in [
            Report::Reconciled(Reconciled::default()),
            Report::Phases([(id, Phase::Suspended)].into()),
            Report::Ended(Counters::default()),
        ] {
            let mut bytes = Vec::new();
            report.write(&mut bytes).unwrap();
            assert_eq!(Report::read(&mut &bytes[..]).unwrap(), report);
            bytes.pop();
            assert!(Report::read(&mut &bytes[..]).is_err());
        }
    }

    #[test]
    fn orders_end_only_between_two_of_them() {
        let signal = Order::Signal("go".into());
        let mut orders = Vec::new();
        signal.write(&mut orders).unwrap();
        for cut in 1..orders.len() {
            assert!(next_order(&mut &orders[..cut]).is_err(), "{cut}");
        }
        let mut input = &orders[..];
        assert_eq!(next_order(&mut input).unwrap(), Some(signal));
        assert_eq!(next_order(&mut input).unwrap(), None);
    }

    #[test]
    fn nothing_is_opened_without_a_plan() {
        let mut order = Vec::new();
        Order::Signal("go".into()).write(&mut order).unwrap();
        let mut out = Vec::new();
        for input in [order, b"{\"id\":\"a\"}\n".to_vec()] {
            let served = serve(io_of(input), &mut out, Vec::new());
            assert!(served.is_err());
        }
        assert!(out.is_empty());
    }

    fn io_of(bytes: Vec<u8>) -> std::io::Cursor<Vec<u8>> {
        std::io::Cursor::new(bytes)
    }
}
