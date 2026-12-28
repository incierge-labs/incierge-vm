// SPDX-License-Identifier: Apache-2.0
//! The controller of other machines. It asks the host what there is to decide, decides, and
//! asks the host to do that. [`ivm_guest_core::controller`] is the part that decides.
//!
//! It cannot do anything itself, and does not remember anything: if this machine is
//! replaced by another one, that one goes on.

use ivm_guest_core::controller::{Order, Situation, decide};

use crate::bus::{self, Request};
use crate::generation::Page;
use crate::{Hex, println};

const DEVICE: u8 = 8;
const NAME: &[u8] = b"io.control";
/// How long the host may wait for something to happen.
const WAIT_MS: u32 = 250;

/// The refusal that says that the device has to be attached.
const DISCONNECTED: u8 = 27;

fn header(function: u8) -> [u8; 8] {
    [DEVICE, function, 1, 0, 0, 0, 0, 0]
}

/// Attach to the device. The host forgets that if it changes anything about this machine.
fn attach(page: Page) -> bool {
    let request = Request {
        op: 2,
        class: 0,
        capability: NAME,
        payload: &[&header(0)],
        epoch: None,
    };
    let mut buffer = [0; 128];
    bus::call(page, &request, &mut buffer).is_ok_and(bus::is_ok)
}

/// Returns once the host does not want this machine to control anything any more.
pub fn run(page: Page) -> bool {
    if !attach(page) {
        println!("control: no device");
        return false;
    }
    loop {
        let mut buffer = [0; 512];
        let request = Request {
            op: 5,
            class: 0,
            capability: b"",
            payload: &[&header(1), &WAIT_MS.to_le_bytes()],
            epoch: None,
        };
        let reply = match bus::call(page, &request, &mut buffer) {
            Ok(reply) if bus::is_ok(reply) => reply,
            Ok(reply) if reply[5] == DISCONNECTED => {
                if attach(page) {
                    continue;
                }
                println!("control: the device is gone");
                return false;
            }
            Ok(reply) => {
                println!("control: dismissed {}", reply[5]);
                return true;
            }
            Err(error) => {
                println!("control: error {error}");
                return false;
            }
        };
        let Some(situation) = Situation::decode(&reply[32..]) else {
            println!("control: the host speaks another language");
            return false;
        };
        let order = decide(&situation);
        match (order, &situation.task) {
            (Order::End, _) => {
                println!("control: stopped");
                return true;
            }
            (Order::Wait, _) | (_, None) => {}
            (order, Some(task)) => give(page, task.name, task.epoch, order),
        }
    }
}

/// Have the host carry out an order. If it refuses, the next situation says why.
fn give(page: Page, task: &str, epoch: u64, order: Order) {
    let strategy_and_cap;
    let reason;
    let (what, op, class, function, rest): (_, u8, u8, u8, [&[u8]; 2]) = match &order {
        Order::Launch { strategy, cost_cap } => {
            strategy_and_cap = (strategy.to_le_bytes(), cost_cap.to_le_bytes());
            let rest: [&[u8]; 2] = [&strategy_and_cap.0, &strategy_and_cap.1];
            ("launch", 2, 1, 2, rest)
        }
        Order::Judge(ticket) => ("judge", 10, 1, 3, [ticket, b""]),
        Order::Commit(ticket) => ("commit", 11, 2, 4, [ticket, b""]),
        Order::Hold(why) => {
            reason = [*why as u8];
            ("hold", 6, 1, 5, [&reason, b""])
        }
        Order::Reconcile => ("reconcile", 12, 1, 6, [b"", b""]),
        Order::Wait | Order::End => return,
    };
    let name: &[u8] = if op == 2 { NAME } else { b"" };
    let request = Request {
        op,
        class,
        capability: name,
        payload: &[
            &header(function),
            &(task.len() as u32).to_le_bytes(),
            task.as_bytes(),
            &epoch.to_le_bytes(),
            rest[0],
            rest[1],
        ],
        epoch: None,
    };
    let mut buffer = [0; 512];
    match bus::call(page, &request, &mut buffer) {
        Ok(reply) if bus::is_ok(reply) => {
            println!("control: {what} {task} {epoch}: ok {}", Hex(&reply[32..]));
        }
        Ok(reply) => println!("control: {what} {task} {epoch}: refused {}", reply[5]),
        Err(error) => println!("control: {what} {task} {epoch}: error {error}"),
    }
}
