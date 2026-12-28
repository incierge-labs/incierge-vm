// SPDX-License-Identifier: Apache-2.0
//! What the controller gets to know, as `ControlNext` returns it:
//!
//! | Size | Field                                                              |
//! |-----:|--------------------------------------------------------------------|
//! |    8 | number of the management machine                                   |
//! |    1 | whether the kill switch was pulled                                 |
//! |    1 | whether there is a task. If not, nothing follows                   |
//! |  4+n | its name                                                           |
//! |    8 | its epoch                                                          |
//! |    1 | bits: stopped, accepted, held, running, reconciled                 |
//! |    4 | attempts left                                                      |
//! |    4 | how many strategies there are                                      |
//! |    8 | those that have failed for this purpose, by bit                    |
//! |    8 | those that have failed for an earlier one, by bit                  |
//! |    8 | budget left, in micro-USD                                          |
//! |    8 | cost of an attempt                                                 |
//! |    4 | effects whose outcome is unknown                                   |
//! |    1 | whether there is a candidate. If not, nothing follows              |
//! |   32 | its ticket                                                         |
//! |    1 | the verdict on it                                                  |
//! |    4 | how often it was judged                                            |

use ivm_proto::wire::Writer;
use ivm_proto::{Epoch, Sha256Digest, Verdict};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Situation {
    pub instance: u64,
    pub is_killed: bool,
    pub task: Option<TaskView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskView {
    pub name: String,
    pub epoch: Epoch,
    pub is_stopped: bool,
    pub is_accepted: bool,
    pub is_held: bool,
    pub is_running: bool,
    pub is_reconciled: bool,
    pub attempts_left: u32,
    pub strategies: u32,
    pub failed: u64,
    pub failed_before: u64,
    pub budget: u64,
    pub attempt_cost: u64,
    pub unknown: u32,
    /// Ticket, verdict, and how often it was judged.
    pub candidate: Option<(Sha256Digest, Verdict, u32)>,
}

impl Situation {
    pub fn encode(&self) -> Vec<u8> {
        let to = Writer::new().u64(self.instance).u8(self.is_killed.into());
        let Some(task) = &self.task else {
            return to.u8(0).finish();
        };
        let flags = [
            task.is_stopped,
            task.is_accepted,
            task.is_held,
            task.is_running,
            task.is_reconciled,
        ];
        let bits = (0..).zip(flags).map(|(n, flag)| u8::from(flag) << n);
        let to = to
            .u8(1)
            .text(&task.name)
            .u64(task.epoch.0)
            .u8(bits.fold(0, |all, bit| all | bit))
            .u32(task.attempts_left)
            .u32(task.strategies)
            .u64(task.failed)
            .u64(task.failed_before)
            .u64(task.budget)
            .u64(task.attempt_cost)
            .u32(task.unknown);
        match &task.candidate {
            None => to.u8(0),
            Some((ticket, verdict, judgments)) => {
                to.u8(1).digest(ticket).u8(verdict.code()).u32(*judgments)
            }
        }
        .finish()
    }
}
