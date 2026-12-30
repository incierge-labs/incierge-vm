// SPDX-License-Identifier: Apache-2.0
//! Replayable state transitions against the real worker, Spine, CAS and WAG.
//! Entropy ends before the first transition. Host timestamps, execution IDs
//! and which of two equally priced branches wins never choose the next step.
//! Runs require a dedicated process for the hardware VM and descriptor census.

mod host;

use std::path::Path;

use serde::{Deserialize, Serialize};

pub const MAX_OPS: usize = 256;
pub const RECOVERY_BOUND: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DstMode {
    Safety,
    Liveness,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Op {
    Write(u8),
    Save,
    Restore,
    Fork,
    Spend(u8),
    Collect,
    Reload,
    FailedCommand,
    AbortUpload(u8),
    DamageLedger,
    DamageSpine,
    DamageBlob,
}

impl Op {
    fn decode([tag, value]: [u8; 2]) -> Self {
        use Op::*;
        match tag % 12 {
            0 => Write(value),
            1 => Save,
            2 => Restore,
            3 => Fork,
            4 => Spend(value),
            5 => Collect,
            6 => Reload,
            7 => FailedCommand,
            8 => AbortUpload(value),
            9 => DamageLedger,
            10 => DamageSpine,
            _ => DamageBlob,
        }
    }

    fn reduce(self) -> Option<Self> {
        match self {
            Self::Write(1..) => Some(Self::Write(0)),
            Self::AbortUpload(1..) => Some(Self::AbortUpload(0)),
            Self::Spend(1..) => Some(Self::Spend(0)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Schedule {
    pub seed: u64,
    pub mode: DstMode,
    ops: Vec<Op>,
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Counterexample {
    pub seed: u64,
    pub mode: DstMode,
    pub original_len: usize,
    pub shrunk_ops: Vec<Op>,
    pub violated_invariant: String,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Outcome {
    Safe,
    Verified,
    Hold,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Report {
    pub outcome: Outcome,
    pub recovery_steps: usize,
    pub spent_micro_usd: u64,
    pub failures: usize,
    pub stale_commits_rejected: usize,
    pub workspace: ivm_proto::Sha256Digest,
}

/// The same signed Court helper as for a server deployment.
pub struct Host<'a> {
    pub kernel: &'a [u8],
    pub court: &'a Path,
}

impl Schedule {
    /// In Safety the entire run admits faults. In Liveness the supplied
    /// length is the exclusive fault_cutoff, followed by a fixed recovery
    /// protocol. Deletions move the cutoff with the prefix on replay.
    pub fn seeded(seed: u64, mode: DstMode, length: usize) -> Self {
        // SplitMix64, including seed zero. Materialize just the finite input.
        let len = length.min(MAX_OPS);
        let mut buffer = [0u8; MAX_OPS * 2];
        let mut state = seed;
        for bytes in buffer
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .take((2 * len).div_ceil(8))
        {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            bytes.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        let ops = buffer[..2 * len]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(Op::decode);
        Self::from_ops(seed, mode, ops)
    }

    pub fn from_ops(seed: u64, mode: DstMode, ops: impl IntoIterator<Item = Op>) -> Self {
        Self {
            seed,
            mode,
            ops: ops.into_iter().take(MAX_OPS).collect(),
        }
    }

    pub fn ops(&self) -> &[Op] {
        &self.ops
    }

    /// An invariant failure is returned as stable JSON, ready for archiving.
    pub fn run(&self, host: &Host<'_>) -> Result<Report, String> {
        self.run_with(host, |_, _| {})
    }

    /// Additional deterministic fault injection in the isolated workspace.
    /// The callback is replayed after each prefix step during reduction too.
    pub fn run_with(&self, host: &Host<'_>, inject: impl Fn(Op, &Path)) -> Result<Report, String> {
        let replay = |ops: &[Op]| host::run(host, self.mode, ops, &inject);
        let failure = match replay(&self.ops) {
            Ok(report) => return Ok(report),
            Err(invariant) => invariant,
        };
        let shrunk_ops = shrink(self.ops.clone(), |ops| replay(ops).err() == Some(failure));
        let example = Counterexample {
            seed: self.seed,
            mode: self.mode,
            original_len: self.ops.len(),
            shrunk_ops,
            violated_invariant: failure.into(),
        };
        Err(serde_json::to_string(&example).map_err(|e| e.to_string())?)
    }
}

// Delete coarse chunks first, down to individual operations. Repeat deletion
// after simplifying operands because this may eliminate another prerequisite.
fn shrink(mut ops: Vec<Op>, fails: impl Fn(&[Op]) -> bool) -> Vec<Op> {
    loop {
        let mut width = ops.len();
        while width != 0 {
            let mut start = 0;
            while start < ops.len() {
                let mut candidate = ops.clone();
                candidate.drain(start..(start + width).min(ops.len()));
                if fails(&candidate) {
                    ops = candidate;
                    start = 0;
                } else {
                    start += width;
                }
            }
            width /= 2;
        }
        let mut changed = false;
        for index in 0..ops.len() {
            if let Some(reduced) = ops[index].reduce() {
                let mut candidate = ops.clone();
                candidate[index] = reduced;
                if fails(&candidate) {
                    ops = candidate;
                    changed = true;
                }
            }
        }
        if !changed {
            return ops;
        }
    }
}
