// SPDX-License-Identifier: Apache-2.0
//! The verifier mode: judge one case by the rules of the host, and power off.
//!
//! The kernel enters it if the VMM passes the addresses of an oracle in `X5` and of a case
//! in `X6`, both of which are in RAM that it can only read. `ivm_devices::verifier` describes
//! them, and what the rules mean. There is no console in this mode, and nothing else that
//! could be reached: the finding goes to the Done Gate, which is the only device.
//!
//! What this cannot make sense of is unmeasurable. It never passes for lack of a rule, of an
//! observation, or of knowledge about either.

use crate::bus::{self, Request};
use crate::generation::Page;
use crate::hvc::psci;
use crate::sha256;

const ORACLE_MAGIC: [u8; 4] = *b"IVMO";
const CASE_MAGIC: [u8; 4] = *b"IVMC";
const VERSION: u32 = 1;
const ORACLE_SIZE: usize = 0x4000;
const CASE_SIZE: usize = 0x10_0000;
const ORACLE_HEADER_LEN: usize = 16;
const RULE_LEN: usize = 32;
const CASE_HEADER_LEN: usize = 64;
const OBSERVATION_HEADER_LEN: usize = 24;
/// The numbers of the relations that an observation can have. Zero is only for rules.
const RELATIONS: core::ops::RangeInclusive<u8> = 1..=7;

/// The operation, the class of effect, and the call that reports a finding.
const VERIFY: u8 = 10;
const IDEMPOTENT: u8 = 1;
const REPORT: [u8; 8] = [23, 3, 1, 0, 0, 0, 0, 0];

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Verdict {
    Pass = 1,
    Fail = 2,
    Unmeasurable = 3,
}
use Verdict::{Fail, Pass, Unmeasurable};

impl Verdict {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Fail, _) | (_, Fail) => Fail,
            (Pass, Pass) => Pass,
            _ => Unmeasurable,
        }
    }
}

fn pass_if(holds: bool) -> Verdict {
    if holds { Pass } else { Fail }
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk().copied()
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    array(bytes, at).map(u32::from_le_bytes)
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    array(bytes, at).map(u64::from_le_bytes)
}

#[derive(Clone, Copy)]
struct Rule {
    id: u32,
    /// Zero for the structure, and one for the domain.
    layer: u8,
    kind: u8,
    /// Zero stands for all.
    relation: u8,
    a: u64,
    b: u64,
}

struct Oracle<'a> {
    rules: &'a [u8],
}

impl<'a> Oracle<'a> {
    /// Also returns all of its bytes.
    fn read(region: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let count = u32_at(region, 8)? as usize;
        let end = count
            .checked_mul(RULE_LEN)?
            .checked_add(ORACLE_HEADER_LEN)?;
        let all = region.get(..end)?;
        let known = array(all, 0)? == ORACLE_MAGIC && u32_at(all, 4)? == VERSION;
        let rules = &all[ORACLE_HEADER_LEN..];
        known.then_some((Self { rules }, all))
    }

    fn rules(&self) -> impl Iterator<Item = Rule> {
        let rules = self.rules.as_chunks::<RULE_LEN>().0.iter();
        rules.map(|bytes| {
            let word = |at: usize| u64_at(bytes, at).unwrap_or(0);
            Rule {
                id: word(0) as u32,
                layer: bytes[4],
                kind: bytes[5],
                relation: bytes[6],
                a: word(8),
                b: word(16),
            }
        })
    }
}

/// How one trial has ended, and what a trial that it is compared to has returned.
struct Observation<'a> {
    relation: u8,
    status: u8,
    exit: u32,
    base_exit: u32,
    output: &'a [u8],
    base: &'a [u8],
}

struct Case<'a> {
    nonce: [u8; 16],
    artifact: [u8; 32],
    count: u32,
    observations: &'a [u8],
}

impl<'a> Case<'a> {
    fn read(region: &'a [u8]) -> Option<Self> {
        let known = array(region, 0)? == CASE_MAGIC && u32_at(region, 4)? == VERSION;
        known.then_some(Self {
            nonce: array(region, 8)?,
            artifact: array(region, 24)?,
            count: u32_at(region, 56)?,
            observations: region.get(CASE_HEADER_LEN..)?,
        })
    }

    /// Call `f` for every observation that is meant, with its number, until it returns
    /// something. `None` if they are malformed.
    fn find<T>(
        &self,
        relation: u8,
        mut f: impl FnMut(u32, &Observation<'a>) -> Option<T>,
    ) -> Option<Option<T>> {
        let mut rest = self.observations;
        for number in 1..=self.count {
            let (header, contents) = rest.split_at_checked(OBSERVATION_HEADER_LEN)?;
            if !RELATIONS.contains(&header[0]) {
                return None;
            }
            let (len, base_len) = (u32_at(header, 12)? as usize, u32_at(header, 16)? as usize);
            // Both start at a multiple of 8.
            let (output, contents) = contents.split_at_checked(len.next_multiple_of(8))?;
            let (base, after) = contents.split_at_checked(base_len.next_multiple_of(8))?;
            rest = after;
            let observation = Observation {
                relation: header[0],
                status: header[1],
                exit: u32_at(header, 4)?,
                base_exit: u32_at(header, 8)?,
                output: &output[..len],
                base: &base[..base_len],
            };
            if relation == 0 || relation == observation.relation {
                let found = f(number, &observation);
                if found.is_some() {
                    return Some(found);
                }
            }
        }
        Some(None)
    }
}

/// Numbers of 64 bits, and nothing else.
fn words(bytes: &[u8]) -> Option<impl Iterator<Item = u64>> {
    let (words, rest) = bytes.as_chunks();
    let words = words.iter().map(|&word| u64::from_le_bytes(word));
    rest.is_empty().then_some(words)
}

fn sum(bytes: &[u8]) -> Option<u128> {
    Some(words(bytes)?.map(u128::from).sum())
}

/// Whether one observation is as the rule says.
fn check(rule: &Rule, seen: &Observation) -> Verdict {
    match rule.kind {
        // It has ended by itself. If it was the host that has failed, nothing is known.
        2 => match seen.status {
            0 => Pass,
            1 | 2 => Fail,
            _ => Unmeasurable,
        },
        // What follows is about results, and there may be none.
        _ if seen.status != 0 => Unmeasurable,
        3 => pass_if((rule.a..=rule.b).contains(&(seen.output.len() as u64))),
        4 => pass_if(seen.output == seen.base && seen.exit == seen.base_exit),
        5 => match (sum(seen.output), sum(seen.base)) {
            (Some(output), Some(base)) => pass_if(output == base),
            _ => Fail,
        },
        6 => pass_if(words(seen.output).is_some_and(|mut all| all.all(|w| w <= rule.a))),
        7 => pass_if(u64::from(seen.exit) == rule.a),
        _ => Unmeasurable,
    }
}

/// The verdict on all observations, and the first one that it is about.
fn judge(rule: &Rule, case: &Case) -> Option<(Verdict, u32)> {
    let mut count = 0;
    let mut unknown = None;
    let failed = case.find(rule.relation, |number, seen| {
        count += 1;
        if rule.kind == 1 {
            return None;
        }
        match check(rule, seen) {
            Pass => None,
            Fail => Some(number),
            Unmeasurable => {
                unknown.get_or_insert(number);
                None
            }
        }
    })?;
    Some(match (failed, unknown) {
        (Some(number), _) => (Fail, number),
        (None, Some(number)) => (Unmeasurable, number),
        // Too few of them are no failure, but no success either. For the other rules, one
        // is enough, and none is not enough for any.
        _ if count < if rule.kind == 1 { rule.a.max(1) } else { 1 } => (Unmeasurable, 0),
        _ => (Pass, 0),
    })
}

struct Finding {
    structure: Verdict,
    domain: Verdict,
    rule: u32,
    observation: u32,
}

const UNKNOWN: Finding = Finding {
    structure: Unmeasurable,
    domain: Unmeasurable,
    rule: 0,
    observation: 0,
};

/// `None` if the case or the oracle is malformed.
fn judge_all(oracle: &Oracle, case: &Case) -> Option<Finding> {
    // All of it first: a rule stops at the first observation that it is not true of, and does
    // not get to know what comes after that.
    case.find(0, |_, _| None::<()>)?;
    let mut layers = [None; 2];
    let mut worst: Option<(Verdict, u32, u32)> = None;
    for rule in oracle.rules() {
        let (verdict, observation) = judge(&rule, case)?;
        let layer: &mut Option<Verdict> = layers.get_mut(usize::from(rule.layer))?;
        *layer = Some(layer.map_or(verdict, |l| l.and(verdict)));
        let is_worse = match worst {
            None => verdict != Pass,
            Some((earlier, ..)) => earlier == Unmeasurable && verdict == Fail,
        };
        if is_worse {
            worst = Some((verdict, rule.id, observation));
        }
    }
    let (_, rule, observation) = worst.unwrap_or((Pass, 0, 0));
    // Without a rule, nothing is known.
    Some(Finding {
        structure: layers[0].unwrap_or(Unmeasurable),
        domain: layers[1].unwrap_or(Unmeasurable),
        rule,
        observation,
    })
}

/// # Safety
/// There must be [`ORACLE_SIZE`] bytes of RAM at `oracle` and [`CASE_SIZE`] at `case`, which
/// nobody writes to.
pub unsafe fn run(oracle: u64, case: u64, page: Option<Page>) -> ! {
    // SAFETY: up to the caller.
    let region = |address: u64, len| unsafe {
        core::slice::from_raw_parts(core::ptr::with_exposed_provenance(address as usize), len)
    };
    let oracle = Oracle::read(region(oracle, ORACLE_SIZE));
    let case = Case::read(region(case, CASE_SIZE));
    // Without a case there is nothing to report about, and the host takes that for what it is.
    if let (Some((oracle, bytes)), Some(case), Some(page)) = (oracle, case, page) {
        let finding = judge_all(&oracle, &case).unwrap_or(UNKNOWN);
        let verdicts = [finding.structure as u8, finding.domain as u8, 0, 0];
        let payload: [&[u8]; 7] = [
            &REPORT,
            &case.nonce,
            &case.artifact,
            // Of what the rules were read from, and not of what somebody says they are.
            &sha256::digest(bytes),
            &verdicts,
            &finding.rule.to_le_bytes(),
            &finding.observation.to_le_bytes(),
        ];
        let request = Request {
            op: VERIFY,
            class: IDEMPOTENT,
            capability: b"",
            payload: &payload,
            epoch: None,
        };
        let mut buffer = [0; 512];
        let _ = bus::call(page, &request, &mut buffer);
    }
    psci::system_off()
}

// `ivm-vmm` has this file in its tests, which run on the host.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_malformed_case_does_not_fail_by_what_comes_before_that() {
        let mut oracle = b"IVMO\x01\0\0\0\x01\0\0\0\0\0\0\0".to_vec();
        // Rule 1, about the structure: each trial has ended by itself.
        oracle.extend([1, 0, 0, 0, 0, 2, 0, 0]);
        oracle.resize(ORACLE_HEADER_LEN + RULE_LEN, 0);
        let (oracle, _) = Oracle::read(&oracle).unwrap();
        // Two observations, the first of which is of a crash.
        let judged = |second_len: u32| {
            let mut case = b"IVMC\x01\0\0\0".to_vec();
            case.resize(56, 0);
            case.extend(2_u32.to_le_bytes());
            case.resize(CASE_HEADER_LEN + 2 * OBSERVATION_HEADER_LEN, 0);
            case[CASE_HEADER_LEN..][..2].copy_from_slice(&[1, 1]);
            let second = CASE_HEADER_LEN + OBSERVATION_HEADER_LEN;
            case[second] = 1;
            case[second + 12..][..4].copy_from_slice(&second_len.to_le_bytes());
            let finding = judge_all(&oracle, &Case::read(&case).unwrap());
            finding.map(|f| (f.structure as u8, f.rule, f.observation))
        };
        assert_eq!(judged(1), None);
        // Control: if the second is there as a whole, the first one counts.
        assert_eq!(judged(0), Some((Fail as u8, 1, 1)));
    }

    #[test]
    fn an_observation_of_no_relation_is_malformed() {
        let mut oracle = b"IVMO\x01\0\0\0\x02\0\0\0\0\0\0\0".to_vec();
        // Each trial has ended by itself, and has returned what it is compared to.
        for rule in [[1, 0, 0, 0, 0, 2, 0, 0], [2, 0, 0, 0, 1, 4, 0, 0]] {
            oracle.extend(rule);
            oracle.extend([0; RULE_LEN - 8]);
        }
        let (oracle, _) = Oracle::read(&oracle).unwrap();
        let judged = |relation: u8| {
            let mut case = b"IVMC\x01\0\0\0".to_vec();
            case.resize(56, 0);
            case.extend(1_u32.to_le_bytes());
            case.resize(CASE_HEADER_LEN + OBSERVATION_HEADER_LEN, 0);
            case[CASE_HEADER_LEN] = relation;
            let finding = judge_all(&oracle, &Case::read(&case).unwrap());
            finding.map(|f| (f.structure as u8, f.domain as u8))
        };
        for relation in [0, 8, 255] {
            assert_eq!(judged(relation), None, "{relation}");
        }
        // Control.
        for relation in RELATIONS {
            assert_eq!(
                judged(relation),
                Some((Pass as u8, Pass as u8)),
                "{relation}"
            );
        }
    }
}
