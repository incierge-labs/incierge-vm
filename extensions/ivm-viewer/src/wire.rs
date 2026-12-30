// SPDX-License-Identifier: Apache-2.0
//! Reads the binary records of the Court. Little-endian integers, and lengths before
//! everything that varies. Whatever does not parse to the last byte is no record.

use crate::store::hex;

pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.0.len() {
            return None;
        }
        let (taken, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(taken)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn digest(&mut self) -> Option<String> {
        self.take(32).map(hex)
    }
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }
    pub fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes()?).ok()
    }
    fn finish(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// What the Court itself has concluded, before the host verifier had its say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub verdict: String,
    pub reason: String,
    pub execution: String,
    pub duration_us: u64,
}

fn verdict(code: u8) -> Option<&'static str> {
    match code {
        0 => Some("not_run"),
        1 => Some("pass"),
        2 => Some("fail"),
        3 => Some("unmeasurable"),
        _ => None,
    }
}

fn atom(bytes: &[u8]) -> Option<Finding> {
    let mut r = Reader::new(bytes);
    if r.take(4)? != b"IVMX" || r.u16()? != 1 {
        return None;
    }
    if r.u8()? == 1 {
        r.digest()?;
    }
    for _ in 0..4 {
        r.digest()?;
    }
    r.u8()?;
    r.digest()?;
    r.text()?;
    r.text()?;
    let execution = r.text()?.to_owned();
    r.u64()?;
    let duration_us = r.u64()?;
    r.u64()?;
    let verdict = verdict(r.u8()?)?.to_owned();
    r.digest()?;
    r.digest()?;
    let reason = r.text()?.to_owned();
    r.u8()?;
    r.text()?;
    for _ in 0..r.u16()? {
        r.text()?;
    }
    r.finish()?;
    Some(Finding {
        verdict,
        reason,
        execution,
        duration_us,
    })
}

/// The response of the Court worker: the atom, its seal and the proof.
pub fn finding(bytes: &[u8]) -> Option<Finding> {
    let mut r = Reader::new(bytes);
    let found = atom(r.bytes()?)?;
    r.bytes()?;
    r.bytes()?;
    r.finish()?;
    Some(found)
}

/// The words of the Court in plain language, if they are among those known to mean this.
pub fn explain(finding: &Finding) -> &'static str {
    let says = |needle: &str| finding.reason.contains(needle);
    if finding.verdict == "pass" {
        "Every trial of the Court came out as required."
    } else if says("FAIL of trial 3,") {
        "The bytes the operator requires were not at their place in the submitted file."
    } else if says("FAIL of trial 5,") {
        "A pinned file of the workspace, or the submitted file itself, was not the approved one."
    } else if finding.verdict == "fail" {
        "One of the Court’s trials did not come out as required."
    } else {
        "The Court could not measure this, so it did not decide."
    }
}
