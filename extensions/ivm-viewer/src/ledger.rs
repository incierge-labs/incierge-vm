// SPDX-License-Identifier: Apache-2.0
//! Reads the two logs of a ledger, and checks their chains while doing so.
//!
//! * `LEDGER` holds the budget: grants, charges and settlements.
//! * `LEDGER.control/spine/cold/NNNNNN.jsonl` holds everything else.
//!
//! In both, each record names the SHA-256 of the one before it. That is checked here on
//! the exact text. The signatures of the second are not: that needs the public keys of
//! the daemon and is the business of `ivm doctor`. The pages say so.

use crate::store::{Store, read_file, sha256};
use serde_json::Value;
use serde_json::value::RawValue;
use std::collections::{BTreeMap, HashMap};
use std::fs;

const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// How far a chain could be followed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chain {
    pub records: u64,
    /// Files that make up the log.
    pub segments: u64,
    pub head: String,
    /// The first reason to stop trusting it. Records behind that are not shown.
    pub broken: Option<String>,
    /// Bytes behind the last complete record. Being written, or cut off by a crash.
    pub torn: usize,
}

#[derive(Debug, Clone)]
pub struct Put {
    pub stream: String,
    pub key: String,
    pub body: Value,
    /// A copy at the start of a segment of what was written earlier.
    pub carried: bool,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub seq: u64,
    pub at_ms: u64,
    pub puts: Vec<Put>,
}

#[derive(Debug, Clone, Default)]
pub struct Spine {
    pub records: Vec<Record>,
    pub chain: Chain,
}

type Fields = HashMap<String, Box<RawValue>>;

fn split_complete(bytes: &[u8]) -> (&[u8], usize) {
    let end = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |n| n + 1);
    (&bytes[..end], bytes.len() - end)
}

impl Spine {
    pub fn read(store: &Store) -> Self {
        let mut spine = Self {
            chain: Chain {
                head: ZERO.into(),
                ..Chain::default()
            },
            ..Self::default()
        };
        if let Err(why) = spine.follow(store) {
            spine.chain.broken = Some(why);
        }
        spine
    }

    fn follow(&mut self, store: &Store) -> Result<(), String> {
        let folder = store.segments();
        store.directory(&folder).map_err(|e| e.to_string())?;
        let entries =
            fs::read_dir(&folder).map_err(|e| format!("The log could not be opened: {e}."))?;
        let mut numbers = Vec::new();
        for entry in entries {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            if let Some(stem) = name.to_string_lossy().strip_suffix(".jsonl") {
                let n = stem.parse::<u64>().map_err(|_| "invalid segment name")?;
                if stem != format!("{n:06}") {
                    return Err("invalid segment name".into());
                }
                numbers.push(n);
            }
        }
        numbers.sort_unstable();
        self.chain.segments = numbers.len() as u64;
        if numbers.is_empty() {
            return Err("The log has no segments.".into());
        }
        if numbers != (1..=numbers.len() as u64).collect::<Vec<_>>() {
            return Err("A segment of the log is missing.".into());
        }
        let mut previous: Option<String> = None;
        for n in &numbers {
            let path = folder.join(format!("{n:06}.jsonl"));
            let bytes =
                read_file(&path).map_err(|e| format!("Segment {n} could not be read: {e}."))?;
            let (complete, torn) = split_complete(&bytes);
            if torn > 0 && *n != numbers.len() as u64 {
                return Err(format!("Segment {n} ends in the middle of a record."));
            }
            self.chain.torn = torn;
            if complete.is_empty() {
                return Err(format!("Segment {n} has no complete record."));
            }
            let text = std::str::from_utf8(complete)
                .map_err(|_| format!("Segment {n} contains something that is not text."))?;
            for (i, line) in text.lines().enumerate() {
                let start = (i == 0).then_some(&previous);
                self.append(line, start, *n)
                    .map_err(|why| format!("Segment {n}, line {}: {why}", i + 1))?;
            }
            previous = Some(sha256(&bytes));
        }
        Ok(())
    }

    /// `start` is given for the first record of a segment, with the digest of the file
    /// before it.
    fn append(
        &mut self,
        line: &str,
        start: Option<&Option<String>>,
        segment: u64,
    ) -> Result<(), String> {
        let malformed = || "this is no record".to_owned();
        let fields: Fields = serde_json::from_str(line).map_err(|_| malformed())?;
        let raw = fields.get("record").ok_or_else(malformed)?.get();
        let hash: String = fields
            .get("hash")
            .and_then(|h| serde_json::from_str(h.get()).ok())
            .ok_or_else(malformed)?;
        if sha256(raw.as_bytes()) != hash {
            return Err("its text does not match its hash".into());
        }
        let mut record: Value = serde_json::from_str(raw).map_err(|_| malformed())?;
        let seq = record["seq"].as_u64().ok_or_else(malformed)?;
        if record["prev"] != self.chain.head.as_str() || seq != self.chain.records {
            return Err("it does not continue the record before it".into());
        }
        if let Some(previous) = start {
            if record["start"]["segment"] != segment
                || record["start"]["previous_sha256"] != serde_json::json!(previous)
            {
                return Err("it does not continue the file before it".into());
            }
        } else if !record["start"].is_null() {
            return Err("a segment starts in the middle of a file".into());
        }
        let puts = match record["puts"].take() {
            Value::Array(puts) => puts,
            _ => return Err(malformed()),
        };
        let puts = puts
            .into_iter()
            .map(|mut p| {
                if (!p["carried_from"].is_null()
                    && (start.is_none() || !p["carried_from"].is_u64()))
                    || (p["stream"] == "flight"
                        && !p["body"]["blobs"].is_null()
                        && !p["body"]["blobs"].is_object())
                {
                    return None;
                }
                Some(Put {
                    stream: p["stream"].as_str()?.to_owned(),
                    key: p["key"].as_str()?.to_owned(),
                    carried: !p["carried_from"].is_null(),
                    body: p["body"].take(),
                })
            })
            .collect::<Option<_>>()
            .ok_or_else(malformed)?;
        self.records.push(Record {
            seq,
            at_ms: record["at_unix_ms"].as_u64().unwrap_or(0),
            puts,
        });
        self.chain.records += 1;
        self.chain.head = hash;
        Ok(())
    }
}

/// One capability grant, with what has become of its budget.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grant {
    pub jti: String,
    pub parent: Option<String>,
    pub scopes: Vec<String>,
    pub reversibility: String,
    pub expires_unix: u64,
    pub cap: u64,
    /// Direct charges, and the final spending of settled children.
    pub spent: u64,
    /// Set aside for children that are not settled.
    pub reserved: u64,
    pub settled: bool,
}

impl Grant {
    pub fn left(&self) -> u64 {
        if self.settled {
            return 0;
        }
        self.cap
            .saturating_sub(self.spent)
            .saturating_sub(self.reserved)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Budget {
    /// In the order in which they were issued.
    pub grants: Vec<Grant>,
    pub chain: Chain,
    pub hashes: Vec<String>,
    /// Direct charges only. Settlements move charges between grants.
    pub charged: u64,
}

impl Budget {
    pub fn read(store: &Store) -> Self {
        let mut budget = Self::default();
        budget.chain.segments = 1;
        budget.chain.head = ZERO.into();
        let result = read_file(&store.ledger)
            .map_err(|e| format!("The budget ledger could not be opened: {e}."))
            .and_then(|bytes| {
                let (complete, torn) = split_complete(&bytes);
                budget.chain.torn = torn;
                let text = std::str::from_utf8(complete)
                    .map_err(|_| "The budget ledger contains something that is not text.")?;
                if text.is_empty() {
                    return Err("The budget ledger is empty.".into());
                }
                for (i, line) in text.lines().enumerate() {
                    budget
                        .append(line)
                        .map_err(|why| format!("Budget ledger, line {}: {why}", i + 1))?;
                }
                Ok(())
            });
        budget.chain.broken = result.err();
        budget
    }

    pub fn grant(&self, jti: &str) -> Option<&Grant> {
        self.grants.iter().find(|g| g.jti == jti)
    }

    fn change(&mut self, jti: &str) -> Result<&mut Grant, String> {
        self.grants
            .iter_mut()
            .find(|g| g.jti == jti)
            .ok_or_else(|| format!("the grant {jti} was never issued"))
    }

    fn append(&mut self, line: &str) -> Result<(), String> {
        let malformed = || "this is no record".to_owned();
        let fields: Fields = serde_json::from_str(line).map_err(|_| malformed())?;
        let raw = |name: &str| fields.get(name).map(|v| v.get()).ok_or_else(malformed);
        let text = |name: &str| -> Result<String, String> {
            serde_json::from_str(raw(name)?).map_err(|_| malformed())
        };
        let (seq, prev, hash) = (raw("seq")?, text("prev")?, text("hash")?);
        if sha256(format!("[{seq},\"{prev}\",{}]", raw("event")?).as_bytes()) != hash {
            return Err("its text does not match its hash".into());
        }
        if prev != self.chain.head || seq != self.chain.records.to_string() {
            return Err("it does not continue the record before it".into());
        }
        let event: Value = serde_json::from_str(raw("event")?).map_err(|_| malformed())?;
        self.apply(&event)?;
        self.chain.records += 1;
        self.chain.head.clone_from(&hash);
        self.hashes.push(hash);
        Ok(())
    }

    fn apply(&mut self, event: &Value) -> Result<(), String> {
        let malformed = || "this is no record".to_owned();
        let jti = event["jti"].as_str();
        if self.chain.records == 0 && event["op"] != "genesis" {
            return Err("missing genesis".into());
        }
        match event["op"].as_str() {
            Some("genesis") if self.chain.records == 0 => {}
            Some("grant") => {
                let g = &event["grant"];
                let text = |v: &Value| v.as_str().map(str::to_owned);
                let grant = Grant {
                    jti: text(&g["jti"]).ok_or_else(malformed)?,
                    parent: text(&g["parent_jti"]),
                    scopes: g["tool_scopes"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(text)
                        .collect(),
                    reversibility: text(&g["reversibility"]).unwrap_or_default(),
                    expires_unix: g["exp_unix"].as_u64().unwrap_or(0),
                    cap: g["cost_cap_micro_usd"].as_u64().ok_or_else(malformed)?,
                    ..Grant::default()
                };
                if self.grant(&grant.jti).is_some() {
                    return Err("duplicate grant".into());
                }
                if let Some(parent) = &grant.parent {
                    let parent = self.change(parent)?;
                    if parent.settled || grant.cap > parent.left() {
                        return Err("invalid child reservation".into());
                    }
                    parent.reserved += grant.cap;
                }
                self.grants.push(grant);
            }
            Some("charge") => {
                let amount = event["micro_usd"].as_u64().ok_or_else(malformed)?;
                let grant = self.change(jti.ok_or_else(malformed)?)?;
                if grant.settled || amount > grant.left() {
                    return Err("invalid charge".into());
                }
                grant.spent += amount;
                self.charged = self.charged.checked_add(amount).ok_or("charge overflow")?;
            }
            Some("settle") => {
                let grant = self.change(jti.ok_or_else(malformed)?)?;
                if grant.settled || grant.reserved != 0 {
                    return Err("invalid settlement".into());
                }
                grant.settled = true;
                let (cap, spent, parent) = (grant.cap, grant.spent, grant.parent.clone());
                if let Some(parent) = parent {
                    let parent = self.change(&parent)?;
                    parent.reserved = parent
                        .reserved
                        .checked_sub(cap)
                        .ok_or("invalid reservation")?;
                    parent.spent += spent;
                }
            }
            _ => return Err(malformed()),
        }
        Ok(())
    }
}

/// Current rows by stream and key, as of the last record that was applied.
#[derive(Debug, Default)]
pub struct Rows(BTreeMap<String, BTreeMap<String, Value>>);

impl Rows {
    pub fn apply(&mut self, put: &Put) {
        let stream = self.0.entry(put.stream.clone()).or_default();
        if put.body.is_null() {
            stream.remove(&put.key);
        } else {
            stream.insert(put.key.clone(), put.body.clone());
        }
    }

    pub fn get(&self, stream: &str, key: &str) -> &Value {
        self.0
            .get(stream)
            .and_then(|s| s.get(key))
            .unwrap_or(&Value::Null)
    }

    pub fn all(&self, stream: &str) -> impl Iterator<Item = (&String, &Value)> {
        self.0.get(stream).into_iter().flatten()
    }
}
