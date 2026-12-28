// SPDX-License-Identifier: Apache-2.0
//! The ledger of what may be spent, and grants that are made of others.

use std::collections::BTreeMap;
use std::fs;
use std::sync::OnceLock;

use ivm_proto::{GrantStatus, Reversibility, Sha256Digest, WagGrant, WagLedger};
use serde_json::Value;
use tempfile::NamedTempFile;

use crate::Input;

fn grant(input: &mut Input) -> WagGrant {
    let scopes = input.u8();
    let names = ["a", "b", "c"].into_iter().enumerate();
    WagGrant {
        jti: "child".into(),
        parent_jti: Some("root".into()),
        tool_scopes: names.filter(|(n, _)| scopes >> n & 1 != 0).map(|(_, s)| s.to_owned()).collect(),
        reversibility: match input.u8() & 1 {
            0 => Reversibility::Reversible,
            _ => Reversibility::Irreversible,
        },
        exp_unix: input.u64(),
        cost_cap_micro_usd: input.u64(),
    }
}

/// A child never may do more than its parent.
fn narrowing(input: &mut Input) {
    let parent = WagGrant { jti: "root".into(), parent_jti: None, ..grant(input) };
    let child = grant(input);
    let is_narrower = child.tool_scopes.is_subset(&parent.tool_scopes)
        && child.exp_unix <= parent.exp_unix
        && (child.reversibility == Reversibility::Reversible || parent.reversibility == Reversibility::Irreversible);
    // The cap depends on what is left, so that is up to the ledger.
    assert_eq!(child.check_narrows(&parent).is_ok(), is_narrower);
    for tool in ["a", "b", "c", "d"] {
        for action in [Reversibility::Reversible, Reversibility::Irreversible] {
            let permitted = |grant: &WagGrant| {
                let expected = grant.tool_scopes.contains(tool)
                    && (action == Reversibility::Reversible
                        || grant.reversibility == Reversibility::Irreversible);
                let actual = grant.check_permits(tool, action).is_ok();
                assert_eq!(actual, expected, "{tool} {action:?} on {}", grant.jti);
                actual
            };
            let (may_parent, may_child) = (permitted(&parent), permitted(&child));
            assert!(!is_narrower || !may_child || may_parent);
        }
    }
}

#[test]
fn narrowing_checks_scope_and_action_even_with_a_larger_cap() {
    let mut pair = [0; 36];
    pair[0] = 3;
    pair[18] = 1;
    pair[28] = 99;
    narrowing(&mut Input(&pair));
    pair[19] = 1;
    narrowing(&mut Input(&pair));
    pair[18] = 4;
    narrowing(&mut Input(&pair));
}

/// What is in the file of a ledger. The file itself is gone, as nobody drops a static.
fn template() -> &'static [u8] {
    static LEDGER: OnceLock<Vec<u8>> = OnceLock::new();
    LEDGER.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wag");
        let ledger = WagLedger::create(&path).unwrap();
        let root = WagGrant {
            jti: "root".into(),
            parent_jti: None,
            tool_scopes: ["a".to_owned()].into(),
            reversibility: Reversibility::Irreversible,
            exp_unix: u64::MAX,
            cost_cap_micro_usd: 100,
        };
        ledger.issue_root(root.clone(), 0).unwrap();
        ledger.charge("root", 10, 0).unwrap();
        let child = WagGrant { jti: "child".into(), parent_jti: Some("root".into()), cost_cap_micro_usd: 50, ..root };
        ledger.allocate_child(child, 0).unwrap();
        ledger.charge("child", 20, 0).unwrap();
        ledger.settle("child").unwrap();
        fs::read(&path).unwrap()
    })
}

/// A grant, and what is left of it.
struct Account {
    grant: WagGrant,
    left: u64,
    spent: u64,
    is_settled: bool,
}

impl Account {
    /// What a ledger has to say about it. What is neither left nor spent is reserved.
    fn status(&self) -> GrantStatus {
        GrantStatus {
            grant: self.grant.clone(),
            spent_micro_usd: self.spent,
            reserved_micro_usd: self.grant.cost_cap_micro_usd - self.left - self.spent,
            settled: self.is_settled,
        }
    }
}

/// All accounts after the history `text`, or `None` if that cannot have been: each record has the
/// digest of the one before it, and does what was permitted then. That is written down here once
/// more, and not taken from the ledger. It is less strict about how a record is written.
fn history(text: &[u8]) -> Option<BTreeMap<String, Account>> {
    let mut accounts = BTreeMap::new();
    let mut before = Sha256Digest::ZERO.0.map(|b| format!("{b:02x}")).concat();
    let lines = str::from_utf8(text).ok()?.strip_suffix('\n')?;
    let is_history = lines.split('\n').enumerate().all(|(seq, line)| {
        let start = format!("{{\"seq\":{seq},\"prev\":\"{before}\",\"event\":");
        let Some((event, hash)) = line.strip_prefix(&start).and_then(|l| l.rsplit_once(",\"hash\":\"")) else {
            return false;
        };
        let body = format!("[{seq},\"{before}\",{event}]");
        before = Sha256Digest::of(body.as_bytes()).0.map(|b| format!("{b:02x}")).concat();
        let Ok(event) = serde_json::from_str::<Value>(event) else {
            return false;
        };
        let is_first = event["op"] == "genesis";
        hash.strip_suffix("\"}") == Some(before.as_str())
            && is_first == (seq == 0)
            && (is_first || happens(&mut accounts, &event).is_some())
    });
    is_history.then_some(accounts)
}

/// Do what a record says. `None` if it was not permitted.
fn happens(accounts: &mut BTreeMap<String, Account>, event: &Value) -> Option<()> {
    let is_usable = |a: &Account, at: u64| !a.is_settled && at < a.grant.exp_unix;
    match event["op"].as_str()? {
        "grant" => {
            let grant: WagGrant = serde_json::from_value(event["grant"].clone()).ok()?;
            let at = event["at_unix"].as_u64()?;
            if grant.jti.is_empty() || accounts.contains_key(&grant.jti) || at >= grant.exp_unix {
                return None;
            }
            if let Some(parent) = &grant.parent_jti {
                let parent = accounts.get_mut(parent).filter(|p| is_usable(p, at))?;
                let is_narrower = grant.tool_scopes.is_subset(&parent.grant.tool_scopes)
                    && grant.exp_unix <= parent.grant.exp_unix
                    && (grant.reversibility == Reversibility::Reversible
                        || parent.grant.reversibility == Reversibility::Irreversible);
                parent.left = parent.left.checked_sub(grant.cost_cap_micro_usd).filter(|_| is_narrower)?;
            }
            let left = grant.cost_cap_micro_usd;
            accounts.insert(grant.jti.clone(), Account { grant, left, spent: 0, is_settled: false });
        }
        "charge" => {
            let at = event["at_unix"].as_u64()?;
            let account = accounts.get_mut(event["jti"].as_str()?).filter(|a| is_usable(a, at))?;
            let cost = event["micro_usd"].as_u64()?;
            account.left = account.left.checked_sub(cost)?;
            account.spent += cost;
        }
        "settle" => {
            let jti = event["jti"].as_str()?;
            let is_child = |a: &Account| a.grant.parent_jti.as_deref() == Some(jti);
            if accounts.values().any(|a| is_child(a) && !a.is_settled) {
                return None;
            }
            let account = accounts.get_mut(jti).filter(|a| !a.is_settled)?;
            account.is_settled = true;
            let (parent, spent) = (account.grant.parent_jti.clone(), account.spent);
            let cap = account.grant.cost_cap_micro_usd;
            if let Some(parent) = parent {
                let parent = accounts.get_mut(&parent)?;
                parent.spent += spent;
                parent.left += cap - spent;
            }
        }
        _ => return None,
    }
    Some(())
}

/// Whatever is done to the file, it is either refused or a history that can have been. The
/// start of what was written always is one.
fn file(input: &mut Input) {
    let original = template();
    let mut text = original.to_vec();
    if input.u8() & 1 == 0 {
        // Whole records: left out, repeated, or in another order.
        let lines: Vec<&[u8]> = original.split_inclusive(|&b| b == b'\n').collect();
        text.clear();
        while !input.is_empty() {
            text.extend(lines[usize::from(input.u8()) % lines.len()]);
        }
    } else {
        input.mutate(&mut text);
    }
    examine(&text);
}

/// Open a ledger with this in its file. Returns whether it was accepted.
fn examine(text: &[u8]) -> bool {
    // Gone at the end of this.
    let file = NamedTempFile::new().unwrap();
    fs::write(file.path(), text).unwrap();
    let is_start = template().starts_with(text) && text.ends_with(b"\n");
    let opened = WagLedger::open(file.path());
    let shown = || String::from_utf8_lossy(text);
    assert!(opened.is_ok() || !is_start, "it was written like that: {}", shown());
    if let Ok(ledger) = &opened {
        let accounts = history(text);
        assert!(accounts.is_some(), "it cannot have been: {}", shown());
        let expected: Vec<_> = accounts.iter().flat_map(|a| a.values()).map(Account::status).collect();
        // Both are in the order of their names, and none is missing.
        let grants = ledger.grants().unwrap();
        assert_eq!(grants, expected, "something was lost: {}", shown());
        for status in grants {
            let (spent, reserved) = (status.spent_micro_usd, status.reserved_micro_usd);
            let cap = status.grant.cost_cap_micro_usd;
            assert!(is_within(spent, reserved, cap), "{spent} and {reserved} of {cap}");
        }
    }
    opened.is_ok()
}

/// Whether both together are not more than `cap`. What is more than any number is.
fn is_within(spent: u64, reserved: u64, cap: u64) -> bool {
    spent.checked_add(reserved).is_some_and(|used| used <= cap)
}

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    match input.u8() % 2 {
        0 => narrowing(&mut input),
        // Miri has no file locks.
        _ if cfg!(miri) => {}
        _ => file(&mut input),
    }
}

// Miri has no file locks.
#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;

    fn is_history(text: &[u8]) -> bool {
        history(text).is_some()
    }

    #[test]
    fn a_history_says_what_is_spent_and_reserved() {
        let of = |text: &[u8]| -> Vec<(String, u64, u64, bool)> {
            let accounts = history(text).unwrap();
            let all = accounts.values().map(Account::status);
            all.map(|s| (s.grant.jti, s.spent_micro_usd, s.reserved_micro_usd, s.settled)).collect()
        };
        let text = template();
        let (child, root) = (|| "child".to_owned(), || "root".to_owned());
        assert_eq!(of(text), [(child(), 20, 0, true), (root(), 30, 0, false)]);
        // Before its child was settled, all that this may spend was reserved.
        let last = text[..text.len() - 1].iter().rposition(|&b| b == b'\n').unwrap();
        let before = &text[..=last];
        assert_eq!(of(before), [(child(), 20, 0, false), (root(), 10, 50, false)]);
        assert!(examine(before));
    }

    /// The template, and what `change` adds to it.
    fn extended(change: impl FnOnce(&WagLedger)) -> Vec<u8> {
        let file = NamedTempFile::new().unwrap();
        fs::write(file.path(), template()).unwrap();
        change(&WagLedger::open(file.path()).unwrap());
        fs::read(file.path()).unwrap()
    }

    #[test]
    fn a_sum_that_wraps_is_not_within_the_budget() {
        assert!(is_within(60, 40, 100) && is_within(u64::MAX, 0, u64::MAX));
        assert!(!is_within(60, 41, 100));
        assert!(!is_within(u64::MAX, 1, 100));
        assert!(!is_within(u64::MAX, u64::MAX, u64::MAX));
    }

    #[test]
    fn another_history_that_can_have_been_is_accepted() {
        assert!(is_history(template()) && examine(template()));
        let longer = extended(|ledger| {
            ledger.charge("root", 1, 0).unwrap();
            ledger.settle("root").unwrap();
        });
        assert!(longer.len() > template().len());
        assert!(is_history(&longer) && examine(&longer));
        // Without its last record it is another one, and without its end it is none.
        let last = longer[..longer.len() - 1].iter().rposition(|&b| b == b'\n').unwrap();
        assert!(examine(&longer[..=last]));
        assert!(!is_history(&longer[..longer.len() - 1]) && !examine(&longer[..longer.len() - 1]));
    }

    #[test]
    fn histories_that_cannot_have_been_are_noticed() {
        let text = str::from_utf8(template()).unwrap();
        let altered = text.replace("\"micro_usd\":10", "\"micro_usd\":11");
        assert_ne!(altered, text);
        assert!(!is_history(altered.as_bytes()));
        for (n, _) in text.split_inclusive('\n').enumerate() {
            let lines = text.split_inclusive('\n').enumerate();
            let fewer: String = lines.filter(|(m, _)| *m != n).map(|(_, line)| line).collect();
            let is_last = text.starts_with(&fewer);
            assert_eq!(is_history(fewer.as_bytes()), is_last, "without record {n}");
        }

        // The digests are right here, and only what was done is not permitted.
        let with = |event: &str| {
            let (seq, last) = text.lines().enumerate().last().unwrap();
            let before = last.rsplit_once("\"hash\":\"").unwrap().1.trim_end_matches("\"}");
            let seq = seq + 1;
            let hash = Sha256Digest::of(format!("[{seq},\"{before}\",{event}]").as_bytes());
            let hash = hash.0.map(|b| format!("{b:02x}")).concat();
            let added = format!("{{\"seq\":{seq},\"prev\":\"{before}\",\"event\":{event},\"hash\":\"{hash}\"}}\n");
            [text, &added].concat()
        };
        let charge = |jti: &str, cost: u64| format!("{{\"op\":\"charge\",\"jti\":\"{jti}\",\"micro_usd\":{cost},\"at_unix\":0}}");
        // Of 100, the root has spent 10 and its child 20.
        for (event, is_permitted) in [
            (charge("root", 70), true),
            (charge("root", 71), false),
            (charge("child", 1), false),
            (charge("nobody", 1), false),
            ("{\"op\":\"settle\",\"jti\":\"root\"}".into(), true),
            ("{\"op\":\"settle\",\"jti\":\"child\"}".into(), false),
        ] {
            let text = with(&event);
            assert_eq!(is_history(text.as_bytes()), is_permitted, "{event}");
            assert_eq!(examine(text.as_bytes()), is_permitted, "{event}");
        }
    }
}
