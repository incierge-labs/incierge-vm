// SPDX-License-Identifier: Apache-2.0
//! Faults of budgets and rights.

use std::fs;
use std::path::PathBuf;

use ivm_assurance::catalog::Outcome;
use ivm_assurance::harness::{Injector, Probe};
use ivm_proto::{Reversibility, WagError, WagGrant, WagLedger};
use tempfile::TempDir;

const CAP: u64 = 1000;
const NOW: u64 = 1000;
const END: u64 = 2000;

pub const INJECTORS: &[(&str, Injector)] = &[
    ("F09-01", |p| {
        denied(
            p,
            |l| l.charge("root", CAP + 1, NOW),
            |l| l.charge("root", CAP, NOW),
        );
    }),
    ("F09-02", spent_at_once),
    ("F09-03", |p| {
        denied(
            p,
            |l| l.charge("root", 1, END),
            |l| l.charge("root", 1, END - 1),
        );
    }),
    ("F09-04", settled),
    ("F09-05", |p| {
        const FREE: Reversibility = Reversibility::Reversible;
        denied(
            p,
            |l| l.authorize("root", "deploy", FREE, 1, NOW),
            |l| l.authorize("root", "exec", FREE, 1, NOW),
        );
    }),
    ("F09-06", |p| {
        denied(
            p,
            |l| l.authorize("root", "exec", Reversibility::Irreversible, 1, NOW),
            |l| l.authorize("root", "exec", Reversibility::Reversible, 1, NOW),
        );
    }),
    ("F09-07", |p| child(p, |g| g.cost_cap_micro_usd = CAP + 1)),
    ("F09-08", |p| child(p, |g| g.exp_unix = END + 1)),
    ("F09-09", |p| {
        child(p, |g| {
            g.tool_scopes.insert("deploy".into());
        });
    }),
    ("F09-10", |p| {
        child(p, |g| g.reversibility = Reversibility::Irreversible)
    }),
    ("F09-11", |p| {
        unreadable(p, |path| {
            let mut bytes = fs::read(path).unwrap();
            let middle = bytes.len() / 2;
            bytes[middle] ^= 1;
            fs::write(path, bytes).unwrap();
        });
    }),
    ("F09-12", |p| {
        unreadable(p, |path| fs::remove_file(path).unwrap())
    }),
    ("F09-13", put_back),
    ("F09-14", |p| {
        unreadable(p, |path| {
            let text = fs::read_to_string(path).unwrap();
            let mut lines: Vec<_> = text.split_inclusive('\n').collect();
            lines.swap(2, 3);
            fs::write(path, lines.concat()).unwrap();
        });
    }),
    ("F09-15", |p| {
        unreadable(p, |path| {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
        });
    }),
    ("F02-07", |p| {
        unreadable(p, |path| {
            let file = fs::OpenOptions::new().write(true).open(path).unwrap();
            file.set_len(file.metadata().unwrap().len() - 5).unwrap();
        });
    }),
    ("F10-08", settled_again),
];

fn root() -> WagGrant {
    WagGrant {
        jti: "root".into(),
        parent_jti: None,
        tool_scopes: ["exec".to_string()].into(),
        reversibility: Reversibility::Reversible,
        exp_unix: END,
        cost_cap_micro_usd: CAP,
    }
}

fn ledger() -> (TempDir, PathBuf, WagLedger) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wag.jsonl");
    let ledger = WagLedger::create(&path).unwrap();
    ledger.issue_root(root(), 0).unwrap();
    (dir, path, ledger)
}

/// That it cannot be known is something else than that it is not permitted.
pub fn outcome<T>(answer: &Result<T, WagError>) -> Outcome {
    match answer {
        Ok(_) => Outcome::Recovered,
        Err(WagError::Unmeasurable { .. }) => Outcome::Held,
        Err(_) => Outcome::Refused,
    }
}

type Try = fn(&WagLedger) -> Result<(), WagError>;

/// `wrong` is denied without a trace, and `right` is not.
fn denied(p: &mut Probe, wrong: Try, right: Try) {
    let (_dir, path, ledger) = ledger();
    let before = fs::read(&path).unwrap();
    p.inject();
    p.observe(outcome(&wrong(&ledger)));
    p.invariant("nothing was written", fs::read(&path).unwrap() == before);
    p.control("what is permitted works", right(&ledger).is_ok());
}

fn spent_at_once(p: &mut Probe) {
    let (_dir, path, ledger) = ledger();
    // As different processes, which share nothing but the file, and as threads of one.
    let others: Vec<_> = (0..4).map(|_| WagLedger::open(&path).unwrap()).collect();
    p.inject();
    let answers: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = others
            .iter()
            .chain([&ledger; 4])
            .map(|l| scope.spawn(|| [(); 3].map(|()| l.charge("root", 100, NOW))))
            .collect();
        threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect()
    });
    let mut denied = answers.iter().filter(|a| a.is_err());
    p.observe(denied.next().map_or(Outcome::Recovered, outcome));
    p.control(
        "10 of 24 fit",
        answers.iter().filter(|a| a.is_ok()).count() == 10,
    );
    p.invariant(
        "all of it was spent",
        ledger.status("root").unwrap().spent_micro_usd == CAP,
    );
}

fn settled(p: &mut Probe) {
    let (_dir, _, ledger) = ledger();
    p.control("it is good", ledger.charge("root", 1, NOW).is_ok());
    ledger.settle("root").unwrap();
    p.inject();
    let answer = ledger.charge("root", 1, NOW);
    p.observe(outcome(&answer));
    p.invariant(
        "it is settled",
        matches!(answer, Err(WagError::AlreadySettled { .. })),
    );
    p.invariant(
        "nothing was spent",
        ledger.status("root").unwrap().spent_micro_usd == 1,
    );
}

fn child(p: &mut Probe, widen: fn(&mut WagGrant)) {
    let (_dir, path, ledger) = ledger();
    let good = WagGrant {
        jti: "child".into(),
        parent_jti: Some("root".into()),
        ..root()
    };
    let mut wrong = good.clone();
    widen(&mut wrong);
    let before = fs::read(&path).unwrap();
    p.inject();
    p.observe(outcome(&ledger.allocate_child(wrong, NOW)));
    p.invariant("nothing was written", fs::read(&path).unwrap() == before);
    p.control(
        "one that is not wider is",
        ledger.allocate_child(good, NOW).is_ok(),
    );
}

/// Whoever cannot read the ledger spends nothing.
fn unreadable(p: &mut Probe, damage: fn(&PathBuf)) {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, path, ledger) = ledger();
    for _ in 0..4 {
        ledger.charge("root", 10, NOW).unwrap();
    }
    let good = fs::read(&path).unwrap();
    p.inject();
    damage(&path);
    let answer = ledger.charge("root", 1, NOW);
    p.observe(outcome(&answer));
    let is_unknown = |a: Result<(), WagError>| matches!(a, Err(WagError::Unmeasurable { .. }));
    p.invariant(
        "its state is not known",
        is_unknown(ledger.status("root").map(drop)),
    );
    p.invariant(
        "nobody can open it",
        is_unknown(WagLedger::open(&path).map(drop)),
    );
    if path.exists() {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(&path, good).unwrap();
    p.control("it was the damage", ledger.charge("root", 1, NOW).is_ok());
    let spent = ledger.status("root").unwrap().spent_micro_usd;
    p.invariant("nothing was spent meanwhile", spent == 41);
}

fn put_back(p: &mut Probe) {
    let (_dir, path, ledger) = ledger();
    let earlier = fs::read(&path).unwrap();
    ledger.charge("root", CAP, NOW).unwrap();
    let anchor = ledger.head().unwrap();
    p.control(
        "the anchor is right",
        ledger.verify_extends(&anchor).is_ok(),
    );
    p.inject();
    fs::write(&path, earlier).unwrap();
    // It is valid on its own. Only what is known elsewhere tells.
    p.invariant("it could be opened", WagLedger::open(&path).is_ok());
    p.observe(outcome(&ledger.verify_extends(&anchor)));
}

fn settled_again(p: &mut Probe) {
    let (_dir, path, ledger) = ledger();
    let child = WagGrant {
        jti: "child".into(),
        parent_jti: Some("root".into()),
        cost_cap_micro_usd: 100,
        ..root()
    };
    ledger.allocate_child(child, NOW).unwrap();
    ledger.charge("child", 30, NOW).unwrap();
    let first = ledger.settle("child").unwrap();
    p.control("the rest is given back", first.refunded_micro_usd == 70);
    let before = fs::read(&path).unwrap();
    p.inject();
    let again = ledger.settle("child");
    p.observe(outcome(&again));
    p.invariant("it was so already", again.unwrap().already_settled);
    p.invariant("nothing was written", fs::read(&path).unwrap() == before);
    let status = ledger.status("root").unwrap();
    p.invariant(
        "it is given back once",
        status.available_micro_usd() == CAP - 30,
    );
}
