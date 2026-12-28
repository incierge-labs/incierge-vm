// SPDX-License-Identifier: Apache-2.0
use std::cell::Cell;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tempfile::TempDir;

use super::*;
use crate::wag::{MonotonicityReason, Reversibility};

const NOW: u64 = 1_000;
const EXP: u64 = 2_000;

thread_local! {
    /// Flushes of ledger files that this thread has made.
    pub(super) static FLUSHES: Cell<u64> = const { Cell::new(0) };
}

fn grant(jti: &str, parent: Option<&str>, cap: u64) -> WagGrant {
    WagGrant {
        jti: jti.into(),
        parent_jti: parent.map(Into::into),
        tool_scopes: ["fs.read", "fs.write"].map(String::from).into(),
        reversibility: Reversibility::Reversible,
        exp_unix: EXP,
        cost_cap_micro_usd: cap,
    }
}

/// A ledger holding one root grant, `root`, with the given cap.
fn ledger(cap: u64) -> (TempDir, WagLedger) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    ledger.issue_root(grant("root", None, cap), NOW).unwrap();
    (dir, ledger)
}

fn available(ledger: &WagLedger, jti: &str) -> u64 {
    ledger.status(jti).unwrap().available_micro_usd()
}

#[track_caller]
fn assert_unmeasurable<T: std::fmt::Debug>(result: Result<T, WagError>) {
    assert!(
        matches!(result, Err(WagError::Unmeasurable { .. })),
        "expected Unmeasurable, got {result:?}"
    );
}

/// Assert that `op` fails with `expected` and leaves the file byte-identical.
#[track_caller]
fn assert_denied<T: std::fmt::Debug>(
    ledger: &WagLedger,
    expected: WagError,
    op: impl FnOnce() -> Result<T, WagError>,
) {
    let before = fs::read(ledger.path()).unwrap();
    assert_eq!(op().unwrap_err(), expected);
    assert_eq!(fs::read(ledger.path()).unwrap(), before, "denial wrote");
}

#[test]
fn allocation_and_charges_persist_across_reopen() {
    let (_dir, ledger) = ledger(100);
    ledger
        .allocate_child(grant("c", Some("root"), 60), NOW)
        .unwrap();
    ledger.charge("c", 25, NOW).unwrap();

    let reopened = WagLedger::open(ledger.path()).unwrap();
    let root = reopened.status("root").unwrap();
    assert_eq!((root.spent_micro_usd, root.reserved_micro_usd), (0, 60));
    assert_eq!(root.available_micro_usd(), 40);
    let child = reopened.status("c").unwrap();
    assert_eq!(child.grant, grant("c", Some("root"), 60));
    assert_eq!((child.spent_micro_usd, child.settled), (25, false));
    // genesis, root, child, charge
    assert_eq!(reopened.head().unwrap().seq, 3);
}

#[test]
fn allocation_at_exact_cap_passes_and_one_more_is_denied() {
    let (_dir, ledger) = ledger(100);
    ledger
        .allocate_child(grant("a", Some("root"), 60), NOW)
        .unwrap();
    assert_denied(
        &ledger,
        WagError::BudgetExceeded {
            requested: 41,
            available: 40,
        },
        || ledger.allocate_child(grant("b", Some("root"), 41), NOW),
    );
    ledger
        .allocate_child(grant("b", Some("root"), 40), NOW)
        .unwrap();
    assert_eq!(available(&ledger, "root"), 0);
    assert_denied(
        &ledger,
        WagError::BudgetExceeded {
            requested: 1,
            available: 0,
        },
        || ledger.allocate_child(grant("c", Some("root"), 1), NOW),
    );
}

#[test]
fn settled_spend_still_counts_against_the_parent_cap() {
    let (_dir, ledger) = ledger(100);
    ledger
        .allocate_child(grant("a", Some("root"), 50), NOW)
        .unwrap();
    ledger.charge("a", 30, NOW).unwrap();
    ledger.settle("a").unwrap();
    // 30 settled + 71 > 100, while 30 + 70 is the exact boundary.
    assert_denied(
        &ledger,
        WagError::BudgetExceeded {
            requested: 71,
            available: 70,
        },
        || ledger.allocate_child(grant("b", Some("root"), 71), NOW),
    );
    ledger
        .allocate_child(grant("b", Some("root"), 70), NOW)
        .unwrap();
}

#[test]
fn charge_boundary_and_children_share_one_budget() {
    let (_dir, ledger) = ledger(100);
    ledger
        .allocate_child(grant("c", Some("root"), 60), NOW)
        .unwrap();
    // The parent cannot spend what it reserved for its child.
    assert_denied(
        &ledger,
        WagError::BudgetExceeded {
            requested: 41,
            available: 40,
        },
        || ledger.charge("root", 41, NOW),
    );
    ledger.charge("root", 40, NOW).unwrap();
    ledger.charge("c", 60, NOW).unwrap();
    assert_denied(
        &ledger,
        WagError::BudgetExceeded {
            requested: 1,
            available: 0,
        },
        || ledger.charge("c", 1, NOW),
    );
}

#[test]
fn huge_amounts_are_denied_without_overflow() {
    let (_dir, ledger) = ledger(u64::MAX);
    ledger.charge("root", 1, NOW).unwrap();
    let denied = WagError::BudgetExceeded {
        requested: u64::MAX,
        available: u64::MAX - 1,
    };
    assert_denied(&ledger, denied.clone(), || {
        ledger.charge("root", u64::MAX, NOW)
    });
    assert_denied(&ledger, denied, || {
        ledger.allocate_child(grant("c", Some("root"), u64::MAX), NOW)
    });
}

#[test]
fn child_may_not_widen_scope_expiry_or_reversibility() {
    let (_dir, ledger) = ledger(100);
    let violation = |reason| WagError::MonotonicityViolation { reason };

    let mut wide = grant("c", Some("root"), 1);
    wide.tool_scopes.insert("net.egress".into());
    assert_denied(&ledger, violation(MonotonicityReason::ToolScopes), || {
        ledger.allocate_child(wide, NOW)
    });

    let mut late = grant("c", Some("root"), 1);
    late.exp_unix = EXP + 1;
    assert_denied(&ledger, violation(MonotonicityReason::Expiry), || {
        ledger.allocate_child(late, NOW)
    });

    let mut irreversible = grant("c", Some("root"), 1);
    irreversible.reversibility = Reversibility::Irreversible;
    assert_denied(
        &ledger,
        violation(MonotonicityReason::Reversibility),
        || ledger.allocate_child(irreversible, NOW),
    );

    // Positive controls: equal attributes, then strictly narrower ones.
    ledger
        .allocate_child(grant("equal", Some("root"), 1), NOW)
        .unwrap();
    let mut narrow = grant("narrow", Some("root"), 1);
    narrow.tool_scopes.remove("fs.write");
    narrow.exp_unix = EXP - 1;
    ledger.allocate_child(narrow, NOW).unwrap();
}

#[test]
fn irreversible_parent_may_delegate_either_class() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    let mut root = grant("root", None, 10);
    root.reversibility = Reversibility::Irreversible;
    ledger.issue_root(root, NOW).unwrap();

    let mut irreversible = grant("i", Some("root"), 1);
    irreversible.reversibility = Reversibility::Irreversible;
    ledger.allocate_child(irreversible, NOW).unwrap();
    ledger
        .allocate_child(grant("r", Some("root"), 1), NOW)
        .unwrap();

    // The narrowing sticks: a grandchild cannot regain the grandparent's class.
    let mut regained = grant("g", Some("r"), 1);
    regained.reversibility = Reversibility::Irreversible;
    assert_denied(
        &ledger,
        WagError::MonotonicityViolation {
            reason: MonotonicityReason::Reversibility,
        },
        || ledger.allocate_child(regained, NOW),
    );
}

#[test]
fn double_settlement_refunds_exactly_once() {
    let (_dir, ledger) = ledger(100);
    ledger
        .allocate_child(grant("c", Some("root"), 60), NOW)
        .unwrap();
    ledger.charge("c", 15, NOW).unwrap();
    assert_eq!(available(&ledger, "root"), 40);

    let first = ledger.settle("c").unwrap();
    assert_eq!((first.spent_micro_usd, first.refunded_micro_usd), (15, 45));
    assert!(!first.already_settled);
    assert_eq!(available(&ledger, "root"), 85);

    let bytes = fs::read(ledger.path()).unwrap();
    let second = ledger.settle("c").unwrap();
    assert_eq!(
        second,
        SettlementReceipt {
            already_settled: true,
            ..first
        }
    );
    assert_eq!(available(&ledger, "root"), 85);
    assert_eq!(fs::read(ledger.path()).unwrap(), bytes);
}

#[test]
fn settled_grant_can_neither_spend_nor_delegate_nor_be_reissued() {
    let (_dir, ledger) = ledger(100);
    ledger
        .allocate_child(grant("c", Some("root"), 60), NOW)
        .unwrap();
    ledger.settle("c").unwrap();
    let settled = WagError::AlreadySettled { jti: "c".into() };
    assert_denied(&ledger, settled.clone(), || ledger.charge("c", 1, NOW));
    assert_denied(&ledger, settled, || {
        ledger.allocate_child(grant("g", Some("c"), 1), NOW)
    });
    assert_denied(
        &ledger,
        WagError::DuplicateGrant { jti: "c".into() },
        || ledger.allocate_child(grant("c", Some("root"), 1), NOW),
    );
}

#[test]
fn settlement_rolls_up_from_the_leaves() {
    let (_dir, ledger) = ledger(100);
    ledger
        .allocate_child(grant("mid", Some("root"), 50), NOW)
        .unwrap();
    ledger
        .allocate_child(grant("leaf", Some("mid"), 20), NOW)
        .unwrap();
    ledger.charge("mid", 5, NOW).unwrap();
    ledger.charge("leaf", 7, NOW).unwrap();

    assert_denied(
        &ledger,
        WagError::UnsettledChildren { jti: "mid".into() },
        || ledger.settle("mid"),
    );
    assert_eq!(ledger.settle("leaf").unwrap().refunded_micro_usd, 13);
    let mid = ledger.settle("mid").unwrap();
    assert_eq!((mid.spent_micro_usd, mid.refunded_micro_usd), (12, 38));
    assert_eq!(available(&ledger, "root"), 88);
}

#[test]
fn expired_grant_cannot_spend_but_can_be_settled() {
    let (_dir, ledger) = ledger(100);
    let mut child = grant("c", Some("root"), 60);
    child.exp_unix = 1_500;
    ledger.allocate_child(child, NOW).unwrap();
    ledger.charge("c", 10, 1_499).unwrap();
    assert_denied(&ledger, WagError::Expired { jti: "c".into() }, || {
        ledger.charge("c", 1, 1_500)
    });
    assert_denied(&ledger, WagError::Expired { jti: "root".into() }, || {
        ledger.allocate_child(grant("d", Some("root"), 1), EXP)
    });
    ledger.settle("c").unwrap();
    assert_eq!(available(&ledger, "root"), 90);
}

#[test]
fn unknown_grants_are_unmeasurable() {
    let (_dir, ledger) = ledger(100);
    let before = fs::read(ledger.path()).unwrap();
    assert_unmeasurable(ledger.allocate_child(grant("c", Some("ghost"), 1), NOW));
    assert_unmeasurable(ledger.charge("ghost", 1, NOW));
    assert_unmeasurable(ledger.settle("ghost"));
    assert_unmeasurable(ledger.status("ghost"));
    assert_eq!(fs::read(ledger.path()).unwrap(), before);
}

#[test]
fn root_and_child_entry_points_are_not_interchangeable() {
    let (_dir, ledger) = ledger(100);
    // Otherwise a child missing its parent link would mint fresh budget.
    assert!(matches!(
        ledger.allocate_child(grant("c", None, 1_000), NOW),
        Err(WagError::InvalidGrant { .. })
    ));
    assert!(matches!(
        ledger.issue_root(grant("c", Some("root"), 1), NOW),
        Err(WagError::InvalidGrant { .. })
    ));
    assert_eq!(ledger.head().unwrap().seq, 1);
}

#[test]
fn missing_unreadable_or_empty_ledger_is_unmeasurable() {
    let (dir, ledger) = ledger(100);
    let absent = dir.path().join("absent.jsonl");
    assert_unmeasurable(WagLedger::open(&absent));
    assert!(!absent.exists(), "open must not create a ledger");
    assert_unmeasurable(WagLedger::open(dir.path()));

    let set_mode =
        |mode| fs::set_permissions(ledger.path(), fs::Permissions::from_mode(mode)).unwrap();
    set_mode(0o000);
    // The mode does not keep a privileged process out.
    if File::open(ledger.path()).is_err() {
        assert_unmeasurable(ledger.status("root"));
        assert_unmeasurable(ledger.charge("root", 1, NOW));
    }
    set_mode(0o600);
    ledger.charge("root", 1, NOW).unwrap();

    // Nobody can open a link to itself, whatever their privileges.
    let good = dir.path().join("good.jsonl");
    fs::rename(ledger.path(), &good).unwrap();
    symlink(ledger.path(), ledger.path()).unwrap();
    assert_unmeasurable(ledger.status("root"));
    assert_unmeasurable(ledger.charge("root", 1, NOW));
    fs::rename(&good, ledger.path()).unwrap();
    ledger.charge("root", 1, NOW).unwrap();

    fs::write(ledger.path(), "").unwrap();
    assert_unmeasurable(ledger.charge("root", 1, NOW));
    fs::remove_file(ledger.path()).unwrap();
    assert_unmeasurable(ledger.charge("root", 1, NOW));
    assert!(!ledger.path().exists());
}

#[test]
fn a_fifo_in_place_of_the_ledger_is_unmeasurable_at_once() {
    let (dir, ledger) = ledger(100);
    let good = dir.path().join("good.jsonl");
    fs::rename(ledger.path(), &good).unwrap();
    let made = Command::new("mkfifo").arg(ledger.path()).status().unwrap();
    assert!(made.success());

    let (tx, rx) = mpsc::channel();
    let handle = ledger.clone();
    // Not joined unless it has answered: it may wait for a writer forever.
    let thread = std::thread::spawn(move || {
        let send = |result| tx.send(result).unwrap();
        send(WagLedger::open(handle.path()).map(drop));
        send(handle.status("root").map(drop));
        send(handle.head().map(drop));
        send(handle.export().map(drop));
        send(handle.charge("root", 1, NOW));
    });
    for _ in 0..5 {
        let result = rx.recv_timeout(Duration::from_secs(10));
        assert_unmeasurable(result.expect("the ledger waits for the other end"));
    }
    thread.join().unwrap();

    // Control: the regular file is accepted again.
    fs::rename(&good, ledger.path()).unwrap();
    ledger.charge("root", 1, NOW).unwrap();
    assert_eq!(available(&ledger, "root"), 99);
}

#[test]
fn a_fifo_in_place_of_the_directory_fails_the_creation_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("parent");
    let made = Command::new("mkfifo").arg(&parent).status().unwrap();
    assert!(made.success());

    let (tx, rx) = mpsc::channel();
    let path = parent.join("wag.jsonl");
    // Not joined unless it has answered: it may wait for a writer forever.
    let thread = std::thread::spawn({
        let path = path.clone();
        move || tx.send(WagLedger::create(path).map(drop)).unwrap()
    });
    let result = rx.recv_timeout(Duration::from_secs(10));
    assert_unmeasurable(result.expect("the creation waits for the other end"));
    thread.join().unwrap();

    // Control: a directory at the same path will do.
    fs::remove_file(&parent).unwrap();
    fs::create_dir(&parent).unwrap();
    WagLedger::create(&path).unwrap();
    WagLedger::open(&path).unwrap();
}

#[test]
fn create_refuses_to_reset_an_existing_ledger() {
    let (_dir, ledger) = ledger(100);
    let before = fs::read(ledger.path()).unwrap();
    assert_unmeasurable(WagLedger::create(ledger.path()));
    assert_eq!(fs::read(ledger.path()).unwrap(), before);
}

#[test]
fn any_alteration_of_the_file_is_unmeasurable() {
    let (_dir, ledger) = ledger(100);
    ledger.charge("root", 90, NOW).unwrap();
    ledger.charge("root", 5, NOW).unwrap();
    let good = fs::read_to_string(ledger.path()).unwrap();
    let lines: Vec<&str> = good.lines().collect();

    let edited = good.replace("\"micro_usd\":90", "\"micro_usd\":10");
    let extra_field = good.replacen("{\"seq\":2", "{\"x\":0,\"seq\":2", 1);
    let removed = format!("{}\n{}\n{}\n", lines[0], lines[1], lines[3]);
    let swapped = format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[3], lines[2]);
    let torn = good[..good.len() - 10].to_string();
    let unterminated = good.trim_end().to_string();
    let garbage = format!("{good}not json\n");
    for (name, text) in [
        ("edited", edited),
        ("extra_field", extra_field),
        ("removed", removed),
        ("swapped", swapped),
        ("torn", torn),
        ("unterminated", unterminated),
        ("garbage", garbage),
    ] {
        assert_ne!(text, good, "{name} did not change the file");
        fs::write(ledger.path(), &text).unwrap();
        let result = ledger.charge("root", 1, NOW);
        assert!(
            matches!(result, Err(WagError::Unmeasurable { .. })),
            "{name}: {result:?}"
        );
    }

    // Control: the original bytes are accepted again.
    fs::write(ledger.path(), &good).unwrap();
    assert_eq!(available(&ledger, "root"), 5);
}

#[test]
fn correctly_hashed_overspend_is_still_unmeasurable() {
    let (_dir, ledger) = ledger(100);
    let head = ledger.head().unwrap();
    let forge = |micro_usd| {
        let event = Event::Charge {
            jti: "root".into(),
            micro_usd,
            at_unix: NOW,
        };
        to_json(&Record::new(head.seq + 1, head.hash, event).unwrap()).unwrap()
    };
    let good = fs::read_to_string(ledger.path()).unwrap();
    fs::write(ledger.path(), format!("{good}{}\n", forge(101))).unwrap();
    assert_unmeasurable(ledger.status("root"));
    // Control: the same construction with a legal amount replays.
    fs::write(ledger.path(), format!("{good}{}\n", forge(100))).unwrap();
    assert_eq!(available(&ledger, "root"), 0);
}

#[test]
fn operations_wait_for_a_foreign_flock() {
    let (_dir, ledger) = ledger(100);
    let holder = File::open(ledger.path()).unwrap();
    holder.lock().unwrap();

    let (tx, rx) = mpsc::channel();
    let worker = ledger.clone();
    let thread = std::thread::spawn(move || tx.send(worker.charge("root", 1, NOW)).unwrap());
    // Only from here on does silence mean anything: the charge has found the lock taken.
    let deadline = Instant::now() + Duration::from_secs(10);
    while ledger.lock_waits.load(Ordering::Acquire) == 0 {
        assert!(Instant::now() < deadline, "charge never met the lock");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        rx.recv_timeout(Duration::from_millis(200)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "charge ignored the lock"
    );
    holder.unlock().unwrap();
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(Ok(())));
    thread.join().unwrap();
    assert_eq!(available(&ledger, "root"), 99);
}

/// Re-executes itself, as the working directory is that of all tests in the process.
#[test]
fn a_change_of_the_working_directory_does_not_change_the_ledger() {
    const DIR_VAR: &str = "IVM_TEST_LEDGER_DIR";

    if let Some(dir) = std::env::var_os(DIR_VAR) {
        let dir = PathBuf::from(dir);
        let enter = |name: &str| std::env::set_current_dir(dir.join(name)).unwrap();
        for name in ["a", "b"] {
            enter(name);
            let ledger = WagLedger::create("wag.jsonl").unwrap();
            ledger.issue_root(grant("root", None, 100), NOW).unwrap();
        }
        enter("a");
        let opened = WagLedger::open("wag.jsonl").unwrap();
        let created = WagLedger::create("new.jsonl").unwrap();
        assert_unmeasurable(WagLedger::open("wag.jsonl/."));
        assert_unmeasurable(WagLedger::create("other.jsonl/."));
        assert!(!Path::new("other.jsonl").exists());
        enter("b");
        opened.clone().charge("root", 30, NOW).unwrap();
        created.issue_root(grant("root", None, 5), NOW).unwrap();
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    for name in ["a", "b"] {
        fs::create_dir(dir.path().join(name)).unwrap();
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "ledger::tests::a_change_of_the_working_directory_does_not_change_the_ledger",
        ])
        .env(DIR_VAR, dir.path())
        // The gate counts `test result` lines, so keep this one out.
        .stdout(Stdio::null())
        .status();
    assert!(status.unwrap().success());
    let left = |path: &str| {
        let ledger = WagLedger::open(dir.path().join(path)).unwrap();
        available(&ledger, "root")
    };
    assert_eq!(left("a/wag.jsonl"), 70);
    assert_eq!(left("b/wag.jsonl"), 100);
    assert_eq!(left("a/new.jsonl"), 5);
}

/// Processes that do not outlive the test, however it ends.
struct Children(Vec<Child>);

impl Drop for Children {
    fn drop(&mut self) {
        for child in &mut self.0 {
            // Both do nothing if it was waited for already.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Re-executes this test binary as several processes racing for one budget.
#[test]
fn concurrent_processes_cannot_overspend() {
    const PATH_VAR: &str = "IVM_TEST_LEDGER";
    const ID_VAR: &str = "IVM_TEST_WORKER";
    const WORKERS: u32 = 6;

    // Next to the ledger, whose path need not be Unicode.
    let report = |ledger: &Path, id: &str| {
        let mut path = OsString::from(ledger);
        path.push(format!(".{id}"));
        PathBuf::from(path)
    };

    // Whatever it contains: a worker that takes itself for the parent starts more of them.
    if let Some(path) = std::env::var_os(PATH_VAR) {
        let path = PathBuf::from(path);
        let id = std::env::var(ID_VAR).unwrap();
        let ledger = WagLedger::open(&path).unwrap();
        let mut granted = String::new();
        for i in 0..5 {
            let jti = format!("w{id}-{i}");
            match ledger.allocate_child(grant(&jti, Some("root"), 10), NOW) {
                Ok(()) => granted += &format!("{jti}\n"),
                Err(WagError::BudgetExceeded { .. }) => {}
                Err(e) => panic!("worker {id}: {e}"),
            }
        }
        fs::write(report(&path, &id), granted).unwrap();
        return;
    }

    // 30 attempts at 10 each compete for room for exactly 10.
    let (_dir, ledger) = ledger(100);
    let mut children = Children(Vec::new());
    for id in 0..WORKERS {
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ledger::tests::concurrent_processes_cannot_overspend",
            ])
            .env(PATH_VAR, ledger.path())
            .env(ID_VAR, id.to_string())
            // The gate counts `test result` lines, so keep the workers' out.
            .stdout(Stdio::null())
            .spawn();
        children.0.push(child.unwrap());
    }
    for child in &mut children.0 {
        assert!(child.wait().unwrap().success());
    }
    let (state, head) = ledger.read().unwrap();
    // Who was told that it has a budget has one, and nobody else.
    let told = (0..WORKERS).map(|id| report(ledger.path(), &id.to_string()));
    let told: String = told.map(|path| fs::read_to_string(path).unwrap()).collect();
    let mut told: Vec<_> = told.lines().collect();
    told.sort_unstable();
    let granted: Vec<_> = state.grants.keys().filter(|jti| *jti != "root").collect();
    assert_eq!(told, granted);
    assert_eq!(told.len(), 10);
    assert_eq!(state.grants["root"].reserved_micro_usd, 100);
    assert_eq!(state.grants.len(), 11);
    assert_eq!(head.seq, 11);
}

#[test]
fn authorize_charges_only_what_the_grant_permits() {
    use Reversibility::{Irreversible, Reversible};
    let (_dir, ledger) = ledger(100);
    let jti = || "root".to_string();
    ledger
        .authorize("root", "fs.read", Reversible, 60, NOW)
        .unwrap();
    assert_eq!(available(&ledger, "root"), 40);

    assert_denied(
        &ledger,
        WagError::ScopeDenied {
            jti: jti(),
            tool: "net".into(),
        },
        || ledger.authorize("root", "net", Reversible, 1, NOW),
    );
    assert_denied(&ledger, WagError::IrreversibleDenied { jti: jti() }, || {
        ledger.authorize("root", "fs.read", Irreversible, 1, NOW)
    });
    let over = WagError::BudgetExceeded {
        requested: 41,
        available: 40,
    };
    assert_denied(&ledger, over, || {
        ledger.authorize("root", "fs.read", Reversible, 41, NOW)
    });
    assert_denied(&ledger, WagError::Expired { jti: jti() }, || {
        ledger.authorize("root", "fs.read", Reversible, 1, EXP)
    });
    assert_unmeasurable(ledger.authorize("ghost", "fs.read", Reversible, 1, NOW));

    // An irreversible grant covers both classes, up to the exact cap.
    let irreversible = WagGrant {
        reversibility: Irreversible,
        ..grant("irr", None, 2)
    };
    ledger.issue_root(irreversible, NOW).unwrap();
    for action in [Irreversible, Reversible] {
        ledger.authorize("irr", "fs.read", action, 1, NOW).unwrap();
    }
    assert_eq!(available(&ledger, "irr"), 0);
}

#[test]
fn removed_trailing_records_are_noticed_with_an_anchor() {
    let (_dir, ledger) = ledger(100);
    let before = fs::read(ledger.path()).unwrap();
    let early = ledger.head().unwrap();
    ledger.charge("root", 60, NOW).unwrap();
    let anchor = ledger.head().unwrap();
    ledger.charge("root", 1, NOW).unwrap();
    // Growth is fine, and so are older anchors.
    ledger.verify_extends(&anchor).unwrap();
    ledger.verify_extends(&early).unwrap();
    assert_eq!(ledger.export().unwrap().0, fs::read(ledger.path()).unwrap());

    // The file is valid by itself, but the 61 that were spent are back.
    fs::write(ledger.path(), &before).unwrap();
    assert_eq!(available(&ledger, "root"), 100);
    assert_unmeasurable(ledger.verify_extends(&anchor));
    ledger.verify_extends(&early).unwrap();
    // Neither is another record in the same place.
    ledger.charge("root", 1, NOW).unwrap();
    assert_unmeasurable(ledger.verify_extends(&anchor));
}

#[test]
fn grants_lists_all_with_their_state() {
    let (_dir, ledger) = ledger(100);
    let child = grant("c", Some("root"), 60);
    ledger.allocate_child(child, NOW).unwrap();
    ledger.settle("c").unwrap();
    let all = ledger.grants().unwrap();
    let summary: Vec<_> = all.iter().map(|g| (&*g.grant.jti, g.settled)).collect();
    assert_eq!(summary, [("c", true), ("root", false)]);
}

#[test]
fn concurrent_charges_share_flushes_and_never_overspend() {
    let (_dir, ledger) = ledger(60);
    let charge = |ledger: WagLedger| {
        let is_paid = ledger.charge("root", 1, NOW).is_ok();
        // The thread is new, so these are all for the charge.
        (usize::from(is_paid), FLUSHES.get())
    };
    let (mut paid, mut flushes) = (0_usize, 0_u64);
    for round in 1..=5 {
        // Nobody can write until all of this round have asked, whatever the scheduler does.
        let held = File::open(ledger.path()).unwrap();
        held.lock().unwrap();
        // With the root grant.
        let all = 1 + 16 * round;
        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| charge(ledger.clone())))
                .collect();
            let deadline = Instant::now() + Duration::from_secs(10);
            while ledger.group_stats().items + (ledger.group.queued() as u64) < all {
                assert!(Instant::now() < deadline, "a charge was never asked for");
                std::thread::sleep(Duration::from_millis(1));
            }
            // It belongs to this closure, so the charges also go on if that panics.
            drop(held);
            for thread in threads {
                let (is_paid, flushed) = thread.join().unwrap();
                paid += is_paid;
                flushes += flushed;
            }
        });
    }
    assert_eq!(paid, 60, "20 of the 80 are too many");
    let stats = ledger.group_stats();
    assert_eq!(stats.items, 81);
    // Batches of refusals alone are not flushed, so the batches say nothing about sharing.
    // A round takes at most two: for what the first to come has got, and for all others. And
    // the last one has nothing to flush, as the budget is used up in the fourth.
    assert!(flushes <= 4 * 2, "{flushes} flushes, {stats:?}");
    // Control: they are counted. No batch has more than one charge of each thread.
    assert!(flushes >= 60_u64.div_ceil(16), "{flushes} flushes");
    assert!(flushes < stats.batches, "{flushes} flushes, {stats:?}");

    // Verified from the file, by somebody who has seen none of this.
    let reopened = WagLedger::open(ledger.path()).unwrap();
    assert_eq!(reopened.status("root").unwrap().spent_micro_usd, 60);
    assert_eq!(reopened.head().unwrap().seq, 61);
}

#[test]
fn a_batch_is_flushed_once_and_only_if_it_changes_something() {
    let (_dir, ledger) = ledger(3);
    let charge = |micro_usd| Wanted {
        event: Event::Charge {
            jti: "root".into(),
            micro_usd,
            at_unix: NOW,
        },
        action: None,
    };
    let flushes_of = |batch: &[Wanted]| {
        let before = FLUSHES.get();
        let outcomes = ledger.commit_all(batch);
        let paid = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
        (paid, FLUSHES.get() - before)
    };
    assert_eq!(flushes_of(&[charge(4), charge(5)]), (0, 0));
    assert_eq!(flushes_of(&[charge(1), charge(4), charge(1)]), (2, 1));
    assert_eq!(flushes_of(&[charge(1)]), (1, 1));
    assert_eq!(flushes_of(&[charge(1)]), (0, 0));
    // By way of the group, a refusal is a batch all the same.
    let batches = ledger.group_stats().batches;
    let before = FLUSHES.get();
    assert!(ledger.charge("root", 1, NOW).is_err());
    assert_eq!(ledger.group_stats().batches, batches + 1);
    assert_eq!(FLUSHES.get(), before);
}

#[test]
fn changes_in_one_batch_are_decided_one_after_the_other() {
    let (_dir, ledger) = ledger(10);
    let charge = |jti: &str, micro_usd| Wanted {
        event: Event::Charge {
            jti: jti.into(),
            micro_usd,
            at_unix: NOW,
        },
        action: None,
    };
    let settle = || Wanted {
        event: Event::Settle { jti: "root".into() },
        action: None,
    };
    let batch = [
        charge("root", 6),
        charge("root", 5),
        charge("none", 1),
        charge("root", 4),
        settle(),
        settle(),
        charge("root", 0),
    ];
    let outcomes = ledger.commit_all(&batch);
    assert_eq!(outcomes[0], Ok(None));
    let (requested, available) = (5, 4);
    let exceeded = WagError::BudgetExceeded {
        requested,
        available,
    };
    assert_eq!(outcomes[1], Err(exceeded));
    assert_unmeasurable(outcomes[2].clone());
    assert_eq!(outcomes[3], Ok(None));
    let receipt = |n: usize| outcomes[n].clone().unwrap().unwrap();
    assert!(!receipt(4).already_settled && receipt(5).already_settled);
    assert_eq!(receipt(4).spent_micro_usd, 10);
    let settled = WagError::AlreadySettled { jti: "root".into() };
    assert_eq!(outcomes[6], Err(settled));
    // Genesis, the grant, and the three that were possible.
    assert_eq!(ledger.head().unwrap().seq, 4);

    // Without the file, nothing of a batch is possible.
    fs::remove_file(ledger.path()).unwrap();
    let outcomes = ledger.commit_all(&batch);
    assert_eq!(outcomes.len(), batch.len());
    for outcome in outcomes {
        assert_unmeasurable(outcome);
    }
}

/// A file whose flushes and cuts fail when they are told to.
struct Faulty {
    file: File,
    /// Whether each flush succeeds, the next one last.
    syncs: Vec<bool>,
    can_cut: bool,
}

impl Write for Faulty {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.file.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl Tail for Faulty {
    fn len(&self) -> std::io::Result<u64> {
        Tail::len(&self.file)
    }

    fn cut(&mut self, len: u64) -> std::io::Result<()> {
        if self.can_cut {
            return self.file.cut(len);
        }
        Err(std::io::Error::other("no cut"))
    }

    fn sync(&mut self) -> std::io::Result<()> {
        match self.syncs.pop() {
            Some(false) => Err(std::io::Error::other("no flush")),
            _ => Ok(()),
        }
    }
}

#[test]
fn a_failed_change_is_taken_back_or_nobody_goes_on() {
    // Whether it can be cut off, whether that is flushed, and whether all goes on then.
    for (can_cut, is_flushed, goes_on) in [
        (true, true, true),
        (true, false, false),
        (false, true, false),
    ] {
        let (_dir, ledger) = ledger(100);
        let before = fs::read(ledger.path()).unwrap();
        let head = ledger.head().unwrap();
        let event = Event::Charge {
            jti: "root".into(),
            micro_usd: 60,
            at_unix: NOW,
        };
        let record = Record::new(head.seq + 1, head.hash, event).unwrap();
        let mut file = Faulty {
            file: OpenOptions::new().append(true).open(ledger.path()).unwrap(),
            syncs: vec![is_flushed, false],
            can_cut,
        };
        let failed = append(&mut file, ledger.path(), &[record], &ledger.is_broken);
        assert_unmeasurable(failed);
        if goes_on {
            assert_eq!(fs::read(ledger.path()).unwrap(), before);
            ledger.charge("root", 100, NOW).unwrap();
            continue;
        }
        // Neither with this handle and its clones, nor for somebody who opens it anew.
        assert_unmeasurable(ledger.clone().charge("root", 1, NOW));
        assert_unmeasurable(ledger.status("root"));
        assert_unmeasurable(ledger.export());
        assert_unmeasurable(WagLedger::open(ledger.path()));
        // The handle knows even if the mark is gone.
        fs::write(ledger.path(), &before).unwrap();
        assert_unmeasurable(ledger.head());
    }
}

#[test]
fn missing_entropy_leaves_no_draft_and_allows_retry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wag.jsonl");
    let failed = WagLedger::create_with_nonce(
        path.clone(),
        |file| file,
        || Err(std::io::Error::other(getrandom::Error::UNEXPECTED)),
    );
    assert!(matches!(failed, Err(WagError::Unmeasurable { detail })
        if detail.contains("random draft name") && detail.contains("wag.jsonl")));
    assert!(names(&dir).is_empty());

    let created = WagLedger::create(&path).unwrap();
    assert_eq!(names(&dir), ["wag.jsonl"]);
    assert_eq!(WagLedger::open(&path).unwrap().head(), created.head());
    assert_eq!(created.head().unwrap().seq, 0);
}

#[test]
fn a_ledger_that_could_not_be_started_can_be_created_again() {
    // Whether it can be cut off, and whether that is flushed.
    for (can_cut, is_flushed) in [(true, true), (true, false), (false, true)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wag.jsonl");
        let faulty = |file| Faulty {
            file,
            syncs: vec![is_flushed, false],
            can_cut,
        };
        assert_unmeasurable(WagLedger::create_through(path.clone(), faulty));
        assert_eq!(names(&dir), [""; 0]);
        assert_unmeasurable(WagLedger::open(&path));
        let ledger = WagLedger::create(&path).unwrap();
        ledger.issue_root(grant("root", None, 100), NOW).unwrap();

        // Control: what was there before is refused, and stays.
        let before = fs::read(&path).unwrap();
        assert_unmeasurable(WagLedger::create_through(path.clone(), faulty));
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}

/// The names of all files in `dir`.
fn names(dir: &TempDir) -> Vec<OsString> {
    let entries = fs::read_dir(dir.path()).unwrap();
    entries.map(|entry| entry.unwrap().file_name()).collect()
}

#[test]
fn a_path_that_ends_like_that_of_a_directory_leads_to_no_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let endings = ["wag.jsonl/.", "wag.jsonl/./.", "wag.jsonl/", "wag.jsonl/./"];
    for ending in endings {
        assert_unmeasurable(WagLedger::create(dir.path().join(ending)));
        assert_eq!(names(&dir), [""; 0], "{ending}");
    }
    // Control: a dot elsewhere changes nothing.
    let ledger = WagLedger::create(dir.path().join("./wag.jsonl")).unwrap();
    assert_eq!(names(&dir), ["wag.jsonl"]);
    for ending in endings {
        assert_unmeasurable(WagLedger::open(dir.path().join(ending)));
    }
    for good in ["wag.jsonl", "./wag.jsonl"] {
        let opened = WagLedger::open(dir.path().join(good)).unwrap();
        assert_eq!(opened.head(), ledger.head());
    }
}

#[test]
fn a_failed_creation_does_not_remove_the_file_of_somebody_else() {
    // Whether the new file could be written, had nobody else been there.
    for is_flushed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wag.jsonl");
        let refused = WagLedger::create_through(path.clone(), |file| {
            assert!(!path.exists(), "it is not complete yet");
            fs::write(&path, "other").unwrap();
            Faulty {
                file,
                syncs: vec![true, is_flushed],
                can_cut: true,
            }
        });
        assert_unmeasurable(refused);
        assert_eq!(fs::read(&path).unwrap(), b"other");
        assert_eq!(names(&dir), ["wag.jsonl"]);

        // Control: without the other file, it can be created, and leaves nothing else.
        fs::remove_file(&path).unwrap();
        WagLedger::create(&path).unwrap();
        WagLedger::open(&path).unwrap();
        assert_eq!(names(&dir), ["wag.jsonl"]);
    }
}

#[test]
fn a_charge_that_waited_for_the_lock_of_a_replaced_file_is_in_the_new_one() {
    let (dir, ledger) = ledger(100);
    let old = File::open(ledger.path()).unwrap();
    old.lock().unwrap();
    let waits = ledger.lock_waits.load(Ordering::Acquire);

    let worker = ledger.clone();
    let thread = std::thread::spawn(move || worker.charge("root", 100, NOW));
    let deadline = Instant::now() + Duration::from_secs(10);
    while ledger.lock_waits.load(Ordering::Acquire) == waits {
        assert!(Instant::now() < deadline, "charge never met the lock");
        std::thread::sleep(Duration::from_millis(1));
    }
    let copy = dir.path().join("copy");
    let before = fs::read(ledger.path()).unwrap();
    fs::write(&copy, &before).unwrap();
    fs::rename(&copy, ledger.path()).unwrap();
    old.unlock().unwrap();
    thread.join().unwrap().unwrap();

    // Nothing was written to the old file, and what was acknowledged is in the new one.
    assert_eq!(old.metadata().unwrap().len(), before.len() as u64);
    let reopened = WagLedger::open(ledger.path()).unwrap();
    assert_eq!(available(&reopened, "root"), 0);
    let exceeded = WagError::BudgetExceeded {
        requested: 100,
        available: 0,
    };
    assert_denied(&reopened, exceeded, || reopened.charge("root", 100, NOW));
}

#[test]
fn a_file_that_is_replaced_whenever_it_is_locked_is_unmeasurable() {
    let (dir, ledger) = ledger(100);
    let good = fs::read(ledger.path()).unwrap();
    let copy = dir.path().join("copy");
    let tries = std::cell::Cell::new(0);
    // The file is replaced after it was opened, the first `times` times.
    let open = |times| {
        tries.set(0);
        ledger.open_locked(OpenOptions::new().read(true), |file| {
            tries.set(tries.get() + 1);
            if tries.get() <= times {
                fs::write(&copy, &good)?;
                fs::rename(&copy, ledger.path())?;
            }
            file.lock_shared()
        })
    };
    assert_unmeasurable(open(u32::MAX));
    assert_eq!(tries.get(), OPEN_TRIES);
    // Control: it goes on once that ends.
    let file = open(2).unwrap();
    assert_eq!(tries.get(), 3);
    assert!(is_at(&file, ledger.path()).unwrap());
}
