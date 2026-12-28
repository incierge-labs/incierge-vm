// SPDX-License-Identifier: Apache-2.0
use std::cell::{Cell, RefCell};
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;

use ivm_proto::{TapEvent, VmId, WagGrant, verify_tap_events};
use tempfile::TempDir;

use super::*;
use crate::GuestMemory;

const KEY: &str = "vm-host-key-0123";
/// Long enough for a test, whenever it runs.
const NEVER: u64 = u64::MAX;

const BASE: u64 = 0x1000;
const DESCRIPTOR: u64 = BASE;
const NAME: u64 = BASE + 0x100;
const BODY: u64 = BASE + 0x200;
const BUFFER: u64 = BASE + 0x1_1000;
const END: u64 = BASE + 0x1_2000;
/// RAM below this is read-only for the guest.
const WRITABLE: u64 = BUFFER;

struct Ram(RefCell<Vec<u8>>);

impl Ram {
    fn range(&self, ipa: u64, len: usize) -> Option<std::ops::Range<usize>> {
        let start = usize::try_from(ipa.checked_sub(BASE)?).ok()?;
        let end = start.checked_add(len)?;
        (end <= self.0.borrow().len()).then_some(start..end)
    }

    fn poke(&self, ipa: u64, data: &[u8]) {
        let range = self.range(ipa, data.len()).unwrap();
        self.0.borrow_mut()[range].copy_from_slice(data);
    }

    fn describe(&self, words: [u64; 6]) {
        self.poke(DESCRIPTOR, &words.map(u64::to_le_bytes).concat());
    }

    fn buffer(&self, len: usize) -> Vec<u8> {
        self.0.borrow()[self.range(BUFFER, len).unwrap()].to_vec()
    }
}

impl GuestMemory for Ram {
    fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
        let range = self.range(ipa, buf.len());
        range
            .map(|r| buf.copy_from_slice(&self.0.borrow()[r]))
            .is_some()
    }
}

impl GuestMemoryMut for Ram {
    fn is_writable(&self, ipa: u64, len: usize) -> bool {
        ipa >= WRITABLE && self.range(ipa, len).is_some()
    }

    fn write(&self, ipa: u64, data: &[u8]) -> bool {
        let writable = self.is_writable(ipa, data.len());
        if writable {
            self.poke(ipa, data);
        }
        writable
    }
}

/// A VM with the tools `echo` and `fail`, which cost 10 each, and `delete`,
/// which is irreversible and free.
struct Setup {
    _dir: TempDir,
    ledger: WagLedger,
    wag: VirtioWag,
    tap: VirtioTap,
    ram: Ram,
    /// How often any tool was called.
    calls: Rc<Cell<u32>>,
}

fn setup(scopes: &[&str], exp_unix: u64, tap_capacity: usize) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    let grant = WagGrant {
        jti: "vm".into(),
        parent_jti: None,
        tool_scopes: scopes.iter().map(|&s| s.into()).collect(),
        reversibility: Reversibility::Reversible,
        exp_unix,
        cost_cap_micro_usd: 25,
    };
    ledger.issue_root(grant, 0).unwrap();

    let calls = Rc::new(Cell::new(0));
    let counted = || {
        let calls = Rc::clone(&calls);
        move || calls.set(calls.get() + 1)
    };
    let mut wag = VirtioWag::new(ledger.clone(), "vm");
    let paid = Policy {
        reversibility: Reversibility::Reversible,
        cost_micro_usd: 10,
    };
    let count = counted();
    let secret = Secret::new(KEY).unwrap();
    wag.register_with_secret("echo", paid, secret, move |request, secret| {
        count();
        Ok([request, b"|", secret].concat())
    });
    let count = counted();
    // This one has no secret itself, but has got hold of that of `echo`.
    wag.register("fail", paid, move |_| {
        count();
        Err(format!("401 for {KEY}"))
    });
    let count = counted();
    let irreversible = Policy {
        reversibility: Reversibility::Irreversible,
        cost_micro_usd: 0,
    };
    wag.register("delete", irreversible, move |_| {
        count();
        Ok(vec![])
    });
    Setup {
        _dir: dir,
        ledger,
        wag,
        tap: VirtioTap::new(VmId::new("vm").unwrap(), tap_capacity),
        ram: Ram(RefCell::new(vec![0; (END - BASE) as usize])),
        calls,
    }
}

impl Setup {
    fn hypercall(&mut self, function: u64, descriptor: u64) -> u64 {
        let args = [function, descriptor, 0, 0, 0, 0, 0, 0];
        self.wag.hypercall(&self.ram, &mut self.tap, &args)
    }

    fn call(&mut self, tool: &str, body: &str, capacity: u64) -> u64 {
        self.ram.poke(NAME, tool.as_bytes());
        self.ram.poke(BODY, body.as_bytes());
        let (tool, body) = (tool.len() as u64, body.len() as u64);
        self.ram
            .describe([NAME, tool, BODY, body, BUFFER, capacity]);
        self.hypercall(CALL, DESCRIPTOR)
    }

    fn spent(&self) -> u64 {
        self.ledger.status("vm").unwrap().spent_micro_usd
    }

    fn log(&mut self) -> Vec<(TapEventKind, serde_json::Value)> {
        let log = self.tap.drain();
        assert_eq!(verify_tap_events(&log), Ok(()));
        let event = |e: &TapEvent| {
            let value = match ToolReturn::decode(&e.payload) {
                Some(r) => {
                    json!({"returned": r.name,"len":r.len,"copied":r.copied,"response":r.digest})
                }
                None => serde_json::from_slice(&e.payload).unwrap(),
            };
            (e.kind, value)
        };
        log.iter().map(event).collect()
    }
}

#[test]
fn permitted_call_is_charged_logged_and_answered_without_the_secret() {
    let mut s = setup(&["echo"], NEVER, 16);
    assert_eq!(s.call("echo", "hi", 32), 19);
    assert_eq!(s.ram.buffer(20), b"hi|****************\0");
    assert_eq!((s.calls.get(), s.spent()), (1, 10));
    let request = Sha256Digest::of(b"hi");
    let response = Sha256Digest::of(b"hi|****************");
    assert_eq!(
        s.log(),
        [
            (
                TapEventKind::Wag,
                json!({"call": "echo", "jti": "vm", "cost_micro_usd": 10, "request": request})
            ),
            (
                TapEventKind::Wag,
                json!({"returned": "echo", "len": 19, "copied": 19, "response": response})
            ),
        ]
    );
}

#[test]
fn response_beyond_the_buffer_is_cut_off_after_redaction() {
    let mut s = setup(&["echo"], NEVER, 16);
    // The cut goes through the secret: the part before it must not get out.
    assert_eq!(s.call("echo", "hi", 10), 19);
    assert_eq!(s.ram.buffer(11), b"hi|*******\0");
    // No buffer at all is fine, too.
    s.ram.describe([NAME, 4, 0, 0, 0, 0]);
    assert_eq!(s.hypercall(CALL, DESCRIPTOR), 17);
}

#[test]
fn denied_calls_neither_reach_a_tool_nor_cost_anything() {
    let mut s = setup(&["echo", "delete", "missing"], NEVER, 16);
    assert_eq!(s.call("fail", "", 0), SCOPE_DENIED);
    assert_eq!(s.call("delete", "", 0), IRREVERSIBLE_DENIED);
    assert_eq!(s.call("missing", "", 0), UNKNOWN_TOOL);
    assert_eq!(s.hypercall(CALL + 1, DESCRIPTOR), NOT_SUPPORTED);
    assert_eq!((s.calls.get(), s.spent()), (0, 0));
    let log = s.log();
    assert_eq!(log.len(), 4);
    assert!(log.iter().all(|(kind, _)| *kind == TapEventKind::Denied));
    assert_eq!(log[0].1["tool"], "fail");

    // Control: the same VM can use what it has a grant for, until that is
    // spent: 25 are enough for two calls.
    let results = [(); 3].map(|()| s.call("echo", "", 0));
    assert_eq!(results, [17, 17, BUDGET_EXCEEDED]);
    assert_eq!((s.calls.get(), s.spent()), (2, 20));

    s.ledger.settle("vm").unwrap();
    assert_eq!(s.call("echo", "", 0), EXPIRED);
    fs::write(s.ledger.path(), "garbage").unwrap();
    assert_eq!(s.call("echo", "", 0), UNMEASURABLE);
    fs::remove_file(s.ledger.path()).unwrap();
    assert_eq!(s.call("echo", "", 0), UNMEASURABLE);
    assert_eq!(s.calls.get(), 2);
}

#[test]
fn expired_grant_is_refused() {
    // It was valid when it was issued, at time 0.
    let mut s = setup(&["echo"], 1, 16);
    assert_eq!(s.call("echo", "", 0), EXPIRED);
    assert_eq!((s.calls.get(), s.spent()), (0, 0));
}

#[test]
fn malformed_descriptors_are_refused_before_anything_happens() {
    let mut s = setup(&["echo"], NEVER, 64);
    s.ram.poke(NAME, b"echo\xff");
    let room = END - BUFFER;
    let bad = [
        [NAME, MAX_TOOL_NAME + 1, BODY, 0, 0, 0],
        [NAME, u64::MAX, BODY, 0, 0, 0],
        [NAME, 5, BODY, 0, 0, 0],
        [END - 3, 4, BODY, 0, 0, 0],
        [NAME, 4, BODY, MAX_REQUEST + 1, 0, 0],
        [NAME, 4, END - 1, 2, 0, 0],
        [NAME, 4, u64::MAX, 2, 0, 0],
        [NAME, 4, BODY, 0, BUFFER, room + 1],
        [NAME, 4, BODY, 0, BUFFER, u64::MAX],
        [NAME, 4, BODY, 0, u64::MAX, 2],
        // RAM, but the guest must not write to it.
        [NAME, 4, BODY, 0, BODY, 8],
        [NAME, 4, BODY, 0, WRITABLE - 1, 8],
    ];
    for words in bad {
        s.ram.describe(words);
        assert_eq!(s.hypercall(CALL, DESCRIPTOR), INVALID, "{words:x?}");
    }
    for descriptor in [0, END - 47, u64::MAX] {
        assert_eq!(s.hypercall(CALL, descriptor), INVALID);
    }
    assert_eq!((s.calls.get(), s.spent()), (0, 0));
    assert_eq!(s.log().len(), bad.len() + 3);

    // Control: exactly at the limits.
    s.ram.poke(BODY, &[b'x'; MAX_REQUEST as usize]);
    s.ram.describe([NAME, 4, BODY, MAX_REQUEST, BUFFER, room]);
    assert_eq!(s.hypercall(CALL, DESCRIPTOR), MAX_REQUEST + 17);
    assert_eq!(s.calls.get(), 1);
}

#[test]
fn failed_call_is_charged_and_its_error_stays_on_the_host() {
    let mut s = setup(&["fail"], NEVER, 16);
    assert_eq!(s.call("fail", "", 32), FAILED);
    assert_eq!(s.ram.buffer(32), [0; 32]);
    assert_eq!((s.calls.get(), s.spent()), (1, 10));
    let (kind, outcome) = s.log().pop().unwrap();
    assert_eq!(kind, TapEventKind::Wag);
    assert_eq!(
        outcome,
        json!({"failed": "fail", "error": "401 for ****************"})
    );
}

#[test]
fn no_call_is_made_that_cannot_be_logged() {
    let mut s = setup(&["echo"], NEVER, 3);
    assert_eq!(s.call("echo", "", 0), 17);
    assert_eq!(s.call("echo", "", 0), LOG_FULL);
    assert_eq!((s.calls.get(), s.spent()), (1, 10));
    // Control: once there is room, it is.
    assert_eq!(s.log().len(), 3);
    assert_eq!(s.call("echo", "", 0), 17);
}

#[test]
fn irreversible_calls_of_a_branch_are_held_and_others_are_made() {
    let mut s = setup(&["echo"], NEVER, 16);
    let grant = WagGrant {
        jti: "any".into(),
        parent_jti: None,
        tool_scopes: ["echo", "delete"].map(String::from).into(),
        reversibility: Reversibility::Irreversible,
        exp_unix: NEVER,
        cost_cap_micro_usd: 10,
    };
    s.ledger.issue_root(grant, 0).unwrap();
    s.wag.jti = "any".into();
    // Control: without a place to hold it, the call is made.
    assert_eq!(s.call("delete", "1", 0), 0);
    assert_eq!(s.calls.get(), 1);

    let held = Rc::new(RefCell::new(Vec::new()));
    let sink = Rc::clone(&held);
    s.wag.hold_irreversible(move |call| {
        if call.request == b"full" {
            return Err("no space".into());
        }
        sink.borrow_mut().push(call);
        Ok(())
    });
    s.log();
    assert_eq!(s.call("delete", "2", 0), HELD);
    assert_eq!(s.calls.get(), 1, "the tool was called");
    let expected = HeldCall {
        tool: "delete".into(),
        jti: "any".into(),
        cost_micro_usd: 0,
        request: b"2".to_vec(),
    };
    assert_eq!(*held.borrow(), [expected]);
    assert_eq!(s.log()[1].1, json!({"held": "delete"}));
    // One that could not be held is not reported as held.
    assert_eq!(s.call("delete", "full", 0), FAILED);
    assert_eq!((s.calls.get(), held.borrow().len()), (1, 1));

    // What can be repeated is not held, and what is not permitted is not either.
    assert_eq!(s.call("echo", "hi", 32), 19);
    s.wag.jti = "vm".into();
    assert_eq!(s.call("delete", "3", 0), SCOPE_DENIED);
    assert_eq!(held.borrow().len(), 1);
}

#[test]
fn binary_requests_are_refused_unless_the_tool_takes_that_type() {
    let mut s = setup(&["echo"], NEVER, 16);
    assert_eq!(s.call("echo", "\0\u{1}", 0), MEDIA_DENIED);
    assert_eq!(s.call("echo", "%PDF-1.7", 0), MEDIA_DENIED);
    // Not even its own secret, though the tool gets it anyway.
    assert_eq!(s.call("echo", KEY, 0), MEDIA_DENIED);
    assert_eq!((s.calls.get(), s.spent()), (0, 0));
    let log = s.log();
    assert_eq!(log.len(), 3, "each of them is logged");
    assert!(log.iter().all(|(k, _)| *k == TapEventKind::Denied));

    let pdf = MediaType::new("application/pdf").unwrap();
    s.wag.accept("echo", pdf, |contents| {
        let is_short = contents.len() < 10;
        is_short.then_some(()).ok_or("it is too long".into())
    });
    assert_eq!(s.call("echo", "%PDF-1.7", 0), 25);
    assert_eq!(s.call("echo", "%PDF-1.7 and more", 0), MEDIA_DENIED);
    assert_eq!(s.call("echo", "\0\u{1}", 0), MEDIA_DENIED);
    // Control: text is what it was.
    assert_eq!(s.call("echo", "naïve", 0), 6 + 17);
    assert_eq!(s.calls.get(), 2);
}

const FREE: Policy = Policy {
    reversibility: Reversibility::Reversible,
    cost_micro_usd: 0,
};

#[test]
fn a_tool_that_no_guest_could_name_is_not_registered() {
    let name = "x".repeat(MAX_TOOL_NAME as usize + 1);
    let mut s = setup(&[&name], NEVER, 16);
    // Not `#[should_panic]`: it changes the line of the test, which the gate then does not count.
    let refusal = catch_unwind(AssertUnwindSafe(|| {
        s.wag.register(name.clone(), FREE, |_| Ok(vec![]));
    }))
    .expect_err("the tool was registered");
    assert_eq!(
        refusal.downcast_ref::<&str>(),
        Some(&"the name of a tool is too long")
    );
    assert_eq!(s.wag.check(&name), None);
}

#[test]
fn a_tool_is_not_replaced_by_another_of_its_name() {
    let mut s = setup(&["echo", "other"], NEVER, 16);
    let refusal = catch_unwind(AssertUnwindSafe(|| {
        s.wag.register("echo", FREE, |_| Ok(b"replaced".to_vec()));
    }))
    .expect_err("the tool was registered");
    assert_eq!(
        refusal.downcast_ref::<&str>(),
        Some(&"a tool of this name exists")
    );
    // It still costs what it did, and it is the first handler that is called.
    let (_, policy) = s.wag.tools().find(|(name, _)| *name == "echo").unwrap();
    assert_eq!(policy.cost_micro_usd, 10);
    s.call("echo", "x", 0);
    assert_eq!(s.calls.get(), 1);
    // Control: a name that is not in use can be registered.
    s.wag.register("other", FREE, |_| Ok(b"ok".to_vec()));
    assert_eq!(s.call("other", "", 0), 2);
}

#[test]
fn a_tool_with_the_longest_name_can_be_called() {
    let name = "x".repeat(MAX_TOOL_NAME as usize);
    let mut s = setup(&[&name], NEVER, 16);
    s.wag.register(name.clone(), FREE, |_| Ok(b"ok".to_vec()));
    assert_eq!(s.wag.check(&name), Some(Ok(())));
    assert_eq!(s.call(&name, "", 0), 2);
}

#[test]
fn a_branch_makes_no_irreversible_call_that_nobody_holds() {
    let mut s = setup(&["echo"], NEVER, 16);
    let grant = WagGrant {
        jti: "any".into(),
        parent_jti: None,
        tool_scopes: ["echo", "delete"].map(String::from).into(),
        reversibility: Reversibility::Irreversible,
        exp_unix: NEVER,
        cost_cap_micro_usd: 10,
    };
    s.ledger.issue_root(grant, 0).unwrap();
    s.wag.jti = "any".into();
    let call = |s: &mut Setup, tool: &str, may: bool| {
        s.ram.poke(NAME, tool.as_bytes());
        s.ram
            .describe([NAME, tool.len() as u64, BODY, 0, BUFFER, 32]);
        let args = [CALL, DESCRIPTOR, 0, 0, 0, 0, 0, 0];
        s.wag.hypercall_of(may, &s.ram, &mut s.tap, &args)
    };
    assert_eq!(call(&mut s, "delete", false), IRREVERSIBLE_DENIED);
    assert_eq!(s.calls.get(), 0);
    let log = s.log();
    assert_eq!((log.len(), log[0].0), (1, TapEventKind::Denied));
    // Control: one that can be undone is made, and so is any by who has the right.
    assert_eq!(call(&mut s, "echo", false), 17);
    assert_eq!(call(&mut s, "delete", true), 0);
    assert_eq!(s.calls.get(), 2);
    // With somebody to hold it, it is held.
    s.wag.hold_irreversible(|_| Ok(()));
    assert_eq!(call(&mut s, "delete", false), HELD);
    assert_eq!(s.calls.get(), 2);
}

#[test]
fn failed_delivery_preserves_the_charge_without_a_return_witness() {
    let mut s = setup(&["echo"], NEVER, 2);
    s.ram.poke(NAME, b"echo");
    s.ram.describe([NAME, 4, 0, 0, BUFFER, 4]);
    let args = [CALL, DESCRIPTOR, 0, 0, 0, 0, 0, 0];
    let memory = crate::testing::RejectWrite(&s.ram);
    assert_eq!(s.wag.hypercall(&memory, &mut s.tap, &args), FAILED);
    assert_eq!(s.ram.buffer(4), [0; 4]);
    assert_eq!((s.calls.get(), s.spent()), (1, 10));
    let events = s.log();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].1["failed"], "echo");
    assert!(events[1].1.get("returned").is_none());
    assert_eq!(s.hypercall(CALL, DESCRIPTOR), 17);
    assert_eq!(s.ram.buffer(4), b"|***");
    assert_eq!(s.log()[1].1["copied"], 4);
}
