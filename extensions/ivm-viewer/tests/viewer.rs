// SPDX-License-Identifier: Apache-2.0
//! Reads small ledgers, made here in the format of `ivm`, from a temporary directory.

use ivm_viewer::integrity::Health;
use ivm_viewer::ledger::Budget;
use ivm_viewer::model::Model;
use ivm_viewer::page::Mode;
use ivm_viewer::serve::{answer, is_local, render, serve};
use ivm_viewer::store::{Store, hex, sha256};
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const HOST: Option<&str> = Some("127.0.0.1:7878");

#[cfg(unix)]
#[path = "replay/cli.rs"]
mod replay;

struct Ledger {
    folder: PathBuf,
    store: Store,
    log: String,
    head: String,
    seq: u64,
}

impl Drop for Ledger {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

impl Ledger {
    /// A budget with a root grant, and a task that has been claimed.
    fn new(objective: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let folder = std::env::temp_dir().join(format!(
            "ivm-viewer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&folder).unwrap();
        let store = Store::beside(&folder.join("ledger"));
        for part in ["spine/cold", "cas/blobs", "artifacts"] {
            fs::create_dir_all(store.control.join(part)).unwrap();
        }
        let mut ledger = Self {
            folder,
            store,
            log: String::new(),
            head: ZERO.into(),
            seq: 0,
        };
        ledger.budget(&[
            json!({"op": "genesis"}),
            json!({"op": "grant", "grant": {"jti": "root", "parent_jti": null, "tool_scopes": ["build"], "reversibility": "reversible", "exp_unix": 4102444800u64, "cost_cap_micro_usd": 100}}),
            json!({"op": "grant", "grant": {"jti": "part", "parent_jti": "root", "tool_scopes": ["build"], "reversibility": "reversible", "exp_unix": 4102444800u64, "cost_cap_micro_usd": 40}}),
            json!({"op": "charge", "jti": "part", "micro_usd": 7}),
        ]);
        ledger.record(vec![]);
        ledger.record(vec![(
            "task",
            "t",
            json!({"id": "t", "objective": objective, "owner": "claude-code", "agent": "claude-code", "state": "running", "epoch": 1, "grant_jti": "part", "constraints": {"max_attempts": 3}}),
        )]);
        ledger
    }

    fn budget(&self, events: &[Value]) {
        let (mut prev, mut text) = (ZERO.to_owned(), String::new());
        for (seq, event) in events.iter().enumerate() {
            let hash = sha256(format!("[{seq},\"{prev}\",{event}]").as_bytes());
            text += &format!(
                "{{\"seq\":{seq},\"prev\":\"{prev}\",\"event\":{event},\"hash\":\"{hash}\"}}\n"
            );
            prev = hash;
        }
        fs::write(&self.store.ledger, text).unwrap();
    }

    fn record(&mut self, puts: Vec<(&str, &str, Value)>) -> u64 {
        let puts: Vec<Value> = puts
            .into_iter()
            .map(|(stream, key, body)| json!({"stream": stream, "key": key, "body": body}))
            .collect();
        let mut record = json!({"seq": self.seq, "prev": self.head, "at_unix_ms": 1_700_000_000_000u64 + self.seq, "puts": puts});
        if self.seq == 0 {
            record["start"] = json!({"segment": 1, "previous_sha256": null});
        }
        let text = record.to_string();
        self.head = sha256(text.as_bytes());
        self.log += &format!(
            "{{\"record\":{text},\"hash\":\"{}\",\"sig\":\"00\"}}\n",
            self.head
        );
        self.save(&self.log);
        self.seq += 1;
        self.seq - 1
    }

    fn save(&self, log: &str) {
        fs::write(self.store.segments().join("000001.jsonl"), log).unwrap();
    }

    fn put(&self, body: &[u8]) -> PathBuf {
        let path = self.store.control.join("cas/blobs").join(sha256(body));
        fs::write(&path, body).unwrap();
        path
    }

    /// A command that has printed this. Its body still has to be `put`.
    fn ran(&mut self, stdout: &[u8]) -> u64 {
        let blob = json!({"sha256": sha256(stdout), "size_bytes": stdout.len(), "media_type": "text/plain", "redacted": false});
        self.record(vec![(
            "flight",
            "k",
            json!({"event": "vm.exec", "task": "t", "epoch": 1, "state": "live", "vm": "m", "exit_code": 0, "at_unix_ms": 1_700_000_000_000u64, "blobs": {"stdout": blob}}),
        )])
    }

    fn healths(&self) -> Vec<Health> {
        let model = Model::read(&self.store);

        model
            .references()
            .map(|(_, _, b)| b.health.clone())
            .collect()
    }
}

#[test]
fn empty_missing_and_corrupt_are_three_different_things() {
    let mut l = Ledger::new("tell them apart");
    for body in [&b"fine"[..], b"", b"gone", b"was changed"] {
        l.ran(body);
    }
    l.put(b"fine");
    l.put(b"");
    fs::write(l.put(b"was changed"), b"other").unwrap();
    assert_eq!(
        l.healths(),
        [
            Health::Verified { bytes: 4 },
            Health::Empty,
            Health::Missing,
            Health::Corrupt {
                sha256: sha256(b"other"),
                bytes: 5
            },
        ]
    );
    let page = render(&l.store, Mode::Snapshot);
    assert!(page.contains("2 of 4 references unreliable"));
    // `ivm doctor` checks the logs, and calls a ledger with damaged bodies healthy.
    assert!(page.contains("which in turn does not read the bodies"));
}

#[test]
fn an_empty_output_whose_body_is_gone_is_not_an_empty_output() {
    let mut l = Ledger::new("zero or unknown");
    l.ran(b"");
    assert_eq!(l.healths(), [Health::Missing]);
    l.put(b"");
    assert_eq!(l.healths(), [Health::Empty]);
}

#[test]
fn pruning_excuses_only_what_was_recorded_before_it() {
    let mut l = Ledger::new("let go");
    l.ran(b"old");
    let at = l.seq;
    l.record(vec![(
        "flight_pruning",
        "p",
        json!({"sequence": at, "digests": [sha256(b"old")]}),
    )]);
    l.ran(b"old");
    assert_eq!(l.healths(), [Health::Pruned(at), Health::Missing]);
}

#[cfg(unix)]
#[test]
fn a_link_is_not_a_body() {
    let mut l = Ledger::new("links");
    l.ran(b"secret");
    let path = l.put(b"secret");
    let elsewhere = l.folder.join("elsewhere");
    fs::rename(&path, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert!(matches!(l.healths()[..], [Health::Unreadable(_)]));
}

#[test]
fn private_paths_are_refused_even_when_they_contain_a_valid_ledger() {
    let l = Ledger::new("private paths");
    let read = |name: &str| {
        let path = l.store.control.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::copy(&l.store.ledger, &path).unwrap();
        Budget::read(&Store::beside(&path)).chain
    };
    for name in ["spine/ledger", "spine/signing-report.json"] {
        let public = read(name);
        assert_eq!(public.broken, None);
        assert_eq!(public.records, 4);
    }
    for name in [
        "operator.token",
        "spine/signing.key",
        "spine/signing.pem",
        "spine/SIGNING.Pub",
        "spine/signing.backup.old",
        "spine/signing.sealed",
        "spine/Signing.Sealed",
        "artifacts/ledger",
        "artifacts/nested/ledger",
    ] {
        let chain = read(name);
        assert_eq!(chain.records, 0, "{name}");
        assert!(chain.broken.unwrap().contains("private input"), "{name}");
    }
}

#[test]
fn a_hard_link_withholds_an_otherwise_verified_blob() {
    let mut l = Ledger::new("shared inode");
    let seq = l.ran(b"proof").to_string();
    let path = l.put(b"proof");
    let alias = l.folder.join("alias");
    let blob = || query(&l, "blob", &[&seq, "stdout", "--full"]);
    assert_eq!(blob()["text"], "proof");
    fs::hard_link(&path, &alias).unwrap();
    let shared = blob();
    assert_eq!(shared["health"], "unreadable");
    assert!(shared.get("text").is_none() && shared.get("hex").is_none());
    fs::remove_file(alias).unwrap();
    assert_eq!(blob()["text"], "proof");
}

#[test]
fn a_changed_record_ends_what_can_be_believed() {
    let mut l = Ledger::new("original words");
    l.ran(b"x");
    let whole = Model::read(&l.store);
    assert_eq!((whole.spine.records, whole.spine.broken), (3, None));
    l.save(&l.log.replace("original words", "replaced words"));
    let model = Model::read(&l.store);
    assert_eq!(model.spine.records, 1);
    assert!(model.spine.broken.is_some());
    assert!(model.tasks.is_empty());
    assert_eq!(model.decisions()[0].kind, "integrity");
}

#[test]
fn a_record_that_is_being_written_breaks_nothing() {
    let l = Ledger::new("half a line");
    l.save(&format!("{}{{\"record\":{{\"se", l.log));
    let model = Model::read(&l.store);
    assert_eq!(model.spine.broken, None);
    assert_eq!(model.spine.torn, 14);
    assert_eq!(model.tasks.len(), 1);
}

#[test]
fn a_part_of_the_budget_is_set_aside_until_it_is_settled() {
    let l = Ledger::new("money");
    let budget = Model::read(&l.store).budget;
    let (root, part) = (budget.grant("root").unwrap(), budget.grant("part").unwrap());
    assert_eq!((root.spent, root.reserved, root.left()), (0, 40, 60));
    assert_eq!((part.spent, part.left()), (7, 33));
}

#[test]
fn a_ledger_that_is_not_there_is_not_an_empty_one() {
    let store = Store::beside(&std::env::temp_dir().join("ivm-viewer-no-such-ledger"));
    let model = Model::read(&store);
    assert!(model.spine.broken.is_some() && model.budget.chain.broken.is_some());
}

#[test]
fn what_agents_wrote_stays_text() {
    let mut l = Ledger::new("</title><script>alert(1)</script><img src=x onerror=alert(1)>");
    l.ran(b"\x1b[31m<script>alert(2)</script>");
    l.put(b"\x1b[31m<script>alert(2)</script>");
    let page = render(&l.store, Mode::Live);
    assert!(!page.contains("<script>alert") && !page.contains("<img src=x"));
    assert!(page.contains("&lt;script&gt;alert(1)"));
}

#[test]
fn live_and_snapshot_policies_allow_the_rendered_inline_assets() {
    use ivm_viewer::page::{base64_sha256, policy};

    let ledger = Ledger::new("inline assets");
    for mode in [Mode::Live, Mode::Snapshot] {
        let html = render(&ledger.store, mode).replace("\r\n", "\n").replace('\r', "\n");
        let csp = policy(mode == Mode::Live);
        assert!(html.contains(&format!("content=\"{csp}\"")));
        for tag in ["style", "script"] {
            let (_, rest) = html.split_once(&format!("<{tag}>")).unwrap();
            let (body, _) = rest.split_once(&format!("</{tag}>")).unwrap();
            assert!(!body.is_empty());
            let hash = base64_sha256(body);
            assert!(csp.contains(&format!("{tag}-src 'sha256-{hash}'")));
        }
    }
}

#[test]
fn snapshot_html_escapes_task_identity_verdict_and_handoff_text() {
    let mut l = Ledger::new("snapshot");
    let task = "<task>&\"'";
    // Registration names the owner before a worker claims the task.
    l.record(vec![
        ("task", task, json!({"id":task, "owner":"<owner>&\"'"})),
        (
            "flight",
            "register",
            json!({"task":task, "event":"task.register"}),
        ),
    ]);
    l.record(vec![
        (
            "task",
            task,
            json!({"id":task, "owner":"<owner>&\"'", "agent":"<agent>&\"'"}),
        ),
        (
            "flight",
            "verify",
            json!({"task":task, "event":"task.verify", "verdict":"fail",
            "reason":"<error>&\"'"}),
        ),
        (
            "handoff",
            "x",
            json!({"task":task, "execution":"x", "from_agent":"first",
            "to_agent":"second", "successor":{"branch":{"execution":"y"}},
            "summary":"<handoff>&\"'", "next_hypothesis":"<next>&\"'"}),
        ),
    ]);
    let path = l.folder.join("snapshot.html");
    let result = Command::new(BIN)
        .arg("snapshot-html")
        .arg(&l.store.ledger)
        .arg("--out")
        .arg(&path)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let page = fs::read_to_string(path).unwrap();
    for field in ["task", "owner", "agent", "error", "handoff", "next"] {
        assert!(
            page.contains(&format!("&lt;{field}&gt;&amp;&quot;&#39;")),
            "{field}"
        );
        assert!(!page.contains(&format!("<{field}>")), "{field}");
    }
}

#[test]
fn only_this_computer_is_answered_and_only_for_reading() {
    let l = Ledger::new("doors");
    let status = |method, path, host| answer(&l.store, method, path, host).status;
    assert_eq!(status("GET", "/", HOST), "200 OK");
    assert_eq!(status("GET", "/", Some("rebound.example")), "403 Forbidden");
    assert_eq!(status("GET", "/", None), "403 Forbidden");
    assert_eq!(status("POST", "/", HOST), "405 Method Not Allowed");
    assert_eq!(
        status("GET", "/blob/../../operator.token", HOST),
        "404 Not Found"
    );
    assert!(is_local("[::1]:80") && is_local("localhost") && !is_local("127.evil.example"));
    let everywhere = "0.0.0.0:0".parse().unwrap();
    assert!(serve(l.store.clone(), everywhere).is_err());
}

#[test]
fn a_damaged_body_is_never_handed_out_as_evidence() {
    let mut l = Ledger::new("bodies");
    l.ran(b"right");
    let path = l.put(b"right");
    l.put(b"nobody names this");
    let get = |body: &[u8]| answer(&l.store, "GET", &format!("/blob/{}", sha256(body)), HOST);
    assert_eq!(get(b"right").body, b"right");
    assert_eq!(get(b"nobody names this").status, "404 Not Found");
    fs::write(path, b"wrong").unwrap();
    let reply = get(b"right");
    assert_eq!(reply.status, "409 Conflict");
    assert!(!String::from_utf8(reply.body).unwrap().contains("wrong"));
}

/// The files after a rollback are those of the checkpoint, so that is where its line begins.
#[test]
fn a_rollback_is_drawn_from_its_checkpoint() {
    let mut l = Ledger::new("map");
    let mut step = |event: &str, id: &str, parent: Option<&str>, file: &str| {
        let tree =
            json!({"a.rs": {"kind": "file", "contents": sha256(file.as_bytes())}}).to_string();
        l.put(tree.as_bytes());
        let blobs = json!({"tree": {"sha256": sha256(tree.as_bytes()), "size_bytes": tree.len()}});
        let flight = json!({"event": event, "task": "t", "execution": id, "vm": "m", "exit_code": 0, "blobs": blobs});
        let execution = json!({"identity": {"task": "t", "agent": "claude-code", "epoch": 1, "branch": {"vm": "m", "authority": "root"}}, "parent": parent, "before": sha256(event.as_bytes()), "state": "active"});
        let mut puts = vec![("flight", "k", flight), ("execution", id, execution)];
        if event == "vm.snapshot" {
            puts.push((
                "snapshot",
                "s",
                json!({"snapshot": "safe", "execution": id, "log_head": "elsewhere"}),
            ));
        }
        l.record(puts);
    };
    step("vm.create", "one", None, "before");
    step("vm.snapshot", "one", None, "before");
    step("vm.exec", "one", None, "after");
    step("vm.rollback", "two", Some("one"), "before");
    let model = Model::read(&l.store);
    assert_eq!(model.executions[1].checkpoint.as_deref(), Some("safe"));
    let map = ivm_viewer::map::draw(&model, "t").unwrap();
    assert_eq!(map.matches("<a href=\"#e-").count(), 4);
    assert!(map.contains(">rewound</text>"));
    assert!(render(&l.store, Mode::Snapshot).contains(">checkpoint</text>"));
}

/// Printing the file after a failed test ends normally. That must not hide the failure.
#[test]
fn a_failure_on_the_same_files_is_remembered() {
    let mut l = Ledger::new("remember");
    let (bad, good) = (sha256(b"bad"), sha256(b"good"));
    let mut step = |event: &str, code: Option<i32>, file: &str, out: &[u8]| {
        let tree = json!({"a.rs": {"kind": "file", "contents": file}}).to_string();
        l.put(tree.as_bytes());
        l.put(out);
        let blob = |b: &[u8]| json!({"sha256": sha256(b), "size_bytes": b.len()});
        let artifact = (event == "vm.submit").then_some(file);
        l.record(vec![("flight", "k", json!({"event": event, "task": "t", "execution": "x", "exit_code": code, "artifact": artifact, "blobs": {"tree": blob(tree.as_bytes()), "stdout": blob(out)}}))]);
    };
    step(
        "vm.exec",
        Some(101),
        &bad,
        b"thread 't' panicked at a.rs:1:\nleft: Empty\n\n",
    );
    step("vm.exec", Some(0), &bad, b"fn a() {}");
    step("vm.submit", None, &bad, b"");
    step("vm.exec", Some(0), &good, b"fine");
    step("vm.submit", None, &good, b"");
    let model = Model::read(&l.store);
    assert_eq!(model.symptoms(&model.attempts[0]), ["left: Empty"]);
    assert_eq!(model.telling(&model.attempts[1]), None);
}

#[test]
fn looking_changes_nothing_and_a_new_record_is_news() {
    let mut l = Ledger::new("news");
    let before = l.store.fingerprint();
    render(&l.store, Mode::Live);
    assert_eq!(l.store.fingerprint(), before);
    l.ran(b"more");
    assert_ne!(l.store.fingerprint(), before);
}

fn query(l: &Ledger, name: &str, args: &[&str]) -> Value {
    ivm_viewer::query::Query::parse(name, args)
        .unwrap()
        .run(&l.store)
        .unwrap()
}

#[test]
fn verify_checks_previous_hash_segment_digest_and_every_wag_anchor() {
    let mut l = Ledger::new("rotate");
    let wag = Model::read(&l.store).budget;
    let anchor = json!({"seq":1,"hash":wag.hashes[1]});
    l.record(vec![("control", "ledger_anchor", anchor.clone())]);
    let second = l.store.segments().join("000002.jsonl");
    let segment = |prev: &str, digest: String| {
        let r = json!({"seq":l.seq,"prev":prev,"start":{"segment":2,"previous_sha256":digest},"puts":[]});
        fs::write(
            &second,
            format!(
                "{}\n",
                json!({"record":r,"hash":sha256(r.to_string().as_bytes())})
            ),
        )
        .unwrap();
    };
    let digest = sha256(l.log.as_bytes());
    segment(&l.head, digest.clone());
    assert_eq!(query(&l, "verify", &[])["ok"], true);
    segment(ZERO, digest);
    assert_eq!(query(&l, "verify", &[])["ok"], false);
    segment(&l.head, ZERO.into());
    assert_eq!(query(&l, "verify", &[])["ok"], false);
    fs::remove_file(second).unwrap();
    l.record(vec![(
        "control",
        "ledger_anchor",
        json!({"seq":2,"hash":ZERO}),
    )]);
    l.record(vec![("control", "ledger_anchor", anchor)]);
    let report = query(&l, "verify", &[]);
    assert_eq!(report["anchors_checked"], 3);
    assert_eq!(report["ok"], false);
    assert_eq!(report["anchor_mismatch"], true);
    assert!(render(&l.store, Mode::Snapshot).contains("Integrity alert"));
}

#[test]
fn damaged_wag_and_unfinished_spine_fail_verification() {
    let l = Ledger::new("pending");
    let text = fs::read_to_string(&l.store.ledger).unwrap();
    l.save(&format!("{}{{", l.log));
    assert_eq!(query(&l, "verify", &[])["ok"], false);
    l.save(&l.log);
    fs::write(
        &l.store.ledger,
        text.replace("\"micro_usd\":7", "\"micro_usd\":8"),
    )
    .unwrap();
    assert_eq!(query(&l, "verify", &[])["wag"]["intact"], false);
}

#[test]
fn settlement_returns_unused_capacity_without_a_second_charge() {
    let l = Ledger::new("settle");
    let mut events: Vec<Value> = fs::read_to_string(&l.store.ledger)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap()["event"].take())
        .collect();
    events.push(json!({"op":"settle","jti":"part"}));
    l.budget(&events);
    let b = Model::read(&l.store).budget;
    let g = b.grant("root").unwrap();
    assert_eq!((b.charged, g.reserved, g.spent, g.left()), (7, 0, 7, 93));
    events.push(json!({"op":"settle","jti":"part"}));
    l.budget(&events);
    assert_eq!(query(&l, "verify", &[])["ok"], false);
}

#[test]
fn no_private_fallback_or_unverified_preview() {
    let mut l = Ledger::new("withholding");
    let secret = b"PRIVATE_CANARY_965";
    let digest = sha256(secret);
    let private = l.store.control.join("artifacts");
    fs::write(private.join("secret.txt"), secret).unwrap();
    fs::write(private.join(&digest), secret).unwrap();
    fs::write(l.store.control.join("operator.token"), secret).unwrap();
    for event in ["vm.submit", "task.verify"] {
        l.record(vec![(
            "flight",
            event,
            json!({"event":event,"task":"t","execution":"x","artifact":digest,"verdict":"fail",
            "blobs":{"source":{"sha256":digest,"size_bytes":secret.len()}}}),
        )]);
    }
    assert_eq!(query(&l, "verify", &[])["references"]["missing"], 2);
    let before = l.store.fingerprint();
    fs::write(private.join("secret.txt"), b"changed").unwrap();
    assert_eq!(l.store.fingerprint(), before);
    let dir = l.store.cas();
    #[cfg(unix)]
    {
        fs::remove_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&private, &dir).unwrap();
        assert_eq!(query(&l, "verify", &[])["references"]["unreadable"], 2);
        fs::remove_file(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
    }
    fs::write(dir.join(&digest), b"CORRUPTION_CANARY").unwrap();
    for reply in [
        render(&l.store, Mode::Snapshot),
        query(&l, "why", &[]).to_string(),
        query(&l, "unified", &["t"]).to_string(),
        query(&l, "blob", &[&digest, "--full"]).to_string(),
        ivm_viewer::api::summary(&Model::read(&l.store), "").to_string(),
    ] {
        assert!(!reply.contains("PRIVATE_CANARY") && !reply.contains("CORRUPTION_CANARY"));
        assert!(reply.to_lowercase().contains("corrupt"));
    }
}

#[test]
fn fork_handoff_and_cursor_preserve_siblings_at_one_sequence() {
    let mut l = Ledger::new("pass it on");
    for (id, op, parent, agent) in [
        ("x", "vm.create", None, "first"),
        ("y", "vm.fork", Some("x"), "first"),
        ("z", "task.resume", Some("x"), "second"),
    ] {
        let mut puts = vec![];
        if id == "z" {
            l.record(vec![("handoff","x",json!({"execution":"x","task":"t","from_agent":"first",
                "to_agent":"second","successor":{"branch":{"execution":"z"}},"next_hypothesis":"Check bounds"}))]);
            puts.push(("flight", "claim", json!({"event":"task.claim","task":"t"})));
        }
        puts.push((
            "flight",
            id,
            json!({"event":op,"task":"t","execution":id,"parent":parent}),
        ));
        puts.push((
            "execution",
            id,
            json!({"identity":{"task":"t","agent":agent,"branch":{"vm":id}},
            "parent":parent,"state":"active"}),
        ));
        l.record(puts);
    }
    let graph = query(&l, "graph", &["t"]);
    assert_eq!(graph["nodes"][1]["parent"], 2);
    assert_eq!(graph["handoffs"][0]["to"], "second");
    let delta = query(&l, "changes", &["4"]);
    assert_eq!(delta["changes"].as_array().unwrap().len(), 2);
    assert_eq!(delta["head"], 5);
    assert_eq!(query(&l, "changes", &["5"])["changes"], json!([]));
    let html = render(&l.store, Mode::Snapshot);
    assert!(html.contains("From first to second") && html.contains("copy, cannot commit"));
    assert!(html.contains("connect-src 'none'"));
    l.record(vec![(
        "flight",
        "v",
        json!({"event":"task.verify","task":"t","execution":"z","verdict":"fail"}),
    )]);
    assert_eq!(query(&l, "why", &["6"])["failures"][0]["basis"], "claimed");
    let view = query(&l, "unified", &["t"]);
    assert_eq!(view["head"], 6);
    assert_eq!(view["handoff"]["successor"], "z");
    assert_eq!(view["status"]["task"], "t");
    assert_eq!(view["why"][0]["execution"], "z");
    assert_eq!(view["why"][0]["basis"], "claimed");
    assert_eq!(
        view["reuse"],
        query(&l, "unified", &[])["tasks"]["t"]["reuse"]
    );
    assert!(
        ivm_viewer::query::Query::parse("unified", &["other"])
            .unwrap()
            .run(&l.store)
            .is_err()
    );
}

#[test]
fn drift_and_owner_changes_never_enter_valid() {
    let mut l = Ledger::new("match");
    let hash = sha256(b"conditions");
    for (task, exec, owner, lock, max) in [
        ("t", "x", "first", "v1", 2),
        ("new", "y", "second", "v2", 4),
    ] {
        let tree =
            json!({"Cargo.lock":{"kind":"file","contents":sha256(lock.as_bytes())}}).to_string();
        l.put(tree.as_bytes());
        l.record(vec![
            ("task",task,json!({"objective":"match","owner":owner,"constraints":{"max_vms":max}})),
            ("reuse",exec,json!({"task":task,"mode":"experience-reuse","assumptions_digest":hash})),
            ("execution",exec,json!({"identity":{"task":task,"agent":owner}})),
            ("flight",exec,json!({"task":task,"execution":exec,"event":"vm.create","blobs":{"tree":{"sha256":sha256(tree.as_bytes())}}})),
        ]);
        if task == "t" {
            l.record(vec![(
                "experience",
                "atom",
                json!({"task":task,"value":{"experience_id":"atom",
                "execution":{"agent_id":owner,"branch_id":exec},"verification":{"verdict":"fail"},
                "decision":{"assumptions_digest":hash},"reuse":{"eligible":true}}}),
            )]);
        }
    }
    let r = query(&l, "reuse", &["--for", "new"]);
    assert_eq!(r["valid"], json!([]));
    let atom = &r["rejected"][0];
    assert_eq!(atom["inputs"], "drift");
    assert_eq!(atom["authority_match"], false);
    assert_eq!(atom["delta"]["constraints"]["max_vms"], json!([2, 4]));
    assert_eq!(
        atom["delta"]["files"]["Cargo.lock"],
        json!([sha256(b"v1"), sha256(b"v2")])
    );
    assert!(render(&l.store, Mode::Snapshot).contains("max_vms"));
}

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
const BIN: &str = env!("CARGO_BIN_EXE_ivm-viewer");

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn loopback_roundtrip_rehashes_after_a_live_edit() {
    let mut l = Ledger::new("network");
    let bytes = b"original proof";
    l.ran(bytes);
    let path = l.put(bytes);
    let start = |addr: &str| {
        let mut cmd = Command::new(BIN);
        cmd.arg("serve").arg(&l.store.ledger).args(["--bind", addr]);
        cmd
    };
    assert!(!start("0.0.0.0:7878").output().unwrap().status.success());
    let mut server = Server(start("127.0.0.1:0").stdout(Stdio::piped()).spawn().unwrap());
    let address = BufReader::new(server.0.stdout.take().unwrap())
        .lines()
        .nth(1)
        .unwrap()
        .unwrap();
    let addr = address
        .strip_prefix("Open http://")
        .unwrap()
        .trim_end_matches('/');
    let request = |method: &str, path: &str| {
        let mut socket = TcpStream::connect(addr).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        write!(socket, "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
        socket
    };
    let get = |method: &str, path: &str| {
        let mut reply = String::new();
        request(method, path).read_to_string(&mut reply).unwrap();
        reply
    };
    let url = format!("/blob/{}", sha256(bytes));
    assert!(get("GET", &url).ends_with("original proof"));
    let html = get("GET", "/");
    assert!(
        html.contains("Content-Security-Policy: default-src 'none'")
            && html.contains("New ledger activity")
    );
    assert!(get("HEAD", "/").ends_with("\r\n\r\n"));
    assert!(get("POST", "/").starts_with("HTTP/1.1 405"));
    let reply = get("GET", "/api/agent/query?op=brief");
    assert_eq!(
        serde_json::from_str::<Value>(reply.split_once("\r\n\r\n").unwrap().1).unwrap(),
        query(&l, "brief", &[])
    );
    let mut sse = BufReader::new(request("GET", "/events"))
        .lines()
        .map(Result::unwrap)
        .filter(|s| s.starts_with("data: "));
    let first = sse.next().unwrap();
    fs::write(path, b"BAD_CANARY").unwrap();
    assert_ne!(first, sse.next().unwrap());
    let bad = get("GET", &url);
    assert!(bad.starts_with("HTTP/1.1 409") && !bad.contains("BAD_CANARY"));
    assert!(get("GET", "/api/ledger.json").contains("corrupted"));
    assert!(!get("GET", "/").contains("BAD_CANARY"));
}

fn mcp(l: &Ledger, requests: &[Value]) -> String {
    let mut child = Command::new(BIN)
        .arg("--mcp")
        .arg(&l.store.ledger)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for req in requests {
        writeln!(input, "{req}").unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

fn tool_content(row: &Value) -> Value {
    serde_json::from_str(row["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn mcp_withholds_corrupted_blob_bytes_in_previews_and_full_reads() {
    let mut l = Ledger::new("stdio integrity");
    let original = b"original proof";
    let damaged = b"damaged canary";
    let seq = l.ran(original);
    let path = l.put(original);
    let calls = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"blob",
            "arguments":{"sha_or_seq":seq,"role":"stdout"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"blob",
            "arguments":{"sha_or_seq":sha256(original),"full":true}}}),
    ];
    let check = |wire: &str, health: &str| {
        assert_eq!(wire.lines().count(), calls.len());
        for (line, call) in wire.lines().zip(&calls) {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(row["id"], call["id"]);
            let blob = tool_content(&row);
            assert_eq!(blob["health"], health);
            if health == "verified" {
                assert_eq!(blob["text"], "original proof");
            } else {
                assert_eq!(blob["found_sha256"], sha256(damaged));
                assert!(blob.get("text").is_none() && blob.get("hex").is_none());
            }
        }
    };
    check(&mcp(&l, &calls), "verified");
    fs::write(path, damaged).unwrap();
    let wire = mcp(&l, &calls);
    check(&wire, "corrupted");
    assert!(!wire.contains("damaged canary") && !wire.contains(&hex(damaged)));
}

#[test]
fn mcp_requests_match_cli_and_ignore_notifications() {
    let mut l = Ledger::new("stdio");
    l.ran(b"body");
    l.put(b"body");
    let output = mcp(
        &l,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"brief","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"blob","arguments":{"sha_or_seq":2,"role":"stdout"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"write"}}),
        ],
    );
    let rows: Vec<Value> = output
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0]["result"]["serverInfo"]["name"], "ivm-viewer");
    assert!(
        rows[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "brief")
    );
    let cli = Command::new(BIN)
        .arg("brief")
        .arg(&l.store.ledger)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        tool_content(&rows[2]),
        serde_json::from_slice::<Value>(&cli.stdout).unwrap()
    );
    assert_eq!(tool_content(&rows[3])["text"], "body");
    assert_eq!(rows[4]["error"]["code"], -32602);
    assert_eq!(rows[4]["error"]["message"], "unknown tool");
}

#[test]
fn replay_help_needs_no_ledger_or_doctor() {
    for command in ["replay-json", "replay-html"] {
        let output = Command::new(BIN).args([command, "--help"]).output().unwrap();
        assert!(output.status.success());
        let usage = format!("ivm-viewer {command} LEDGER");
        assert!(String::from_utf8_lossy(&output.stdout).contains(&usage));
    }
}

#[test]
fn cli_explains_required_change_cursor() {
    let help = Command::new(BIN).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("changes LEDGER AFTER_SEQ"));

    let ledger = Ledger::new("missing cursor");
    let missing = Command::new(BIN)
        .arg("changes")
        .arg(&ledger.store.ledger)
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("expected AFTER_SEQ"));
}
