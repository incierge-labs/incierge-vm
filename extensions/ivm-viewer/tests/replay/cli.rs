// SPDX-License-Identifier: Apache-2.0
//! Portable CLI contract tests. Use the viewer's synthetic log, pin the two
//! expected doctor heads independently, and accept only the named diff probe.
//! Real signatures and live restore points are exercised by test_hardware.py.
use super::{Ledger, fs, json, sha256};
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};

const PRIVATE: &str = concat!(
    "/Users/", "alice/secret ",
    "/home/", "alice/X ",
    "sk-", "planted123 Bearer abc host.local </script><img>",
);
const DISCLOSURE: &str = "Reconstructed from signed flight ledger (not a live screen capture)";

fn execution(id: &str) -> Value {
    json!({
        "identity": {
            "agent": "builder", "task": "t", "epoch": 1,
            "branch": {"vm": "host.local", "execution": id}
        },
        "state": "active", "rolling_back": false
    })
}

fn fixture() -> Ledger {
    let mut l = Ledger::new(PRIVATE);
    l.put(PRIVATE.as_bytes());
    let blob = json!({"sha256":sha256(PRIVATE.as_bytes()),"size_bytes":PRIVATE.len()});
    let task = json!({"id":"t","agent":"builder","state":"running","epoch":1,"reuse_mode":"fork"});
    let vm = json!({"vm":"host.local","agent":"builder","task":"t","state":"live","execution":"root"});
    let snap = json!({"snapshot":"private-base-42","task":"t","agent":"builder","execution":"root",
                      "log_head":sha256(b"checkpoint")});
    let flight = |op: &str, state: &str, id: &str, at: u64| {
        json!({"task":"t","epoch":1,"event":op,"state":state,"vm":"host.local",
               "execution":id,"at_unix_ms":at,"reason":PRIVATE,
               "parent":if id == "root" { None } else { Some("root") }})
    };
    l.record(vec![
        ("task", "t", task),
        ("vm", "host.local", vm),
        ("execution", "root", execution("root")),
        ("flight", "a", flight("vm.create", "live", "root", 1000)),
    ]);
    l.record(vec![
        ("flight", "b", flight("vm.snapshot", "captured", "root", 9000)),
        ("snapshot", "private-base-42/t/builder", snap),
    ]);
    l.record(vec![("flight", "c", flight("vm.fork", "live", "one", 9100))]);
    l.record(vec![("flight", "d", flight("vm.fork", "live", "two", 9101))]);
    let mut failure = flight("vm.exec", "failed", "one", 9200);
    failure["exit_code"] = json!(1);
    failure["blobs"] = json!({"stderr":blob});
    l.record(vec![("flight", "e", failure)]);
    let mut edit = flight("vm.patch_lines", "applied", "two", 9300);
    edit["blobs"] = json!({"diff":blob});
    l.record(vec![("flight", "f", edit)]);
    for (key, op, state, at) in [
        ("g", "vm.rollback", "uncommitted_normal_exit", 9400),
        ("h", "task.verify", "passed", 9500),
        ("i", "task.complete", "committed", 9600),
    ] {
        l.record(vec![("flight", key, flight(op, state, "two", at))]);
    }
    pin(&l);
    l
}

fn pin(l: &Ledger) {
    let wag = super::Budget::read(&l.store).chain;
    let report = json!({"healthy":true,"checks":{
        "log_from_the_beginning":{"ok":true,"found":{"seq":l.seq-1,"hash":l.head}},
        "ledger":{"ok":true,"found":{"seq":wag.records-1,"hash":wag.head}}
    }});
    let exe = l.folder.join("ivm");
    let script = format!(r#"#!/bin/sh
if [ "$1" = doctor ] && [ "$2" = --json ]; then
    echo '{report}'
elif [ "$1" = call ] && [ "$2" = live ] && [ "$3" = vm.diff ] &&
     [ "$4" = '{{"base":"private-base-42","vm":"host.local"}}' ]; then
    echo '[]'
else
    exit 1
fi
"#);
    fs::write(&exe, script).unwrap();
    fs::set_permissions(exe, fs::Permissions::from_mode(0o700)).unwrap();
}

fn cli(l: &Ledger, op: &str, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ivm-viewer"))
        .env("PATH", &l.folder)
        .arg(op)
        .arg(&l.store.ledger)
        .args(flags)
        .output()
        .unwrap()
}

fn success(l: &Ledger, op: &str, flags: &[&str]) -> String {
    let result = cli(l, op, flags);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    String::from_utf8(result.stdout).unwrap()
}

fn rejected(l: &Ledger) {
    for op in ["replay-json", "replay-html"] {
        let out = l.folder.join("never-created");
        let result = cli(l, op, &["--public-mask", "--out", out.to_str().unwrap()]);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty() && !out.exists());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("alice"));
        let result = cli(l, op, &[]);
        assert!(!result.status.success() && result.stdout.is_empty());
    }
}

#[test]
fn time_evidence_and_sibling_comparison_share_one_authenticated_history() {
    let l = fixture();
    let live = &["--socket", "live"];
    let raw = success(&l, "replay-json", live);
    assert_eq!(raw, success(&l, "replay-json", live));
    let data: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(data["disclosure"], DISCLOSURE);
    assert_eq!(data["cursor"]["can_fork"], false);
    assert_eq!(data["sibling_branches"][0]["executions"], json!(["one","two"]));
    let rows = data["timeline"].as_array().unwrap();
    let kinds: Vec<_> = rows.iter().map(|r| r["transition"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["start","snapshot","fork","fork","failure","edit",
                       "rollback","court_verification","completion"]);
    assert_eq!(rows[1]["wall_aligned"]["interval_ms"], 8000);
    assert_eq!(rows[1]["step_aligned"]["step"], 2);
    assert_eq!(rows[4]["step_aligned"]["branch_step"], 2);
    assert_eq!(rows[5]["step_aligned"]["branch_step"], 2);
    assert_eq!(rows[1]["position"], "restorable_checkpoint");
    assert_eq!(rows[1]["checkpoint"]["snapshot_id"], "private-base-42");
    assert_eq!(rows[1]["checkpoint"]["label"], "private-base-42");
    assert_eq!(rows[1]["checkpoint"]["operations"], json!(["vm.fork", "vm.rollback"]));
    assert_eq!(rows[4]["position"], "display_only_cursor");
    assert!(rows[4].get("checkpoint").is_none());
    assert_eq!(rows[4]["failure"], true);
    assert_eq!(rows[5]["has_diff"], true);
    assert_eq!(rows[5]["evidence"][0]["preview"], PRIVATE);

    let html = success(&l, "replay-html", live);
    assert_eq!(html, success(&l, "replay-html", live));
    assert!(html.contains("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'"));
    assert!(html.contains("Sibling branch comparison"));
    assert!(!html.contains("</script><img>"));
    assert_eq!(embedded_replay(&html), data);
    for id in ["play","pause","back","forward","speed","failure","diff","left","right"] {
        assert!(html.contains(&format!("id=\"{id}\"")));
    }
    let dest = l.folder.join("flight.html");
    let flags = ["--out", dest.to_str().unwrap(), "--socket", "live"];
    assert!(success(&l, "replay-html", &flags).is_empty());
    assert_eq!(fs::read_to_string(&dest).unwrap(), html);
    assert!(!cli(&l, "replay-html", &flags).status.success());
    let forbidden = l.store.control.join("export.html");
    let result = cli(&l, "replay-html", &["--out", forbidden.to_str().unwrap()]);
    assert!(!result.status.success() && !forbidden.exists());
}

fn embedded_replay(html: &str) -> Value {
    let (_, script) = html.split_once("id=\"replay\">").unwrap();
    let (data, _) = script.split_once("</script>").unwrap();
    serde_json::from_str(data).unwrap()
}

#[test]
fn masked_copies_withhold_ids_reasons_and_body_text() {
    let l = fixture();
    let private = success(&l, "replay-json", &["--socket", "live"]);
    for (root, file) in [("/Users", "secret"), ("/home", "X")] {
        assert!(private.contains(&format!("{root}/alice/{file}")));
    }
    assert!(private.contains(concat!("sk-", "planted123 Bearer abc host.local")));

    let flags = &["--socket", "live", "--public-mask"];
    let raw = success(&l, "replay-json", flags);
    let html = success(&l, "replay-html", flags);
    let data: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(embedded_replay(&html), data);
    let rows = data["timeline"].as_array().unwrap();
    assert_eq!(rows[1]["position"], "restorable_checkpoint");
    assert_eq!(rows[1]["checkpoint"]["label"], "ID withheld");
    assert_eq!(rows[4]["position"], "display_only_cursor");
    assert_eq!(rows[4]["failure"], true);
    assert_eq!(rows[5]["has_diff"], true);
    assert_eq!(data["sibling_branches"][0]["executions"], json!(["E2", "E3"]));
    for row in rows {
        assert!(row.get("reason").is_none());
        for item in row["evidence"].as_array().unwrap() {
            assert!(item.get("preview").is_none());
        }
    }
    for masked in [&raw, &html] {
        assert!(masked.contains(DISCLOSURE));
        for fragment in [
            "/Users/", "/home/", "alice", "sk-", "planted", "Bearer", "host.local",
            "snapshot_id", "private-base-42",
        ] {
            assert!(!masked.contains(fragment), "{fragment}");
        }
    }
}

#[test]
fn syntax_refusal_has_verified_private_diagnostics() {
    let mut l = fixture();
    let blob = json!({"sha256": sha256(PRIVATE.as_bytes()), "size_bytes": PRIVATE.len()});
    let refused = json!({
        "task": "t", "epoch": 1, "execution": "two", "at_unix_ms": 9700,
        "event": "vm.patch_lines", "state": "rejected_syntax",
        "blobs": {"syntax_diagnostics": blob, "rejected": blob}
    });
    l.record(vec![("flight", "refusal", refused)]);
    pin(&l);
    for public in [false, true] {
        let flags: &[&str] = if public { &["--public-mask"] } else { &[] };
        let data = embedded_replay(&success(&l, "replay-html", flags));
        let row = data["timeline"].as_array().unwrap().last().unwrap();
        assert_eq!(row["transition"], "refusal");
        assert_eq!(row["failure"], true);
        assert_eq!(row["position"], "display_only_cursor");
        let items = row["evidence"].as_array().unwrap();
        for role in ["rejected", "syntax_diagnostics"] {
            let item = items.iter().find(|item| item["role"] == role).unwrap();
            if public {
                assert!(item.get("preview").is_none());
            } else {
                assert_eq!(item["preview"], PRIVATE);
            }
        }
    }
}

#[test]
fn readable_base_still_requires_an_active_parent_in_the_same_epoch() {
    let mut l = fixture();
    let mut suspended = execution("root");
    suspended["state"] = json!("suspended");
    let mut rolling = execution("root");
    rolling["rolling_back"] = json!(true);
    let mut stale = execution("root");
    stale["identity"]["epoch"] = json!(0);
    let mut other = execution("root");
    other["identity"]["branch"]["vm"] = json!("elsewhere");
    for invalid in [suspended, rolling, stale, other, Value::Null] {
        l.record(vec![("execution", "root", invalid)]);
        pin(&l);
        let raw = success(&l, "replay-json", &["--socket", "live"]);
        assert!(!raw.contains("restorable_checkpoint"));
    }
    // After rollback the live execution differs from the snapshot's creator.
    let vm = json!({"vm":"host.local", "task":"t", "agent":"builder",
                    "state":"live", "execution":"after"});
    l.record(vec![
        ("vm", "host.local", vm),
        ("execution", "after", execution("after")),
    ]);
    pin(&l);
    let raw = success(&l, "replay-json", &["--socket", "live"]);
    let data: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(data["timeline"][1]["position"], "restorable_checkpoint");
}

#[test]
fn missing_backend_and_deleted_rows_do_not_authorize_a_cursor() {
    let mut l = fixture();
    for args in [&[][..], &["--socket","gone"][..]] {
        assert!(!success(&l, "replay-json", args).contains("restorable_checkpoint"));
    }
    l.record(vec![("snapshot","private-base-42/t/builder",Value::Null)]);
    pin(&l);
    assert!(!success(&l, "replay-json", &["--socket","live"]).contains("restorable_checkpoint"));
}

#[test]
fn corrupt_body_broken_record_torn_tail_and_mismatched_doctor_never_export() {
    let mut l = fixture();
    let path = l.put(PRIVATE.as_bytes());
    fs::write(&path, vec![b'x'; PRIVATE.len()]).unwrap();
    rejected(&l);
    fs::remove_file(&path).unwrap();
    rejected(&l);
    l.put(PRIVATE.as_bytes());
    l.save(&l.log.replace("vm.snapshot", "vm.tampered"));
    rejected(&l);
    l.save(&format!("{}{{", l.log));
    rejected(&l);
    l.record(vec![]); // Hash-consistent extension beyond the authenticated head.
    rejected(&l);
    pin(&l);
    assert!(!success(&l, "replay-json", &[]).is_empty());
    fs::remove_file(l.folder.join("ivm")).unwrap();
    rejected(&l);
}
