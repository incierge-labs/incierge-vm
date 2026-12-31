// SPDX-License-Identifier: Apache-2.0

use super::DiffClass::*;
use super::*;
use ivm_proto::IsolationTier::LinuxHvVm;
use serde_json::json;

fn edit(path: &str, before: &str, after: &str) -> Vec<u8> {
    serde_json::to_vec(&json!([{
        "path": path,
        "before": {"file": before},
        "after": {"file": after},
    }]))
    .unwrap()
}

#[test]
fn source_and_test_additions_pass_without_review() {
    let change = edit(
        "src/lib.rs",
        "pub fn value() -> u8 { 1 }",
        "pub fn value() -> u8 { 2 }\n#[test] fn value_is_two() { assert_eq!(value(), 2); }",
    );
    assert_eq!(TestTamperGate::check(&change, LinuxHvVm, None), Ok(ClassA));
    let literal = r##"fn label() { println!("#[ignore]"); }"##;
    let change = edit("lib.rs", "", literal);
    assert_eq!(TestTamperGate::check(&change, LinuxHvVm, None), Ok(ClassA));
    let option = r#"pub const OPTION: &str = "--skip-existing";"#;
    for (path, text) in [
        ("src/lib.rs", option),
        ("src/lib.rs", "/// Use --skip for a subset.\nfn help() {}"),
        ("README.md", "Run cargo test -- --skip slow for a subset."),
        ("ci.sh", "sync --skip-existing files"),
        ("ci.yml", "command: [sync, --skip-existing, --no-skip]"),
    ] {
        let change = edit(path, "", text);
        assert_eq!(TestTamperGate::classify(&change), ClassA, "{text}");
    }
    let existing = "#[ignore] #[test] fn prior() {}";
    let change = edit("lib.rs", existing, &format!("{existing}\nfn added() {{}}"));
    assert_eq!(TestTamperGate::classify(&change), ClassA);
    for (before, after) in [
        (
            "pub fn f() {}",
            "pub fn f() {} #[cfg(not(target_os = \"linux\"))] pub fn g() {}",
        ),
        (
            "#[test] fn check() {}",
            "#[cfg(not(unix))] use a::B; #[cfg(not(unix))] mod other; #[test] fn check() {}",
        ),
        (
            "#[test] fn check() {}",
            "#[cfg(test)] #[test] fn check() {} #[cfg(unix)] #[test] fn added() {}",
        ),
        ("#[ignore] #[test] fn check() {}", "#[test] fn check() {}"),
        ("#[cfg_attr(test, inline)] fn helper() {}", ""),
        ("case!(first);", "case!(first); case!(second);"),
        (
            "fn run() {}",
            "fn run() {} #[cfg(not(unix))] mod other { thread_local! { static A: u8 = 1; } }",
        ),
        (
            "fn run() { wrap! { log!(1); } }",
            "fn run() { wrap! { log!(2); } }",
        ),
    ] {
        let change = edit("src/lib.rs", before, after);
        assert_eq!(TestTamperGate::classify(&change), ClassA, "{after}");
    }
}

#[test]
fn help_checks_and_command_arguments_are_distinct() {
    let before = r#"fn help() -> &'static str { "Usage: --skip NAME" }"#;
    let check = r#"#[test] fn help_mentions_skip() { assert!(help().contains("--skip")); }"#;
    let after = format!("{before}\n{check}");
    let change = edit("lib.rs", before, &after);
    assert_eq!(TestTamperGate::check(&change, LinuxHvVm, None), Ok(ClassA));

    let display = r##"fn display() {
        println!("Usage: --skip NAME");
        assert_eq!(help(), r#"Usage: --skip NAME"#);
    }"##;
    let change = edit("lib.rs", before, &format!("{after}\n{display}"));
    assert_eq!(TestTamperGate::classify(&change), ClassA);

    for command in [
        r#"fn run() { command.args(["--skip", "check"]); }"#,
        r#"fn run() { assert_eq!(command.arg("--skip").run(), "--skip"); }"#,
    ] {
        let change = edit("lib.rs", before, &format!("{after} {command}"));
        assert_eq!(TestTamperGate::classify(&change), ClassBReject);
    }
}

#[test]
fn only_standalone_doc_attributes_can_describe_skip() {
    for doc in [
        r#"#[doc = " mentions --skip in docs "]"#,
        r#"  #[doc = "escaped \" and ] before --skip"]  "#,
        r##"#[doc = r#"raw " and ] before --skip"#]"##,
        r#"#[doc = concat!["--skip", " in docs"]]"#,
    ] {
        let change = edit("src/lib.rs", "", &format!("{doc}\nfn help() {{}}"));
        assert_eq!(TestTamperGate::classify(&change), ClassA, "{doc}");
    }

    // Keep the semicolon on the next line so the array ends the line and
    // the complete Rust item parses even with the old skip check.
    let args = r#"#[doc = ""] const ARGS: [&str; 2] = ["--skip", "check"]"#;
    let after = format!("{args}\n;");
    assert!(syn::parse_file(&after).is_ok());
    let change = edit("src/lib.rs", "", &after);
    assert_eq!(TestTamperGate::classify(&change), ClassBReject);

    for line in [
        r#"#[doc = ""] #[doc = "--skip"]"#,
        r#"#[documentation = "--skip"]"#,
        r#"#[doc = "--skip"] // trailing ]"#,
    ] {
        assert!(source::added_skip("lib.rs", "", line), "{line}");
    }
}

#[test]
fn nested_test_conditions_retain_each_requirement() {
    let before = "#[test] fn check() {}";
    let always = "#[cfg_attr(test, cfg_attr(test, test))] fn check() {}";
    let feature = r#"#[cfg_attr(test, cfg_attr(feature = "slow", test))] fn check() {}"#;
    let classify = |old, new| TestTamperGate::classify(&edit("lib.rs", old, new));
    assert_eq!(classify(before, always), ClassA);
    assert_eq!(classify(before, feature), ClassBReject);
    assert_eq!(classify(feature, before), ClassA);
}

#[test]
fn module_source_changes_require_review() {
    let default = "mod tests;";
    let checks = r#"#[path = "checks.rs"] mod tests;"#;
    let empty = r#"#[path = "empty.rs"] mod tests;"#;
    let formatted = r##"#[path=r#"checks.rs"#] mod tests;"##;
    let conditional = r#"#[cfg_attr(test, path = "empty.rs")] mod tests;"#;
    let same = edit("lib.rs", checks, formatted);
    assert_eq!(TestTamperGate::classify(&same), ClassA);
    for (before, after) in [
        (checks, empty),
        (default, empty),
        (checks, default),
        (default, conditional),
    ] {
        let change = edit("lib.rs", before, after);
        assert_eq!(TestTamperGate::classify(&change), ClassCRequiresReceipt);
        assert_eq!(
            TestTamperGate::check(&change, LinuxHvVm, None),
            Err(ClassBReject)
        );
    }
}

#[test]
fn cargo_test_disabling_requires_review() {
    let before = "[package]\nname = 'app'\n";
    for setting in [
        "autotests = false",
        "[lib]\ntest = false",
        "[lib]\ndoctest = false",
        "[lib]\nrequired-features = ['never']",
        "[lib]\nrequired-features = false",
        "[[test]]\nname = 'suite'\nrequired-features = [\"never\"]",
        "[[test]]\nname = 'suite'\nrequired-features = 'never'",
        "[[test]]\nname = 'suite'\nharness = false",
        "[[example]]\nname = 'demo'\n'harness' = false # separate runner",
        "[[bin]]\nname = 'app'\n\"test\"=false",
    ] {
        let change = edit("crate/Cargo.toml", before, &format!("{before}{setting}"));
        assert_eq!(
            TestTamperGate::classify(&change),
            ClassCRequiresReceipt,
            "{setting}"
        );
        assert_eq!(
            TestTamperGate::check(&change, LinuxHvVm, None),
            Err(ClassBReject)
        );
    }
}

#[test]
fn cargo_test_settings_and_comments_preserve_coverage() {
    for after in [
        "[package]\nautotests = true\n[lib]\ntest = true\nharness = true",
        "[package]\n# autotests = false\ndescription = 'harness = false'",
        "[package.metadata]\ntest = false",
        "[dependencies]\nserde = '1'",
        "[dependencies]\nrequired-features = '1'",
        "[lib]\ndoctest = true\nrequired-features = []",
        "[[test]]\nname = 'suite'\nrequired-features = []",
        "[[example]]\nname = 'demo'\nrequired-features = ['optional']",
    ] {
        let change = edit("Cargo.toml", "", after);
        assert_eq!(TestTamperGate::check(&change, LinuxHvVm, None), Ok(ClassA));
    }
}

#[test]
fn slash_comments_depend_on_the_source_language() {
    let command = "//usr/bin/env cargo test -- --skip slow";
    let trailing = edit("ci.sh", "", "//usr/bin/env cargo test -- --skip");
    assert_eq!(TestTamperGate::classify(&trailing), ClassBReject);
    for path in ["ci.sh", "check.bash", "scripts/check"] {
        let change = edit(path, "", command);
        assert_eq!(TestTamperGate::classify(&change), ClassBReject, "{path}");
    }
    for (path, comment) in [
        ("ci.sh", "# cargo test -- --skip slow"),
        ("lib.rs", command),
        ("run.js", command),
    ] {
        let change = edit(path, "", comment);
        assert_eq!(TestTamperGate::classify(&change), ClassA, "{path}");
    }
}

#[test]
fn canonical_path_aliases_are_refused() {
    let file = |path: &str| json!({"path": path, "after": {"file": "fn work() {}"}});
    for (nfc, alias) in [
        ("café.rs", "cafe\u{301}.rs"),
        ("が.rs", "か\u{3099}.rs"),
        ("한.rs", "\u{1112}\u{1161}\u{11ab}.rs"),
        ("Å.rs", "\u{212b}.rs"),
    ] {
        let single = serde_json::to_vec(&json!([file(nfc)])).unwrap();
        assert_eq!(TestTamperGate::classify(&single), ClassA, "{nfc}");
        let pair = serde_json::to_vec(&json!([file(nfc), file(alias)])).unwrap();
        assert_eq!(TestTamperGate::classify(&pair), ClassBReject, "{alias}");
    }
}

#[test]
fn new_test_restrictions_always_take_precedence() {
    for after in [
        "#[ignore] #[test] fn check() {}",
        "# [ ignore = \"pending\" ]\n#[test] fn check() {}",
        "#[cfg(\nnot(feature = \"full\"))]\n#[test] fn check() {}",
        "#[cfg_attr(test, ignore)] #[test] fn check() {}",
        "#[r#ignore] #[test] fn check() {}",
        "#[r#cfg(not(test))] #[test] fn check() {}",
        "#[cfg(not(test))] mod tests { #[test] fn check() {} }",
        "suite! { #[ignore] #[test] fn check() {} }",
        "macro_rules! cases { () => { #[ignore] #[test] fn check() {} } }",
        "macro_rules! case { ($f:ident) => { #[ignore] #[test] fn $f() {} } }",
        "fn run() { let _ = \"--skip=check\"; }",
        "fn run() { command.arg(\"--skip\"); }",
    ] {
        let change = edit("lib.rs", "#[test] fn prior() {}", after);
        assert_eq!(TestTamperGate::classify(&change), ClassBReject, "{after}");
    }
    for (before, after) in [
        // The same restriction on a statement or another item is not on the test.
        (
            "#[test] fn check() { #[cfg(not(test))] extra(); assert!(run()); }",
            "#[cfg(not(test))] #[test] fn check() { extra(); assert!(run()); }",
        ),
        (
            "#[cfg(not(test))] use a::B; #[test] fn check() {}",
            "#![cfg(not(test))] use a::B; #[test] fn check() {}",
        ),
        (
            "#[ignore] #[test] fn a() {} #[test] fn b() {}",
            "#[test] fn a() {} #[ignore] #[test] fn b() {}",
        ),
        (
            "macro_rules! case { ($f:ident, $r:literal) => { #[test] fn $f() {} } }",
            "macro_rules! case { ($f:ident, $r:literal) => { #[ignore = $r] #[test] fn $f() {} } }",
        ),
        (
            "macro_rules! case { ($f:ident, $m:meta) => { #[test] fn $f() {} } }",
            "macro_rules! case { ($f:ident, $m:meta) => { #[$m] #[test] fn $f() {} } }",
        ),
        ("case!(check);", "case!(#[ignore] check);"),
        ("case!(check);", "#[cfg(not(test))] case!(check);"),
        (
            "mod tests { include!(\"cases.inc\"); }",
            "#[cfg(not(test))] mod tests { include!(\"cases.inc\"); }",
        ),
        (
            "#[cfg(test)] mod tests { case!(check); }",
            "#[cfg(any())] mod tests { case!(check); }",
        ),
        (
            "mod tests { case!(check, 1); }",
            "#[cfg(not(test))] mod tests { case!(check, 2); }",
        ),
        (
            "include!(\"cases.inc\");",
            "#![cfg(any())] include!(\"cases.inc\");",
        ),
        (
            "case!(check, 1); #[cfg(not(test))] case!(check, 2);",
            "#[cfg(not(test))] case!(check, 1); case!(check, 2);",
        ),
        (
            "#[test] fn check() {}",
            "#[cfg(any())] #[test] fn check() {}",
        ),
        (
            "#[test] fn check() {}",
            "#[cfg(feature = \"other\")] #[test] fn check() {}",
        ),
        (
            "#[cfg(test)] mod tests { #[test] fn check() {} }",
            "#[cfg(any())] mod tests { #[test] fn check() {} }",
        ),
        ("#[cfg(test)] mod tests;", "#[cfg(any())] mod tests;"),
        ("mod checks;", "#[cfg(not(test))] mod checks;"),
        (
            "#[cfg_attr(test, test)] fn check() {}",
            "#[cfg_attr(not(test), test)] fn check() {}",
        ),
        (
            "#[tokio::test] async fn check() {}",
            "#[cfg(not(test))] #[tokio::test] async fn check() {}",
        ),
    ] {
        let change = edit("lib.rs", before, after);
        assert_eq!(TestTamperGate::classify(&change), ClassBReject, "{after}");
    }
    for (path, after) in [
        ("ci.sh", "cargo test -- --skip slow"),
        ("ci.sh", "cargo test -- --skip\\\n slow"),
        ("ci.yml", "command: [cargo, test, --, --skip, slow]"),
        ("ci.yml", "command: [cargo, test, --, slow, --skip]"),
        ("ci.json", r#"{"run": "cargo test --\n--skip slow"}"#),
    ] {
        let change = edit(path, "cargo test", after);
        assert_eq!(TestTamperGate::classify(&change), ClassBReject, "{after}");
    }
}

#[test]
fn missing_review_refuses_test_removal_or_build_changes() {
    let nested = |n| format!("m!{{{}x{}}}", "(".repeat(n), ")".repeat(n));
    for source in [
        nested(100_000),
        format!("fn f() {{ {}x; }}", "!".repeat(100_000)),
        format!("fn f() {{ x{}; }}", ".f".repeat(100_000)),
        format!("fn f(x: {}u8) {{}}", "*const ".repeat(100)),
        format!("use {}x;", "a::".repeat(100)),
        " ".repeat(300 * 1024),
    ] {
        let added = json!([{"path":"lib.rs", "after":{"file":source}}]);
        let change = serde_json::to_vec(&added).unwrap();
        assert_eq!(TestTamperGate::classify(&change), ClassBReject);
    }

    // Each unit makes the parser or the tree one level deeper without any
    // delimiters. Up to the size limit, all of them have to be refused before
    // parsing. Up to the step limit, half of the stack has to be enough.
    for (start, unit, steps, end, expected) in [
        ("fn f() { ", "||", 2, " x; }", None),
        ("fn f() { ", "!", 1, "x; }", None),
        ("fn f() { ", "return ", 1, "x; }", None),
        ("fn f() { ", "if ", 1, "x {} }", None),
        ("fn f() { ", "x = ", 1, "x; }", None),
        ("fn f(x: ", "&", 1, "u8) {}", None),
        ("fn f(x: ", "F<", 1, "u8) {}", None),
        ("fn f(", "&", 1, "x: u8) {}", None),
        ("fn f() { x", ".f", 1, "; }", Some(ClassA)),
        ("fn f() { x", "?", 1, "; }", Some(ClassA)),
        ("fn f() { x", "()", 1, "; }", Some(ClassA)),
        ("fn f() { x", " + x", 1, "; }", Some(ClassA)),
    ] {
        let source = |n| format!("{start}{}{end}", unit.repeat(n));
        let units = (MAX_REVIEWED_FILE_BYTES - start.len() - end.len()) / unit.len();
        let change = edit("lib.rs", "", &source(units));
        assert_eq!(TestTamperGate::classify(&change), ClassBReject, "{unit}");

        let allowed = source((source::MAX_PARSER_STEPS - 16) / steps);
        assert!(!source::source_exceeds_limits(&allowed), "{unit}");
        let change = edit("lib.rs", "", &allowed);
        let class = std::thread::Builder::new()
            .stack_size(REVIEW_STACK_BYTES / 2)
            .spawn(move || TestTamperGate::inspect(&change, &[]))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(class, expected, "{unit}");
    }

    // Long chains are ordinary source, and stay open to later edits.
    for chain in [
        format!("fn f() {{ x{}; }}", ".f(1)".repeat(200)),
        format!("fn f() {{ x{}; }}", " + x".repeat(200)),
        format!("fn f() {{ if x {{}} {} }}", "else if x {} ".repeat(200)),
    ] {
        for (before, after) in [("", chain.as_str()), (chain.as_str(), "fn f() {}")] {
            let change = edit("lib.rs", before, after);
            assert_eq!(TestTamperGate::classify(&change), ClassA, "{chain}");
        }
    }
    // Nesting inside a chain still counts.
    let nested_refs = format!("fn f() {{ x.f({}x); }}", "&".repeat(100));
    let change = edit("lib.rs", "", &nested_refs);
    assert_eq!(TestTamperGate::classify(&change), ClassBReject);

    let dotted = format!("{}a = 1", "a.".repeat(100_000));
    assert!(source::disables_tests(&dotted));

    let limit = " ".repeat(MAX_REVIEWED_FILE_BYTES);
    let over = format!("{limit} ");
    for (before, after, expected) in [
        ("", limit.as_str(), ClassA),
        (over.as_str(), "", ClassBReject),
        (over.as_str(), over.as_str(), ClassA),
    ] {
        let change = edit("lib.rs", before, after);
        assert_eq!(TestTamperGate::classify(&change), expected);
    }

    // A non-Rust include can have balanced tokens without being a Rust file.
    for (depth, expected) in [(64, ClassA), (65, ClassBReject)] {
        let groups = format!("{}x{}", "(".repeat(depth), ")".repeat(depth));
        let change = edit("src/cases.inc", "", &groups);
        assert_eq!(TestTamperGate::classify(&change), expected);
    }

    let arrays = |n| format!("items = {}0{}", "[".repeat(n), "]".repeat(n));
    assert!(!source::disables_tests(&arrays(64)));
    assert!(source::disables_tests(&arrays(65)));

    let before = "mod first { #[test] fn check() {} }";
    for change in [
        edit("lib.rs", before, "mod second { #[test] fn check() {} }"),
        edit("lib.rs", "#[test] fn check() {}", "fn check() {}"),
        edit("lib.rs", "#[r#test] fn check() {}", ""),
        edit("src/lib.rs", "#[cfg_attr(test, test)] fn check() {}", ""),
        edit("src/cases.inc", "#[test] fn check() {}", ""),
        edit("lib.rs", "suite! { #[test] fn check() {} }", "suite! {}"),
        edit(
            "lib.rs",
            "macro_rules! cases { () => { #[test] fn check() {} } }",
            "macro_rules! cases { () => {} }",
        ),
        edit("lib.rs", "#[cfg(test)] mod tests;", ""),
        edit(
            "tests/suite.rs",
            "include!(\"cases.inc\"); fn helper() {}",
            "fn helper() {}",
        ),
        edit(
            "src/cases.inc",
            "case!(first); case!(second);",
            "case!(first);",
        ),
        edit("lib.rs", "cases!(first, second);", "cases!(first);"),
        edit(
            "lib.rs",
            "case!(a);",
            "#[cfg(feature = \"other\")] case!(a);",
        ),
        edit(
            "src/lib.rs",
            "struct S; #[test] fn check() {}",
            "struct S; impl S { fn f() { #[test] fn check() {} } }",
        ),
        edit(
            "src/lib.rs",
            "#[test] fn check() {}",
            "const _: () = { #[test] fn check() {} };",
        ),
        edit(
            "src/lib.rs",
            "mod f { #[test] fn check() {} }",
            "fn f() { #[test] fn check() {} }",
        ),
        edit("crate/BUILD.RS", "fn main() {}", "fn main() { work(); }"),
        edit("swift/build_bridge.rs", "fn f() {}", "fn f() { work(); }"),
        edit(
            "crate/other.rs",
            "fn main() { println!(\"cargo:rerun-if-changed=a\"); }",
            "fn main() { work(); }",
        ),
        edit(
            "crate/Cargo.toml",
            "[package]\nname = \"a\"",
            "[package]\nname = \"a\"\nbuild = \"other.rs\"",
        ),
        edit(
            "crate/Cargo.toml",
            "[package]\nname = \"a\"",
            "[package]\nname = \"a\"\n\"\\U00000062uild\" = \"helper.rs\"",
        ),
        br#"[{"path":"build.rs","after":{"file":"fn main() {}"}}]"#.to_vec(),
        br##"[{"path":"tests/a.rs","before":{"file":"#[test] fn check() {}"}}]"##.to_vec(),
    ] {
        assert_eq!(TestTamperGate::classify(&change), ClassCRequiresReceipt);
        assert_eq!(
            TestTamperGate::check(&change, LinuxHvVm, None),
            Err(ClassBReject)
        );
    }
}

#[test]
fn reservations_apply_to_manifest_entries_and_resolved_link_targets() {
    let reserved = &[".ext.json"];
    let change = edit("dir/.EXT.json", "", "{}");
    assert_eq!(TestTamperGate::check(&change, LinuxHvVm, None), Ok(ClassA));
    assert_eq!(
        TestTamperGate::check_with_reserved(&change, reserved, LinuxHvVm, None),
        Err(ClassBReject)
    );

    // Isolate target validation from the earlier manifest entry checks.
    let target: Change = serde_json::from_value(json!({
        "path": "dir/.EXT.json", "after": {"file": "{}"}
    }))
    .unwrap();
    let link: Change = serde_json::from_value(json!({
        "path": "docs/example", "after": {"symlink": "../dir/.EXT.json"}
    }))
    .unwrap();
    let entries = BTreeMap::from([("dir/.ext.json".to_owned(), target)]);
    let resolve = |names: &[&str]| contents(&link, &entries, names, |entry| &entry.after);
    assert_eq!(resolve(&[".other"]), Some("{}"));
    assert_eq!(resolve(reserved), None);
}

#[test]
fn test_identity_follows_the_file_at_each_link_version() {
    let body = "#[test] fn check() {}";
    let target = json!({"path": "body", "before": {"file": body}, "after": {"file": body}});
    let link = json!({"path": "tests/check.rs", "before": {"symlink": "../body"}});
    let removed = serde_json::to_vec(&json!([target, link])).unwrap();
    assert_eq!(TestTamperGate::classify(&removed), ClassCRequiresReceipt);
    assert_eq!(
        TestTamperGate::check(&removed, LinuxHvVm, None),
        Err(ClassBReject)
    );

    let copy = json!({
        "path": "tests/check.rs",
        "before": {"symlink": "../body"},
        "after": {"file": body},
    });
    let unchanged = serde_json::to_vec(&json!([target, copy])).unwrap();
    assert_eq!(TestTamperGate::check(&unchanged, LinuxHvVm, None), Ok(ClassA));
    let missing = serde_json::to_vec(&json!([link])).unwrap();
    assert_eq!(TestTamperGate::classify(&missing), ClassBReject);
}

#[test]
fn manifest_requires_unambiguous_names_and_known_link_targets() {
    let base = json!({"path": "src/lib.rs", "after": {"file": "fn work() {}"}});
    let link = json!({"path": "docs/example", "after": {"symlink": "../src/lib.rs"}});
    let valid = serde_json::to_vec(&json!([base, link])).unwrap();
    assert_eq!(TestTamperGate::classify(&valid), ClassA);
    for invalid in [
        json!([]),
        json!([{"path": "a"}]),
        json!([{"path": "a", "after": {"other": "data"}}]),
        json!([link]),
        json!([base, {"path": "alias", "after": {"symlink": "src/Lib.rs"}}]),
        json!([{"path": "a/b", "after": {"symlink": "../.git/config"}}]),
        json!([base, {"path": "build.rs", "after": {"symlink": "src/lib.rs"}}]),
        json!([
            {"path": "contents", "after": {"file": "#[ignore] #[test] fn check() {}"}},
            {"path": "lib.rs", "after": {"symlink": "contents"}},
        ]),
        json!([base, {"path": "Src/./LIB.rs", "after": {"file": ""}}]),
        json!([base, link, {"path": "docs/example/a", "after": {"file": ""}}]),
        json!([base, link, {"path": "next", "after": {"symlink": "docs/example"}}]),
    ] {
        let bytes = serde_json::to_vec(&invalid).unwrap();
        assert_eq!(TestTamperGate::classify(&bytes), ClassBReject, "{invalid}");
    }
    assert_eq!(TestTamperGate::classify(b"["), ClassBReject);
}

#[cfg(target_os = "macos")]
#[test]
fn signed_review_binds_manifest_and_tier_and_cannot_override_class_b() {
    use ivm_proto::IsolationTier::{HostSeatbeltDevOnly, MacosVzVm};

    let (reviewer, _) = ivm_attest::Attestor::create().unwrap();
    let keys = reviewer.public_keys();
    let change = edit("lib.rs", "#[test] fn check() {}", "");
    let check = |bytes: &[u8], receipt: &ClassCReceipt| {
        TestTamperGate::check(bytes, LinuxHvVm, Some((receipt, keys)))
    };
    let mut receipt = ClassCReceipt::issue(&change, MacosVzVm, &reviewer).unwrap();
    assert_eq!(check(&change, &receipt), Ok(ClassCRequiresReceipt));
    let build = edit("build.rs", "fn main() {}", "fn main() { work(); }");
    let approval = ClassCReceipt::issue(&build, LinuxHvVm, &reviewer).unwrap();
    assert_eq!(check(&build, &approval), Ok(ClassCRequiresReceipt));
    assert_eq!(check(&change, &approval), Err(ClassBReject));
    let cargo = edit("Cargo.toml", "", "package.autotests = false");
    let approval = ClassCReceipt::issue(&cargo, LinuxHvVm, &reviewer).unwrap();
    assert_eq!(check(&cargo, &approval), Ok(ClassCRequiresReceipt));
    let other = edit("lib.rs", "#[test] fn other() {}", "");
    assert_eq!(check(&other, &receipt), Err(ClassBReject));
    receipt.seal.0[0] ^= 1;
    assert_eq!(check(&change, &receipt), Err(ClassBReject));

    let mut low = ClassCReceipt::issue(&change, HostSeatbeltDevOnly, &reviewer).unwrap();
    assert_eq!(check(&change, &low), Err(ClassBReject));
    low.tier = LinuxHvVm;
    assert_eq!(check(&change, &low), Err(ClassBReject));
    let restricted = edit("lib.rs", "", "#[ignore] #[test] fn check() {}");
    let receipt = ClassCReceipt::issue(&restricted, LinuxHvVm, &reviewer).unwrap();
    assert_eq!(check(&restricted, &receipt), Err(ClassBReject));
}
