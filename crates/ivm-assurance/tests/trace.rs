// SPDX-License-Identifier: Apache-2.0
//! Whether `state/traceability_matrix.json` is complete, and whether it would be noticed if it
//! was not. `scripts/verify_gate.sh` also compares it to the results of all tests.

use ivm_assurance::repository;
use ivm_assurance::trace::{Matrix, Place, required};
use ivm_proto::Sha256Digest;

fn matrix() -> Matrix {
    Matrix::load(&repository()).unwrap()
}

#[test]
fn every_requirement_has_code_a_test_and_a_control() {
    let matrix = matrix();
    assert_eq!(matrix.defects(&repository()), [""; 0]);
    let ids: Vec<_> = matrix.requirements.iter().map(|r| r.id.clone()).collect();
    let mut all = required();
    assert_eq!(all.len(), 28 + 5);
    all.sort();
    let mut sorted = ids;
    sorted.sort();
    assert_eq!(sorted, all);
    // What is in the repository is what is generated from the documents and the links.
    let generated = Matrix::generate(&repository()).unwrap();
    assert!(matrix == generated, "run `ivm-assurance trace generate`");
    let text = std::fs::read_to_string(Matrix::path(&repository())).unwrap();
    assert_eq!(text, generated.encode());
    // And back: each link is there in both directions.
    let backward: usize = matrix.backward.values().map(|ids| ids.len()).sum();
    assert_eq!(backward, matrix.links());
}

#[test]
fn a_link_that_is_missing_or_leads_nowhere_is_a_defect() {
    let defects = |change: &dyn Fn(&mut Matrix)| {
        let mut other = matrix();
        change(&mut other);
        other.defects(&repository())
    };
    let nowhere = |symbol: &str| Place {
        file: "crates/ivm-assurance/src/trace.rs".into(),
        symbol: symbol.into(),
    };
    type Change<'a> = &'a dyn Fn(&mut Matrix);
    let changes: [(&str, Change<'_>); 14] = [
        ("S01 is missing", &|m| drop(m.requirements.remove(0))),
        ("S02 is there 2 times", &|m| {
            m.requirements[0].id = "S02".into()
        }),
        ("nobody requires X01", &|m| {
            m.requirements[0].id = "X01".into()
        }),
        ("has no implementation", &|m| {
            m.requirements[0].implementation.clear()
        }),
        ("has no positive test", &|m| {
            m.requirements[0].positive.clear()
        }),
        ("has no negative control", &|m| {
            m.requirements[0].negative.clear()
        }),
        ("more than once as implementation", &|m| {
            let places = &mut m.requirements[0].implementation;
            places.push(places[0].clone());
        }),
        ("more than once as positive test", &|m| {
            let places = &mut m.requirements[0].positive;
            places.push(places[0].clone());
        }),
        ("more than once as negative control", &|m| {
            let places = &mut m.requirements[0].negative;
            places.push(places[0].clone());
        }),
        ("is not implemented there", &|m| {
            m.requirements[0].implementation[0] = nowhere("nothing_of_that_name");
        }),
        // It is there, but it is no test.
        ("is not a test", &|m| {
            m.requirements[0].negative[0] = nowhere("required")
        }),
        ("both positive and negative", &|m| {
            let r = &mut m.requirements[0];
            r.negative = r.positive.clone();
        }),
        ("G06 does not say what its links leave open", &|m| {
            let mut all = m.requirements.iter_mut();
            all.find(|r| r.id == "G06").unwrap().not_shown.clear();
        }),
        ("is stated differently", &|m| {
            let r = &mut m.requirements[0];
            r.statement = "anything".into();
            r.statement_sha256 = Sha256Digest::of(b"anything");
        }),
    ];
    for (what, change) in changes {
        let found = defects(change);
        assert!(found.iter().any(|d| d.contains(what)), "{what}: {found:?}");
    }
    let one_way = defects(&|m| drop(m.backward.pop_first()));
    assert_eq!(one_way, ["the links back do not match those forward"]);
}

#[test]
fn a_test_that_was_not_executed_with_success_is_a_defect() {
    const SUMMARY: &str = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; \
         0 filtered out; finished in 0.00s";
    let matrix = matrix();
    // The results with each binary attributed to its package.
    let mut results = String::new();
    let mut gate = String::new();
    let mut artifacts = String::new();
    for r in &matrix.requirements {
        for test in r.positive.iter().chain(&r.negative) {
            let file = test.file.strip_prefix("crates/").unwrap();
            let (package, rest) = file.split_once('/').unwrap();
            let binary = match rest.strip_prefix("tests/") {
                Some(name) => name.split(['/', '.']).next().unwrap().to_owned(),
                None => package.replace('-', "_"),
            };
            // The module is the file, and in it `tests`, unless the file is that.
            let module = match rest.strip_prefix("src/") {
                Some(name) => name.trim_end_matches(".rs").replace('/', "::") + "::",
                None => String::new(),
            };
            let module = match module.is_empty() || module.ends_with("tests::") {
                true => module,
                false => module + "tests::",
            };
            let name = format!("{binary}-{:016x}", artifacts.len());
            let block = format!("{name}\ntest {module}{} ... ok\n\n{SUMMARY}\n", test.symbol);
            results += &format!("binary {package}/{block}");
            gate += &format!("binary {block}");
            artifacts += &format!("{name} {package} {binary}\n");
        }
    }
    assert_eq!(matrix.not_executed(&results), [""; 0]);
    let misplaced = results.replace("ivm-lifecycle/decision-", "ivm-oracle/decision-");
    let missing = matrix.not_executed(&misplaced);
    assert_eq!(missing.len(), 1);
    assert!(missing[0].starts_with("crates/ivm-lifecycle/tests/decision.rs#"));
    check_gate_results(&gate, &artifacts);
    let of = |results: &str| matrix.not_executed(results).len();
    let last = &matrix.requirements.last().unwrap().negative;
    let last = &last.last().unwrap().symbol;
    let line = format!("{last} ... ok");
    assert!(results.contains(&line));
    assert_eq!(of(&results.replace(&line, "")), 1);
    // With a failure, these are not the results of a complete run, so nothing in them counts.
    assert_eq!(
        of(&results.replace(&line, &format!("{last} ... FAILED"))),
        of("")
    );
    // Something else was written to the same line, and what has become of it follows.
    let noisy = |end: &str| results.replace(&line, &format!("{last} ... noise ok?\n{end}"));
    assert_eq!(of(&noisy("ok")), 0);
    assert_eq!(of(&noisy("FAILED")), of(""));
    assert_eq!(of(&noisy("test another ... ok")), 1);
    // The test has printed `ok` itself, and failed; or its binary has.
    assert_eq!(of(&noisy("ok\nFAILED")), of(""));
    let end = results.rfind("test result: ok.").unwrap();
    assert_eq!(of(&results[..end]), 1);
    // A summary that is cut short does not say how many were ignored, so it proves nothing.
    let short = "test result: ok. 1 passed; 0 failed; 0 ignored";
    assert_eq!(of(&results.replace(SUMMARY, short)), of(""));
    // One that counts another test as ignored does not agree with what has begun.
    let ignored = SUMMARY.replace("0 ignored", "1 ignored");
    assert_eq!(of(&format!("{}{ignored}\n", &results[..end])), 1);
    let failed = format!(
        "{}test result: FAILED. 0 passed; 1 failed;",
        &results[..end]
    );
    // Nobody knows whose failure that is: any test can print the line of another binary. The
    // gate stops at the first one, so these are not the results of a complete run.
    assert_eq!(of(&failed), of(""));
    // Another module of the same binary has a test of the same name.
    let peers = "test peer::tests::peers_are_who_the_kernel_says_they_are ... ok";
    assert!(results.contains(peers));
    assert_eq!(
        of(&results.replace(peers, &peers.replace("peer::", "other::"))),
        1
    );
    // A test of the same name somewhere else is another test.
    assert!(of(&results.replace("binary ", "binary other_")) > 28);
    assert!(of("") > 28);
}

/// Exercise the same two files and command line as the gate.
fn check_gate_results(results: &str, artifacts: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("results");
    std::fs::write(&path, results).unwrap();
    let verify = |names: &str| {
        std::fs::write(dir.path().join("artifacts.names"), names).unwrap();
        std::process::Command::new(env!("CARGO_BIN_EXE_ivm-assurance"))
            .args(["trace", "verify"])
            .arg(&path)
            .output()
            .unwrap()
    };
    let valid = verify(artifacts);
    assert!(valid.status.success(), "{valid:?}");
    let wrong = verify(&artifacts.replace(" ivm-lifecycle decision", " ivm-oracle decision"));
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("ivm-lifecycle/tests/decision.rs#"));
}
