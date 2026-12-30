// SPDX-License-Identifier: Apache-2.0
//! An absence is never a measurement. These hold for every body that is shown.

use ivm_viewer::integrity::{Expected, Found, Health, classify};
use ivm_viewer::store::sha256;

fn expected(body: &[u8]) -> Expected {
    Expected {
        sha256: sha256(body),
        bytes: Some(body.len() as u64),
        pruned_by: None,
    }
}

fn found(body: &[u8]) -> Found {
    Found::Body {
        sha256: sha256(body),
        bytes: body.len() as u64,
    }
}

#[test]
fn the_recorded_bytes_are_verified() {
    let health = classify(found(b"exit 0"), &expected(b"exit 0"));
    assert_eq!(health, Health::Verified { bytes: 6 });
    assert!(health.is_sound() && !health.is_alarming());
}

#[test]
fn an_empty_body_that_was_read_is_a_measured_zero() {
    let health = classify(found(b""), &expected(b""));
    assert_eq!(health, Health::Empty);
    assert!(health.is_sound());
}

#[test]
fn an_absent_body_is_missing_and_never_empty() {
    let health = classify(Found::Absent, &expected(b"assert 20 == 19"));
    assert_eq!(health, Health::Missing);
    assert!(health.is_alarming() && !health.is_sound());
}

/// The log says that it had no bytes. That is what was recorded, not what was found.
#[test]
fn an_absent_body_is_missing_even_if_it_was_recorded_as_empty() {
    let health = classify(Found::Absent, &expected(b""));
    assert_eq!(health, Health::Missing);
    assert!(!health.is_sound());
}

#[test]
fn other_bytes_are_corrupt_whatever_their_number() {
    for other in [&b"exit 1"[..], b"", b"something longer"] {
        let health = classify(found(other), &expected(b"exit 0"));
        assert!(matches!(health, Health::Corrupt { .. }), "{health:?}");
        assert!(health.is_alarming());
    }
}

#[test]
fn a_size_that_contradicts_the_log_is_corrupt() {
    let log = Expected {
        bytes: Some(7),
        ..expected(b"exit 0")
    };
    assert!(matches!(
        classify(found(b"exit 0"), &log),
        Health::Corrupt { .. }
    ));
}

#[test]
fn a_pruned_body_names_the_record_that_let_it_go() {
    let log = Expected {
        pruned_by: Some(41),
        ..expected(b"exit 0")
    };
    let health = classify(Found::Absent, &log);
    assert_eq!(health, Health::Pruned(41));
    assert!(!health.is_sound() && !health.is_alarming());
    // Bytes that are still there are judged as bytes.
    assert_eq!(
        classify(found(b"exit 0"), &log),
        Health::Verified { bytes: 6 }
    );
}

#[test]
fn a_body_that_cannot_be_read_is_not_said_to_be_missing() {
    let health = classify(Found::Unreadable("denied".into()), &expected(b""));
    assert_eq!(health, Health::Unreadable("denied".into()));
    assert!(health.is_alarming());
}
