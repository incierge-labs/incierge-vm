// SPDX-License-Identifier: Apache-2.0
//! Replay order is Spine order. Never sort by a guest clock or invent idle steps.

#[derive(Default)]
pub(super) struct Clock {
    first: Option<u64>,
    previous: Option<u64>,
    steps: u64,
}

impl Clock {
    // A clock correction cannot be represented by a positive playback delay.
    pub(super) fn tick(&mut self, at: u64) -> (u64, Option<u64>, Option<u64>) {
        let start = *self.first.get_or_insert(at);
        let previous = self.previous.replace(at).unwrap_or(at);
        self.steps += 1;
        (self.steps, at.checked_sub(start), at.checked_sub(previous))
    }
}

pub(super) fn transition(kind: &str, state: &str, failed: bool) -> &'static str {
    match kind {
        "task.verify" | "court.verify" => "court_verification",
        _ if matches!(state, "refused" | "denied" | "rejected_syntax")
            || kind.ends_with(".refused") => "refusal",
        _ if failed => "failure",
        "task.register" | "task.claim" | "vm.create" | "task.resume" => "start",
        "vm.snapshot" => "snapshot",
        "vm.fork" => "fork",
        "vm.patch_lines" | "vm.patch" | "vm.write_chunk" | "vm.write_file" | "vm.edit" => "edit",
        "vm.rollback" => "rollback",
        "task.complete" => "completion",
        "vm.destroy" | "task.cancel" | "recovery" => "stop",
        "vm.exec" => "command",
        "vm.submit" => "submission",
        _ => "event",
    }
}

pub(super) fn failure(kind: &str, state: &str, exit: Option<i64>, verdict: Option<&str>) -> bool {
    exit.is_some_and(|code| code != 0)
        || matches!(verdict, Some("fail" | "unmeasurable"))
        || matches!(kind, "task.fail" | "task.deadline")
        || kind.ends_with(".refused")
        || matches!(
            state,
            "failed" | "timed_out" | "refused" | "denied" | "rejected" | "rejected_syntax"
                | "interrupted" | "unmeasurable"
        )
}

// Same identifier alphabet as ivm-proto. Do not infer identity from a tree hash.
pub(super) fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && !id.starts_with(['.', '-'])
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

// Public data is built from a closed vocabulary, generated aliases, numbers and
// verified digests. Scan the entire serialized deliverable as a second barrier.
pub(super) fn check_public(output: &str) -> Result<(), String> {
    let lower = output.to_ascii_lowercase();
    if [
        "/users/", "/home/", "bearer", "sk-", "secret", "token", "password",
        "api_key", "api-key", "authorization", "private key", "ghp_", "github_pat_",
        "xoxb-", "akia", "eyjh", "localhost", ".local", ".internal", "snapshot_id",
    ].iter().any(|marker| lower.contains(marker)) {
        return Err("public replay failed disclosure check".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_and_clock_corrections_keep_sequence_order() {
        let mut clock = Clock::default();
        assert_eq!(clock.tick(100), (1, Some(0), Some(0)));
        assert_eq!(clock.tick(5100), (2, Some(5000), Some(5000)));
        assert_eq!(clock.tick(90), (3, None, None));
        assert_eq!(clock.tick(110), (4, Some(10), Some(20)));
    }

    #[test]
    fn attempts_are_not_successes() {
        assert_eq!(transition("vm.snapshot", "captured", false), "snapshot");
        assert_eq!(transition("vm.snapshot", "failed", true), "failure");
        assert_eq!(transition("vm.write_chunk", "rejected_syntax", true), "refusal");
        assert!(failure("task.verify", "rejected", None, Some("fail")));
        assert!(!failure("vm.exec", "uncommitted_normal_exit", Some(0), None));
        assert!(failure("vm.exec", "live", Some(7), None));
        assert!(valid_id("linux-0123456789"));
        for id in ["", "../x", "-x", "x/y", "x\n"] {
            assert!(!valid_id(id));
        }
    }

    #[test]
    fn disclosure_check_is_independent_of_projection() {
        assert!(check_public("vm.exec T1 E1").is_ok());
        for root in ["/Users", "/home", "/HoMe"] {
            assert!(check_public(&format!("{root}/alice")).is_err());
        }
        for s in ["BEARER a", "Sk-test", "key.SECRET", "token="] {
            assert!(check_public(s).is_err());
        }
    }
}
