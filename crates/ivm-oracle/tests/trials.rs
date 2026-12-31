// SPDX-License-Identifier: Apache-2.0
//! Trials, failures of the past and the self-check, on real hardware.

#[macro_use]
mod common;
#[path = "common/hardware.rs"]
mod hardware;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::time::Duration;

use common::{archive, code, machines, oracle, patch, program, scenarios, words};
use ivm_devices::verifier::{Case, Relation, Status};
use ivm_oracle::metamorphic::Trials;
use ivm_oracle::regression::ArchiveError;
use ivm_oracle::selfcheck;
use ivm_oracle::trial::{self, Edit, Outcome, PatchError};
use ivm_oracle::{Patch, Program, Scenario};
use ivm_proto::{ExecutionId, Seal, SealError, Sha256Digest, Verdict, WagLedger};
use ivm_vmm::{Vcpu, Vm};

const TIMEOUT: Duration = Duration::from_millis(500);

/// Run `test` with a vCPU whose own machine never runs.
fn on_hardware(prepare: impl FnOnce() -> Program, test: impl FnOnce(&mut Vcpu<'_>, &Program)) {
    let _guard = machines::exclusive();
    let program = prepare();
    let vm: Vm = Vm::new().unwrap();
    let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
    test(&mut vcpu, &program);
}

/// The relations for which the changed program is not as it has to be.
fn faults(host: &mut Vcpu<'_>, program: &Program, new: &[u8]) -> Vec<Relation> {
    let original = program.code().unwrap();
    let changed = program.patched(&original, &patch(new)).unwrap();
    let mut trials = Trials {
        host,
        program,
        original: &original,
        changed: &changed,
        timeout: TIMEOUT,
    };
    let mut faults = Vec::new();
    for scenario in scenarios() {
        let seen = trials.observe(&scenario);
        let same = (&seen.output, seen.exit) == (&seen.base, seen.base_exit);
        if (seen.status != Status::Completed || !same) && !faults.contains(&seen.relation) {
            faults.push(seen.relation);
        }
    }
    faults
}

#[test]
fn trials_tell_a_good_change_from_every_bad_one() {
    hardware::require_hvf!();
    use Relation::*;
    on_hardware(
        || program(code::current()),
        |host, program| {
            assert_eq!(faults(host, program, code::fixed()), []);
            // Nothing was changed, so the bug is still there.
            assert_eq!(faults(host, program, code::current()), [Boundary]);
            assert_eq!(faults(host, program, code::moody()), [ClockShifted]);
            assert_eq!(faults(host, program, code::restless()), [Repeated]);
            // These cannot be found without the interrupt, or the exact limit.
            assert_eq!(faults(host, program, code::racy()), []);
            assert_eq!(faults(host, program, code::stingy()), []);
            for broken in [code::crashing(), code::stuck()] {
                let all = faults(host, program, broken);
                assert!(all.contains(&Repeated) && all.contains(&Differential));
            }
        },
    );
}

/// Two runs may read the same tick by chance, about one pair in seventy. None may go unnoticed.
#[test]
fn a_program_that_keeps_the_time_is_noticed_every_time() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::current()),
        |host, program| {
            let original = program.code().unwrap();
            let repeat = Scenario::Repeat(words(&common::TRANSFERS));
            let mut unequal = |new: &[u8]| {
                let changed = program.patched(&original, &patch(new)).unwrap();
                let mut trials = Trials {
                    host: &mut *host,
                    program,
                    original: &original,
                    changed: &changed,
                    timeout: TIMEOUT,
                };
                let differs = |_: &u32| {
                    let seen = trials.observe(&repeat);
                    assert_eq!(seen.status, Status::Completed);
                    seen.output != seen.base
                };
                (0..1000).filter(differs).count()
            };
            assert_eq!(unequal(code::restless()), 1000);
            // Control: what does not look at the time is the same whenever it runs.
            assert_eq!(unequal(code::fixed()), 0);
        },
    );
}

#[test]
fn an_exit_that_is_no_code_is_not_cut_down_to_one() {
    hardware::require_hvf!();
    macro_rules! exits {
        ($with:literal) => {
            guest!($with, "mov x1, #0", "hvc #0xd07", "b .")
        };
    }
    for (code, expected) in [
        // The lower half of the first one says that all went well.
        (exits!("mov x0, #0x100000000"), None),
        (exits!("mov x0, #-1"), None),
        // Controls: the first and the last code that there is.
        (exits!("mov x0, #0"), Some(0)),
        (exits!("mov x0, #0xffffffff"), Some(u32::MAX)),
    ] {
        on_hardware(
            || program(code),
            |host, program| {
                let original = program.code().unwrap();
                let mut machine = program.prepare(&original, &[]).unwrap();
                let seen = trial::run(host, &mut machine, &program.layout, TIMEOUT);
                match expected {
                    Some(exit) => assert_eq!(seen, Outcome::completed(exit, Vec::new())),
                    None => assert_eq!(seen.status, Status::Crashed),
                }
                let execution = ExecutionId::mint();
                let record =
                    trial::measure(host, program, &original, &[], &execution, TIMEOUT).unwrap();
                assert_eq!(record.exit, expected.map(|exit| exit as i32));
            },
        );
    }
}

#[test]
fn a_patch_changes_only_the_code_that_it_was_made_for() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::current()),
        |_, program| {
            let original = program.code().unwrap();
            let good = patch(code::fixed());
            let fixed = program.patched(&original, &good).unwrap();
            assert_eq!(fixed.bytes(), code::fixed());
            assert_eq!(
                program.patched(&fixed, &good),
                Err(PatchError::Conflict(good.0[0].at))
            );
            let edit = |at, old: &[u8]| {
                let (old, new) = (old.to_vec(), vec![0; old.len()]);
                Patch(vec![Edit { at, old, new }])
            };
            let end = program.layout.code.end;
            for at in [0, program.layout.output, end - 2, end, u64::MAX - 1] {
                let outside = program.patched(&original, &edit(at, &[0; 4]));
                assert_eq!(outside, Err(PatchError::Outside(at)), "{at:#x}");
            }
            let mut longer = good.clone();
            longer.0[0].new.push(0);
            let refused = program.patched(&original, &longer);
            assert_eq!(refused, Err(PatchError::Length(longer.0[0].at)));
        },
    );
}

#[test]
fn a_layout_that_is_not_in_the_machine_is_an_error() {
    hardware::require_hvf!();
    let _guard = machines::exclusive();
    let mut program = program(code::current());
    assert_eq!(program.code().unwrap().bytes(), code::current());
    let start = program.layout.code.start;
    #[allow(clippy::reversed_empty_ranges)]
    for code in [0x2000..0x1000, start..u64::MAX, 0..4] {
        program.layout.code = code;
        assert!(program.code().is_err());
    }
}

#[test]
fn a_settled_result_stays_as_it_is() {
    hardware::require_hvf!();
    /// Rounds each number down to a multiple of 16. `$again` is executed for each as well.
    macro_rules! round {
        ($again:literal) => {
            guest!(
                "add x4, x0, x1",
                "mov x5, x2",
                "1: cmp x0, x4",
                "b.hs 2f",
                "ldr x6, [x0], #8",
                "and x6, x6, #0xfffffffffffffff0",
                $again,
                "str x6, [x5], #8",
                "b 1b",
                "2: mov x0, #0",
                "hvc #0xd07",
            )
        };
    }
    for (code, is_settled) in [(round!("nop"), true), (round!("add x6, x6, #32"), false)] {
        on_hardware(
            || program(code),
            |host, program| {
                let original = program.code().unwrap();
                let mut trials = Trials {
                    host,
                    program,
                    original: &original,
                    changed: &original,
                    timeout: TIMEOUT,
                };
                let seen = trials.observe(&Scenario::Settle(words(&[1, 17, 33])));
                assert_eq!(seen.status, Status::Completed);
                assert_eq!(seen.output == seen.base, is_settled);
            },
        );
    }
}

#[test]
fn a_result_that_nobody_has_seen_is_not_settled_by_an_empty_input() {
    hardware::require_hvf!();
    // Crashes without an input, and otherwise returns nothing.
    let code = guest!(
        "cbnz x1, 1f",
        "mov x9, #0",
        "str xzr, [x9]",
        "1: mov x0, #0",
        "mov x1, #0",
        "hvc #0xd07",
        "b .",
    );
    on_hardware(
        || program(code),
        |host, program| {
            let original = program.code().unwrap();
            let mut trials = Trials {
                host,
                program,
                original: &original,
                changed: &original,
                timeout: TIMEOUT,
            };
            let mut status = |input| trials.observe(&Scenario::Settle(input)).status;
            // It does not fit, so there is no first run.
            let too_long = vec![1; program.layout.input_capacity + 1];
            assert_eq!(status(too_long), Status::Unknown);
            // Controls: a first run that crashes has crashed, and an output that is there is
            // used, even if it is empty.
            assert_eq!(status(Vec::new()), Status::Crashed);
            assert_eq!(status(vec![1; 8]), Status::Crashed);
        },
    );
}

#[test]
fn failures_of_the_past_are_executed_again_with_the_new_code() {
    hardware::require_hvf!();
    let dir = tempfile::tempdir().unwrap();
    let archived = dir.path().join("archive");
    let head = std::cell::OnceCell::new();
    on_hardware(
        || {
            head.set(archive(&archived).head()).unwrap();
            program(code::current())
        },
        |host, program| {
            let past = archive_again(&archived, *head.get().unwrap())
                .load()
                .unwrap();
            let names: Vec<_> = past.iter().map(|r| r.name.as_str()).collect();
            assert_eq!(names, ["all-of-it", "lost-deposit"]);
            let original = program.code().unwrap();
            let mut fails = |new: &[u8]| -> Vec<bool> {
                let changed = program.patched(&original, &patch(new)).unwrap();
                let seen = past.iter().map(|r| {
                    let seen = r.observe(host, program, &changed, TIMEOUT);
                    assert_eq!(seen.status, Status::Completed);
                    seen.output != seen.base
                });
                seen.collect()
            };
            assert_eq!(fails(code::fixed()), [false, false]);
            assert_eq!(fails(code::current()), [false, false]);
            assert_eq!(fails(code::racy()), [false, true]);
            assert_eq!(fails(code::stingy()), [true, false]);
        },
    );
}

fn archive_again(dir: &std::path::Path, head: Sha256Digest) -> ivm_oracle::Archive {
    ivm_oracle::Archive::open(dir, common::sealer(), head).unwrap()
}

#[test]
fn an_archive_that_does_not_show_the_failure_or_was_changed_says_nothing() {
    hardware::require_hvf!();
    let dir = tempfile::tempdir().unwrap();
    let archived = dir.path().join("archive");
    let head = std::cell::OnceCell::new();
    on_hardware(
        || {
            // This version does not fail like that, so nothing is learned from it.
            let machine = common::machine_with(code::fixed(), &words(&[0, 1, 1000]), false);
            let right = Outcome::completed(0, words(&[0, 2000, 1000, 1000]));
            let archive = ivm_oracle::Archive::create(&archived, common::sealer()).unwrap();
            archive.freeze("harmless", &machine, &right).unwrap();
            head.set(archive.head()).unwrap();
            assert!(archive.freeze("harmless", &machine, &right).is_err());
            assert!(matches!(
                archive.freeze("../x", &machine, &right),
                Err(ArchiveError::Name(_))
            ));
            program(code::current())
        },
        |host, program| {
            let past = archive_again(&archived, *head.get().unwrap())
                .load()
                .unwrap();
            let original = program.code().unwrap();
            let seen = past[0].observe(host, program, &original, TIMEOUT);
            assert_eq!(seen.status, Status::Unknown);
        },
    );

    let note = archived.join("harmless.note");
    let good = fs::read(&note).unwrap();
    for at in [10, 60, good.len() / 2, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        fs::write(&note, bad).unwrap();
        assert!(
            archive_again(&archived, *head.get().unwrap())
                .load()
                .is_err(),
            "byte {at}"
        );
    }
    fs::write(&note, &good).unwrap();
    let machine = archived.join("harmless.machine");
    let intact = fs::read(&machine).unwrap();
    let mut bytes = intact.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::set_permissions(&machine, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&machine, bytes).unwrap();
    let load = || archive_again(&archived, *head.get().unwrap()).load();
    assert!(load().is_err());
    // To delete a part of it does not help either. Nothing else is wrong each time: with that
    // part, all of it is there again.
    fs::write(&machine, &intact).unwrap();
    assert_eq!(load().unwrap().len(), 1);
    for (part, contents) in [(&note, &good), (&machine, &intact)] {
        fs::remove_file(part).unwrap();
        let refused = matches!(load(), Err(ArchiveError::Replaced(_)));
        assert!(refused, "{} is not missed", part.display());
        fs::write(part, contents).unwrap();
        assert_eq!(load().unwrap().len(), 1);
    }
}

fn transfers(random: &mut dyn FnMut(u64) -> u64) -> Vec<u8> {
    let count = random(20) as usize;
    let records = (0..count).map(|_| words(&[random(4), random(4), random(200)]));
    records.collect::<Vec<_>>().concat()
}

#[test]
fn random_operations_neither_make_nor_lose_anything() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::fixed()),
        |host, program| {
            for seed in 0..3 {
                let dir = tempfile::tempdir().unwrap();
                let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
                let tally = selfcheck::run(host, program, &ledger, transfers, seed, 80);
                let tally = tally.unwrap();
                let counts = [tally.forks, tally.spends, tally.overspends];
                // From the fifth round on, there is room for one more machine only in every
                // other of the forks.
                assert_eq!(counts, [14, 20, 10]);
                let counts = [tally.rewinds, tally.replays, tally.revokes];
                assert_eq!(counts, [10; 3]);
            }
        },
    );
}

#[test]
fn inputs_may_be_made_with_a_limit_of_zero() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::fixed()),
        |host, program| {
            let run = |host: &mut Vcpu<'_>, input: fn(&mut dyn FnMut(u64) -> u64) -> Vec<u8>| {
                let dir = tempfile::tempdir().unwrap();
                let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
                // Each operation once at least.
                let tally = selfcheck::run(host, program, &ledger, input, 1, 8).unwrap();
                let left = ledger.status("root").unwrap();
                (tally, left)
            };
            let with_zero = run(host, |random| {
                assert_eq!(random(0), 0);
                transfers(random)
            });
            // Control: it is the same as without that, to the last amount.
            assert_eq!(with_zero, run(host, transfers));
            assert_eq!((with_zero.0.spends, with_zero.0.replays), (2, 1));
        },
    );
}

#[test]
fn a_machine_that_is_not_deterministic_is_noticed() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::restless()),
        |host, program| {
            let input = words(&[0, 1, 1]);
            let twins = selfcheck::twins_agree(host, program, &program.checkpoint, &input);
            assert_eq!(twins.unwrap(), None);
            let dir = tempfile::tempdir().unwrap();
            let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
            let checked = selfcheck::run(host, program, &ledger, transfers, 1, 16);
            let violation = checked.unwrap_err().to_string();
            assert!(violation.contains("did not remain equal"), "{violation}");
        },
    );
    on_hardware(
        || program(code::fixed()),
        |host, program| {
            let input = words(&[0, 1, 1]);
            let twins = selfcheck::twins_agree(host, program, &program.checkpoint, &input);
            assert!(twins.unwrap().is_some());
        },
    );
}

#[test]
fn a_machine_that_fails_the_same_way_each_time_is_not_said_to_have_changed() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::failing()),
        |host, program| {
            let mut machine = program.checkpoint.vm_fork(1).unwrap().remove(0);
            program.feed(&mut machine, &words(&[0, 1, 1])).unwrap();
            let outcome = trial::run(host, &mut machine, &program.layout, TIMEOUT);
            assert_eq!(outcome, Outcome::completed(1, b""));

            let check = |host: &mut Vcpu<'_>, steps| {
                let dir = tempfile::tempdir().unwrap();
                let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
                selfcheck::run(host, program, &ledger, transfers, 1, steps)
            };
            // Control: nothing is wrong with it until it is to be compared.
            assert_eq!(check(host, 6).unwrap().replays, 0);
            let violation = check(host, 7).unwrap_err();
            let is_unfinished = matches!(
                violation,
                selfcheck::Violation::Unfinished {
                    status: Status::Completed,
                    exit: 1
                }
            );
            assert!(is_unfinished, "{violation}");
            let why = violation.to_string();
            assert!(why.contains("nothing was compared"), "{why}");
            assert!(!why.contains("did not remain equal"), "{why}");
        },
    );
}

#[test]
fn the_rules_find_what_the_trials_have_seen() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::current()),
        |host, program| {
            let original = program.code().unwrap();
            let mut judge = |new: &[u8]| {
                let changed = program.patched(&original, &patch(new)).unwrap();
                let mut trials = Trials {
                    host,
                    program,
                    original: &original,
                    changed: &changed,
                    timeout: TIMEOUT,
                };
                let observations = scenarios().iter().map(|s| trials.observe(s)).collect();
                oracle().judge(&Case {
                    nonce: [0; 16],
                    artifact: Sha256Digest::ZERO,
                    observations,
                })
            };
            let bad = judge(code::current());
            let boundary = 10 + Relation::Boundary as u32;
            assert_eq!((bad.domain, bad.rule), (Verdict::Fail, boundary));
            // The past has not been looked at, which is not enough to pass.
            let good = judge(code::fixed());
            assert_eq!(good.verdict(), Verdict::Unmeasurable);
        },
    );
}

#[test]
fn deleted_checkpoint_and_note_cannot_disappear_from_inventory() {
    hardware::require_hvf!();
    let _guard = machines::exclusive();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("archive");
    assert!(ivm_oracle::Archive::open(&path, common::sealer(), Sha256Digest::ZERO).is_err());
    let cases = archive(&path);
    assert_eq!(cases.load().unwrap().len(), 2);
    for ext in ["machine", "note"] {
        fs::remove_file(path.join(format!("lost-deposit.{ext}"))).unwrap();
    }
    assert!(archive_again(&path, cases.head()).load().is_err());
}

/// Signs only so many times.
struct Tired(std::sync::Arc<dyn ivm_proto::Sealer>, AtomicU32);

impl ivm_proto::Sealer for Tired {
    fn seal(&self, domain: &[u8], digest: &Sha256Digest) -> Result<Seal, SealError> {
        let Some(left) = self.1.load(Relaxed).checked_sub(1) else {
            return Err(SealError::Unavailable("tired".into()));
        };
        self.1.store(left, Relaxed);
        self.0.seal(domain, digest)
    }

    fn check(&self, domain: &[u8], digest: &Sha256Digest, seal: &Seal) -> Result<(), SealError> {
        self.0.check(domain, digest, seal)
    }
}

#[test]
fn a_freeze_that_fails_leaves_the_archive_as_it_was() {
    hardware::require_hvf!();
    let _guard = machines::exclusive();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("archive");
    let head = archive(&path).head();
    let machine = common::machine_with(code::old(), &words(&[0, 1, 10]), false);
    let right = Outcome::completed(0, words(&[1]));
    let files = || fs::read_dir(&path).unwrap().count();
    assert_eq!(files(), 5);
    // Neither the note nor, the next time, the inventory can be signed.
    for signatures in 0..2 {
        let tired = std::sync::Arc::new(Tired(common::sealer(), AtomicU32::new(signatures)));
        let cases = ivm_oracle::Archive::open(&path, tired, head).unwrap();
        assert!(cases.freeze("third", &machine, &right).is_err());
        assert_eq!((cases.head(), files()), (head, 5));
        assert_eq!(cases.load().unwrap().len(), 2);
    }
    let cases = archive_again(&path, head);
    // Nothing would be learned from a comparison with what is not known.
    let refused = cases.freeze("third", &machine, &Outcome::unknown());
    assert!(matches!(refused, Err(ArchiveError::Expected(_))));
    // What a crash has left is not part of the archive, and in nobody's way.
    for left in ["third.machine", "third.note", "pending"] {
        fs::write(path.join(left), b"a part").unwrap();
    }
    assert_eq!(cases.load().unwrap().len(), 2);
    cases.freeze("third", &machine, &right).unwrap();
    assert!(cases.freeze("THIRD", &machine, &right).is_err());
    let all = archive_again(&path, cases.head()).load().unwrap();
    assert_eq!((all.len(), files()), (3, 7));
}

#[test]
fn matching_crashes_are_not_determinism() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::crashing()),
        |host, p| {
            assert!(
                selfcheck::twins_agree(host, p, &p.checkpoint, &words(&[0, 1, 1]))
                    .unwrap()
                    .is_none()
            );
        },
    );
}
#[test]
fn state_digest_includes_pc() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::fixed()),
        |_, p| {
            let mut twin = p.checkpoint.vm_fork(1).unwrap().remove(0);
            let before = ivm_oracle::trial::state_digest(&twin).unwrap();
            twin.set_reg(ivm_vmm::Reg::PC, twin.reg(ivm_vmm::Reg::PC) + 4);
            assert_ne!(before, ivm_oracle::trial::state_digest(&twin).unwrap());
        },
    );
}
#[test]
fn loaded_ram_survives_source_truncation() {
    hardware::require_hvf!();
    on_hardware(
        || program(code::fixed()),
        |host, p| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("checkpoint");
            p.checkpoint.save(&path).unwrap();
            let file = ivm_vmm::CheckpointFile::open(&path).unwrap();
            let loaded = file.load().unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            // Mutate RAM through the same inode without changing its size.
            // A file-backed lazy mapping would observe this on the first fork.
            let mut bytes = fs::read(&path).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            use std::os::unix::fs::FileExt;
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .write_all_at(&bytes, 0)
                .unwrap();
            assert!(file.load().is_err());
            let fork = loaded.vm_fork(1).unwrap().remove(0);
            let original = p.checkpoint.vm_fork(1).unwrap().remove(0);
            assert_eq!(
                ivm_oracle::trial::state_digest(&fork).unwrap(),
                ivm_oracle::trial::state_digest(&original).unwrap()
            );
            fs::write(&path, b"").unwrap();
            assert!(file.load().is_err());
            let input = words(&[0, 1, 1]);
            let expected = selfcheck::twins_agree(host, p, &p.checkpoint, &input)
                .unwrap()
                .unwrap();
            assert_eq!(
                selfcheck::twins_agree(host, p, &loaded, &input).unwrap(),
                Some(expected)
            );
        },
    );
}

#[test]
fn stale_signed_manifest_cannot_omit_a_regression() {
    hardware::require_hvf!();
    let _guard = machines::exclusive();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("archive");
    let cases = archive(&path);
    let manifest = path.join("manifest");
    let earlier = fs::read(&manifest).unwrap();
    let machine = common::machine_with(code::old(), &words(&[0, 1, 10]), false);
    cases
        .freeze("third", &machine, &Outcome::completed(0, words(&[1])))
        .unwrap();
    let current = fs::read(&manifest).unwrap();
    fs::write(&manifest, earlier).unwrap();
    assert!(archive_again(&path, cases.head()).load().is_err());
    fs::remove_file(&manifest).unwrap();
    assert!(cases.load().is_err());
    fs::write(&manifest, current).unwrap();
    assert_eq!(archive_again(&path, cases.head()).load().unwrap().len(), 3);
}

#[test]
fn complete_signed_archive_rollback_is_rejected() {
    hardware::require_hvf!();
    let _guard = machines::exclusive();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("archive");
    let cases = archive(&path);
    let earlier = fs::read(path.join("manifest")).unwrap();
    let machine = common::machine_with(code::old(), &words(&[0, 1, 10]), false);
    cases
        .freeze("third", &machine, &Outcome::completed(0, words(&[1])))
        .unwrap();
    let head = cases.head();
    assert_eq!(archive_again(&path, head).load().unwrap().len(), 3);
    for ext in ["machine", "note"] {
        fs::remove_file(path.join(format!("third.{ext}"))).unwrap();
    }
    fs::write(path.join("manifest"), earlier).unwrap();
    assert!(cases.load().is_err());
    assert!(archive_again(&path, head).load().is_err());
}
