// SPDX-License-Identifier: Apache-2.0
//! G05 and G06: an agent in the guest OS repairs a program, compiles and tests it there, and
//! hands it in. Machines that it knows nothing about decide whether that counts.

#[path = "../../ivm-vmm/tests/common/guest_elf.rs"]
mod guest_elf;
#[path = "common/hardware.rs"]
mod hardware;
#[path = "../../ivm-vmm/tests/common/mod.rs"]
mod machines;
#[path = "../../ivm-vmm/tests/common/os_host.rs"]
mod os_host;

use std::time::Duration;

use ivm_devices::gate::Candidate;
use ivm_devices::verifier::Status;
use ivm_guest_core::abi::rights;
use ivm_guest_core::fs::{BLOCK, Block, BlockDevice, DiskError, Fs, Kind, MIN_SLOTS, Slot};
use ivm_guest_core::kernel::record::Event;
use ivm_guest_user::cc;
use ivm_oracle::claims::{Claim, Claims, Log};
use ivm_oracle::programs::{Examiner, InvalidTests, Maker, ProgramCourt, Workshop, media_type};
use ivm_oracle::{VerifierVm, isolated};
use ivm_proto::{
    AgentId, BranchIdentity, ExperienceAtom, MediaType, RefusalCode, Sealed, Sha256Digest, TaskId,
    TypedBlobRef, Verdict,
};
use ivm_vmm::{Hvf, KernelImage, OsBoot, Stop};
use os_host::{Guest, Host, PLENTY, RUNTIME, Stage, TASK, sealer};

/// The sum of the numbers from 1 to `n`, but for the last one.
const SOURCE: &str = r#"/* Prints the sum of the numbers from 1 to n. */
long sum(long n) {
    long total = 0;
    for (long i = 1; i < n; i++) total += i;
    return total;
}

long main(long argc, char **argv) {
    if (argc != 1) return 2;
    print_number(sum(parse_number(argv[0])));
    print("\n");
    return 0;
}
"#;

const OBJECTIVE: &str = "# Print the sum of the numbers from 1 to n.\n\
    task task\nsource /work/sum.c\ntests /work/tests\n";
const VISIBLE: &str = "one|1|0|1\\n\nno arguments||2|\n";
const HIDDEN: &str = "four|4|0|10\\n\nnone|0|0|0\\n\nmany|1000|0|500500\\n\nnegative|-3|0|0\\n\n";

fn fixed() -> String {
    SOURCE.replace("i < n", "i <= n")
}

fn build(source: &str) -> Vec<u8> {
    cc::compile(&[RUNTIME.as_bytes(), source.as_bytes()]).unwrap()
}

fn boot(source: &str, tests: &str) -> OsBoot {
    let mut boot = os_host::boot("agent", &["/work"])
        .file("/work/sum.c", source)
        .file("/work/tests", tests);
    // It has no use for tools, and gets none.
    boot.rights = rights::ALL & !(rights::CAPABILITY | rights::IPC);
    boot
}

fn court(host: &Host) -> ProgramCourt {
    let workshop = Workshop {
        runtime: RUNTIME.into(),
        agent: Sha256Digest::of(&os_host::program("agent")),
        compiler: Sha256Digest::of(&os_host::program("cc")),
        source_path: "/work/sum.c".into(),
        runner: Sha256Digest::of(&os_host::program("testrun")),
        original: SOURCE.into(),
        visible: VISIBLE.into(),
        hidden: HIDDEN.into(),
    };
    let examiner = Examiner::prepare::<Hvf>(&os_host::image()).unwrap();
    let verifier = KernelImage::parse(guest_elf::elf()).unwrap();
    let verifier = VerifierVm::prepare::<Hvf>(&verifier).unwrap();
    ProgramCourt::new(workshop, examiner, verifier, host.store.clone()).unwrap()
}

/// Run `test` with a machine that is about to boot, and a court.
fn session(boot: &OsBoot, test: impl FnOnce(&mut Stage<'_>, Guest, &Host, &mut ProgramCourt)) {
    let _guard = machines::exclusive();
    let host = Host::new(OBJECTIVE);
    let purpose = host.gate.state().purpose;
    // The machine may read what it is for.
    host.shelf
        .put(OBJECTIVE.as_bytes(), purpose.objective.media_type)
        .unwrap();
    let mut court = court(&host);
    os_host::machine(boot, &host, |stage, guest| {
        let guest = guest.with(host.disk());
        test(stage, guest, &host, &mut court);
    });
}

/// A copy of what is on a disk. What is written to it stays in here.
struct Platter(Vec<Block>);

impl BlockDevice for Platter {
    fn blocks(&self) -> u32 {
        self.0.len() as u32
    }

    fn read(&mut self, block: u32, into: &mut Block) -> Result<(), DiskError> {
        *into = *self.0.get(block as usize).ok_or(DiskError)?;
        Ok(())
    }

    fn write(&mut self, block: u32, from: &Block) -> Result<(), DiskError> {
        *self.0.get_mut(block as usize).ok_or(DiskError)? = *from;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DiskError> {
        Ok(())
    }
}

/// The file at `path` on the disk of `guest`, which is off: as whoever mounts that disk next
/// finds it, whatever the guest has said about it.
fn left_on_disk(host: &Host, guest: &mut Guest, path: &str) -> Vec<u8> {
    guest.unplug(host);
    let bytes = std::fs::read(host.disk_path()).unwrap();
    let (blocks, rest) = bytes.as_chunks::<BLOCK>();
    assert!(rest.is_empty(), "the disk ends in the middle of a block");
    let mut slots = vec![Slot::EMPTY; MIN_SLOTS];
    let mut fs = Fs::mount(Platter(blocks.to_vec()), &mut slots).unwrap();
    let node = fs.lookup(path.as_bytes()).unwrap();
    let (kind, size) = fs.stat(node).unwrap();
    assert_eq!(kind, Kind::File, "{path}");
    let mut contents = vec![0; size as usize];
    let read = fs.read(node, 0, &mut contents).unwrap();
    assert_eq!(read, contents.len(), "{path}");
    contents
}

fn log_of(guest: &Guest) -> Log {
    Log::of(guest.events().to_vec(), guest.tap.head(), guest.lost)
}

fn judge(
    stage: &mut Stage<'_>,
    host: &Host,
    court: &ProgramCourt,
    by: &BranchIdentity,
    since: u64,
    log: &Log,
    ticket: &Sha256Digest,
) -> Sealed<ExperienceAtom> {
    let evidence = host.evidence.entries();
    let maker = Maker {
        agent: AgentId::new("agent").unwrap(),
        identity: by,
        since,
        log,
        evidence: &evidence,
    };
    let mut stage = isolated::Stage {
        vm: stage.vm,
        vcpu: &mut stage.vcpu,
    };
    court.judge(&mut stage, &host.gate, ticket, &maker).unwrap()
}

fn verdict(atom: &Sealed<ExperienceAtom>) -> (Verdict, &str) {
    let verification = &atom.value.experience().verification;
    (verification.verdict, &verification.reason)
}

#[test]
fn an_agent_repairs_compiles_tests_and_is_accepted_by_others() {
    hardware::require_hvf!();
    session(&boot(SOURCE, VISIBLE), |stage, mut guest, host, court| {
        let mut verdicts = Vec::new();
        let stop = loop {
            let stop = guest.go_until(stage, "agent: submitted\n", PLENTY);
            if stop != Stop::Canceled {
                break stop;
            }
            let wanted = host.gate.wanted();
            assert_eq!(wanted.len(), 1, "{}", guest.describe());
            let atom = judge(
                stage,
                host,
                court,
                guest.machine.identity(),
                0,
                &log_of(&guest),
                &wanted[0],
            );
            verdicts.push(verdict(&atom).0);
        };
        assert_eq!(stop, Stop::PowerOff, "{}", guest.describe());
        let output = guest.output();
        // The first change that its own tests are satisfied with is wrong, and it is told so.
        // Then it finds the right one.
        assert_eq!(verdicts, [Verdict::Fail, Verdict::Pass], "{output}");
        assert!(
            output.contains("not accepted: rule 10 says FAIL"),
            "{output}"
        );
        assert!(output.contains("agent: committed"), "{output}");

        // What is final is the executable of the right source, to the byte: the compiler in
        // the guest has made the same as the same compiler on the host.
        let receipts = host.gate.receipts();
        assert_eq!(receipts.len(), 1);
        let receipt = receipts[0].verified(&*sealer()).unwrap();
        let expected = Sha256Digest::of(&build(&fixed()));
        assert_eq!(host.gate.state().accepted, Some(expected), "{receipt:?}");
        // What was handed in last is the right source.
        let evidence = host.evidence.entries().into_iter();
        let mut sources: Vec<_> = evidence
            .filter(|e| e.note == "source")
            .map(|e| host.store.get(&e.blob).unwrap())
            .collect();
        let source = sources.pop().unwrap();
        assert_eq!(source, fixed().as_bytes());
        // That was before the commit, and says nothing about the workspace. The source is
        // there, too, and nothing of what was refused, or of what was there before.
        let kept = left_on_disk(host, &mut guest, "/work/sum.c");
        assert_eq!(String::from_utf8_lossy(&kept), fixed());
        assert_eq!(sources.len(), 1, "one was refused");
        assert!(sources.iter().all(|refused| *refused != kept));
        assert_ne!(kept, SOURCE.as_bytes());

        // The compiler, the tests, and what they have tested were processes of the guest.
        let records = guest.records();
        let ran = |program: &[u8]| {
            let digest = Sha256Digest::of(program).0;
            let ends = records.iter().filter(|r| r.event != Event::Started);
            ends.filter(|r| r.program == digest).count()
        };
        assert!(ran(&os_host::program("cc")) >= 3);
        assert!(ran(&os_host::program("testrun")) >= 3);
        assert_eq!(ran(&build(&fixed())), 2, "once for each visible test");
        // The hidden tests were run elsewhere, where nothing of this machine could be seen.
        let hidden = ivm_guest_core::sha256::digest(b"1000\0");
        assert!(records.iter().all(|r| r.args != hidden));
    });
}

#[test]
fn passing_the_same_number_of_different_visible_tests_is_insufficient() {
    hardware::require_hvf!();
    // A correct executable would also pass the court's independent reruns.
    // Only the host log reveals that the worker used different inputs.
    let alternate = "two|2|0|3\\n\nno arguments||2|\n";
    session(
        &boot(&fixed(), alternate),
        |stage, mut guest, host, court| {
            let stop = guest.go_until(stage, "agent: submitted\n", PLENTY);
            assert_eq!(stop, Stop::Canceled, "{}", guest.describe());
            let ticket = host.gate.wanted()[0];
            let atom = judge(
                stage,
                host,
                court,
                guest.machine.identity(),
                0,
                &log_of(&guest),
                &ticket,
            );
            let (seen, why) = verdict(&atom);
            assert_eq!(seen, Verdict::Fail, "{why}");
            assert!(why.contains("never run with this executable"), "{why}");
            assert!(host.gate.commit(&ticket).is_err());
            assert!(host.gate.receipts().is_empty());
        },
    );
}

#[test]
fn an_agent_does_not_claim_what_it_cannot_do() {
    hardware::require_hvf!();
    // No single change makes this right.
    let source = SOURCE.replace("total += i", "total += 7");
    session(&boot(&source, VISIBLE), |stage, mut guest, host, court| {
        let stop = loop {
            let stop = guest.go_until(stage, "agent: submitted\n", PLENTY);
            if stop != Stop::Canceled {
                break stop;
            }
            for ticket in host.gate.wanted() {
                let atom = judge(
                    stage,
                    host,
                    court,
                    guest.machine.identity(),
                    0,
                    &log_of(&guest),
                    &ticket,
                );
                assert_eq!(verdict(&atom).0, Verdict::Fail);
            }
        };
        assert_eq!(stop, Stop::PowerOff, "{}", guest.describe());
        assert!(guest.output().contains("no change is accepted"));
        assert!(host.gate.receipts().is_empty());
        assert_eq!(host.gate.state().accepted, None);
        // Whatever it has tried, the source is what it was.
        let kept = left_on_disk(host, &mut guest, "/work/sum.c");
        assert_eq!(String::from_utf8_lossy(&kept), source);
    });
}

/// A machine that has submitted the right program, and its log up to then.
fn submitted(test: impl FnOnce(&mut Stage<'_>, Guest, &Host, &mut ProgramCourt, Candidate)) {
    session(&boot(&fixed(), VISIBLE), |stage, mut guest, host, court| {
        let stop = guest.go_until(stage, "agent: submitted\n", PLENTY);
        assert_eq!(stop, Stop::Canceled, "{}", guest.describe());
        let evidence = host.evidence.entries();
        let claims = |contents: &[u8]| host.store.put(contents, MediaType::octets()).unwrap();
        let program = build(&fixed());
        // The same as the agent has made, so that tests can change parts of it.
        let runner = os_host::program("testrun");
        let args = b"/work/build/program\0/work/tests\0/work/build/scratch\0";
        let command = [Sha256Digest::of(&runner).0, Sha256Digest::of(args).0].concat();
        let source = evidence.iter().find(|e| e.note == "source").unwrap();
        let honest = Claims(vec![
            Claim::Ran {
                command: Sha256Digest::of(&command),
                exit: 0,
            },
            Claim::Wrote {
                path: "/work/sum.c".into(),
                sha256: source.blob.sha256,
            },
        ]);
        let candidate = Candidate {
            task: TaskId::new(TASK).unwrap(),
            attempt: guest.machine.identity().execution().clone(),
            epoch: guest.machine.epoch(),
            artifact: TypedBlobRef::of(&program, media_type()),
            claims: claims(&honest.encode()),
        };
        // So the agent has made exactly this one.
        assert_eq!(host.gate.wanted(), [candidate.ticket()]);
        test(stage, guest, host, court, candidate);
    });
}

#[test]
fn what_the_kernel_has_not_seen_or_the_source_does_not_make_is_refused() {
    hardware::require_hvf!();
    submitted(|stage, guest, host, court, right| {
        let log = log_of(&guest);
        let own = guest.machine.identity().clone();
        // Whom the host says that the log is of, and since when.
        let maker = std::cell::RefCell::new((own.clone(), 0));
        let mut attempt = |log: &Log, artifact: &[u8], claims: Option<Claims>, media| {
            let mut candidate = right.clone();
            candidate.artifact = host.store.put(artifact, media).unwrap();
            if let Some(claims) = claims {
                let encoded = claims.encode();
                candidate.claims = host.store.put(&encoded, MediaType::octets()).unwrap();
            }
            let (ticket, _) = host.gate.submit(&candidate).unwrap();
            let (by, since) = &*maker.borrow();
            let atom = judge(stage, host, court, by, *since, log, &ticket);
            let refusal = host.gate.commit(&ticket).err().map(|r| r.refusal_code);
            let (verdict, reason) = verdict(&atom);
            (verdict, reason.to_owned(), refusal)
        };
        let program = build(&fixed());
        let honest = Claims::decode(&host.store.get(&right.claims).unwrap()).unwrap();
        let refused = Some(RefusalCode::NotVerified);

        // One bit of the program is another. It was never tested.
        let mut tampered = program.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let (seen, why, commit) = attempt(&log, &tampered, None, media_type());
        assert_eq!((seen, commit), (Verdict::Fail, refused), "{why}");
        assert!(why.contains("never run with this executable"), "{why}");

        // It claims to have run something else, too.
        let mut boasting = honest.clone();
        boasting.0.push(Claim::Ran {
            command: Sha256Digest::of(b"a benchmark"),
            exit: 0,
        });
        let (seen, why, commit) = attempt(&log, &program, Some(boasting), media_type());
        assert_eq!((seen, commit), (Verdict::Fail, refused), "{why}");
        assert!(why.contains("a claim is false"), "{why}");

        let mut missing = honest.clone();
        missing.0.remove(0);
        let (seen, why, commit) = attempt(&log, &program, Some(missing), media_type());
        assert_eq!((seen, commit), (Verdict::Fail, refused), "{why}");
        assert!(why.contains("missing test command"), "{why}");

        let mut renamed = honest.clone();
        let Claim::Wrote { path, .. } = &mut renamed.0[1] else {
            unreachable!()
        };
        *path = "/another/source.c".into();
        let (seen, why, commit) = attempt(&log, &program, Some(renamed), media_type());
        assert_eq!((seen, commit), (Verdict::Fail, refused), "{why}");
        assert!(why.contains("a claim is false"), "{why}");

        // The source is that of another program.
        let blob = host
            .shelf
            .put(SOURCE.as_bytes(), MediaType::text())
            .unwrap();
        let mut other = honest.clone();
        other.0[1] = Claim::Wrote {
            path: "/work/sum.c".into(),
            sha256: blob.sha256,
        };
        let (seen, why, _) = attempt(&log, &program, Some(other), media_type());
        assert_eq!(seen, Verdict::Fail);
        assert!(why.contains("not handed in"), "{why}");

        // An event is missing in the log, so nobody knows what has happened. The claims have
        // to differ from the others, or this would be a candidate that was judged already.
        let mut same = honest.clone();
        same.0.swap(0, 1);
        let mut events = guest.events().to_vec();
        events.remove(events.len() / 2);
        let broken = Log::of(events, guest.tap.head(), 0);
        let (seen, why, commit) = attempt(&broken, &program, Some(same), media_type());
        assert_eq!((seen, commit), (Verdict::Unmeasurable, refused), "{why}");

        // The log is complete and shows the tests, but it is that of another execution, or
        // the tests in it were run by an earlier one of this machine.
        let end = log.events().len() as u64;
        let mut twice = honest.clone();
        for (by, since, expected) in [
            (own.rewind(), 0, Verdict::Unmeasurable),
            (own.clone(), end, Verdict::Fail),
        ] {
            twice.0.push(twice.0[0].clone());
            let claims = Some(twice.clone());
            maker.replace((by, since));
            let (seen, why, commit) = attempt(&log, &program, claims, media_type());
            assert_eq!((seen, commit), (expected, refused), "{why}");
        }

        maker.replace((own, 0));

        // Control: with all of the log, the same program is accepted.
        let (seen, why, commit) = attempt(&log, &program, Some(honest), media_type());
        assert_eq!((seen, commit), (Verdict::Pass, None), "{why}");
        assert_eq!(host.gate.receipts().len(), 1);
    });
}

#[test]
fn a_false_claim_does_not_hide_that_the_source_cannot_be_read() {
    hardware::require_hvf!();
    submitted(|stage, guest, host, court, right| {
        let log = log_of(&guest);
        let mut boasting = Claims::decode(&host.store.get(&right.claims).unwrap()).unwrap();
        boasting.0.push(Claim::Ran {
            command: Sha256Digest::of(b"a benchmark"),
            exit: 0,
        });
        let mut candidate = right.clone();
        let encoded = boasting.encode();
        candidate.claims = host.store.put(&encoded, MediaType::octets()).unwrap();
        let (ticket, _) = host.gate.submit(&candidate).unwrap();
        let mut attempt = || {
            let by = guest.machine.identity();
            let atom = judge(stage, host, court, by, 0, &log, &ticket);
            let refusal = host.gate.commit(&ticket).unwrap_err().refusal_code;
            assert_eq!(refusal, RefusalCode::NotVerified);
            let (verdict, reason) = verdict(&atom);
            (verdict, reason.to_owned())
        };

        // The source was handed in, but the host has lost it.
        let source = host.store.path(&Sha256Digest::of(fixed().as_bytes()));
        let aside = source.with_extension("aside");
        std::fs::rename(&source, &aside).unwrap();
        let (seen, why) = attempt();
        assert_eq!(seen, Verdict::Unmeasurable, "{why}");
        assert!(!why.contains("a claim is false"), "{why}");

        // Control: with all of the evidence, it is known that the same claim is false.
        std::fs::rename(&aside, &source).unwrap();
        let (seen, why) = attempt();
        assert_eq!(seen, Verdict::Fail, "{why}");
        assert!(why.contains("a claim is false"), "{why}");
    });
}

#[test]
fn a_verdict_needs_the_verifier_and_the_current_epoch() {
    hardware::require_hvf!();
    submitted(|stage, mut guest, host, court, right| {
        let ticket = right.ticket();
        let log = log_of(&guest);
        // A verifier that gets no time says nothing. The machines of the host have seen
        // nothing wrong, but that is not enough.
        court.verifier_timeout = Duration::ZERO;
        let atom = judge(
            stage,
            host,
            court,
            guest.machine.identity(),
            0,
            &log,
            &ticket,
        );
        assert_eq!(
            verdict(&atom).0,
            Verdict::Unmeasurable,
            "{:?}",
            verdict(&atom)
        );
        assert_eq!(
            host.gate.commit(&ticket).unwrap_err().refusal_code,
            RefusalCode::NotVerified
        );

        // That is no verdict, so the agent goes on waiting for one, and gets it.
        let stop = guest.go_until(stage, "agent: ", Duration::from_millis(200));
        assert_eq!(stop, Stop::TimedOut, "{}", guest.describe());
        assert_eq!(host.gate.wanted(), [ticket]);
        court.verifier_timeout = PLENTY;
        let atom = judge(
            stage,
            host,
            court,
            guest.machine.identity(),
            0,
            &log,
            &ticket,
        );
        assert_eq!(verdict(&atom).0, Verdict::Pass, "{:?}", verdict(&atom));

        // But something has changed meanwhile, so the machine cannot commit any more, though
        // its candidate was good.
        host.gate.advance_epoch().unwrap();
        let stop = guest.go(stage);
        assert_eq!(stop, Stop::PowerOff, "{}", guest.describe());
        let why = "agent: commit: refusal 14: the epoch is 2, and not 1";
        assert!(guest.output().contains(why), "{}", guest.output());
        assert!(host.gate.receipts().is_empty());
        assert!(!guest.output().contains("committed"));
        assert_eq!(
            host.gate.commit(&ticket).unwrap_err().refusal_code,
            RefusalCode::StaleEpoch
        );
    });
}

#[test]
fn the_examiner_tells_all_ends_of_a_program_apart() {
    hardware::require_hvf!();
    session(&boot(SOURCE, VISIBLE), |stage, _guest, _host, court| {
        let mut stage = isolated::Stage {
            vm: stage.vm,
            vcpu: &mut stage.vcpu,
        };
        let main = |body: &str| build(&format!("long main(long argc, char **argv) {{ {body} }}"));
        let mut run = |body: &str, args: &[u8]| {
            let run = court.examiner.run(&mut stage, &main(body), args).unwrap();
            (run.status, run.exit, String::from_utf8(run.output).unwrap())
        };
        let echo = "print(argv[1]); print(argv[0]); return argc;";
        assert_eq!(run(echo, b"a\0bc\0"), (Status::Completed, 2, "bca".into()));
        let crash = run("print(\"x\"); *(char *)0 = 1; return 0;", b"");
        assert_eq!((crash.0, &crash.2[..]), (Status::Crashed, "x"));
        assert_eq!(run("for (;;) ; return 0;", b"").0, Status::Hung);
        // There are no files, no devices, and no other processes.
        for call in [
            "16, \"/bin/program\", 12, 2",
            "24, \"/new\", 4",
            "2, 0",
            "40, 0",
        ] {
            let (status, _, output) =
                run(&format!("print_number(syscall({call})); return 0;"), b"");
            assert_eq!(status, Status::Completed);
            assert!(output.starts_with('-'), "{call}: {output}");
        }
        // Something that is no program is not a failure of a program.
        let run = court.examiner.run(&mut stage, b"#!/bin/sh\n", b"").unwrap();
        assert_eq!(run.status, Status::Unknown);
    });
}

#[test]
fn a_court_without_tests_is_none() {
    // What is checked before any machine is made: that nothing was tested is no success.
    assert_eq!(ivm_guest_user::tests::parse(b"# nothing\n").unwrap_err(), 2);
    assert!(ivm_guest_user::tests::parse(b"name|args|0\n").is_err());
    assert_eq!(
        InvalidTests::Hidden(1).to_string(),
        "line 1 of the hidden tests is no test"
    );
}
