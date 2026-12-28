// SPDX-License-Identifier: Apache-2.0
//! Judges programs that an agent has made in the guest OS, `ivm-guest-os`.
//!
//! The candidate is an executable. Nothing that the machine of the agent says about it
//! counts, and neither does that machine:
//!
//! 1. The [log](Log) of that machine has to be complete, and has to have the records of the
//!    kernel that the test runner has started exactly this executable, once for each test,
//!    and has ended with success. The kernel writes them, and no process can.
//! 2. The host compiles the source that was handed in. That has to be the executable, byte
//!    for byte.
//! 3. The [`Examiner`] runs the executable, once for each check, each time in a machine that
//!    has just booted, and that has nothing but a console. It includes checks that the agent
//!    has never seen.
//! 4. A [verifier machine](VerifierVm) judges what has come out, by rules that were frozen
//!    before there was a candidate.
//!
//! All of these have to pass. If one of them cannot be done, the verdict is
//! [`Verdict::Unmeasurable`].

use std::time::{Duration, Instant};

use ivm_devices::bus::Refusable;
use ivm_devices::gate::{Case, Evidence, Judgment};
use ivm_devices::verifier::{
    self, Demand, InvalidOracle, Layer, Observation, Oracle, Relation, Rule, Status,
};
use ivm_devices::{BlobStore, DoneGate, Uart, VirtioTap};
use ivm_guest_core::abi::{Ended, Quota, Reason};
use ivm_guest_core::kernel::record::{Event, Record};
use ivm_guest_user::cc;
use ivm_guest_user::tests::{self, Test};
use ivm_proto::wire::Writer;
use ivm_proto::{
    AgentId, BranchIdentity, ExperienceAtom, MediaType, Sealed, Sha256Digest, TapEvent,
    TapEventKind, Verdict,
};
use ivm_vmm::{
    Handler, HypervisorBackend, KernelImage, OsBoot, OsGuest, Stop, Tapped, Vm, VmCheckpoint,
};

use crate::claims::{Claim, Claims, Log};
use crate::isolated::{Stage, VerifierVm};

/// The type of an executable for the guest OS.
pub const MEDIA_TYPE: &str = "application/x-ivm-executable";
/// The longest executable, with everything else that the OS boots with.
const ROOM: usize = 1 << 20;
const RAM: usize = 16 << 20;
/// How much a program can print until the rest is dropped.
const MAX_OUTPUT: usize = 64 << 10;
/// The OS logs its boot, the start and the end of the program.
const LOG_SIZE: usize = 64;
/// Stands for an exit code that is none, or output that was dropped. No test expects it.
const NO_CODE: u32 = u32::MAX;
const PROGRAM: &str = "/bin/program";

/// The rules for programs that have a right output for each input: there are `count` checks,
/// each run twice, every run ends by itself, all is as it has to be, and the second run is as
/// the first.
pub fn rules(count: usize) -> Result<Oracle, InvalidOracle> {
    let rule = |id, layer, relation, demand| Rule {
        id,
        layer,
        relation,
        demand,
    };
    let count = Demand::Count(count as u64);
    let (checked, again) = (Some(Relation::Boundary), Some(Relation::Repeated));
    Oracle::freeze(vec![
        rule(1, Layer::Structure, checked, count),
        rule(2, Layer::Structure, again, count),
        rule(3, Layer::Structure, None, Demand::Completed),
        rule(10, Layer::Domain, checked, Demand::SameAsBase),
        rule(11, Layer::Domain, again, Demand::SameAsBase),
    ])
}

/// Runs programs in machines of their own.
pub struct Examiner {
    os: OsGuest,
    checkpoint: VmCheckpoint,
    /// For each run.
    pub timeout: Duration,
}

/// How a run has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub status: Status,
    pub exit: u32,
    pub output: Vec<u8>,
}

struct Nothing;
impl Handler for Nothing {}

impl Examiner {
    /// Load the guest OS, which is `image`, into a new machine. There must be no other VM in
    /// this process while this runs.
    pub fn prepare<B: HypervisorBackend>(image: &KernelImage) -> ivm_vmm::Result<Self> {
        let mut vm = Vm::<B>::on_backend()?;
        let boot = Self::boot(&[], &[]);
        let os = OsGuest::load_with_room(image, &boot, ROOM, RAM, &mut vm)?;
        let checkpoint = os.power_on(&vm)?.checkpoint()?;
        Ok(Self {
            os,
            checkpoint,
            timeout: Duration::from_secs(5),
        })
    }

    /// The program is the first and only process, and has no rights.
    fn boot(program: &[u8], args: &[&[u8]]) -> OsBoot {
        let mut boot = OsBoot::new(PROGRAM, args).file(PROGRAM, program);
        boot.rights = 0;
        boot.is_quiet = true;
        boot.quota = Quota {
            cpu_ns: 500_000_000,
            memory_bytes: 4 << 20,
            storage_bytes: 0,
            processes: 0,
        };
        boot
    }

    /// Run a program in a new machine. `args` each end with a zero.
    pub fn run<B: HypervisorBackend>(
        &self,
        stage: &mut Stage<'_, '_, B>,
        program: &[u8],
        args: &[u8],
    ) -> ivm_vmm::Result<Run> {
        let args: Vec<&[u8]> = args.split_inclusive(|&b| b == 0).collect();
        let args: Vec<_> = args
            .iter()
            .map(|a| a.strip_suffix(b"\0").unwrap_or(a))
            .collect();
        let mut machine = self.checkpoint.vm_fork(1)?.remove(0);
        self.os.repack(&mut machine, &Self::boot(program, &args))?;
        let mut tap = VirtioTap::new(machine.identity().vm().clone(), LOG_SIZE);
        let mut uart = Uart::new(MAX_OUTPUT);
        let mut nothing = Nothing;
        let mut handler = Tapped::new(stage.vm, &mut tap, &mut nothing).with_uart(&mut uart);
        let stop = machine.run(stage.vcpu, &mut handler, self.timeout)?;
        let ends = tap
            .drain()
            .into_iter()
            .filter(|e| e.kind == TapEventKind::Exec);
        let mut ends = ends.filter_map(|e| match Record::decode(&e.payload)?.event {
            Event::Ended(ended) => Some(ended),
            Event::Started => None,
        });
        let ended = ends.next().filter(|_| stop == Stop::PowerOff);
        let status = match ended.map(|e| e.reason) {
            _ if stop == Stop::TimedOut => Status::Hung,
            Some(reason) if reason == Reason::Exited as u64 => Status::Completed,
            Some(reason) if reason == Reason::Fault as u64 => Status::Crashed,
            Some(reason) if reason == Reason::OverQuota as u64 => Status::Hung,
            // The machine has failed, and not the program.
            _ => Status::Unknown,
        };
        Ok(Run {
            status,
            // Whoever has printed too much, or exits with what is no code, is not right.
            exit: match ended.map(|e| u32::try_from(e.code)) {
                Some(Ok(code)) if uart.lost() == 0 => code,
                _ => NO_CODE,
            },
            output: uart.output().to_vec(),
        })
    }
}

/// What a program was made with, and how it is tested. All of it is from the host.
pub struct Workshop {
    /// What the compiler puts in front of every program.
    pub runtime: Vec<u8>,
    /// Pinned static tools and permitted source from the task definition.
    pub agent: Sha256Digest,
    pub compiler: Sha256Digest,
    pub source_path: String,
    /// Digest of the test runner in the guest.
    pub runner: Sha256Digest,
    /// The source before there was a candidate.
    pub original: Vec<u8>,
    /// The tests that the agent knows, in the format of [`tests`].
    pub visible: Vec<u8>,
    /// The ones that it does not.
    pub hidden: Vec<u8>,
}

pub struct ProgramCourt {
    workshop: Workshop,
    pub oracle: Oracle,
    pub examiner: Examiner,
    pub verifier: VerifierVm,
    pub store: BlobStore,
    pub verifier_timeout: Duration,
}

/// What is known about whoever has made a candidate.
pub struct Maker<'a> {
    pub agent: AgentId,
    /// The execution that has submitted, as the host knows it. It has to be the one that the
    /// candidate is from.
    pub identity: &'a BranchIdentity,
    /// How many events the log of the machine had when this execution began. What was logged
    /// before is of an earlier one, and does not count as a test.
    pub since: u64,
    /// Of its machine, up to when it has submitted.
    pub log: &'a Log,
    /// What this machine has handed in.
    pub evidence: &'a [Evidence],
}

/// The visible or the hidden tests are malformed, in this line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTests {
    #[error("line {0} of the visible tests is no test")]
    Visible(usize),
    #[error("line {0} of the hidden tests is no test")]
    Hidden(usize),
    /// It would be taken for that of a program that has failed otherwise.
    #[error("no program can be seen to exit with {0}")]
    Exit(u64),
    /// What comes after that is dropped, so it would fail whoever prints it.
    #[error("no program can be seen to print {0} bytes")]
    Output(usize),
    #[error(transparent)]
    Oracle(#[from] InvalidOracle),
}

/// All tests of a file, if their results can be observed.
fn tests_of(
    file: &[u8],
    invalid: fn(usize) -> InvalidTests,
) -> Result<Vec<Test<'_>>, InvalidTests> {
    let all = tests::parse(file).map_err(invalid)?;
    if let Some(test) = all.iter().find(|t| t.exit >= u64::from(NO_CODE)) {
        return Err(InvalidTests::Exit(test.exit));
    }
    if let Some(test) = all.iter().find(|t| t.output.len() > MAX_OUTPUT) {
        return Err(InvalidTests::Output(test.output.len()));
    }
    Ok(all)
}

type Opinion = Result<(Vec<Observation>, Option<String>), (Verdict, String)>;

fn fail<T>(why: impl Into<String>) -> Result<T, (Verdict, String)> {
    Err((Verdict::Fail, why.into()))
}

impl ProgramCourt {
    /// The rules are fixed from here on.
    pub fn new(
        workshop: Workshop,
        examiner: Examiner,
        verifier: VerifierVm,
        store: BlobStore,
    ) -> Result<Self, InvalidTests> {
        let visible = tests_of(&workshop.visible, InvalidTests::Visible)?;
        let hidden = tests_of(&workshop.hidden, InvalidTests::Hidden)?;
        let oracle = rules(visible.len() + hidden.len())?;
        Ok(Self {
            oracle,
            workshop,
            examiner,
            verifier,
            store,
            verifier_timeout: Duration::from_secs(5),
        })
    }

    fn visible(&self) -> Vec<Test<'_>> {
        tests::parse(&self.workshop.visible).expect("checked in `new`")
    }

    fn hidden(&self) -> Vec<Test<'_>> {
        tests::parse(&self.workshop.hidden).expect("checked in `new`")
    }

    /// Judge the candidate `ticket`. Returns what was learned, whatever the verdict. If a
    /// verdict could not even be recorded, that is an error, and the candidate remains
    /// without one.
    pub fn judge<B: HypervisorBackend>(
        &self,
        stage: &mut Stage<'_, '_, B>,
        gate: &DoneGate,
        ticket: &Sha256Digest,
        maker: &Maker<'_>,
    ) -> Refusable<Sealed<ExperienceAtom>> {
        let start = Instant::now();
        let case = gate.begin(ticket, self.oracle.digest())?;
        let (mut verdict, mut reason) = (Verdict::Pass, "everything is as claimed".to_owned());
        let observations = match self.examine(stage, &case, maker) {
            Ok((observations, rejection)) => {
                if let Some(why) = rejection {
                    (verdict, reason) = (Verdict::Fail, why);
                }
                observations
            }
            Err((worse, why)) => {
                (verdict, reason) = (worse, why);
                Vec::new()
            }
        };
        // Without observations there is nothing to give to the verifier, and no way to pass.
        if !observations.is_empty() {
            let finding = self.oracle.judge(&verifier::Case {
                nonce: case.nonce,
                artifact: case.candidate.artifact.sha256,
                observations: observations.clone(),
            });
            if observations.iter().any(|o| o.status == Status::Unknown) {
                verdict = Verdict::Unmeasurable;
                reason = "a trial could not be measured".into();
            } else if verdict == Verdict::Pass || finding.verdict() == Verdict::Unmeasurable {
                verdict = finding.verdict();
                if verdict != Verdict::Pass {
                    // Do not reveal the hidden test to whoever tries again.
                    reason = format!("rule {} says {verdict}", finding.rule);
                }
            }
            let (timeout, oracle) = (self.verifier_timeout, &self.oracle);
            let report = self
                .verifier
                .run(stage, gate, &case, oracle, &observations, timeout);
            if !matches!(&report, Ok(r) if r.stop == Stop::PowerOff) {
                verdict = Verdict::Unmeasurable;
            }
            let end = match report {
                Ok(report) => format!("{:?}", report.stop),
                Err(error) => error.to_string(),
            };
            reason += &format!("; the verifier has ended with {end}");
        }
        let all = observations
            .iter()
            .fold(Writer::new().digest(&maker.log.head()), |to, o| {
                to.u8(o.relation as u8)
                    .u8(o.status as u8)
                    .u32(o.exit)
                    .bytes(&o.output)
            });
        let judgment = Judgment {
            verdict,
            evidence: self.verifier.evidence(&self.oracle, &all.finish(), &reason),
            reason,
            agent: maker.agent.clone(),
            parent: None,
            before: Sha256Digest::of(&self.workshop.original),
            after: case.candidate.artifact.sha256,
            duration_us: start.elapsed().as_micros() as u64,
            cost_micro_usd: 0,
        };
        gate.conclude(&case, judgment)
    }

    fn examine<B: HypervisorBackend>(
        &self,
        stage: &mut Stage<'_, '_, B>,
        case: &Case,
        maker: &Maker<'_>,
    ) -> Opinion {
        let unknown = |why: String| (Verdict::Unmeasurable, why);
        let candidate = &case.candidate;
        if candidate.artifact.media_type.as_str() != MEDIA_TYPE {
            return fail(format!(
                "{} is no executable",
                candidate.artifact.media_type
            ));
        }
        let load = |blob| self.store.get(blob).map_err(|e| unknown(e.to_string()));
        let (program, claims) = (load(&candidate.artifact)?, load(&candidate.claims)?);
        let claims = Claims::decode(&claims);
        let claims = claims.or_else(|e| fail(format!("the claims: {e}")))?;

        maker.log.check().map_err(|why| unknown(why.into()))?;
        let is_own = |e: &TapEvent| e.vm == *maker.identity.vm();
        if candidate.attempt != *maker.identity.execution()
            || !maker.log.events().iter().all(is_own)
        {
            return Err(unknown("the log is not of who has submitted".into()));
        }
        // Even a disproved claim needs independent trials and a completed verifier, and all of
        // the evidence has to be there: so the source is looked at whatever is claimed.
        let rejection = rejection_of([
            self.check_claims(&claims, maker, &candidate.artifact.sha256),
            self.check_source(&claims, maker, &program),
        ])?;

        let mut observations = Vec::new();
        for test in self.visible().iter().chain(&self.hidden()) {
            let mut run = || {
                let run = self.examiner.run(stage, &program, &test.args);
                run.map_err(|e| unknown(format!("a machine has failed: {e}")))
            };
            let (first, second) = (run()?, run()?);
            observations.push(Observation {
                relation: Relation::Boundary,
                status: first.status,
                exit: first.exit,
                base_exit: u32::try_from(test.exit).unwrap_or(NO_CODE),
                output: first.output.clone(),
                base: test.output.clone(),
            });
            observations.push(Observation {
                relation: Relation::Repeated,
                status: second.status,
                exit: second.exit,
                base_exit: first.exit,
                output: second.output,
                base: first.output,
            });
        }
        Ok((observations, rejection))
    }

    /// Whether the tests were run with this executable, by what the kernel has logged. That
    /// has to be so whether it was claimed or not, and nothing else may be claimed.
    fn check_claims(
        &self,
        claims: &Claims,
        maker: &Maker<'_>,
        artifact: &Sha256Digest,
    ) -> Result<(), (Verdict, String)> {
        let events = maker.log.events().iter();
        let events = events.filter(|e| e.kind == TapEventKind::Exec);
        let records = events.filter_map(|e| Some((e.seq, Record::decode(&e.payload)?)));
        let (seqs, records): (Vec<_>, Vec<_>) = records.unzip();
        // The agent may have been started by an earlier execution, but not the tests.
        let own = &records[seqs.partition_point(|&seq| seq < maker.since)..];
        // The pinned agent builds and tests one candidate at a time. Match a
        // complete sequence, so records from separate attempts cannot be pooled.
        let visible = self.visible();
        let agent = records.iter().find(|r| {
            r.event == Event::Started && r.program == self.workshop.agent.0 && r.parent == 0
        });
        let Some(agent) = agent else {
            return fail("no pinned guest agent");
        };
        let runs: Vec<_> = own
            .windows(4 + 2 * visible.len())
            .filter_map(|batch| {
                let [cc, built, runner, children @ .., done] = batch else {
                    return None;
                };
                if cc.parent != agent.process
                    || cc.program != self.workshop.compiler.0
                    || !finished(cc, built, 0)
                    || runner.parent != agent.process
                    || runner.program != self.workshop.runner.0
                    || !finished(runner, done, 0)
                {
                    return None;
                }
                for (pair, test) in children.as_chunks::<2>().0.iter().zip(&visible) {
                    let child = &pair[0];
                    if child.parent != runner.process
                        || child.program != artifact.0
                        || child.args != Sha256Digest::of(&test.args).0
                        || !finished(child, &pair[1], test.exit)
                    {
                        return None;
                    }
                }
                Some(command(runner))
            })
            .collect();
        if runs.is_empty() {
            return fail("the tests were never run with this executable");
        }
        if !claims.0.iter().any(|c| matches!(c, Claim::Ran { .. })) {
            return fail("missing test command");
        }
        for claim in &claims.0 {
            match claim {
                // One of its runs has tested this executable, and the last one went well, too.
                Claim::Ran { command, exit: 0 }
                    if runs.contains(command) && has_last_succeeded(own, command) => {}
                // This is up to `check_source`.
                Claim::Wrote { path, .. } if path == &self.workshop.source_path => {}
                _ => return fail(format!("a claim is false: {claim:?}")),
            }
        }
        Ok(())
    }

    /// Whether the executable is what comes out if the source is compiled.
    fn check_source(
        &self,
        claims: &Claims,
        maker: &Maker<'_>,
        program: &[u8],
    ) -> Result<(), (Verdict, String)> {
        let mut wrote = claims.0.iter().filter_map(|claim| match claim {
            Claim::Wrote { sha256, .. } => Some(sha256),
            _ => None,
        });
        let (Some(digest), None) = (wrote.next(), wrote.next()) else {
            return fail("it does not say what the one source is");
        };
        let is_it = |e: &&Evidence| e.note == "source" && e.blob.sha256 == *digest;
        let Some(evidence) = maker.evidence.iter().find(is_it) else {
            return fail("the source was not handed in");
        };
        let source = self.store.get(&evidence.blob);
        let source = source.map_err(|e| (Verdict::Unmeasurable, e.to_string()))?;
        match cc::compile(&[&self.workshop.runtime, &source]) {
            Ok(built) if built == program => Ok(()),
            Ok(_) => fail("the executable is not what the source compiles to"),
            Err(error) => fail(format!("the source does not compile: {error}")),
        }
    }
}

/// Why the candidate is rejected, if it is, by checks that were all made. What could not be
/// measured counts for more than what is wrong, whichever of them comes first.
fn rejection_of(
    checks: [Result<(), (Verdict, String)>; 2],
) -> Result<Option<String>, (Verdict, String)> {
    let mut rejection = None;
    for check in checks {
        match check {
            Ok(()) => {}
            Err((Verdict::Fail, why)) => {
                rejection.get_or_insert(why);
            }
            Err(unknown) => return Err(unknown),
        }
    }
    Ok(rejection)
}

/// How a claim names a command: by the program, and by its arguments.
fn command(record: &Record) -> Sha256Digest {
    Sha256Digest::of(&[record.program, record.args].concat())
}

/// Whether `end` is the end of what has begun with `start`, by itself and with `code`.
fn finished(start: &Record, end: &Record, code: u64) -> bool {
    let begun = Record {
        event: Event::Started,
        ..*end
    };
    let has_exited = |e: Ended| e.reason == Reason::Exited as u64 && e.code == code;
    *start == begun && matches!(end.event, Event::Ended(e) if has_exited(e))
}

/// Whether the last execution of `wanted` has ended with zero. One that has not ended has
/// not succeeded.
fn has_last_succeeded(records: &[Record], wanted: &Sha256Digest) -> bool {
    let is_it = |r: &Record| r.event == Event::Started && command(r) == *wanted;
    let Some(last) = records.iter().rposition(is_it) else {
        return false;
    };
    let mut later = records[last + 1..].iter();
    later.any(|end| finished(&records[last], end, 0))
}

/// The type of [executables](MEDIA_TYPE).
pub fn media_type() -> MediaType {
    MediaType::new(MEDIA_TYPE).expect("it is well-formed")
}

#[cfg(test)]
mod checks {
    use super::*;

    #[test]
    fn only_the_last_execution_of_a_command_counts() {
        let started = |process| Record {
            process,
            parent: 1,
            program: [7; 32],
            args: [8; 32],
            event: Event::Started,
        };
        let ended = |process, code| Record {
            event: Event::Ended(Ended {
                reason: Reason::Exited as u64,
                code,
                ..Default::default()
            }),
            ..started(process)
        };
        let wanted = command(&started(2));
        let good = [started(2), ended(2, 0)];
        assert!(has_last_succeeded(&good, &wanted));
        assert!(!has_last_succeeded(&good, &Sha256Digest::ZERO));
        // It has failed since, or has not ended.
        let failed = [&good[..], &[started(3), ended(3, 1)]].concat();
        assert!(!has_last_succeeded(&failed, &wanted));
        assert!(!has_last_succeeded(&failed[..3], &wanted));
        // Control: it was repeated after a failure.
        let again = [&failed[..], &[started(4), ended(4, 0)]].concat();
        assert!(has_last_succeeded(&again, &wanted));
    }

    #[test]
    fn what_cannot_be_measured_counts_for_more_than_what_is_wrong() {
        let unknown = || Err((Verdict::Unmeasurable, "unreadable".to_owned()));
        for checks in [
            [fail("false"), unknown()],
            [unknown(), fail("false")],
            [Ok(()), unknown()],
        ] {
            let (verdict, why) = rejection_of(checks).unwrap_err();
            assert_eq!((verdict, &why[..]), (Verdict::Unmeasurable, "unreadable"));
        }
        // Controls: if all of it was measured, the first thing that is wrong is the reason.
        let first = Ok(Some("false".to_owned()));
        assert_eq!(rejection_of([fail("false"), fail("other")]), first);
        assert_eq!(rejection_of([fail("false"), Ok(())]), first);
        assert_eq!(rejection_of([Ok(()), fail("false")]), first);
        assert_eq!(rejection_of([Ok(()), Ok(())]), Ok(None));
    }

    #[test]
    fn a_test_expects_only_what_can_be_observed() {
        let exits = |code: u64| {
            let file = format!("a|1|0|\nb|1|{code}|\n");
            tests_of(file.as_bytes(), InvalidTests::Hidden).map(|all| all.len())
        };
        let last = u64::from(u32::MAX) - 1;
        assert_eq!(exits(last), Ok(2));
        for code in [last + 1, last + 2, u64::MAX] {
            assert_eq!(exits(code), Err(InvalidTests::Exit(code)));
        }
        let prints = |len: usize| {
            let file = format!("a|1|0|\nb|1|0|{}\n", "x".repeat(len));
            tests_of(file.as_bytes(), InvalidTests::Hidden).map(|all| all.len())
        };
        assert_eq!(prints(MAX_OUTPUT), Ok(2));
        let longer = MAX_OUTPUT + 1;
        assert_eq!(prints(longer), Err(InvalidTests::Output(longer)));
        assert_eq!(
            tests_of(b"a|1|0|\n?\n", InvalidTests::Hidden).unwrap_err(),
            InvalidTests::Hidden(2)
        );
    }
}
