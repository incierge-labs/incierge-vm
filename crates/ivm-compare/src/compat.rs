// SPDX-License-Identifier: Apache-2.0
//! What only one of C and D can do: work for Linux on the custom kernel, and the reverse.
//!
//! Nothing is taken from a manual. Each kind of work is tried on both, in machines of the
//! same VMM: C is the same Linux as in the comparison, and D is `ivm-guest-os`, the kernel for
//! programs. Where it is a system call, a process of each executes `SVC #0` with the number
//! and arguments of Linux, and both say what has come back.

use std::path::Path;
use std::time::Duration;

use ivm_devices::{Uart, VirtioTap};
use ivm_vmm::{
    CancelHandle, Handler, Initramfs, KernelImage, LinuxGuest, LinuxImage, OsBoot, OsGuest, Stop,
    Tapped, Vm,
};
use serde::{Deserialize, Serialize};

use crate::{Parts, Result};

const PLENTY: Duration = Duration::from_secs(5);
const PROMPT: &[u8] = b"\n> ";
const RAM: usize = 128 << 20;
const LARGE_RAM: usize = 256 << 20;

/// Kinds of work, and who is to be able to do it: C, and D.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    pub work: String,
    /// What was done on both.
    pub how: String,
    pub on_c: Outcome,
    pub on_d: Outcome,
    /// What there is instead on the one that cannot do it.
    pub instead: String,
    /// What was expected before it was tried.
    pub expected: (bool, bool),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub works: bool,
    /// As the machine or the VMM has put it.
    pub said: String,
}

impl Attempt {
    pub fn is_as_expected(&self) -> bool {
        (self.on_c.works, self.on_d.works) == self.expected
    }

    /// Whether only one of them can do this.
    pub fn is_unsupported_somewhere(&self) -> bool {
        self.on_c.works != self.on_d.works
    }
}

/// System calls of Linux: what for, number and arguments, and what D has instead.
const CALLS: [(&str, &str, &str); 11] = [
    (
        "Copy a process (`clone` as `fork`)",
        "220 17",
        "`SPAWN` of a program with rights and a quota",
    ),
    ("Pipes (`pipe2`)", "59 b 0", "`IPC_SEND`, up to 256 bytes"),
    (
        "Sockets (`socket`, `AF_UNIX`)",
        "198 1 1 0",
        "tools of the host by grant; no network",
    ),
    (
        "Code that is generated at run time (`mmap`, writable and executable)",
        "222 0 4096 7 34 0 0",
        "nothing: no JIT compilers",
    ),
    (
        "Memory that processes share (`mmap`, shared)",
        "222 0 4096 3 33 0 0",
        "`IPC_SEND`",
    ),
    (
        "Signals (`rt_sigaction`)",
        "134 10 0 b 8",
        "`KILL`, `SUSPEND` and `RESUME` of children",
    ),
    (
        "Locks between threads (`futex`)",
        "98 b 1 1",
        "nothing: a process has one thread",
    ),
    (
        "Files without a name (`memfd_create`)",
        "279 b 0",
        "files in the workspace",
    ),
    ("Users (`getuid`)", "174", "rights of each process"),
    (
        "Debuggers (`ptrace`)",
        "117 0 0 0 0",
        "events in the log of the host",
    ),
    ("Which system it is (`uname`)", "160 b", "`ABI_INFO`"),
];

/// The registration is shared by the runner and the report reader.
struct Experiment {
    work: &'static str,
    how: String,
    instead: &'static str,
    expected: (bool, bool),
    /// Program and boot observations. System calls report signed raw results.
    messages: Option<(&'static str, &'static str)>,
}

const LINUX_EXIT: &str = "exit code 42 signal 0";
const WRONG_ABI: &str = "not executable";
const NATIVE_TIMEOUT: &str = "after Some(\"exec /native\"): TimedOut";
const NATIVE_OUTPUT: &str = "native";
const BOOTED: &str = "it has booted";
const TOO_LARGE: &str = "the OS cannot use so much RAM";

impl Experiment {
    fn record(self, on_c: Outcome, on_d: Outcome) -> Attempt {
        Attempt {
            work: self.work.into(),
            how: self.how,
            on_c,
            on_d,
            instead: self.instead.into(),
            expected: self.expected,
        }
    }
}

fn experiments() -> impl Iterator<Item = Experiment> {
    let programs = "the same ELF file is started on both";
    let controls = [
        Experiment {
            work: "A static program for Linux",
            how: programs.into(),
            instead: "programs have to be built for its ABI",
            expected: (true, false),
            messages: Some((LINUX_EXIT, WRONG_ABI)),
        },
        Experiment {
            work: "A program for the ABI of D",
            how: programs.into(),
            instead: "programs have to be built for Linux",
            expected: (false, true),
            messages: Some((NATIVE_TIMEOUT, NATIVE_OUTPUT)),
        },
        Experiment {
            work: "Its own process ID (control)",
            how: "`SVC #0` with the number of each: 172 on C, 9 on D".into(),
            instead: "",
            expected: (true, true),
            messages: None,
        },
    ];
    let syscalls = CALLS.into_iter().map(|(work, call, instead)| Experiment {
        work,
        how: format!("`SVC #0` on both: {call}"),
        instead,
        expected: (true, false),
        messages: None,
    });
    controls.into_iter().chain(syscalls).chain([Experiment {
        work: "A machine with 256 MiB of RAM",
        how: "both are booted with it".into(),
        instead: "up to 128 MiB for programs",
        expected: (true, false),
        messages: Some((BOOTED, TOO_LARGE)),
    }])
}

pub(crate) fn complete(rows: &[Attempt]) -> bool {
    let mut registered = experiments();
    for row in rows {
        let Some(spec) = registered.next() else {
            return false;
        };
        if row.work != spec.work
            || row.how != spec.how
            || row.instead != spec.instead
            || row.expected != spec.expected
            || !row.is_as_expected()
            || row.on_c.said.trim().is_empty()
            || row.on_d.said.trim().is_empty()
        {
            return false;
        }
        let observed = match spec.messages {
            Some((c, d)) => {
                observed_message(&row.on_c.said, c) && observed_message(&row.on_d.said, d)
            }
            None => [&row.on_c, &row.on_d]
                .into_iter()
                .all(|outcome| called(outcome.said.clone()).as_ref().ok() == Some(outcome)),
        };
        if !observed {
            return false;
        }
    }
    registered.next().is_none()
}

struct Until {
    cancel: CancelHandle,
    until: &'static [u8],
}

impl Handler for Until {
    fn sent(&mut self, output: &[u8]) {
        if output.ends_with(self.until) {
            self.cancel.cancel().expect("the vCPU is there");
        }
    }
}

/// Boot Linux with these files and this much RAM, give it `lines`, and return the answers.
fn on_linux(
    parts: &Parts,
    files: &[u8],
    ram_bytes: usize,
    lines: &[String],
) -> Result<Vec<String>> {
    let image = LinuxImage::parse(&std::fs::read(&parts.linux)?)?;
    let guest = LinuxGuest {
        image: &image,
        initramfs: files,
        command_line: "console=ttyS0 quiet loglevel=1 panic=-1",
        ram_bytes,
    };
    let mut vm = Vm::new()?;
    let entry = guest.load(&mut vm)?;
    let mut vcpu = entry.power_on(&vm)?;
    let mut machine = vcpu.checkpoint()?.vm_fork(1)?.remove(0);
    let mut answers = Vec::new();
    let mut seen = 0;
    for line in [None].into_iter().chain(lines.iter().map(Some)) {
        if let Some(line) = line {
            let board = machine.board_mut().ok_or("the machine has no board")?;
            board.send(format!("{line}\n").as_bytes())?;
        }
        let mut handler = Until {
            cancel: vcpu.cancel_handle(),
            until: PROMPT,
        };
        let stop = machine.run(&mut vcpu, &mut handler, PLENTY)?;
        let output = machine.board().map_or(&[][..], |b| b.output());
        let answer = String::from_utf8_lossy(&output[seen..]).into_owned();
        if stop != Stop::Canceled {
            return Err(format!("Linux has stopped after {line:?}: {stop:?}: {answer}").into());
        }
        seen = output.len();
        if line.is_some() {
            answers.push(tidy(answer.trim_end_matches("\n> ")));
        }
    }
    Ok(answers)
}

struct Nothing;
impl Handler for Nothing {}

/// Boot the custom OS into `program` with `args`, and return what it has printed.
fn on_custom(parts: &Parts, program: &Path, ram_bytes: usize, args: &[&str]) -> Result<String> {
    let image = KernelImage::parse(&std::fs::read(&parts.os)?)?;
    let boot = OsBoot::new("/bin/first", args).file("/bin/first", std::fs::read(program)?);
    let mut vm = Vm::new()?;
    let os = OsGuest::load(&image, &boot, ram_bytes, &mut vm)?;
    let mut vcpu = os.power_on(&vm)?;
    let mut machine = vcpu.checkpoint()?.vm_fork(1)?.remove(0);
    let mut tap = VirtioTap::new(machine.identity().vm().clone(), 1 << 12);
    let mut uart = Uart::new(64 << 10);
    let mut nothing = Nothing;
    let stop = {
        let mut tapped = Tapped::new(&vm, &mut tap, &mut nothing).with_uart(&mut uart);
        machine.run(&mut vcpu, &mut tapped, PLENTY)?
    };
    if stop != Stop::PowerOff {
        let said = tidy(&String::from_utf8_lossy(uart.output()));
        return Err(format!("{stop:?}: {said}").into());
    }
    Ok(tidy(&String::from_utf8_lossy(uart.output())))
}

fn tidy(text: &str) -> String {
    let lines: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    lines.join("; ")
}

/// Whether a call has returned something else than an error. A copy of the process says
/// something, too. If nothing was returned, or something that is no number, nobody knows.
fn called(said: String) -> Result<Outcome> {
    let results = said.split("; ").filter_map(|line| line.strip_prefix("raw"));
    let results: Option<Vec<i64>> = results
        .map(|result| result.strip_prefix(' ')?.parse().ok())
        .collect();
    let results = results.filter(|results| !results.is_empty());
    let results = results.ok_or_else(|| format!("the call has no result: {said:?}"))?;
    Ok(Outcome {
        works: results.iter().all(|&r| r >= 0),
        said,
    })
}

// The guest transcript is a sequence of lines joined by tidy. Only the
// registered errors have additional context from the OS or the VMM.
fn observed_message(said: &str, expected: &str) -> bool {
    match expected {
        NATIVE_TIMEOUT => {
            said == expected
                || said
                    .strip_prefix("Linux has stopped ")
                    .and_then(|s| s.strip_prefix(expected))
                    .is_some_and(|rest| rest.starts_with(": "))
        }
        TOO_LARGE => {
            said.strip_prefix("cannot boot the guest OS: ")
                .unwrap_or(said)
                == expected
        }
        WRONG_ABI => said
            .strip_prefix("Reset: ")
            .unwrap_or(said)
            .split("; ")
            .any(|line| {
                let line = line.strip_prefix("os: ").unwrap_or(line);
                line == expected
                    || line
                        .split_once(": ")
                        .is_some_and(|(reason, _)| reason == expected)
            }),
        "raw" => called(said.to_owned()).is_ok_and(|result| result.works),
        _ => said.split("; ").any(|line| line == expected),
    }
}

fn having(said: String, expected: &str) -> Outcome {
    Outcome {
        works: observed_message(&said, expected),
        said,
    }
}

/// Have the `refusal` that is known of this work count as an answer. Any other error says
/// nothing about what is supported, so there is no result then.
fn booted(result: Result<String>, expected: &str, refusal: &str) -> Result<Outcome> {
    match result {
        Ok(said) if observed_message(&said, expected) => Ok(Outcome { works: true, said }),
        Ok(said) if observed_message(&said, refusal) => Ok(Outcome { works: false, said }),
        Ok(said) => {
            let what = format!("neither {expected:?} nor {refusal:?} was said, but {said:?}");
            Err(what.into())
        }
        Err(e) if observed_message(&e.to_string(), refusal) => Ok(Outcome {
            works: false,
            said: e.to_string(),
        }),
        Err(e) => Err(e),
    }
}

pub fn measure(parts: &Parts) -> Result<Vec<Attempt>> {
    let init = std::fs::read(&parts.init)?;
    let files = Initramfs::new()
        .directory("dev")
        .directory("proc")
        .directory("sys")
        .file("init", 0o755, &init)
        .file("native", 0o755, &std::fs::read(&parts.probe)?)
        .finish();
    let mut lines: Vec<String> = ["exec /init", "raw 172"].map(Into::into).into();
    lines.extend(CALLS.map(|(_, call, _)| format!("raw {call}")));
    let mut answers = on_linux(parts, &files, RAM, &lines)?.into_iter();
    let mut next = || answers.next().unwrap_or_default();
    let small = 32 << 20;
    let custom = |line: &str| {
        let args: Vec<_> = line.split(' ').collect();
        on_custom(parts, &parts.probe, small, &args)
    };
    let mut registered = experiments();
    let mut row = |c, d| {
        registered
            .next()
            .map(|spec| spec.record(c, d))
            .ok_or("unregistered compatibility experiment")
    };
    let mut rows = vec![
        row(
            having(next(), LINUX_EXIT),
            booted(
                on_custom(parts, &parts.init, small, &["started"]),
                "raw",
                WRONG_ABI,
            )?,
        )?,
        row(
            // Its number for "exit" is something else on Linux, so it may never end.
            booted(
                on_linux(parts, &files, RAM, &["exec /native".into()]).map(|a| a.join("; ")),
                "exit code 0 signal 0",
                NATIVE_TIMEOUT,
            )?,
            having(custom("echo native")?, NATIVE_OUTPUT),
        )?,
        row(called(next())?, called(custom("raw 9")?)?)?,
    ];
    for (_, call, _) in CALLS {
        rows.push(row(
            called(next())?,
            called(custom(&format!("raw {call}"))?)?,
        )?);
    }
    // More than its table of frames has room for.
    on_linux(parts, &files, LARGE_RAM, &["recall".into()])?;
    rows.push(row(
        Outcome {
            works: true,
            said: BOOTED.into(),
        },
        booted(
            on_custom(parts, &parts.probe, LARGE_RAM, &["echo", "native"]),
            "native",
            TOO_LARGE,
        )?,
    )?);
    if registered.next().is_some() {
        return Err("missing compatibility experiment".into());
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_without_a_result_is_not_one_that_is_unsupported() {
        let works = |said: &str| called(said.into()).map(|outcome| outcome.works).ok();
        assert_eq!(works("booted; raw 0; raw 7"), Some(true));
        assert_eq!(works("booted; raw -1; code 0"), Some(false));
        for said in [
            "",
            "booted; code 0",
            "raw",
            "raw invalid",
            "raw 0; raw invalid",
        ] {
            assert_eq!(works(said), None, "{said:?}");
        }
    }

    #[test]
    fn program_output_must_be_a_whole_line() {
        assert!(having("booted; native; ended".into(), NATIVE_OUTPUT).works);
        assert!(having(LINUX_EXIT.into(), LINUX_EXIT).works);
        for text in ["cannot run native program", "native failed", "nonnative"] {
            assert!(!having(text.into(), NATIVE_OUTPUT).works);
            assert!(booted(Ok(text.into()), NATIVE_OUTPUT, TOO_LARGE).is_err());
        }
        assert!(!having(format!("unexpected {LINUX_EXIT}"), LINUX_EXIT).works);
        assert!(booted(Err("not executable elsewhere".into()), "raw", WRONG_ABI).is_err());
    }

    #[test]
    fn only_the_known_refusal_shows_that_something_is_unsupported() {
        let refused = || booted(Err("Reset: not executable".into()), "raw", "not executable");
        assert!(!refused().unwrap().works);
        assert!(
            booted(Ok("raw 1".into()), "raw", "not executable")
                .unwrap()
                .works
        );
        let said = booted(Ok("not executable".into()), "raw", "not executable");
        assert!(!said.unwrap().works);
        // It has ended without either, so nobody knows.
        for said in ["", "it has booted"] {
            assert!(
                booted(Ok(said.into()), "raw", "not executable").is_err(),
                "{said:?}"
            );
        }
        // The host was out of memory, for example.
        assert!(booted(Err("hv_vm_create: busy".into()), "raw", "not executable").is_err());
    }
}
