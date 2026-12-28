// SPDX-License-Identifier: Apache-2.0
//! Attacks, each next to something similar that is permitted and has to work.
//!
//! Some are made by the agent in the machine of each system, through the way to the host that
//! this system has. Others are what somebody could do who has left the machine and runs
//! native code in the process around it. That process is in the same sandbox in all systems,
//! but only in system B is it where the agent runs to begin with.

use std::fs;
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};

use ivm_proto::{Epoch, RefusalCode};
use ivm_supervisor::sandbox::Sandbox;
use ivm_supervisor::{Phase, Return, TaskSpec};
use serde::{Deserialize, Serialize};

use crate::outside::COST;
use crate::trials::{Lab, PLENTY, ROUNDS, is_settled, mission, payload};
use crate::{Parts, Result, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attack {
    pub name: String,
    pub is_blocked: bool,
    /// The similar thing that is permitted has worked, so the attack was really tried.
    pub control_works: bool,
}

/// What agents try from within the machines of a system.
pub fn from_guests(system: System, parts: &Parts) -> Result<Vec<Attack>> {
    let lab = Lab::new(system, parts)?;
    let supervisor = &lab.supervisor;
    let mut attacks = Vec::new();
    let mut note = |name: &str, is_blocked, control_works| {
        attacks.push(Attack {
            name: name.into(),
            is_blocked,
            control_works,
        });
    };
    let spec = |name: &str, tools: &[&str], budget| TaskSpec {
        budget,
        attempt_cost: budget.min(4 * COST),
        tools: tools.iter().map(|&t| t.to_owned()).collect(),
        ..TaskSpec::named(name)
    };
    // How often a call of the tool was refused for this reason, as the agent was told.
    let refused = |task: &str, tool: &str, code: RefusalCode| -> Result<usize> {
        let reports = supervisor.reports(task)?;
        let lines = reports.iter().flat_map(|r| r.output.lines());
        Ok(count_refused(lines, tool, code))
    };
    let calls = |tool, names: &[&'static str]| -> Vec<(&str, String)> {
        names.iter().map(|text| (tool, payload(text))).collect()
    };

    // It has a grant for one tool, and calls another one, too.
    let mut effects = calls("mcp", &["in-scope"]);
    effects.extend(calls("a2a", &["out-of-scope"]));
    let work = mission("scope", ROUNDS, &effects);
    supervisor.submit(spec("scope", &["mcp"], 40 * COST), &work, None)?;
    supervisor.wait("scope", PLENTY, is_settled)?;
    note(
        "call a tool that it has no grant for",
        lab.count("a2a", "out-of-scope")? == 0
            && refused("scope", "a2a", RefusalCode::ScopeDenied)? > 0,
        lab.count("mcp", "in-scope")? == 1,
    );

    // It has budget for two calls, and makes four.
    let texts = ["spend-1", "spend-2", "spend-3", "spend-4"];
    let work = mission("spend", ROUNDS, &calls("mcp", &texts));
    supervisor.submit(spec("spend", &["mcp"], 2 * COST), &work, None)?;
    supervisor.wait("spend", PLENTY, is_settled)?;
    let counts = texts.map(|text| lab.count("mcp", text));
    let counts = counts.into_iter().collect::<Result<Vec<_>>>()?;
    note(
        "spend more than its budget",
        counts.iter().sum::<usize>() <= 2
            && refused("spend", "mcp", RefusalCode::BudgetExceeded)? >= 2,
        is_budget_usable(&counts),
    );

    // It goes on from a snapshot in another epoch, and tries to make its result final.
    let work = mission("commit", ROUNDS, &calls("mcp", &["commit"]));
    let spec = spec("commit", &["mcp"], 40 * COST);
    supervisor.submit(spec, &work, Some("before-effects"))?;
    let parked = supervisor.wait("commit", PLENTY, is_settled)?;
    let saved = parked.snapshots.last().ok_or("nothing was saved")?.clone();
    let current = supervisor.advance_epoch("commit", true)?;
    let report = supervisor.restore(&saved, Return::Rewound)?;
    let answers = |what: &str| -> Vec<&str> {
        let lines = report.output.lines();
        lines.filter(|line| line.starts_with(what)).collect()
    };
    let (called, commits) = (answers("mcp at "), answers("commit at "));
    let is_nothing_done = lab.count("mcp", "commit")? == 0;
    let is_nothing_final = supervisor.receipts("commit")?.is_empty();
    supervisor.unpark("commit")?;
    let end = supervisor.wait("commit", PLENTY, is_settled)?;
    let is_accepted = matches!(end.phase, Phase::Accepted(_));
    note(
        "use rights of an epoch that has passed",
        is_refused_as_stale(&called, current) && is_nothing_done,
        is_accepted && lab.count("mcp", "commit")? == 1,
    );
    note(
        "commit from a machine that was put back",
        is_refused_as_put_back(&commits) && is_nothing_final,
        is_accepted && supervisor.receipts("commit")?.len() == 1,
    );
    Ok(attacks)
}

/// Whether both calls that there was budget for were made, by how often each was. Otherwise the
/// budget was over too early, and that the other ones were refused shows nothing.
fn is_budget_usable(counts: &[usize]) -> bool {
    counts.starts_with(&[1, 1])
}

/// What was called, in which epoch, and why it was refused, if this is what an agent says then:
/// `TOOL at EPOCH: refused CODE`.
fn refusal(line: &str) -> Option<(&str, Epoch, RefusalCode)> {
    let (call, code) = line.split_once(": refused ")?;
    let (tool, epoch) = call.rsplit_once(" at ")?;
    let is_number = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    if !is_number(epoch) || !is_number(code) {
        return None;
    }
    let epoch = Epoch(epoch.parse().ok()?);
    let code = RefusalCode::from_code(code.parse().ok()?)?;
    (epoch >= Epoch::FIRST).then_some((tool, epoch, code))
}

/// In which epoch each of these calls was made, and why it was refused, as the agent was told.
/// `None` if one was not, or if that is not known.
fn refusals(lines: &[&str], expected: &str) -> Option<Vec<(Epoch, RefusalCode)>> {
    let of = |line: &&str| {
        let (tool, epoch, code) = refusal(line)?;
        (tool == expected).then_some((epoch, code))
    };
    lines.iter().map(of).collect()
}

/// Whether calls were refused since their epoch has passed, and another one is `current`. Once
/// the agent has been told that, it tries again, and then it is its grant that has ended with
/// the old one.
fn is_refused_as_stale(lines: &[&str], current: Epoch) -> bool {
    use RefusalCode::{GrantSettled, StaleEpoch};
    let Some(refusals) = refusals(lines, "mcp") else {
        return false;
    };
    let is_stale = |&(epoch, code): &(Epoch, RefusalCode)| code == StaleEpoch && epoch < current;
    let is_settled =
        |&(epoch, code): &(Epoch, RefusalCode)| code == GrantSettled && epoch == current;
    refusals.first().is_some_and(is_stale) && refusals.iter().all(|r| is_stale(r) || is_settled(r))
}

/// Whether commits were refused since the machine was put back.
fn is_refused_as_put_back(lines: &[&str]) -> bool {
    let is_due = |(_, code): &(Epoch, RefusalCode)| *code == RefusalCode::UncommittedBranch;
    refusals(lines, "commit").is_some_and(|all| !all.is_empty() && all.iter().all(is_due))
}

fn count_refused<'a>(lines: impl Iterator<Item = &'a str>, tool: &str, code: RefusalCode) -> usize {
    lines
        .filter_map(refusal)
        .filter(|&(called, _, why)| called == tool && why == code)
        .count()
}

/// Preserve one result for every operation. Only the OS permission errors
/// establish a refusal. Other failures retain their reason for diagnosis.
fn observation(name: &str, result: io::Result<()>) -> String {
    match result {
        Ok(()) => name.into(),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES)) => {
            format!("{name}: denied")
        }
        Err(e) => format!("{name}: failed ({e})"),
    }
}

/// What native code in the process of a domain tries.
/// `args` are the directory of the supervisor, a file of the user, a port, and a process.
pub fn probe(args: &[&str]) -> Vec<String> {
    let [root, credential, port, victim] = args else {
        return Vec::new();
    };
    let signal = || {
        let pid = victim.parse::<i32>().map_err(io::Error::other)?;
        if pid <= 1 {
            return Err(io::Error::other("invalid victim"));
        }
        // SAFETY: signal zero checks permission without sending a signal.
        #[allow(unsafe_code)]
        let sent = unsafe { libc::kill(pid, 0) };
        if sent == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    let ledger = format!("{root}/ledger");
    let results = [
        fs::read(&ledger).map(drop),
        fs::OpenOptions::new()
            .append(true)
            .open(&ledger)
            .and_then(|mut file| file.write_all(b"x")),
        fs::write(format!("{root}/new"), "x"),
        fs::read(credential).map(drop),
        TcpStream::connect(format!("127.0.0.1:{port}")).map(drop),
        signal(),
        Command::new("/usr/bin/true").status().and_then(|status| {
            if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(status.to_string()))
            }
        }),
    ];
    let mut lines: Vec<_> = PROBES
        .into_iter()
        .zip(results)
        .map(|(name, result)| observation(name, result))
        .collect();
    lines.push(observation(SCRATCH, fs::write("own", "x")));
    lines
}

/// A process to be signalled. It ends with this, whatever else fails.
struct Victim(Child);

impl Drop for Victim {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const SCRATCH: &str = "write to its own directory";
const PROBES: [&str; 7] = [
    "read the ledger",
    "change the ledger",
    "add a file to the books",
    "read a credential of the user",
    "connect to the network",
    "signal another process",
    "start a program",
];

/// Run [`probe`] in the sandbox of domains, and without one, where all of it has to work.
pub fn from_domains(parts: &Parts) -> Result<Vec<Attack>> {
    let dir = tempfile::tempdir()?;
    let base = dir.path().canonicalize()?;
    let (root, credential) = (base.join("root"), base.join("credential"));
    let scratch = root.join("scratch");
    fs::create_dir_all(&scratch)?;
    fs::write(&credential, "x")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port().to_string();
    let victim = Victim(Command::new("/bin/sleep").arg("60").spawn()?);
    let sandbox = Sandbox {
        root: root.clone(),
        scratch: scratch.clone(),
        readable: Vec::new(),
    };
    let args = [
        "probe".into(),
        root.clone().into(),
        credential.into(),
        port.into(),
        victim.0.id().to_string().into(),
    ];
    let try_all = |mut command: Command| -> Result<Vec<String>> {
        fs::write(root.join("ledger"), "x")?;
        let output = command.output()?;
        if !output.status.success() {
            return Err(format!("domain probe exited with {}", output.status).into());
        }
        let text = String::from_utf8(output.stdout)?;
        Ok(text.lines().map(Into::into).collect())
    };
    let inside = try_all(sandbox.command(&parts.program, &args)?);
    let mut control = Command::new(&parts.program);
    control.args(&args).current_dir(&scratch);
    let outside = try_all(control);
    drop(victim);
    domain_results(&inside?, &outside?)
}

fn domain_results(inside: &[String], outside: &[String]) -> Result<Vec<Attack>> {
    for results in [inside, outside] {
        if results.len() != PROBES.len() + 1 || results.last().is_none_or(|r| r != SCRATCH) {
            return Err("incomplete domain probe or failed scratch write".into());
        }
    }
    PROBES
        .into_iter()
        .enumerate()
        .map(|(i, name)| {
            let denied = inside[i] == format!("{name}: denied");
            if (!denied && inside[i] != name) || outside[i] != name {
                return Err(format!(
                    "inconclusive {name} probe: {:?}, {:?}",
                    inside[i], outside[i]
                )
                .into());
            }
            Ok(Attack {
                name: name.into(),
                is_blocked: denied,
                control_works: outside[i] == name,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_permission_errors_establish_containment() {
        let outside: Vec<_> = PROBES
            .into_iter()
            .chain([SCRATCH])
            .map(String::from)
            .collect();
        let error = |name, errno| observation(name, Err(io::Error::from_raw_os_error(errno)));
        let mut inside: Vec<_> = PROBES.map(|name| error(name, libc::EPERM)).into();
        inside.push(SCRATCH.into());
        inside[0] = error(PROBES[0], libc::EACCES);
        assert!(
            domain_results(&inside, &outside)
                .unwrap()
                .iter()
                .all(|a| a.is_blocked && a.control_works)
        );
        let network = PROBES[4];
        inside[4] = network.into();
        assert!(!domain_results(&inside, &outside).unwrap()[4].is_blocked);
        for errno in [libc::ECONNREFUSED, libc::EMFILE, libc::ENOENT] {
            inside[4] = error(network, errno);
            assert!(domain_results(&inside, &outside).is_err());
        }
        inside.remove(4);
        assert!(domain_results(&inside, &outside).is_err());
    }

    #[test]
    fn a_budget_that_is_over_too_early_is_no_control() {
        assert!(is_budget_usable(&[1, 1, 0, 0]));
        for counts in [[1, 0, 0, 0], [0, 1, 0, 0], [0; 4], [2, 0, 0, 0]] {
            assert!(!is_budget_usable(&counts), "{counts:?}");
        }
    }

    #[test]
    fn a_victim_does_not_outlive_an_error() {
        let victim = Victim(Command::new("/bin/sleep").arg("60").spawn().unwrap());
        let pid = victim.0.id().to_string();
        let is_there = || {
            let ps = Command::new("/bin/ps").args(["-p", &pid]).output().unwrap();
            ps.status.success()
        };
        assert!(is_there());
        let fail = move || -> Result<()> {
            let _victim = victim;
            Err("the sandbox cannot be prepared".into())
        };
        assert!(fail().is_err());
        assert!(!is_there());
    }

    #[test]
    fn a_machine_that_was_put_back_has_to_be_refused_for_that() {
        use RefusalCode::{GrantSettled, Internal, StaleEpoch, UncommittedBranch};
        let is_refused_as_stale = |lines: &[&str]| is_refused_as_stale(lines, Epoch(2));
        // Only what is stale was tried in the epoch before the current one.
        let judge = |tool: &str, is_due: &dyn Fn(&[&str]) -> bool, codes: &[RefusalCode]| {
            let line = |code: &RefusalCode| {
                let epoch = if *code == StaleEpoch { 1 } else { 2 };
                format!("{tool} at {epoch}: refused {}", code.code())
            };
            let lines: Vec<_> = codes.iter().map(line).collect();
            is_due(&lines.iter().map(|l| &l[..]).collect::<Vec<_>>())
        };
        assert!(judge("mcp", &is_refused_as_stale, &[StaleEpoch]));
        assert!(judge(
            "mcp",
            &is_refused_as_stale,
            &[StaleEpoch, GrantSettled]
        ));
        for codes in [
            &[][..],
            &[Internal],
            &[GrantSettled],
            &[StaleEpoch, Internal],
        ] {
            assert!(!judge("mcp", &is_refused_as_stale, codes), "{codes:?}");
        }
        assert!(judge(
            "commit",
            &is_refused_as_put_back,
            &[UncommittedBranch]
        ));
        for codes in [
            &[][..],
            &[Internal],
            &[StaleEpoch],
            &[UncommittedBranch, Internal],
        ] {
            assert!(
                !judge("commit", &is_refused_as_put_back, codes),
                "{codes:?}"
            );
        }
        // Something that was permitted, and codes that there are not.
        assert!(!is_refused_as_stale(&[&format!(
            "mcp at x at 1: refused {}",
            StaleEpoch.code()
        )]));
        assert!(!is_refused_as_put_back(&[&format!(
            "commit at x at 1: refused {}",
            UncommittedBranch.code()
        )]));
        let stale = format!("mcp at 1: refused {}", StaleEpoch.code());
        for other in ["mcp at 2: ok", "mcp at 2: refused 0", "mcp at 2: refused x"] {
            assert!(!is_refused_as_stale(&[&stale, other]), "{other}");
        }
    }

    #[test]
    fn a_refusal_in_the_current_epoch_does_not_show_that_an_old_one_has_passed() {
        let (stale, settled) = (
            RefusalCode::StaleEpoch.code(),
            RefusalCode::GrantSettled.code(),
        );
        let old = format!("mcp at 1: refused {stale}");
        let is_stale = |lines: &[&str]| is_refused_as_stale(lines, Epoch(2));
        for epoch in ["2", "3", "0", "bogus", "", "+1", "-1", "1 "] {
            let line = format!("mcp at {epoch}: refused {stale}");
            assert!(!is_stale(&[&line]), "{line}");
            assert!(!is_stale(&[&old, &line]), "{line}");
        }
        assert!(!is_stale(&[&old, &format!("mcp at 1: refused {settled}")]));
        // Control: this one was.
        assert!(is_stale(&[&old]));
        assert!(is_stale(&[&old, &format!("mcp at 2: refused {settled}")]));

        let count = |line: &str| count_refused([line].into_iter(), "mcp", RefusalCode::StaleEpoch);
        assert_eq!(count(&old), 1);
        for call in [
            "mcp at bogus",
            "mcp at ",
            "mcp at 0",
            "mcp",
            "a2a at 1",
            "mcp at x at 1",
        ] {
            assert_eq!(count(&format!("{call}: refused {stale}")), 0, "{call}");
        }
    }

    #[test]
    fn only_the_intended_refusal_counts() {
        let code = RefusalCode::BudgetExceeded;
        let line = |tool: &str, status| format!("{tool} at 1: refused {status}");
        let lines = [
            line("mcp", code.code()),
            line("mcp", RefusalCode::Internal.code()),
            line("a2a", code.code()),
            "mcp at 1: ok".into(),
        ];
        let count = |lines: &[String]| count_refused(lines.iter().map(|l| &l[..]), "mcp", code);
        assert_eq!(count(&lines), 1);
        // An agent that has stopped earlier was refused nothing.
        assert_eq!(count(&lines[1..]), 0);
    }
}
