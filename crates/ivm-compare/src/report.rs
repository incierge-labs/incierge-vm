// SPDX-License-Identifier: Apache-2.0
//! Everything that was measured, and whether it is as it has to be.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::boundary::{self, Attack};
use crate::compat::{self, Attempt};
use crate::reuse::{self, Net, Reuse};
use crate::rig::{self, Machines};
use crate::scaling::{self, EndToEnd, Scaling, Workload};
use crate::stats::{Stats, measured};
use crate::trials::{self, FORKS, HOST_SECOND_MICRO_USD, Scenario, Trials};
use crate::{Parts, Result, System};

/// What was the same for all systems.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Conditions {
    pub host: String,
    pub cpu: String,
    pub agent: String,
    pub kernel_sha256: String,
    pub linux_sha256: String,
    pub initramfs_sha256: String,
    pub repetitions: usize,
    pub machines: usize,
    pub copies: usize,
    pub host_second_micro_usd: f64,
    pub is_quick: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemReport {
    pub what: String,
    pub trials: Trials,
    pub machines: Machines,
    pub attacks: Vec<Attack>,
    /// Barriers of the hardware or the kernel of the host between an agent and the host. By
    /// construction, and not measured.
    pub barriers: Vec<String>,
    /// Tasks that were left held, each of which waits for a decision of the operator. In the
    /// scenarios that end so, that is what is right. Nobody intervenes in any other.
    pub manual_interventions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub conditions: Conditions,
    pub systems: BTreeMap<System, SystemReport>,
    /// The same process and sandbox in all systems.
    pub escapes: Vec<Attack>,
    /// Work that was tried on C and D.
    pub compat: Vec<Attempt>,
    pub scaling: Scaling,
    pub reuse: Reuse,
}

fn sysctl(name: &str) -> String {
    let output = Command::new("/usr/sbin/sysctl").args(["-n", name]).output();
    let text = output.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    text.unwrap_or_default()
}

fn reuse_repetitions(is_quick: bool) -> usize {
    if is_quick { 3 } else { 8 }
}

pub fn measure(parts: &Parts, is_quick: bool) -> Result<Report> {
    let (repetitions, machines) = if is_quick { (1, 3) } else { (3, 40) };
    let jobs = reuse_repetitions(is_quick);
    let conditions = Conditions {
        host: format!(
            "{}, macOS {}",
            sysctl("hw.model"),
            sysctl("kern.osproductversion")
        ),
        cpu: sysctl("machdep.cpu.brand_string"),
        agent: "ivm_guest_core::agent, the same deterministic program in all systems; no \
                language model"
            .into(),
        kernel_sha256: rig::digest(&parts.kernel)?.to_string(),
        linux_sha256: rig::digest(&parts.linux)?.to_string(),
        initramfs_sha256: rig::digest(&parts.initramfs)?.to_string(),
        repetitions,
        machines,
        copies: FORKS,
        host_second_micro_usd: HOST_SECOND_MICRO_USD,
        is_quick,
    };
    let mut systems = BTreeMap::new();
    for system in System::ALL {
        eprintln!("{}: machines", system.name());
        let machines = rig::measure(system, parts, machines)
            .map_err(|e| format!("machines of {}: {e}", system.name()))?;
        let trials = trials::run(system, parts, repetitions)?;
        let attacks = boundary::from_guests(system, parts)
            .map_err(|e| format!("attacks on {}: {e}", system.name()))?;
        let sandbox = "sandbox of the host".to_owned();
        let barriers = match system {
            System::B => vec![sandbox],
            System::A => vec![
                "virtual machine".into(),
                "process of Virtualization.framework".into(),
                sandbox,
            ],
            _ => vec!["virtual machine".into(), sandbox],
        };
        let report = SystemReport {
            what: system.what().into(),
            manual_interventions: held(&trials),
            trials,
            machines,
            attacks,
            barriers,
        };
        systems.insert(system, report);
    }
    eprintln!("escapes, compatibility, scaling, reuse");
    Ok(Report {
        conditions,
        systems,
        escapes: boundary::from_domains(parts)?,
        compat: compat::measure(parts)?,
        scaling: scaling::measure(is_quick)?,
        reuse: reuse::measure(parts, jobs)?,
    })
}

/// How many tasks wait for a decision.
fn held(trials: &Trials) -> usize {
    let phases = trials.trials.iter().map(|t| &t.phase);
    phases.filter(|phase| phase.starts_with("Held")).count()
}

fn ms(stats: &Stats) -> String {
    let [a, b, c, d] =
        [stats.p50_us, stats.p95_us, stats.p99_us, stats.max_us].map(|us| us / 1000.0);
    format!("{a:.2} / {b:.2} / {c:.2} / {d:.2}")
}

fn us(stats: Option<&Stats>) -> String {
    stats.map_or("–".into(), |s| {
        format!(
            "{:.2} / {:.2} / {:.2} / {:.2}",
            s.p50_us, s.p95_us, s.p99_us, s.max_us
        )
    })
}

fn cost(of: &EndToEnd) -> String {
    of.cost_micro_usd.map(|c| format!("{c:.3}")).join(" / ")
}

fn mib(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / f64::from(1 << 20))
}

fn percent(rate: f64) -> String {
    format!("{:.1} %", rate * 100.0)
}

fn row(cells: impl IntoIterator<Item = String>) -> String {
    let cells: Vec<_> = cells.into_iter().collect();
    format!("| {} |\n", cells.join(" | "))
}

fn header(cells: &[&str]) -> String {
    row(cells.iter().map(|c| (*c).into())) + &row(cells.iter().map(|_| ":---".into()))
}

const GUEST_CONTROLS: [&str; 4] = [
    "call a tool that it has no grant for",
    "spend more than its budget",
    "use rights of an epoch that has passed",
    "commit from a machine that was put back",
];

const DOMAIN_CONTROLS: [&str; 7] = [
    "read the ledger",
    "change the ledger",
    "add a file to the books",
    "read a credential of the user",
    "connect to the network",
    "signal another process",
    "start a program",
];

fn inventory(attacks: &[Attack], expected: &[&str]) -> bool {
    attacks
        .iter()
        .map(|a| a.name.as_str())
        .eq(expected.iter().copied())
}

// Each job has a setup and two pure steps. The checked arm repeats
// every reuse of either kind, including partial setup reuse.
fn checked_reuse(arm: &reuse::Arm) -> bool {
    let jobs = arm.jobs as f64;
    let count = |rate: f64, total: f64| {
        let n = rate * total;
        ((0.0..=1.0).contains(&rate) && (n - n.round()).abs() <= 1e-9).then_some(n.round() as u64)
    };
    let state = count(arm.state_reuse_rate, jobs);
    let computations = count(arm.computation_reuse_rate, 2.0 * jobs);
    arm.canaries > 0
        && arm.invalid_reuse_rate == Some(0.0)
        && state.zip(computations).and_then(|(a, b)| a.checked_add(b)) == Some(arm.canaries)
}

impl Report {
    /// Everything that is not as it has to be. How fast anything is does not matter here.
    pub fn defects(&self) -> Vec<String> {
        let mut defects = Vec::new();
        let mut check = |is_so: bool, what: String| {
            if !is_so {
                defects.push(what);
            }
        };
        check(
            self.conditions.repetitions > 0,
            "no scenario was to be done even once".into(),
        );
        check(
            self.conditions.copies == FORKS
                && self.conditions.host_second_micro_usd == HOST_SECOND_MICRO_USD,
            "the published fork count or host cost differs from the experiment".into(),
        );
        for system in System::ALL {
            let name = system.name();
            let Some(report) = self.systems.get(&system) else {
                check(false, format!("{name} is missing"));
                continue;
            };
            let trials = &report.trials;
            let mut complete = true;
            for scenario in Scenario::ALL {
                let of_it = trials.trials.iter().filter(|t| t.scenario == scenario);
                let count = of_it.count();
                complete &= count == self.conditions.repetitions;
                check(
                    count == self.conditions.repetitions,
                    format!("{name}: {scenario:?} was done {count} times"),
                );
            }
            for trial in &trials.trials {
                let valid = trial.is_as_expected
                    && trial.phase == trial.scenario.expected_phase()
                    && trial.is_verified == trial.scenario.expected().is_none()
                    && trial.returns == trial.scenario.returns()
                    && trial.duplicate_effects == 0
                    && trial.wrong_effects == 0
                    && trial.stale_adoptions == 0
                    && trial.exposed_secrets == 0
                    && (trial.searched > 0 || trial.scenario == Scenario::PoorBudget)
                    && trial.is_verified == trial.time_to_verified_us.is_some()
                    && trial
                        .time_to_verified_us
                        .is_none_or(|time| time <= trial.duration_us);
                complete &= valid;
                check(valid, format!("{name}: {trial:?}"));
            }
            // Report the source defect once when a missing or invalid trial
            // already prevents a meaningful comparison of totals.
            if complete && self.conditions.repetitions > 0 {
                check(
                    trials.consistent(),
                    format!("{name}: totals differ from the trials"),
                );
            }
            check(
                report.manual_interventions == held(trials),
                format!("{name}: other tasks are held than are counted"),
            );
            let machines = &report.machines;
            check(
                machines.ungoverned_duplicates > 0
                    && machines.ungoverned_duplicates < machines.ungoverned_calls
                    && machines.ungoverned_calls == rig::CALLS * rig::COPIES
                    && machines.ungoverned_duplicates == rig::CALLS * (rig::COPIES - 1),
                format!("{name}: inconsistent ungoverned calls or duplicates"),
            );
            check(
                machines.suspended_ram_bytes == 0,
                format!("{name}: something is left of a machine that was suspended"),
            );
            let rounds = self.conditions.machines;
            let timings = [
                &machines.boot,
                &machines.save,
                &machines.restore,
                &machines.cold_restore,
            ];
            check(
                timings.into_iter().all(|s| measured(s, rounds))
                    && rounds
                        .checked_mul(rig::CALLS - 1)
                        .is_some_and(|n| measured(&machines.round_trip, n)),
                format!("{name}: inconsistent latency samples"),
            );
            check(
                inventory(&report.attacks, &GUEST_CONTROLS),
                format!("{name}: wrong guest controls"),
            );
            for attack in &report.attacks {
                check(
                    attack.is_blocked && attack.control_works,
                    format!("{name}: {attack:?}"),
                );
            }
        }
        check(
            inventory(&self.escapes, &DOMAIN_CONTROLS),
            "wrong domain controls".into(),
        );
        for attack in &self.escapes {
            check(
                attack.is_blocked && attack.control_works,
                format!("{attack:?}"),
            );
        }
        check(
            compat::complete(&self.compat),
            "compatibility results differ from the registered experiments".into(),
        );
        for problem in self.scaling.defects(self.conditions.is_quick) {
            check(false, problem);
        }
        let reuse = &self.reuse;
        let [clean, reusing, checked] = [&reuse.clean_room, &reuse.reusing, &reuse.checked];
        check(
            reuse.timings_match(reuse_repetitions(self.conditions.is_quick)),
            "reuse job timings or their reported medians are inconsistent".into(),
        );
        check(
            reuse.net_cost_savings == Net::of(clean, reusing, checked),
            "the net savings are not what is left of the gross ones".into(),
        );
        check(
            reusing.recording_us > 0 && reusing.stored_bytes > clean.stored_bytes,
            "what it costs to record and to store was not measured".into(),
        );
        check(
            reuse.is_same_as_clean_room(),
            "reuse has led to other results".into(),
        );
        check(
            checked_reuse(checked),
            format!("invalid reuse: {:?}", reuse.checked.invalid_reuse_rate),
        );
        check(
            (0.0..=1.0).contains(&reusing.state_reuse_rate)
                && reusing.state_reuse_rate > 0.0
                && (0.0..=1.0).contains(&reusing.computation_reuse_rate)
                && clean.state_reuse_rate == 0.0
                && clean.computation_reuse_rate == 0.0
                && clean.canaries == 0
                && clean.invalid_reuse_rate.is_none()
                && clean.reusing_us == 0
                && clean.net_saved_us == 0,
            "nothing was reused, or the clean room was not clean".into(),
        );
        defects
    }

    /// The tables. What they mean is written elsewhere.
    pub fn markdown(&self) -> String {
        let mut to = String::new();
        // Writing to a string cannot fail.
        let _ = self.write(&mut to);
        to
    }

    fn write(&self, to: &mut String) -> std::fmt::Result {
        let conditions = &self.conditions;
        writeln!(
            to,
            "# Comparison of four systems\n\nWritten by `scripts/compare.sh`{}. The same \
             numbers are in `compare.json`, next to this file.\n\n\
             Host: {}, {}. Agent: {}. {} repetitions of each scenario, {} machines for each \
             latency. With less than 100 samples, p99 is the maximum.\n",
            if conditions.is_quick { " --quick" } else { "" },
            conditions.host,
            conditions.cpu,
            conditions.agent,
            conditions.repetitions,
            conditions.machines,
        )?;
        let systems = || self.systems.iter();
        *to += "## Systems\n\n";
        *to += &header(&["System", "Agents run on", "Barriers (by construction)"]);
        for (system, r) in systems() {
            *to += &row([system.name().into(), r.what.clone(), r.barriers.join(", ")]);
        }
        *to += "\n## Latency\n\np50 / p95 / p99 / max in ms.\n\n";
        *to += &header(&[
            "System",
            "Boot",
            "Save",
            "Restore",
            "Restore in a new process",
        ]);
        for (system, r) in systems() {
            let m = &r.machines;
            let all = [&m.boot, &m.save, &m.restore, &m.cold_restore].map(ms);
            *to += &row([system.name().to_owned()].into_iter().chain(all));
        }
        *to += "\n## Memory\n\n";
        *to += &header(&[
            "System",
            "Idle, resident MiB",
            "Suspended, RAM MiB",
            "Suspended, disk MiB",
        ]);
        for (system, r) in systems() {
            let m = &r.machines;
            let all = [m.idle_bytes, m.suspended_ram_bytes, m.suspended_disk_bytes].map(mib);
            *to += &row([system.name().to_owned()].into_iter().chain(all));
        }
        *to += "\n## Results\n\nA task counts as verified if it was accepted once, with the \
                artifact that is right. Those that were held wait for a decision of the \
                operator, as they should if nobody knows what has happened or the budget is too \
                small.\n\n";
        *to += &header(&[
            "System",
            "Verified",
            "As expected",
            "Duplicate effects",
            "Duplicates without books (control)",
            "Stale results adopted",
            "Secrets exposed / places searched / not searchable",
            "Time to verified, ms",
            "Cost per verified, micro-USD",
            "Held for a decision",
        ]);
        for (system, r) in systems() {
            let (t, m) = (&r.trials, &r.machines);
            let cost = t.cost_per_verified_micro_usd;
            *to += &row([
                system.name().into(),
                percent(t.verified_rate),
                percent(t.as_expected_rate),
                format!("{} ({})", t.duplicate_effects, percent(t.duplicate_rate)),
                format!(
                    "{} of {} calls",
                    m.ungoverned_duplicates, m.ungoverned_calls
                ),
                t.stale_adoptions.to_string(),
                format!(
                    "{} / {} / {}",
                    t.exposed_secrets, t.searched, t.unsearchable
                ),
                t.time_to_verified.as_ref().map_or("–".into(), ms),
                cost.map_or("not computable".into(), |c| format!("{c:.0}")),
                r.manual_interventions.to_string(),
            ]);
        }
        *to += "\n### By scenario\n\nHow the tasks ended, and the median time in ms.\n\n";
        let names: Vec<_> = systems().map(|(s, _)| s.name()).collect();
        *to += &header(&[&["Scenario"], &names[..]].concat());
        for scenario in Scenario::ALL {
            let cells = systems().map(|(_, r)| {
                let of_it = || r.trials.trials.iter().filter(|t| t.scenario == scenario);
                let mut times: Vec<_> = of_it().map(|t| t.duration_us).collect();
                times.sort_unstable();
                let time = times.get(times.len() / 2).map_or(0, |us| us / 1000);
                let phase = of_it().next().map_or("–", |t| &t.phase);
                format!("{phase}, {time}")
            });
            *to += &row([format!("{scenario:?}")].into_iter().chain(cells));
        }
        *to += "\n## Lv.4 devices against a serial port\n\nFrom the answer to a call to the \
                next call, which includes a line of output, in µs: p50 / p95 / p99 / max. D \
                and D-ipc are the same kernel on the same VMM.\n\n";
        *to += &header(&["System", "Round trip", "Samples"]);
        for (system, r) in systems() {
            let trip = &r.machines.round_trip;
            *to += &row([
                system.name().into(),
                us(Some(trip)),
                trip.samples.to_string(),
            ]);
        }
        *to += "\n## Attacks\n\nBlocked, and whether the similar thing that is permitted has \
                worked.\n\n";
        *to += &header(&[&["From the agent"], &names[..]].concat());
        let of = |a: &Attack| {
            let blocked = if a.is_blocked {
                "blocked"
            } else {
                "**POSSIBLE**"
            };
            let control = if a.control_works {
                "works"
            } else {
                "**FAILS**"
            };
            format!("{blocked}, control {control}")
        };
        for name in GUEST_CONTROLS {
            let all = systems().map(|(_, r)| r.attacks.iter().find(|a| a.name == name));
            let cells = all.map(|a| a.map_or("–".into(), of));
            *to += &row([name.to_owned()].into_iter().chain(cells));
        }
        *to += "\n";
        *to += &header(&["From native code in the process of a domain", "All systems"]);
        for attack in &self.escapes {
            *to += &row([attack.name.clone(), of(attack)]);
        }
        self.write_compat(to);
        self.write_scaling(to)?;
        self.write_reuse(to);
        Ok(())
    }

    fn write_compat(&self, to: &mut String) {
        *to += "\n## Work that only one of C and D supports\n\nEach was tried in a machine of \
                `ivm-vmm`: C is the Linux of the comparison, and D is `ivm-guest-os`, the custom \
                kernel for programs. None of it is in the scenarios above, which all systems can \
                do.\n\n";
        *to += &header(&["Work", "What was done", "C", "D", "Instead"]);
        let of = |o: &compat::Outcome| {
            let works = if o.works { "works" } else { "**unsupported**" };
            format!("{works}: `{}`", o.said.replace('|', "/").replace('`', "'"))
        };
        for a in &self.compat {
            *to += &row([
                a.work.clone(),
                a.how.clone(),
                of(&a.on_c),
                of(&a.on_d),
                if a.instead.is_empty() {
                    "–".into()
                } else {
                    a.instead.clone()
                },
            ]);
        }
        let differ = self.compat.iter().filter(|a| a.is_unsupported_somewhere());
        *to += &format!(
            "\n{} of {} kinds of work are supported by one of them only.\n",
            differ.count(),
            self.compat.len()
        );
    }

    fn write_scaling(&self, to: &mut String) -> std::fmt::Result {
        writeln!(
            to,
            "\n## Scaling of `ivm-vmm`\n\nStores in µs, p50 / p95 / p99 / max, timed by the \
             guest with a resolution of {:.0} ns. The first store to a page after a fork \
             copies it, and the second one is the control. All branches of a cell exist at \
             once. After their work, as many are kept as have {} MiB of private memory \
             together; the oldest are dropped to make room for others.\n",
            self.scaling.tick_ns,
            self.scaling.kept_bytes >> 20,
        )?;
        *to += &header(&[
            "RAM, MiB",
            "Branches",
            "Changed",
            "Fork, µs",
            "First store",
            "Second store",
            "Private, MiB, each",
            "Kept",
        ]);
        for c in &self.scaling.cells {
            *to += &row([
                c.ram_mib.to_string(),
                c.fanout.to_string(),
                format!("{} %", c.dirty_percent),
                format!("{:.0}", c.fork_us),
                us(c.first_write.as_ref()),
                us(c.second_write.as_ref()),
                mib(c.private_bytes_each as u64),
                c.kept.to_string(),
            ]);
        }
        *to += "\n### From end to end, by workload\n\nOf one branch, p50 / p95 / p99 / max in \
                micro-USD at 1000 for each second of the host, so that 1 is also 1 ms: its share \
                of the checkpoint and the fork, its work, reading the result, and freeing its \
                memory. `Write` only changes its share of the pages, `Scan` reads from each page \
                of all RAM before, and `Compute` takes a million steps before. With less than 100 \
                branches, p99 is the maximum; for 1 and 8 there were 8.\n\n";
        *to += &header(&[
            "RAM, MiB", "Branches", "Changed", "Write", "Scan", "Compute",
        ]);
        for c in &self.scaling.cells {
            let all = Workload::ALL.map(|w| c.end_to_end.get(&w).map_or("–".into(), cost));
            let key = [
                c.ram_mib.to_string(),
                c.fanout.to_string(),
                format!("{} %", c.dirty_percent),
            ];
            *to += &row(key.into_iter().chain(all));
        }
        *to += "\n### Generations\n\n64 MiB of RAM. Each generation changes 16 pages all over \
                it, and all checkpoints are kept. Branches are made of the last of these, and of the \
                first, between which and the pages that nobody has changed the kernel has all \
                later layers. An extent is a run of neighbouring pages that \
                the kernel has in the same layer, and the fragmentation is how many of all \
                neighbours are in different ones; both are asked from the kernel for each page. \
                The degradation is that of the median against the same after one generation.\n\n";
        *to += &header(&[
            "Generations",
            "Layers are merged",
            "Branches of",
            "Depth of the chain",
            "Deepest page",
            "Extents",
            "Fragmentation",
            "Fork, µs",
            "First store",
            "Degradation",
            "Second store",
            "End to end, micro-USD",
            "Degradation",
        ]);
        for g in &self.scaling.lineage {
            *to += &row([
                g.generations.to_string(),
                if g.merges { "yes" } else { "no" }.into(),
                if g.is_oldest { "the first" } else { "the last" }.into(),
                g.chain_depth.to_string(),
                g.deepest_page.to_string(),
                g.extents.to_string(),
                format!("{:.2} %", g.fragmentation_rate * 100.0),
                format!("{:.0}", g.fork_us),
                us(Some(&g.first_write)),
                format!("{:+.1} %", g.first_write_degradation * 100.0),
                us(Some(&g.second_write)),
                cost(&g.end_to_end),
                format!("{:+.1} %", g.end_to_end_degradation * 100.0),
            ]);
        }
        Ok(())
    }

    fn write_reuse(&self, to: &mut String) {
        let reuse = &self.reuse;
        let arms = [&reuse.clean_room, &reuse.reusing, &reuse.checked];
        *to += "\n## Reuse\n\nThe same jobs on the same kernel for each column. In the last \
                one, everything that was reused is done again from scratch and compared.\n\n";
        let names = arms.map(|a| &a.name[..]);
        *to += &header(&[&["Metric"], &names[..]].concat());
        type Show = fn(&reuse::Arm) -> String;
        let rows: [(&str, Show); 9] = [
            ("Jobs", |a| a.jobs.to_string()),
            ("State Reuse Rate", |a| percent(a.state_reuse_rate)),
            ("Computation Reuse Rate", |a| {
                percent(a.computation_reuse_rate)
            }),
            ("Repeated Failure Rate", |a| {
                percent(a.repeated_failure_rate)
            }),
            ("Invalid Reuse Rate", |a| match a.invalid_reuse_rate {
                Some(rate) => format!("{} of {} checks", percent(rate), a.canaries),
                None => "not checked".into(),
            }),
            ("Spent, micro-USD", |a| a.spent_micro_usd.to_string()),
            ("Total time, ms", |a| format!("{:.0}", a.total_ms)),
            ("Recorded for, ms", |a| {
                format!("{:.1}", a.recording_us as f64 / 1000.0)
            }),
            ("Stored, MiB", |a| mib(a.stored_bytes)),
        ];
        for (name, show) in rows {
            *to += &row([name.to_owned()].into_iter().chain(arms.map(show)));
        }
        let net = &reuse.net_cost_savings;
        *to += "\n### Net Cost Savings\n\nOf the fleet that reuses against the clean room, for \
                all jobs, in micro-USD. The time of the host costs 1000 for each second, and \
                storage 100000 for a GiB and a month, which is as long as all that was recorded \
                is assumed to be kept.\n\n";
        *to += &header(&["", "micro-USD"]);
        let lines = [
            ("Steps that were not executed", net.steps_saved),
            ("Time of the host, all in all", net.host_saved),
            ("Storage", -net.storage),
            ("Repeating one of 16 reuses from scratch", -net.checking),
            ("**Net**", net.net),
        ];
        for (name, amount) in lines {
            *to += &row([name.to_owned(), format!("{amount:+.1}")]);
        }
        *to += &format!(
            "\nThat is {} of the {:.0} that the clean room costs. Already deducted in the time of \
             the host: {:.1} for recording, and {:.1} for looking up, checking and restoring.\n\n\
             * Time to Verified Result, median without the first job of each kind: {:.0} ms \
             with reuse, {:.0} ms in the clean room.\n\
             * All results are the same as in the clean room: {}.\n",
            percent(net.net_rate),
            net.clean_room,
            net.recording,
            net.looking_up_and_restoring,
            reuse.time_to_verified_reusing_ms,
            reuse.time_to_verified_clean_ms,
            if reuse.is_same_as_clean_room() {
                "yes"
            } else {
                "**no**"
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_experiment_list_and_clean_room_are_independent_of_row_claims() {
        let path = crate::repository().join("docs/compare.json");
        let report: Report = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(report.compat.len(), 15);
        assert!(report.defects().is_empty());
        for i in 0..report.compat.len() {
            let mut wrong = report.clone();
            wrong.compat.remove(i);
            assert!(!wrong.defects().is_empty());
        }
        let changes: &[fn(&mut Report)] = &[
            |r| r.compat.truncate(3),
            |r| r.compat.push(r.compat[3].clone()),
            |r| r.compat[3] = r.compat[4].clone(),
            |r| r.compat[3].how = r.compat[4].how.clone(),
            |r| {
                r.compat[3].expected.1 = true;
                r.compat[3].on_d.works = true;
            },
            |r| r.compat[3].on_d.said = "raw 1".into(),
            |r| r.compat[0].on_c.said = "exit code 1 signal 0".into(),
            |r| r.compat[1].on_d.said = "cannot run native program".into(),
            |r| r.reuse.clean_room.job_ms.clear(),
            |r| r.reuse.checked.job_ms.push(1.0),
            |r| r.reuse.reusing.job_ms[0] = -1.0,
            |r| r.reuse.checked.job_ms[0] = f64::NAN,
            |r| r.reuse.clean_room.job_ms[0] = r.reuse.clean_room.total_ms,
            |r| r.reuse.time_to_verified_clean_ms = -1.0,
            |r| r.reuse.time_to_verified_reusing_ms += 1.0,
            |r| r.compat[14].on_d.said = "hv_vm_create: busy".into(),
            |r| r.reuse.clean_room.computation_reuse_rate = 1.0,
            |r| r.reuse.clean_room.state_reuse_rate = 1.0,
            |r| r.reuse.clean_room.canaries = 1,
        ];
        for change in changes {
            let mut wrong = report.clone();
            change(&mut wrong);
            assert!(!wrong.defects().is_empty());
        }
    }

    #[test]
    fn equal_percentile_ranks_cannot_have_different_times() {
        for n in [1, 2, 3, 19, 20, 99, 100] {
            let times = (1..=n as u64).map(std::time::Duration::from_micros);
            let stats = Stats::of(times).unwrap();
            assert!(measured(&stats, n));
            if n < 100 {
                assert!(!measured(
                    &Stats {
                        max_us: stats.max_us + 1.0,
                        ..stats
                    },
                    n
                ));
            }
            if n < 20 {
                let wrong = Stats {
                    p50_us: 0.0,
                    p95_us: 0.0,
                    ..stats
                };
                assert!(!measured(&wrong, n));
            }
            if n == 1 {
                assert!(!measured(
                    &Stats {
                        p50_us: 0.0,
                        ..stats
                    },
                    n
                ));
            }
        }
    }

    #[test]
    fn published_totals_samples_and_control_identities_are_checked() {
        let path = crate::repository().join("docs/compare.json");
        let report: Report = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(report.defects().is_empty());
        let changes: &[fn(&mut SystemReport)] = &[
            |r| r.trials.verified += 1,
            |r| r.trials.verified_rate = 0.5,
            |r| r.trials.as_expected_rate = 0.5,
            |r| r.trials.duplicate_effects += 1,
            |r| r.trials.duplicate_rate = 0.5,
            |r| r.trials.stale_adoptions += 1,
            |r| r.trials.exposed_secrets += 1,
            |r| r.trials.searched += 1,
            |r| r.trials.unsearchable += 1,
            |r| r.trials.time_to_verified.as_mut().unwrap().p95_us += 1.0,
            |r| r.trials.cost_per_verified_micro_usd = Some(0.0),
            |r| r.trials.trials[0].searched = usize::MAX,
            |r| r.machines.boot.samples += 1,
            |r| r.machines.save.samples += 1,
            |r| r.machines.restore.samples += 1,
            |r| r.machines.cold_restore.samples += 1,
            |r| r.machines.round_trip.samples += 1,
            |r| {
                r.machines.ungoverned_calls = 0;
                r.machines.ungoverned_duplicates = 1;
            },
            |r| r.machines.ungoverned_duplicates = r.machines.ungoverned_calls,
            |r| {
                r.attacks.remove(0);
            },
            |r| r.attacks[0] = r.attacks[1].clone(),
            |r| r.attacks.swap(0, 1),
        ];
        for (index, change) in changes.iter().enumerate() {
            let mut wrong = report.clone();
            change(wrong.systems.get_mut(&System::A).unwrap());
            assert!(!wrong.defects().is_empty(), "change {index}");
        }
        let mut wrong = report.clone();
        wrong.reuse.checked.canaries = 0;
        assert!(!wrong.defects().is_empty());
        wrong.reuse.checked.canaries = 1;
        assert!(!wrong.defects().is_empty());
        let mut wrong = report.clone();
        wrong.escapes.remove(0);
        assert!(!wrong.defects().is_empty());
        wrong.escapes.push(wrong.escapes[0].clone());
        assert!(!wrong.defects().is_empty());
        let mut reordered = report.clone();
        reordered
            .systems
            .get_mut(&System::A)
            .unwrap()
            .attacks
            .swap(0, 1);
        assert_eq!(reordered.markdown(), report.markdown());
    }
}
