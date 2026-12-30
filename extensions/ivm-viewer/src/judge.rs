// SPDX-License-Identifier: Apache-2.0
//! What the viewer works out from the record to help a person decide. The pages mark
//! all of this as the viewer's reading, apart from what `ivm` itself has recorded.

use crate::integrity::Health;
use crate::model::{Atom, Attempt, Blob, Conditions, FileChange, Model, Task, changes, is_cache};
use crate::store::is_digest;
use serde_json::{Value, json};

/// One condition that is not what it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    pub what: String,
    pub then: String,
    pub now: String,
}

/// Whether what was learned under some conditions still applies under others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fit {
    /// This is the task that it was learned in.
    Origin,
    Holds,
    /// The conditions agree, but `ivm` offers experience only to the same owner and worker.
    OtherWorker,
    Drifted(Vec<Difference>),
    OtherObjective,
    /// The conditions of one side were not recorded, or can no longer be read.
    Unknown,
}

fn short(sha: &str) -> String {
    sha.get(..12).unwrap_or(sha).to_owned()
}

/// Deltas are always in source, target order. Preserve nulls and numeric values.
pub fn delta(a: &Conditions, b: &Conditions) -> Value {
    let mut diff = json!({});
    for (key, left, right) in [
        ("objective", json!(a.objective), json!(b.objective)),
        ("assumptions_digest", json!(a.digest), json!(b.digest)),
        ("tool_scopes", json!(a.scopes), json!(b.scopes)),
        (
            "reversibility",
            json!(a.reversibility),
            json!(b.reversibility),
        ),
    ] {
        if left != right {
            diff[key] = json!([left, right]);
        }
    }
    for constraints in [&a.constraints, &b.constraints] {
        for (key, _) in constraints.as_object().into_iter().flatten() {
            if a.constraints.get(key) != b.constraints.get(key) {
                diff["constraints"][key] = json!([a.constraints[key], b.constraints[key]]);
            }
        }
    }
    if let (Some(x), Some(y)) = (&a.files, &b.files) {
        for (path, _) in changes(x, y) {
            diff["files"][&path] = json!([x.get(&path), y.get(&path)]);
        }
    }
    diff
}

pub fn authority(a: &Conditions, b: &Conditions) -> bool {
    !a.owner.is_empty() && !a.agent.is_empty() && a.owner == b.owner && a.agent == b.agent
}

pub fn compare(a: &Conditions, b: &Conditions) -> Fit {
    if a.objective != b.objective {
        return Fit::OtherObjective;
    }
    let diff = delta(a, b);
    let mut found = Vec::new();
    let mut note = |what: String, values: &Value| {
        let display = |v: &Value| {
            v.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| v.to_string())
        };
        found.push(Difference {
            what,
            then: display(&values[0]),
            now: display(&values[1]),
        });
    };
    for (key, v) in diff.as_object().into_iter().flatten() {
        if let Some(fields) = v.as_object() {
            for (name, pair) in fields {
                note(format!("{key} · {name}"), pair);
            }
        } else {
            note(key.clone(), v);
        }
    }
    if !found.is_empty() {
        return Fit::Drifted(found);
    }
    if !a
        .digest
        .as_ref()
        .is_some_and(|d| is_digest(d) && d.bytes().any(|b| b != b'0'))
        || a.files.is_none()
        || b.files.is_none()
        || a.objective.is_empty()
        || !a.constraints.is_object()
        || !b.constraints.is_object()
    {
        return Fit::Unknown;
    }
    if authority(a, b) {
        Fit::Holds
    } else {
        Fit::OtherWorker
    }
}
impl Model {
    pub fn fit(&self, atom: &Atom, task: &Task) -> Fit {
        if atom.task == task.id {
            return Fit::Origin;
        }
        let first = self.executions.iter().find(|e| e.task == task.id);
        let (Some(then), Some(now)) = (self.execution(&atom.execution), first) else {
            let objective = self.task(&atom.task).map(|t| &t.objective);
            return if objective != Some(&task.objective) {
                Fit::OtherObjective
            } else {
                Fit::Unknown
            };
        };
        if atom.assumptions != then.conditions.digest || atom.worker != then.agent {
            return Fit::Unknown;
        }
        compare(&then.conditions, &now.conditions)
    }

    pub fn attempt_of(&self, atom: &Atom) -> Option<&Attempt> {
        self.attempts
            .iter()
            .find(|a| a.atom.as_ref() == Some(&atom.id))
    }

    /// Evidence for this result that cannot be relied on any more.
    pub fn doubts<'a>(&self, attempt: &'a Attempt) -> Vec<&'a Blob> {
        attempt
            .evidence
            .iter()
            .filter(|b| b.health.is_alarming())
            .collect()
    }

    pub fn is_solved(&self, objective: &str) -> bool {
        self.tasks
            .iter()
            .any(|t| t.objective == objective && t.accepted.is_some())
    }

    /// The failed command that speaks about this attempt. The last one that ran does, if
    /// it failed. If it ended normally, an earlier failure still counts as long as the
    /// files were the same: printing a file proves nothing about a test.
    pub fn telling(&self, a: &Attempt) -> Option<usize> {
        let failed = |i: &usize| {
            self.events[*i].timed_out || self.events[*i].exit_code.is_some_and(|c| c != 0)
        };
        a.run
            .filter(failed)
            .or(a.warned)
            .or(a.earlier_run.filter(|i| a.run.is_none() && failed(i)))
    }

    /// What that command has printed, in its own words.
    pub fn symptoms(&self, attempt: &Attempt) -> Vec<String> {
        let Some(event) = self.telling(attempt).map(|i| &self.events[i]) else {
            return attempt
                .host
                .as_deref()
                .filter(|s| s.contains("AssertionError") || s.contains("error: "))
                .map(key_lines)
                .unwrap_or_default();
        };
        ["stdout", "stderr"]
            .iter()
            .filter_map(|role| event.blob(role))
            .filter(|b| b.health.is_sound())
            .filter_map(|b| self.store.as_ref()?.text(&b.sha256))
            .map(|t| key_lines(&t))
            .find(|lines| !lines.is_empty())
            .unwrap_or_default()
    }

    /// Why this result was not accepted, in one sentence.
    pub fn cause(&self, a: &Attempt) -> String {
        let host = a.host.as_deref().unwrap_or("");
        let host_failed = host.starts_with("exit status: 1") || host == "exit status: 1";
        match (a.verdict.as_deref(), &a.court) {
            (None, _) => "It was submitted, and nobody has judged it.".into(),
            (Some("unmeasurable"), _) => {
                "It could not be judged. That is neither a pass nor a fail.".into()
            }
            (Some("pass"), _) => "The Court and the host verifier both passed it.".into(),
            (Some(_), Some(f)) if f.verdict == "pass" && host_failed => {
                "The Court’s own trials passed, but the host verifier vetoed the result.".into()
            }
            (Some(_), Some(f)) if f.verdict == "fail" => crate::wire::explain(f).into(),
            (Some(_), Some(_)) => "It was rejected.".into(),
            (Some(_), None) => "It was rejected. What the Court said can no longer be read.".into(),
        }
    }

    /// The accepted attempt to compare a failed one with. The same task comes first.
    pub fn counterpart(&self, failed: &Attempt) -> Option<&Attempt> {
        let objective = &self.task(&failed.task)?.objective;
        let accepted = || self.attempts.iter().filter(|a| a.accepted);
        accepted().find(|a| a.task == failed.task).or_else(|| {
            accepted().find(|a| {
                self.task(&a.task)
                    .is_some_and(|t| &t.objective == objective)
            })
        })
    }
}

/// The lines in which test runners say what went wrong.
pub fn key_lines(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found: Vec<String> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("E  "))
        .take(3)
        .map(|l| l.trim().to_owned())
        .collect();
    if found.is_empty() {
        for (i, _) in lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains("panicked at"))
            .take(2)
        {
            found.extend(
                lines[i + 1..]
                    .iter()
                    .take_while(|l| !l.is_empty() && !l.starts_with("note:"))
                    .take(3)
                    .map(|l| l.trim().to_owned()),
            );
        }
    }
    // What was expected belongs into the same sentence.
    let mut joined: Vec<String> = Vec::new();
    for line in found {
        match joined.last_mut() {
            Some(last) if line.starts_with("left: ") || line.starts_with("right: ") => {
                *last = format!("{last}, {line}");
            }
            _ => joined.push(line),
        }
    }
    let mut found = joined;
    if found.is_empty() {
        found = lines
            .iter()
            .filter(|l| l.starts_with("error") || l.contains("Error:"))
            .take(3)
            .map(|l| l.trim().to_owned())
            .collect();
    }
    if found.is_empty() {
        let last = lines.iter().rev().filter(|l| !l.trim().is_empty()).take(2);
        found = last.map(|l| l.trim().to_owned()).collect();
        found.reverse();
    }
    found
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    Same,
    Gone,
    New,
}

/// Compare two texts line by line. `None` if that would take too long to be worth it.
pub fn diff<'a>(a: &'a str, b: &'a str) -> Option<Vec<(Line, &'a str)>> {
    let (a, b): (Vec<_>, Vec<_>) = (a.lines().collect(), b.lines().collect());
    let start = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let end = a[start..]
        .iter()
        .rev()
        .zip(b[start..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (x, y) = (&a[start..a.len() - end], &b[start..b.len() - end]);
    if x.len().saturating_mul(y.len()) > 4_000_000 {
        return None;
    }
    let width = y.len() + 1;
    let mut best = vec![0u32; (x.len() + 1) * width];
    for i in (0..x.len()).rev() {
        for j in (0..y.len()).rev() {
            best[i * width + j] = if x[i] == y[j] {
                best[(i + 1) * width + j + 1] + 1
            } else {
                best[(i + 1) * width + j].max(best[i * width + j + 1])
            };
        }
    }
    let mut out: Vec<_> = a[..start].iter().map(|l| (Line::Same, *l)).collect();
    let (mut i, mut j) = (0, 0);
    while i < x.len() || j < y.len() {
        if i < x.len() && j < y.len() && x[i] == y[j] {
            out.push((Line::Same, x[i]));
            (i, j) = (i + 1, j + 1);
        } else if i < x.len()
            && (j == y.len() || best[(i + 1) * width + j] >= best[i * width + j + 1])
        {
            out.push((Line::Gone, x[i]));
            i += 1;
        } else {
            out.push((Line::New, y[j]));
            j += 1;
        }
    }
    out.extend(a[a.len() - end..].iter().map(|l| (Line::Same, *l)));
    Some(out)
}

/// Something that waits for a person, with what is known and what can be done.
#[derive(Debug, Clone)]
pub struct Decision {
    pub id: String,
    pub kind: &'static str,
    pub question: String,
    pub facts: Vec<String>,
    pub choices: Vec<Choice>,
}

#[derive(Debug, Clone)]
pub struct Choice {
    pub label: String,
    pub means: String,
    /// To be run by a person. The viewer itself changes nothing.
    pub command: Option<String>,
    /// A place in these pages, and what to call it.
    pub look: Option<(String, String)>,
}

fn choice(label: &str, means: impl Into<String>) -> Choice {
    Choice {
        label: label.into(),
        means: means.into(),
        command: None,
        look: None,
    }
}

impl Choice {
    fn run(mut self, command: String) -> Self {
        self.command = Some(command);
        self
    }
    fn look(mut self, href: String, name: &str) -> Self {
        self.look = Some((href, name.into()));
        self
    }
}

/// Quote for a POSIX shell.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

pub fn count(n: usize, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    }
}

impl Model {
    /// The most urgent first. Nothing is asked that the record already answers.
    pub fn decisions(&self) -> Vec<Decision> {
        let mut all = Vec::new();
        self.ask_about_the_logs(&mut all);
        self.ask_about_stops(&mut all);
        self.ask_about_evidence(&mut all);
        self.ask_about_open_work(&mut all);
        self.ask_about_budget(&mut all);
        all
    }

    fn ask_about_the_logs(&self, all: &mut Vec<Decision>) {
        let mut facts = Vec::new();
        facts.extend(self.spine.broken.clone());
        facts.extend(self.budget.chain.broken.clone());
        if self.spine.torn > 0 || self.budget.chain.torn > 0 {
            facts.push("An unfinished record needs another reading.".into());
        }
        if self.anchor_missing {
            facts.push(
                "The execution log names a payment that the budget ledger does not have.".into(),
            );
        }
        if facts.is_empty() {
            return;
        }
        facts.push("Only what comes before the break is shown on these pages.".into());
        all.push(Decision {
            id: "log".into(),
            kind: "integrity",
            question: "Can this ledger still be trusted?".into(),
            facts,
            choices: vec![
                choice("Have ivm check it", "Checks the chains and signatures.")
                    .run(format!("ivm doctor {}", quoted(&self.ledger))),
                choice(
                    "Go back to a backup",
                    "Only one whose root digest you have noted elsewhere.",
                ),
            ],
        });
    }

    fn ask_about_stops(&self, all: &mut Vec<Decision>) {
        if let Some((reason, by)) = &self.kill_switch {
            all.push(Decision {
                id: "kill".into(),
                kind: "stop",
                question: "Everything is stopped. May work go on?".into(),
                facts: vec![format!("{by} engaged the kill switch: {reason}")],
                choices: vec![
                    choice("Release it", "New commands are permitted again.").run(format!(
                        "ivm operator SOCKET {} kill.release '{{}}'",
                        quoted(&self.ledger)
                    )),
                    choice(
                        "Leave it engaged",
                        "Nothing runs until somebody releases it.",
                    ),
                ],
            });
        }
        for t in self.tasks.iter().filter(|t| t.state == "held") {
            let mut facts = vec![format!("Reason given: {}", t.reason)];
            if !t.options.is_empty() {
                let options = t.options.join(", ").replace('_', " ");
                facts.push(format!("ivm suggests: {options}."));
            }
            all.push(Decision {
                id: format!("held-{}", t.id),
                kind: "held",
                question: format!("{} is on hold. How should it go on?", t.id),
                facts,
                choices: vec![
                    choice(
                        "Read its story first",
                        "What it has tried, and where it stopped.",
                    )
                    .look(format!("#task-{}", t.id), "Open the task"),
                    choice("Give it up", "Its unspent budget goes back.").run(format!(
                        "ivm call SOCKET task.cancel {}",
                        quoted(&json!({"task": t.id, "reason": "decided by a person"}).to_string())
                    )),
                ],
            });
        }
    }

    fn ask_about_evidence(&self, all: &mut Vec<Decision>) {
        for (i, a) in self.attempts.iter().enumerate() {
            let doubts = self.doubts(a);
            if doubts.is_empty() {
                continue;
            }
            let mut facts: Vec<String> = doubts.iter().map(|b| damage(b)).collect();
            let verdict = a.verdict.as_deref().unwrap_or("not given");
            facts.push(format!(
                "The verdict itself, {verdict}, stands in the log{}.",
                if self.spine.broken.is_none() {
                    ", whose chain is intact"
                } else {
                    ""
                }
            ));
            all.push(Decision {
                id: format!("evidence-{i}"),
                kind: "integrity",
                question: format!("Do you still accept the evidence for {}?", a.task),
                facts,
                choices: vec![
                    choice("Do not build on it", "Treat the result as unproven, and leave it out of reuse.")
                        .look(format!("#attempt-{i}"), "See the evidence"),
                    choice("Restore the record", "Take the body back from a backup. Its digest must match."),
                    choice("Check who signed the logs", "This verifies the signatures of the logs. It does not read the bodies, so it can call this ledger healthy in spite of the damage.")
                        .run(format!("ivm doctor {}", quoted(&self.ledger))),
                    choice("Judge it again", "Register the objective anew, and have it verified."),
                ],
            });
        }
        let judged: Vec<&str> = self
            .attempts
            .iter()
            .flat_map(|a| self.doubts(a))
            .map(|b| b.sha256.as_str())
            .collect();
        let mut others: Vec<(&str, &Blob)> = self
            .references()
            .filter(|(_, _, b)| b.health.is_alarming() && !judged.contains(&b.sha256.as_str()))
            .map(|(_, t, b)| (t, b))
            .collect();
        others.sort_by_key(|(_, b)| &b.sha256);
        others.dedup_by_key(|(_, b)| &b.sha256);
        if !others.is_empty() {
            let mut facts: Vec<String> = others
                .iter()
                .take(4)
                .map(|(t, b)| format!("{t}: {}", damage(b)))
                .collect();
            if others.len() > 4 {
                facts.push(format!("And {} more.", others.len() - 4));
            }
            all.push(Decision {
                id: "bodies".into(),
                kind: "integrity",
                question: format!(
                    "{} cannot be relied on. Do you need {}?",
                    count(others.len(), "recorded body", "recorded bodies"),
                    if others.len() == 1 { "it" } else { "them" }
                ),
                facts,
                choices: vec![
                    choice("See which", "Each is listed with what was found.")
                        .look("#evidence".into(), "Open the evidence"),
                ],
            });
        }
    }

    fn ask_about_open_work(&self, all: &mut Vec<Decision>) {
        for t in &self.tasks {
            let passed = self
                .attempts
                .iter()
                .find(|a| a.task == t.id && a.verdict.as_deref() == Some("pass"));
            if t.is_final() || t.accepted.is_some() {
                continue;
            }
            if let Some(a) = passed.filter(|a| {
                self.execution(&a.execution)
                    .is_some_and(|e| e.may_commit && !e.ended && e.epoch == t.epoch)
            }) {
                all.push(Decision {
                    id: format!("commit-{}", t.id),
                    kind: "open",
                    question: format!("{} has passed. Should it be committed?", t.id),
                    facts: vec![format!(
                        "Submission {} passed, and nobody has committed it.",
                        short(&a.artifact)
                    )],
                    choices: vec![
                        choice("Review it", "The comparison shows what changed.")
                            .look(format!("#task-{}", t.id), "Open the task"),
                    ],
                });
            }
            let waiting = self
                .handoffs
                .iter()
                .find(|h| h.task == t.id && self.execution(&h.successor).is_none());
            if let Some(h) = waiting.filter(|_| t.state == "queued") {
                all.push(Decision {
                    id: format!("handoff-{}", t.id),
                    kind: "open",
                    question: format!("{} has not picked up {} yet. Wait?", h.to, t.id),
                    facts: vec![format!("{} handed it over: {}", h.from, h.summary)],
                    choices: vec![
                        choice(
                            "Ask the successor to claim it",
                            "Only the named successor can.",
                        )
                        .run(format!(
                            "ivm call SOCKET task.claim {} --reuse-mode resume",
                            quoted(&json!({"task": t.id}).to_string())
                        )),
                    ],
                });
            }
        }
    }

    fn ask_about_budget(&self, all: &mut Vec<Decision>) {
        for g in self.budget.grants.iter().filter(|g| !g.settled) {
            let used = g.spent + g.reserved;
            if g.cap == 0
                || u128::from(used) * 5 < u128::from(g.cap) * 4
                || !self.tasks.iter().any(|t| !t.is_final() && t.grant == g.jti)
            {
                continue;
            }
            all.push(Decision {
                id: format!("grant-{}", g.jti),
                kind: "budget",
                question: format!("{} is nearly used up. Extend it?", g.jti),
                facts: vec![format!(
                    "{} spent and {} set aside, of {} micro-dollars.",
                    g.spent, g.reserved, g.cap
                )],
                choices: vec![
                    choice(
                        "Issue another grant",
                        "A grant cannot be raised, only followed by another.",
                    )
                    .look("#budget".into(), "See the budget"),
                    choice("Let it run out", "Work that needs more is refused."),
                ],
            });
        }
    }
}

/// What exactly is wrong with a body.
pub fn damage(b: &Blob) -> String {
    let name = role(&b.role);
    let size = b
        .recorded_bytes
        .map_or_else(String::new, |n| format!(" of {n} bytes"));
    match &b.health {
        Health::Corrupt { sha256, bytes } => format!(
            "{name} is corrupted. The log names a body{size} with digest {}…, but {bytes} bytes with digest {}… are on the disk.",
            short(&b.sha256),
            short(sha256)
        ),
        Health::Missing => format!(
            "{name} is missing. The log names a body{size} with digest {}…, and no record says that it was removed.",
            short(&b.sha256)
        ),
        Health::Pruned(seq) => format!("{name} was let go on purpose, by the signed record {seq}."),
        Health::Unreadable(why) => {
            format!("{name} could not be read: {why}. Whether it is intact is unknown.")
        }
        Health::Empty => format!("{name} was measured, and is empty."),
        Health::Verified { bytes } => format!("{name} is intact: {bytes} bytes."),
    }
}

/// What the parts of a flight record are, for somebody who has not seen one before.
pub fn role(role: &str) -> &str {
    match role {
        "court" => "The Court’s record",
        "verdict" => "The sealed verdict sheet",
        "verifier" => "The host verifier’s answer",
        "submission" => "The submitted original",
        "source" => "The submitted file",
        "stdout" => "Standard output",
        "stderr" => "Standard error",
        "exit_code" => "The exit code",
        "diff" => "The workspace diff",
        "tree" => "The file list",
        "prompt" => "The brief",
        "unmeasurable" => "The list of what was withheld",
        r if r.starts_with("file/") => "A workspace file",
        _ => "A body",
    }
}

/// Changes to the work itself, and how many files tools have left behind besides.
pub fn split_changes(attempt: &Attempt) -> (Vec<&(String, FileChange)>, usize) {
    let (cache, work): (Vec<_>, Vec<_>) = attempt.changes.iter().partition(|(p, _)| is_cache(p));
    (work, cache.len())
}
