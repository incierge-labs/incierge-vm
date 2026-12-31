// SPDX-License-Identifier: Apache-2.0
//! The pages. One document holds all five views, so that a snapshot is a single file,
//! that everything can be read without a script, and that a search finds everything.

use crate::html::{anchor, duration, esc, money, size, time, without_colours};
use crate::integrity::Health;
use crate::judge::{self, Decision, Difference, Fit, Line, count};
use crate::map;
use crate::model::{Atom, Attempt, Blob, Event, FileChange, Model, Task};
use std::collections::BTreeMap;
use std::fmt::Write;

pub const STYLE: &str = include_str!("assets/style.css");
pub const SCRIPT: &str = include_str!("assets/page.js");

/// How much of an output is shown in place.
const SHOWN_LINES: usize = 80;
const SHOWN_BYTES: usize = 12_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Served, so that whole bodies can be linked, and news can arrive.
    Live,
    Snapshot,
}

pub struct Page<'a> {
    pub model: &'a Model,
    pub mode: Mode,
    pub revision: &'a str,
    pub now_ms: u64,
}

fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

fn tag(kind: &str, words: &str) -> String {
    format!("<span class=\"tag {kind}\">{}</span>", esc(words))
}

fn health_tag(health: &Health) -> String {
    let kind = match health {
        Health::Verified { .. } => "sound",
        Health::Empty => "sound",
        Health::Pruned(_) => "away",
        _ => "alarm",
    };
    tag(kind, health.label())
}

fn verdict_tag(verdict: Option<&str>, accepted: bool) -> String {
    match verdict {
        _ if accepted => tag("good", "Committed"),
        Some("pass") => tag("good", "Passed · no commit"),
        Some("fail") => tag("bad", "Rejected"),
        Some("unmeasurable") => tag("odd", "Could not be judged"),
        Some(v) => tag("odd", v),
        None => tag("odd", "Not judged"),
    }
}

/// The state of a task in words, and the look of it.
fn state(t: &Task) -> (&'static str, &'static str) {
    match t.state.as_str() {
        "queued" => ("Waiting for a worker", "open"),
        "running" => ("In progress", "open"),
        "waiting" => ("Paused", "open"),
        "verifying" => ("Being judged", "open"),
        "held" => ("On hold", "odd"),
        "done" => ("Accepted", "good"),
        "canceled" if t.accepted.is_none() => ("Closed, not accepted", "quiet"),
        "canceled" => ("Closed", "quiet"),
        _ => ("Unknown", "odd"),
    }
}

fn task_link(id: &str) -> String {
    format!("<a href=\"#{}\">{}</a>", anchor("task", id), esc(id))
}

fn list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

impl Page<'_> {
    pub fn html(&self) -> String {
        let live = self.mode == Mode::Live;
        let name = self.model.ledger.rsplit('/').next().unwrap_or("ledger");
        let policy = policy(live);
        let views: [(&str, &str, String); 5] = [
            ("now", "Now", self.now()),
            ("history", "History &amp; Branches", self.history()),
            ("failures", "Failures &amp; Court", self.failures()),
            ("reuse", "Reuse", self.reuse()),
            ("evidence", "Evidence &amp; Budget", self.evidence()),
        ];
        let mut nav = String::new();
        let mut main = String::new();
        for (id, title, body) in &views {
            let _ = write!(nav, "<a href=\"#{id}\">{title}</a>");
            let _ = write!(
                main,
                "<section class=\"view\" id=\"{id}\" aria-labelledby=\"h-{id}\">{body}</section>"
            );
        }
        format!(
            "<!doctype html>\n<html lang=\"en\" data-mode=\"{mode}\" data-revision=\"{rev}\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"color-scheme\" content=\"light dark\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"{policy}\">\n<title>{name} · ivm Viewer</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<a class=\"skip\" href=\"#now\">Skip to the present state</a>\n<header class=\"bar\"><span class=\"ledger\" title=\"{path}\">{name}</span><nav aria-label=\"Views\">{nav}</nav><span id=\"trust\">{trust}</span><span id=\"pulse\" role=\"status\">{pulse}</span></header>\n<main>{main}</main>\n<button id=\"news\" type=\"button\" hidden>New ledger activity — Refresh</button>\n<footer>Read from <code>{path}</code> on {read}. This viewer only reads. It never writes to the ledger, and never opens its keys.</footer>\n<script>{SCRIPT}</script>\n</body>\n</html>\n",
            mode = if live { "live" } else { "snapshot" },
            rev = esc(self.revision),
            policy = policy,
            name = esc(name),
            path = esc(&self.model.ledger),
            trust = self.trust(),
            pulse = if live { "Connecting" } else { "Snapshot" },
            read = time(self.now_ms),
        )
    }

    /// One line on whether what is shown can be relied on.
    fn trust(&self) -> String {
        let (mut all, mut bad) = (0, 0);
        for (_, _, b) in self.model.references() {
            all += 1;
            bad += usize::from(b.health.is_alarming());
        }
        let logs = !self.model.chains_intact();
        if logs {
            "<a class=\"alarm\" href=\"#evidence\">Integrity alert · check ledger</a>".into()
        } else if bad > 0 {
            format!(
                "<a class=\"alarm\" href=\"#evidence\">{bad} of {all} references unreliable</a>"
            )
        } else {
            let gaps = match self.model.gaps().count() {
                0 => String::new(),
                n => format!("<span class=\"also\">, {n} never measured</span>"),
            };
            format!("<a href=\"#evidence\">{all} references checked{gaps}</a>")
        }
    }

    // ---- Now ----

    fn now(&self) -> String {
        let m = self.model;
        let open: Vec<&Task> = m.tasks.iter().filter(|t| !t.is_final()).collect();
        let accepted = m.tasks.iter().filter(|t| t.accepted.is_some()).count();
        let last_rewind = m.events.iter().rev().find(|e| e.kind == "vm.rollback");
        let headline = if !m.chains_intact() {
            "The ledger is incomplete. Check the evidence before continuing.".to_owned()
        } else if m.kill_switch.is_some() {
            "Everything is stopped.".to_owned()
        } else if m.tasks.is_empty() {
            "Nothing has been asked for yet.".to_owned()
        } else if open.is_empty() {
            if let Some(rewind) = last_rewind.filter(|r| {
                m.events.iter().any(|e| {
                    e.task == r.task
                        && e.seq > r.seq
                        && e.kind == "task.complete"
                        && e.state == "committed"
                })
            }) {
                format!("{} was committed after a rollback.", esc(&rewind.task))
            } else {
                format!(
                    "All tasks are closed, with {} committed.",
                    count(accepted, "result", "results")
                )
            }
        } else {
            format!("{} in progress.", count(open.len(), "task is", "tasks are"))
        };
        let mut lead = String::new();
        if !m.tasks.is_empty() {
            let closed = m.tasks.len()
                - open.len()
                - m.tasks
                    .iter()
                    .filter(|t| t.is_final() && t.accepted.is_some())
                    .count();
            let _ = write!(
                lead,
                "{} on record · {} accepted, {} closed without a commit, {} open.",
                count(m.tasks.len(), "task", "tasks"),
                accepted,
                closed,
                open.len()
            );
        }
        if let Some(e) = m.events.last() {
            let _ = write!(
                lead,
                " Latest activity was {} in {} on {}.",
                self.brief(e),
                task_link(&e.task),
                time(e.at_ms)
            );
        }
        if !m.live_vms.is_empty() {
            let names: Vec<String> = m.live_vms.iter().map(|(v, _)| esc(v)).collect();
            let _ = write!(lead, " Machines on record as live: {}.", list(&names));
        }
        if !m.lost_vms.is_empty() {
            let names: Vec<String> = m.lost_vms.iter().map(|v| esc(v)).collect();
            let _ = write!(lead, " Lost at the last start: {}.", list(&names));
        }
        let decisions = m.decisions();
        let mut out = format!(
            "<div class=\"greeting\"><h1 id=\"h-now\">{headline}</h1><p class=\"lead\">{lead}</p></div><div class=\"desk\"><section aria-labelledby=\"h-decide\"><h2 id=\"h-decide\">{}</h2>",
            match decisions.len() {
                0 => "Nothing needs a decision from you".into(),
                1 => "One decision is yours".to_owned(),
                n => format!("{n} decisions are yours"),
            }
        );
        if decisions.is_empty()
            && let Some(rewind) = last_rewind
        {
            let failures = m
                .attempts
                .iter()
                .filter(|a| {
                    a.task == rewind.task
                        && a.judged_seq.is_some_and(|s| s < rewind.seq)
                        && a.verdict.as_deref() == Some("fail")
                })
                .count();
            let _ = write!(
                out,
                r##"<div class="survived"><h3>What survived the rollback?</h3><p>At <a href="#{}">SEQ {}</a> the workspace rewound. The ledger still records <a href="#failures">{}</a> before that step and <a href="#budget">{} µ$ in total charges</a> across all tasks.</p><a href="#reuse">Review the recorded experience →</a></div>"##,
                anchor("task", &rewind.task),
                rewind.seq,
                count(failures, "rejection", "rejections"),
                m.budget.charged
            );
        }
        out.push_str("<ol class=\"decisions\">");
        for (i, d) in decisions.iter().enumerate() {
            out.push_str(&self.decision(d, i == 0));
        }
        out.push_str("</ol></section>");
        let _ = write!(
            out,
            "<section aria-labelledby=\"h-stand\"><h2 id=\"h-stand\">Where every task stands</h2>{}</section></div>",
            self.standing()
        );
        out
    }

    fn decision(&self, d: &Decision, first: bool) -> String {
        let mut out = format!(
            "<li id=\"d-{}\" class=\"decision {}\"><h3>{}</h3><ul class=\"facts\">",
            esc(&d.id),
            d.kind,
            esc(&d.question)
        );
        for fact in &d.facts {
            let _ = write!(out, "<li>{}</li>", esc(fact));
        }
        let _ = write!(
            out,
            "</ul><details id=\"c-{}\"{}><summary>Your choices</summary><dl class=\"choices\">",
            esc(&d.id),
            if first { " open" } else { "" }
        );
        for c in &d.choices {
            let _ = write!(out, "<dt>{}</dt><dd>{}", esc(&c.label), esc(&c.means));
            if let Some((href, name)) = &c.look {
                let href = match href.strip_prefix("#task-") {
                    Some(id) => format!("#{}", anchor("task", id)),
                    None => href.clone(),
                };
                let _ = write!(out, " <a href=\"{}\">{}</a>", esc(&href), esc(name));
            }
            if let Some(command) = &c.command {
                out.push_str(&copyable(command));
            }
            out.push_str("</dd>");
        }
        out.push_str("</dl></details></li>");
        out
    }

    fn standing(&self) -> String {
        let m = self.model;
        let mut out = String::from(
            "<div class=\"wide\" tabindex=\"0\" role=\"region\" aria-labelledby=\"h-stand\"><table class=\"standing\"><thead><tr><th scope=\"col\">Task</th><th scope=\"col\">State</th><th scope=\"col\">Last verdict</th><th scope=\"col\" class=\"n\">Spent</th></tr></thead><tbody>",
        );
        // Open work first, then the latest.
        let mut tasks: Vec<&Task> = m.tasks.iter().collect();
        tasks.sort_by_key(|t| (t.is_final(), std::cmp::Reverse(t.first_seq)));
        for t in tasks {
            let (words, kind) = state(t);
            let last = m.attempts.iter().rfind(|a| a.task == t.id);
            let verdict = last.map_or_else(
                || "<span class=\"faint\">Nothing handed in</span>".to_owned(),
                |a| verdict_tag(a.verdict.as_deref(), a.accepted),
            );
            let grant = m.budget.grant(&t.grant);
            let spent = grant.map_or_else(
                || "not recorded".to_owned(),
                |g| format!("{} of {} µ$", g.spent, g.cap),
            );
            let _ = write!(
                out,
                "<tr><th scope=\"row\">{}<span class=\"sub\">{}</span></th><td>{}<span class=\"sub\">{}</span></td><td>{verdict}</td><td class=\"n\">{spent}</td></tr>",
                task_link(&t.id),
                esc(&t.objective),
                tag(kind, words),
                esc(t.agent.as_deref().unwrap_or("no worker"))
            );
        }
        out.push_str("</tbody></table></div>");
        out
    }

    // ---- History ----

    /// A step as part of a sentence.
    fn brief(&self, e: &Event) -> String {
        match e.kind.as_str() {
            "task.register" => "a new objective",
            "task.claim" => "a worker taking up the task",
            "vm.create" => "the start of a machine",
            "vm.fork" => "a copy being made",
            "vm.rollback" => "a machine being put back",
            "vm.exec" => "a command",
            "vm.snapshot" => "a checkpoint",
            "vm.submit" => "a result being handed in",
            "task.verify" => "a verdict",
            "task.complete" => "an accepted result",
            "task.handoff" => "a handoff",
            "task.resume" => "the successor going on",
            "vm.destroy" | "before_destroy" => "the removal of a machine",
            "task.cancel" => "a task being closed",
            _ => "another step",
        }
        .into()
    }

    /// A step as a sentence of its own.
    fn sentence(&self, e: &Event) -> String {
        let m = self.model;
        let who = esc(e.agent.as_deref().unwrap_or("Somebody"));
        let vm = format!("<b>{}</b>", esc(e.vm.as_deref().unwrap_or("a machine")));
        let execution = e.execution.as_deref().and_then(|id| m.execution(id));
        match e.kind.as_str() {
            "task.register" => format!("{who} registered the objective."),
            "task.claim" => format!("{who} took up the task."),
            "vm.create" => format!("{who} started the machine {vm} from the given files."),
            "vm.fork" => {
                let from = e.parent.as_deref().and_then(|p| m.execution(p));
                let from = from.map_or_else(|| "another machine".into(), |p| esc(&p.vm));
                format!("{who} copied {from} to {vm}, to try something. A copy cannot commit.")
            }
            "vm.rollback" => match execution.and_then(|x| x.checkpoint.as_ref()) {
                Some(id) => format!(
                    "{who} rewound {vm}. The restored state matches checkpoint <code>{}</code>. Charges and recorded attempts remain.",
                    esc(id)
                ),
                None => format!(
                    "{who} put {vm} back to an earlier state. The record does not say which."
                ),
            },
            "vm.exec" => {
                let end = match (e.exit_code, e.timed_out) {
                    (_, true) => "It ran out of time.".to_owned(),
                    (Some(0), _) => "It ended normally, with exit code 0.".to_owned(),
                    (Some(n), _) => format!("It failed, with exit code {n}."),
                    (None, _) => "How it ended was not recorded.".to_owned(),
                };
                format!("{who} ran a command in {vm}. {end}")
            }
            "vm.snapshot" => {
                let id = m
                    .checkpoints
                    .iter()
                    .find(|c| c.seq == e.seq)
                    .map(|c| esc(&c.id));
                format!(
                    "{who} took a checkpoint of {vm}{}.",
                    id.map_or_else(String::new, |id| format!(", <code>{id}</code>"))
                )
            }
            "vm.submit" => format!("{who} handed in a result from {vm}."),
            "task.verify" => match e.verdict.as_deref() {
                Some("pass") => "The Court and the host verifier passed it.".to_owned(),
                Some("fail") => "It was judged, and rejected.".to_owned(),
                _ => "It could not be judged. That is neither a pass nor a fail.".to_owned(),
            },
            "task.complete" => format!("{who} committed the result. It is accepted, and final."),
            "task.handoff" => {
                let h = m
                    .handoffs
                    .iter()
                    .find(|h| Some(&h.execution) == e.execution.as_ref());
                match h {
                    Some(h) => format!("{} handed the task over to {}.", esc(&h.from), esc(&h.to)),
                    None => format!("{who} handed the task over."),
                }
            }
            "task.resume" => format!("{who} went on in {vm}, from where it was handed over."),
            "vm.destroy" => format!("{vm} was removed."),
            "before_destroy" => format!("The last state of {vm} was recorded before its removal."),
            "task.cancel" => {
                let why = m.task(&e.task).map(|t| esc(&t.reason)).unwrap_or_default();
                format!("The task was closed. Reason given: {why}.")
            }
            "task.fail" => format!("{who} reported that the attempt failed."),
            "task.deadline" => "The deadline passed.".to_owned(),
            "recovery" => format!("{vm} was lost when the daemon stopped."),
            other => format!("{who}: {} ({}).", esc(other), esc(&e.state)),
        }
    }

    fn history(&self) -> String {
        let m = self.model;
        let mut out = String::from(
            "<h1 id=\"h-history\">Which paths did the workers try?</h1><p class=\"lead\">Read each lane from left to right. Diamonds mark snapshots. A fork starts a trial branch. A CoW rewind returns to an earlier state. Where the target is absent, the map infers it from matching files. Select a step for the recorded output and changes.</p><div class=\"find\"><label for=\"filter\">Find a task</label><input id=\"filter\" type=\"search\" placeholder=\"Name, objective, worker or state\"></div><p id=\"none\" hidden>No task matches that.</p>",
        );
        let mut tasks: Vec<_> = m.tasks.iter().rev().collect();
        tasks.sort_by_key(|t| (t.is_final(), t.accepted.is_none()));
        for t in tasks {
            out.push_str(&self.story(t));
        }
        if m.tasks.is_empty() {
            out.push_str("<p>No task has been registered in this ledger.</p>");
        }
        out
    }

    fn story(&self, t: &Task) -> String {
        let m = self.model;
        let (words, kind) = state(t);
        let mode = match t.mode.as_deref() {
            Some("clean-room") => "clean room, without earlier experience",
            Some("fork") => "copies of a workspace allowed",
            Some("resume") => "resumed from a checkpoint",
            Some("experience-reuse") => "with earlier sealed verdicts",
            _ => "not recorded",
        };
        let attempts = match (t.failed_attempts, t.max_attempts) {
            (_, Some(max)) => format!("up to {max} allowed"),
            _ => "limit not recorded".into(),
        };
        let handed = m.attempts.iter().filter(|a| a.task == t.id).count();
        let doubtful = m
            .references()
            .filter(|(_, task, b)| *task == t.id && b.health.is_alarming())
            .count();
        let damaged = match doubtful {
            0 => String::new(),
            n => format!(
                "<a href=\"#evidence\">{}</a>",
                tag(
                    "alarm",
                    &judge::count(n, "unreliable reference", "unreliable references")
                )
            ),
        };
        let mut out = format!(
            "<article class=\"task\" id=\"{}\"><header><h2>{}</h2>{}</header><p class=\"objective\">{}</p><dl class=\"line\"><div><dt>Began</dt><dd>{}</dd></div><div><dt>Worker</dt><dd>{}</dd></div><div><dt>Epoch</dt><dd>{}</dd></div><div><dt>Handed in</dt><dd>{handed}, {attempts}</dd></div><div><dt>Starting point</dt><dd>{mode}</dd></div></dl>",
            anchor("task", &t.id),
            esc(&t.id),
            tag(kind, words) + &damaged,
            esc(&t.objective),
            time(t.created_ms),
            esc(t.agent.as_deref().unwrap_or("none")),
            t.epoch,
        );
        out.push_str(&map::draw(m, &t.id).unwrap_or_else(|| {
            "<p class=\"faint\">No machine has been started for this task.</p>".into()
        }));
        for h in m.handoffs.iter().filter(|h| h.task == t.id) {
            let done: Vec<String> = h
                .done
                .iter()
                .map(|d| format!("<li>{}</li>", esc(d)))
                .collect();
            let _ = write!(
                out,
                "<div class=\"note\"><h3>From {} to {}</h3><p>{}</p><dl class=\"pairs\"><dt>Done so far</dt><dd><ul>{}</ul></dd><dt>To try next</dt><dd>{}</dd></dl></div>",
                esc(&h.from),
                esc(&h.to),
                esc(&h.summary),
                done.join(""),
                esc(&h.next)
            );
        }
        let events: Vec<(usize, &Event)> = m
            .events
            .iter()
            .enumerate()
            .filter(|(_, e)| e.task == t.id)
            .collect();
        let _ = write!(
            out,
            "<details class=\"steps\" id=\"steps-{}\"><summary>All {} steps</summary><ol>",
            anchor("t", &t.id),
            events.len()
        );
        let mut epoch = 0;
        for (i, e) in events {
            if e.epoch != epoch {
                epoch = e.epoch;
                let _ = write!(out, "<li class=\"epoch\">Epoch {epoch}</li>");
            }
            let _ = write!(
                out,
                "<li id=\"e-{i}\" tabindex=\"-1\">{}<p>{}</p>{}</li>",
                format_args!("{} · SEQ {} · {}", time(e.at_ms), e.seq, esc(&e.kind)),
                self.sentence(e),
                self.bodies(i, e)
            );
        }
        out.push_str("</ol></details></article>");
        out
    }

    /// What a step has left behind.
    fn bodies(&self, i: usize, e: &Event) -> String {
        let mut out = String::new();
        if let Some(cost) = e.cost {
            let _ = write!(out, "<p class=\"faint\">Cost {}.</p>", money(Some(cost)));
        }
        if let Some(why) = &e.reason {
            let _ = write!(out, "<p>{}</p>", esc(why));
        }
        if let Some(why) = &e.diff_omitted {
            let _ = write!(
                out,
                "<p>{} The recorder gave up the diff: {}.</p>",
                tag("away", "Not measured"),
                esc(why)
            );
        }
        if e.state == "unmeasurable" && e.kind != "task.verify" {
            let _ = write!(
                out,
                "<p>{} The state of the machine could not be recorded.</p>",
                tag("away", "Not measured")
            );
        }
        // An unchanged tree at a checkpoint or a removal needs no words.
        let roles: &[&str] = match e.kind.as_str() {
            "vm.exec" => &["stdout", "stderr", "diff", "unmeasurable"],
            "vm.create" | "vm.rollback" | "task.resume" => &["diff", "unmeasurable"],
            "vm.submit" => &["source", "unmeasurable"],
            "task.verify" => &["verifier", "court", "verdict"],
            "task.register" => &["prompt"],
            _ => &[],
        };
        for b in e
            .blobs
            .iter()
            .filter(|b| roles.contains(&b.role.as_str()) || b.health.is_alarming())
        {
            out.push_str(&self.body(&format!("b-{i}-{}", anchor("", &b.role)), b));
        }
        out
    }

    /// One body, with what can be said about it. Only sound bytes are shown as evidence.
    fn body(&self, id: &str, b: &Blob) -> String {
        let name = judge::role(&b.role);
        let mark = if b.redacted {
            " with secrets masked"
        } else {
            ""
        };
        match &b.health {
            Health::Empty => format!(
                "<p class=\"body\">{} {name}: read, and there is nothing in it.</p>",
                health_tag(&b.health)
            ),
            Health::Verified { bytes } => {
                let text = self
                    .model
                    .store
                    .as_ref()
                    .and_then(|s| s.verified(&b.sha256));
                let shown = match text.as_deref().map(std::str::from_utf8) {
                    Some(Ok(text)) => self.excerpt(text, &b.sha256),
                    Some(Err(_)) => format!("<p>These are {}, not text.</p>", size(*bytes)),
                    None => "<p>It has changed since this page was made.</p>".into(),
                };
                format!(
                    "<details class=\"body\" id=\"{}\"><summary>{name}, {}{mark}</summary>{shown}</details>",
                    esc(id),
                    size(*bytes)
                )
            }
            health => {
                let mut out = format!(
                    "<div class=\"body damaged\"><p>{} {}</p>",
                    health_tag(health),
                    esc(&judge::damage(b))
                );
                out.push_str("</div>");
                out
            }
        }
    }

    fn excerpt(&self, text: &str, sha: &str) -> String {
        let text = without_colours(text);
        let lines: Vec<&str> = text.lines().collect();
        let mut from = lines.len().saturating_sub(SHOWN_LINES);
        while from + 1 < lines.len()
            && lines[from..].iter().map(|l| l.len() + 1).sum::<usize>() > SHOWN_BYTES
        {
            from += 1;
        }
        let mut shown = lines[from..].join("\n");
        let mut cut = from > 0;
        if shown.len() > SHOWN_BYTES {
            shown = shown.chars().take(SHOWN_BYTES / 4).collect();
            cut = true;
        }
        let mut out = String::new();
        if cut {
            let _ = write!(
                out,
                "<p class=\"faint\">The last {} of {} lines. ",
                lines.len() - from,
                lines.len()
            );
            match self.mode {
                Mode::Live => {
                    let _ = write!(out, "<a href=\"/blob/{sha}\">Open all of it</a></p>");
                }
                Mode::Snapshot => {
                    let _ = write!(out, "All of it is in <code>cas/blobs/{sha}</code></p>");
                }
            }
        }
        let _ = write!(out, "<pre tabindex=\"0\">{}</pre>", esc(&shown));
        out
    }

    // ---- Failures ----

    fn failures(&self) -> String {
        let m = self.model;
        let mut groups: Vec<(&str, Vec<(usize, &Attempt)>)> = Vec::new();
        for (i, a) in m.attempts.iter().enumerate() {
            let objective = m.task(&a.task).map_or("", |t| t.objective.as_str());
            match groups.iter_mut().find(|(o, _)| *o == objective) {
                Some((_, list)) => list.push((i, a)),
                None => groups.push((objective, vec![(i, a)])),
            }
        }

        // The latest first.
        groups
            .sort_by_key(|(_, list)| std::cmp::Reverse(list.last().map(|(_, a)| a.submitted_seq)));
        let rejected = m
            .attempts
            .iter()
            .filter(|a| a.verdict.as_deref() == Some("fail"))
            .count();
        let mut out = format!(
            "<h1 id=\"h-failures\">Which attempts passed review?</h1><p class=\"lead\">{} of {} handed in {} rejected. The Court and host verifier can each reject an attempt. A Court pass alone leaves the commit open.</p>",
            rejected,
            count(m.attempts.len(), "result", "results"),
            if rejected == 1 { "was" } else { "were" }
        );
        if groups.is_empty() {
            out.push_str("<p>No result that was handed in has been rejected.</p>");
        }
        for (n, (objective, list)) in groups.iter().enumerate() {
            let _ = write!(
                out,
                "<section class=\"group\" aria-labelledby=\"g-{n}\"><h2 id=\"g-{n}\">{}</h2>",
                esc(objective)
            );
            for (i, a) in list.iter().filter(|(_, a)| !a.accepted) {
                out.push_str(&self.difference(*i, a));
            }
            out.push_str(&self.side_by_side(n, list));
            if !list.iter().any(|(_, a)| a.accepted) {
                out.push_str("<p class=\"verdictless\">No commit is recorded for this objective. Comparisons use the starting file when available.</p>");
            }
            for (i, a) in list
                .iter()
                .filter(|(_, a)| a.verdict.as_deref() != Some("pass"))
            {
                out.push_str(&self.failure(*i, a));
            }
            out.push_str("</section>");
        }
        out
    }

    fn side_by_side(&self, n: usize, list: &[(usize, &Attempt)]) -> String {
        let m = self.model;
        let mut rows: Vec<(&str, Vec<String>)> = [
            "Verdict",
            "Worker",
            "Line of work",
            "Last command",
            "The Court",
            "Host verifier",
            "Work changed",
            "Time to verdict",
            "Spent",
            "Evidence",
        ]
        .iter()
        .map(|r| (*r, Vec::new()))
        .collect();
        let mut head = String::from("<th scope=\"col\"><span class=\"faint\">Attempt</span></th>");
        for (i, a) in list {
            let e = m.execution(&a.execution);
            let _ = write!(
                head,
                "<th scope=\"col\"{}>{}</th>",
                if a.accepted { " class=\"kept\"" } else { "" },
                if a.verdict.as_deref() == Some("pass") {
                    task_link(&a.task)
                } else {
                    format!("<a href=\"#attempt-{i}\">{}</a>", esc(&a.task))
                }
            );
            let run = |i: usize| match m.events[i].exit_code {
                Some(c) => format!("exit {c}"),
                None => "no exit code".into(),
            };
            let (work, cache) = judge::split_changes(a);
            let work: Vec<String> = work
                .iter()
                .map(|(p, c)| format!("{} {}", esc(p), change_word(*c)))
                .collect();
            let doubts = m.doubts(a);
            let cells = [
                verdict_tag(a.verdict.as_deref(), a.accepted),
                esc(e.map_or("not recorded", |e| &e.agent)),
                format!(
                    "{}<span class=\"sub\">{}</span>",
                    esc(e.map_or("not recorded", |e| &e.vm)),
                    if e.is_some_and(|e| e.may_commit) {
                        "main line"
                    } else {
                        "copy, cannot commit"
                    }
                ),
                match (a.run, a.earlier_run) {
                    (Some(i), _) => match a.warned.filter(|&w| w != i) {
                        Some(w) => format!(
                            "{}<span class=\"sub\">{} before, on the same files</span>",
                            run(i),
                            run(w)
                        ),
                        None => run(i),
                    },
                    (None, Some(i)) => format!(
                        "none run<span class=\"sub\">{} before the handoff</span>",
                        run(i)
                    ),
                    (None, None) => "none run before handing in".into(),
                },
                a.court.as_ref().map_or_else(
                    || {
                        if a.verdict.is_some() {
                            "cannot be read".into()
                        } else {
                            "not asked".to_owned()
                        }
                    },
                    |f| match f.verdict.as_str() {
                        "pass" => "passed".into(),
                        "fail" => "rejected".into(),
                        v => esc(v),
                    },
                ),
                a.host
                    .as_deref()
                    .map_or_else(|| "cannot be read".into(), host_word),
                match (work.is_empty(), cache) {
                    _ if a.path.is_none() && work.is_empty() => "nothing in the workspace".into(),
                    (true, _) => "nothing".into(),
                    (false, _) => work.join("<br>"),
                },
                a.duration_us
                    .map_or_else(|| "not recorded".into(), duration),
                money(e.and_then(|e| e.spent)),
                if doubts.is_empty() {
                    tag("sound", "Intact")
                } else {
                    tag("alarm", &format!("{} unreliable", doubts.len()))
                },
            ];
            for (row, cell) in rows.iter_mut().zip(cells) {
                row.1.push(cell);
            }
        }
        // One attempt has nothing to stand beside, and a table of one column says little.
        if list.len() == 1 {
            let mut out = String::from("<dl class=\"line alone\">");
            for (name, cells) in &rows {
                let _ = write!(out, "<div><dt>{name}</dt><dd>{}</dd></div>", cells.concat());
            }
            out.push_str("</dl>");
            return out;
        }
        let mut out = format!(
            "<div class=\"wide\" tabindex=\"0\" role=\"region\" aria-labelledby=\"g-{n}\"><table class=\"compare\"><thead><tr>{head}</tr></thead><tbody>"
        );
        for (name, cells) in rows {
            let _ = write!(out, "<tr><th scope=\"row\">{name}</th>");
            for (cell, (_, a)) in cells.iter().zip(list) {
                let _ = write!(
                    out,
                    "<td{}>{cell}</td>",
                    if a.accepted { " class=\"kept\"" } else { "" }
                );
            }
            out.push_str("</tr>");
        }
        out.push_str("</tbody></table></div>");
        out
    }

    fn failure(&self, i: usize, a: &Attempt) -> String {
        let m = self.model;
        let worker = m
            .execution(&a.execution)
            .map_or("somebody", |e| e.agent.as_str());
        let mut out = format!(
            "<article class=\"failure\" id=\"attempt-{i}\" tabindex=\"-1\"><p class=\"faint\">{}, handed in by {}, judged on {}</p><h3>{}</h3>",
            task_link(&a.task),
            esc(worker),
            time(a.at_ms),
            esc(&m.cause(a))
        );
        let symptoms = m.symptoms(a);
        out.push_str("<dl class=\"chain\"><dt>What the test showed</dt><dd>");
        if symptoms.is_empty() {
            let failed = m.telling(a).is_some();
            out.push_str(match (a.run, a.earlier_run) {
                _ if failed => "A command failed on these files, but what it printed can no longer be read.",
                (None, None) => "No command was recorded on this execution before submission.",
                (None, Some(_)) => "This worker ran nothing before handing in. The last run before that ended normally, so it gave no warning.",
                (Some(_), _) => "The last command before handing in ended normally. It gave no warning.",
            });
        } else {
            let told = m.telling(a);
            if told.is_none() {
                out.push_str("<p>The independent host verifier reported this result.</p>");
            } else if a.run.is_none() {
                out.push_str("<p>This worker ran nothing before handing in. This is from the run before it.</p>");
            } else if told != a.run {
                out.push_str("<p>The last command ended normally, but an earlier one had failed on these very files. They were handed in unchanged.</p>");
            }
            let _ = write!(out, "<pre>{}</pre>", esc(&symptoms.join("\n")));
            if let Some(at) = told {
                let _ = write!(out, "<a href=\"#e-{at}\">Open the whole output</a>");
            }
        }
        out.push_str("</dd><dt>What the Court found</dt><dd>");
        match &a.court {
            Some(f) => {
                let _ = write!(out, "<p>{}</p>", crate::wire::explain(f));
                let _ = write!(
                    out,
                    "<details id=\"court-{i}\"><summary>In its own words</summary><p>{}</p></details>",
                    esc(&f.reason)
                );
            }
            None if a.verdict.is_none() => out.push_str("It was not asked."),
            None => {
                out.push_str("Its CAS record cannot be read. Private Court inputs are withheld.")
            }
        }
        let _ = write!(
            out,
            "</dd><dt>What the host verifier said</dt><dd>{}</dd><dt>What it rests on</dt><dd><ul class=\"rests\">",
            a.host.as_deref().map_or_else(
                || "Its answer cannot be read.".into(),
                |h| format!(
                    "{} <span class=\"faint\">({})</span>",
                    capital(&host_word(h)),
                    esc(h)
                )
            )
        );
        for b in &a.evidence {
            let _ = write!(
                out,
                "<li>{} {}",
                health_tag(&b.health),
                judge::role(&b.role)
            );
            if b.health.is_alarming() {
                let _ = write!(out, "<p>{}</p>", esc(&judge::damage(b)));
            }
            out.push_str("</li>");
        }
        out.push_str("</ul></dd></dl>");
        out.push_str("</article>");
        out
    }

    /// The failed file beside the accepted one, or else beside the one it began with.
    fn difference(&self, i: usize, a: &Attempt) -> String {
        let read = |sha: &str| String::from_utf8(self.model.verified(sha)?).ok();
        let source = |attempt: &Attempt| read(attempt.recorded_source.as_deref()?);
        let path = a.path.as_deref().unwrap_or("the submitted bytes");
        let (title, before, after) = match (self.model.counterpart(a), &a.original) {
            (Some(good), _) => (
                format!("From this attempt to the accepted one, in {path}"),
                source(a),
                source(good),
            ),
            (None, Some(first)) if Some(first) == a.recorded_source.as_ref() => {
                return format!(
                    "<p class=\"unchanged\">The submitted file, <code>{}</code>, is the one the task began with. Nothing in it was repaired.</p>",
                    esc(path)
                );
            }
            (None, Some(first)) => (
                format!("What this attempt had changed in {path}"),
                read(first),
                source(a),
            ),
            (None, None) => {
                let note =
                    "<p class=\"unchanged\">No matching starting file could be established.</p>";
                return format!("{note}{}", self.submitted(i, a));
            }
        };
        let (Some(before), Some(after)) = (before, after) else {
            return "<p>The files can no longer be read, so they cannot be compared.</p>".into();
        };
        match judge::diff(&before, &after) {
            Some(lines) => format!("<h4>{}</h4>{}", esc(&title), diff_table(&lines)),
            None => "<p>The files are too long to compare here.</p>".into(),
        }
    }

    fn submitted(&self, i: usize, a: &Attempt) -> String {
        match a
            .recorded_source
            .as_ref()
            .and_then(|sha| self.model.verified(sha))
            .and_then(|b| String::from_utf8(b).ok())
        {
            Some(text) => format!(
                "<details id=\"sub-{i}\"><summary>What was submitted</summary>{}</details>",
                self.excerpt(&text, a.recorded_source.as_deref().unwrap_or_default())
            ),
            None => String::new(),
        }
    }

    // ---- Reuse ----

    fn reuse(&self) -> String {
        let m = self.model;
        let mut out = String::from(
            "<h1 id=\"h-reuse\">What can be used again</h1><p class=\"lead\">Every verdict is sealed together with the conditions it was reached under. It says something about a new task only while those conditions hold. A sealed failure is worth as much as a success: it says what need not be tried again.</p>",
        );
        if m.atoms.is_empty() {
            out.push_str("<p>Nothing has been judged yet, so there is no sealed experience.</p>");
            return out;
        }
        out.push_str("<h2 id=\"h-fit\">Does it still apply?</h2><p>Each row is a sealed verdict, and each column a task as it began. This is worked out by the viewer from the recorded conditions.</p>");
        out.push_str(&self.matrix());
        out.push_str("<h2>Sealed verdicts</h2><p>Set aside what you want to pass on. The brief below collects it, with the caveats.</p><div class=\"atoms\">");
        for (i, a) in m.atoms.iter().enumerate().rev() {
            out.push_str(&self.atom(i, a));
        }
        out.push_str("</div><section class=\"brief\" aria-labelledby=\"h-brief\"><h2 id=\"h-brief\">Your brief</h2><p id=\"brief-empty\">Nothing is set aside yet.</p><div id=\"brief-full\" hidden><textarea id=\"brief\" readonly rows=\"10\" aria-labelledby=\"h-brief\"></textarea><button type=\"button\" data-copy-from=\"brief\">Copy the brief</button></div></section>");
        out.push_str(&self.recorded_reuse());
        out
    }

    fn matrix(&self) -> String {
        let m = self.model;
        if m.tasks.len() < 2 {
            return "<p>There is no other task yet that a verdict could apply to.</p>".into();
        }
        let mut out = String::from(
            "<div class=\"wide\" tabindex=\"0\" role=\"region\" aria-labelledby=\"h-fit\"><table class=\"matrix\"><thead><tr><th scope=\"col\">Verdict from</th>",
        );
        for t in &m.tasks {
            let _ = write!(out, "<th scope=\"col\">{}</th>", task_link(&t.id));
        }
        out.push_str("</tr></thead><tbody>");
        for (i, a) in m.atoms.iter().enumerate() {
            let _ = write!(
                out,
                "<tr><th scope=\"row\"><a href=\"#atom-{i}\">{}</a><span class=\"sub\">{}, from {}</span></th>",
                esc(&a.task),
                atom_word(a),
                esc(m
                    .execution(&a.execution)
                    .map_or("an unknown machine", |e| &e.vm))
            );
            for t in &m.tasks {
                let cell = match m.fit(a, t) {
                    Fit::Origin => "<span class=\"faint\">its own task</span>".into(),
                    Fit::OtherObjective => "<span class=\"faint\">other objective</span>".into(),
                    Fit::Holds => tag("good", "Inputs and authority match"),
                    Fit::OtherWorker => format!(
                        "{}<span class=\"sub\">not offered: other worker or owner</span>",
                        tag("open", "Conditions match")
                    ),
                    Fit::Drifted(d) => {
                        let scope = m
                            .execution(&a.execution)
                            .zip(m.executions.iter().find(|e| e.task == t.id))
                            .is_some_and(|(x, y)| judge::authority(&x.conditions, &y.conditions));
                        format!(
                            r#"{0}<span class="sub">{1} · owner/worker {2}</span>"#,
                            tag("odd", "Inputs drifted"),
                            esc(&d
                                .iter()
                                .map(|x| x.what.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")),
                            if scope { "match" } else { "mismatch" }
                        )
                    }
                    Fit::Unknown => tag("away", "Cannot be told"),
                };
                let _ = write!(out, "<td>{cell}</td>");
            }
            out.push_str("</tr>");
        }
        out.push_str("</tbody></table></div>");
        out
    }

    fn atom(&self, i: usize, a: &Atom) -> String {
        let m = self.model;
        let e = m.execution(&a.execution);
        let attempt = m.attempt_of(a);
        let doubts = attempt.map(|t| m.doubts(t)).unwrap_or_default();
        let objective = m
            .task(&a.task)
            .map_or("not recorded", |t| t.objective.as_str());
        let lesson = match (a.verdict.as_str(), attempt) {
            ("pass", _) => "The Court and the host verifier both passed this result. Any new use still needs runtime approval.".to_owned(),
            ("fail", Some(t)) => {
                let symptom = m.symptoms(t);
                match symptom.first() {
                    Some(line) => format!("{} The test said: {line}", m.cause(t)),
                    None => m.cause(t),
                }
            }
            _ => "It reached no verdict, so it teaches nothing.".to_owned(),
        };
        let mut caveats: Vec<String> = doubts.iter().map(|b| judge::damage(b)).collect();
        if !a.eligible {
            caveats.push("It is not marked as reusable.".into());
        }
        let submission = attempt
            .and_then(|t| t.path.as_deref())
            .unwrap_or("submitted bytes");
        let artifact = attempt.map_or("not recorded", |t| t.artifact.as_str());
        let mut brief = format!(
            "{} ({})\nObjective: {objective}\nLesson: {lesson}\nResult: {submission}, sha256 {artifact}\nSealed as: {}\n",
            a.task,
            atom_word(a),
            a.id
        );
        if let Some(e) = e {
            let _ = writeln!(
                brief,
                "Holds for: owner {}, worker {}, conditions {}",
                e.conditions.owner,
                e.conditions.agent,
                e.conditions.digest.as_deref().unwrap_or("not recorded")
            );
        }
        for c in &caveats {
            let _ = writeln!(brief, "Caveat: {c}");
        }
        let mut out = format!(
            "<article class=\"atom\" id=\"atom-{i}\" tabindex=\"-1\"><header><h3>{}</h3>{}{}</header><p>{}</p><p class=\"lesson\">{}</p>",
            task_link(&a.task),
            verdict_tag(Some(&a.verdict), attempt.is_some_and(|t| t.accepted)),
            if doubts.is_empty() {
                String::new()
            } else {
                tag("alarm", "Evidence unreliable")
            },
            esc(objective),
            esc(&lesson),
        );
        for c in &caveats {
            let _ = write!(out, "<p class=\"caveat\">{}</p>", esc(c));
        }
        out.push_str("<dl class=\"pairs\"><dt>Valid for</dt><dd>");
        if let Some(e) = e {
            let c = &e.conditions;
            let files: Vec<String> = c
                .files
                .iter()
                .flat_map(|f| f.keys())
                .filter(|p| !crate::model::is_cache(p))
                .map(|p| format!("<code>{}</code>", esc(p)))
                .collect();
            let constraints: Vec<String> = c
                .constraints
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(_, v)| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
                .map(|(k, v)| format!("{} {}", esc(&k.replace('_', " ")), esc(&v.to_string())))
                .collect();
            let _ = write!(
                out,
                "owner {}, worker {}, tools {}, {}{}. Starting files: {}",
                esc(&c.owner),
                esc(&c.agent),
                esc(&c.scopes.join(", ")),
                esc(&c.reversibility),
                if constraints.is_empty() {
                    String::new()
                } else {
                    format!(", {}", constraints.join(", "))
                },
                match (&c.files, files.len()) {
                    (None, _) => "can no longer be read".into(),
                    (_, n) if n > 6 => format!(
                        "{n}, each by its digest: <details id=\"files-{i}\"><summary>Show them</summary>{}</details>",
                        list(&files)
                    ),
                    _ => list(&files),
                }
            );
        } else {
            out.push_str("not recorded");
        }
        let _ = write!(
            out,
            "</dd><dt>Void if</dt><dd>{}</dd><dt>Cost to learn</dt><dd>{} and {}</dd></dl>",
            esc(&a.invalidated_by.join("; ")),
            a.duration_us
                .map_or_else(|| "time not recorded".into(), duration),
            money(a.cost)
        );
        let drifted: Vec<(&Task, Vec<Difference>)> = m
            .tasks
            .iter()
            .filter_map(|t| match m.fit(a, t) {
                Fit::Drifted(d) => Some((t, d)),
                _ => None,
            })
            .collect();
        if !drifted.is_empty() {
            let _ = write!(
                out,
                "<details id=\"drift-{i}\"><summary>What has drifted since, for {}</summary>",
                count(drifted.len(), "task", "tasks")
            );
            for (t, differences) in drifted {
                let _ = write!(
                    out,
                    "<table class=\"drift\"><caption>{}</caption><thead><tr><th scope=\"col\">Condition</th><th scope=\"col\">When sealed</th><th scope=\"col\">In that task</th></tr></thead><tbody>",
                    esc(&t.id)
                );
                for d in differences {
                    let _ = write!(
                        out,
                        "<tr><th scope=\"row\">{}</th><td>{}</td><td>{}</td></tr>",
                        esc(&d.what),
                        esc(&d.then),
                        esc(&d.now)
                    );
                }
                out.push_str("</tbody></table>");
            }
            out.push_str("</details>");
        }
        let _ = write!(
            out,
            "<label class=\"pick\"><input type=\"checkbox\" data-atom=\"{}\" data-brief=\"{}\"> Set aside</label></article>",
            esc(&a.id),
            esc(&brief)
        );
        out
    }

    fn recorded_reuse(&self) -> String {
        let m = self.model;
        let used: Vec<_> = m
            .reuse
            .iter()
            .filter(|r| r.mode == "experience-reuse")
            .collect();
        let mut out = String::from("<h2 id=\"h-offered\">What ivm itself has offered</h2>");
        if used.is_empty() {
            out.push_str("<p>No task has asked for earlier experience.</p>");
            return out;
        }
        out.push_str("<div class=\"wide\" tabindex=\"0\" role=\"region\" aria-labelledby=\"h-offered\"><table><thead><tr><th scope=\"col\">Task</th><th scope=\"col\">Offered</th><th scope=\"col\">Refused</th><th scope=\"col\">Outcome</th></tr></thead><tbody>");
        let name = |id: &str| {
            let atom = m.atoms.iter().enumerate().find(|(_, a)| a.id == id);
            atom.map_or_else(
                || format!("<code>{}</code>", esc(short(id))),
                |(i, a)| {
                    format!(
                        "<a href=\"#atom-{i}\">{}</a> ({})",
                        esc(&a.task),
                        atom_word(a)
                    )
                },
            )
        };
        for r in used {
            let selected: Vec<String> = r.selected.iter().map(|(id, _)| name(id)).collect();
            let excluded: Vec<String> = r
                .excluded
                .iter()
                .map(|(id, why, drift)| {
                    format!(
                        "{}: {}{}",
                        name(id),
                        esc(why),
                        if *drift { ", drift" } else { "" }
                    )
                })
                .collect();
            let outcome = match r.outcome.as_str() {
                "positive_transfer" => "It passed with what it was offered",
                "negative_transfer" => "It failed in spite of what it was offered",
                "neutral" => "Judged, without anything offered",
                "pending" => "Not judged yet",
                "unverified" => "Ended without a verdict",
                other => other,
            };
            let _ = write!(
                out,
                "<tr><th scope=\"row\">{}</th><td>{}</td><td>{}</td><td>{}</td></tr>",
                task_link(&r.task),
                if selected.is_empty() {
                    "nothing".into()
                } else {
                    selected.join("<br>")
                },
                if excluded.is_empty() {
                    "nothing on record".into()
                } else {
                    excluded.join("<br>")
                },
                esc(outcome)
            );
        }
        out.push_str("</tbody></table></div><p class=\"faint\">These outcomes say what happened, not that the experience caused it. Verdicts of other owners or workers are passed over without a record.</p>");
        out
    }

    // ---- Evidence ----

    fn evidence(&self) -> String {
        let m = self.model;
        // One line per body, however often it is referred to.
        type References<'a> = (&'a Blob, Vec<(u64, &'a str, &'a str)>);
        let mut bodies: BTreeMap<&str, References<'_>> = BTreeMap::new();
        let mut worst: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for (seq, task, b) in m.references() {
            worst.entry(b.health.code()).or_default().1 += 1;
            let entry = bodies.entry(&b.sha256).or_insert_with(|| (b, Vec::new()));
            entry.1.push((seq, task, &b.role));
            if !entry.0.health.is_alarming() {
                entry.0 = b;
            }
        }
        for (b, _) in bodies.values() {
            worst.entry(b.health.code()).or_default().0 += 1;
        }
        let mut out = String::from(
            "<h1 id=\"h-evidence\">How reliable is the evidence?</h1><p class=\"lead\">Every body that the log names was read and hashed again just now. Missing or mismatched references are listed separately from measured empty files.</p><h2 id=\"h-found\">What was found</h2><div class=\"wide\" tabindex=\"0\" role=\"region\" aria-labelledby=\"h-found\"><table class=\"found\"><thead><tr><th scope=\"col\">Finding</th><th scope=\"col\" class=\"n\">Bodies</th><th scope=\"col\" class=\"n\">References</th><th scope=\"col\">What that means</th></tr></thead><tbody>",
        );
        for (code, kind, label, means) in [
            (
                "verified",
                "sound",
                "Verified",
                "The bytes are there, and match their recorded digest and size.",
            ),
            (
                "empty_measured",
                "sound",
                "Empty, measured",
                "It was read, and there really is nothing in it. This is a measured zero.",
            ),
            (
                "corrupted",
                "alarm",
                "Corrupted",
                "There are bytes, but not the recorded ones. They are not used as evidence.",
            ),
            (
                "missing",
                "alarm",
                "Missing",
                "Nothing is there, and no record explains why. What it said is unknown.",
            ),
            (
                "unreadable",
                "alarm",
                "Unreadable",
                "It could not be read, so whether it is intact is unknown.",
            ),
            (
                "pruned",
                "away",
                "Pruned",
                "It was let go on purpose, by a signed record. What it said is gone.",
            ),
        ] {
            let (n, refs) = worst.get(code).copied().unwrap_or_default();
            let kind = if n == 0 { "quiet" } else { kind };
            let _ = write!(
                out,
                "<tr><th scope=\"row\">{}</th><td class=\"n\">{n}</td><td class=\"n\">{refs}</td><td>{means}</td></tr>",
                tag(kind, label)
            );
        }
        let gaps: Vec<&Event> = m.gaps().collect();
        let _ = write!(
            out,
            "<tr><th scope=\"row\">{}</th><td class=\"n\">–</td><td class=\"n\">{}</td><td>The recorder itself says that it could not measure this. No body exists.</td></tr></tbody></table></div>",
            tag(
                if gaps.is_empty() { "quiet" } else { "away" },
                "Never measured"
            ),
            gaps.len()
        );
        let bad: Vec<_> = bodies
            .values()
            .filter(|(b, _)| b.health.is_alarming())
            .collect();
        if !bad.is_empty() {
            out.push_str("<h2>What is wrong</h2><ul class=\"wrong\">");
            for (b, refs) in bad {
                let _ = write!(
                    out,
                    "<li>{} <p>{}</p><p class=\"faint\">Named in {}, record {}. File <code>cas/blobs/{}</code></p>",
                    health_tag(&b.health),
                    esc(&judge::damage(b)),
                    task_link(refs[0].1),
                    refs.iter()
                        .map(|r| r.0.to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                    esc(&b.sha256)
                );
                out.push_str("</li>");
            }
            out.push_str("</ul>");
        }
        if !gaps.is_empty() {
            out.push_str("<h2>What was never measured</h2><ul>");
            for e in gaps {
                let why = e
                    .diff_omitted
                    .as_deref()
                    .or(e.reason.as_deref())
                    .unwrap_or("no reason given");
                let _ = write!(
                    out,
                    "<li>{}: {} What changed was not recorded in full: {}.</li>",
                    task_link(&e.task),
                    self.sentence(e),
                    esc(why)
                );
            }
            out.push_str("</ul>");
        }
        out.push_str(&self.logs());
        out.push_str(&self.budget());
        let _ = write!(
            out,
            "<h2>All bodies</h2><p>{} on the disk without any record that names {}.</p><details id=\"all-bodies\"><summary>List all {}</summary><div class=\"wide\" tabindex=\"0\" role=\"region\" aria-label=\"All bodies\"><table class=\"all\"><thead><tr><th scope=\"col\">Digest</th><th scope=\"col\">Finding</th><th scope=\"col\">What it is</th><th scope=\"col\" class=\"n\">Recorded size</th><th scope=\"col\">Named in</th></tr></thead><tbody>",
            count(m.unreferenced, "body lies", "bodies lie"),
            if m.unreferenced == 1 { "it" } else { "them" },
            bodies.len()
        );
        for (sha, (b, refs)) in &bodies {
            let digest = if self.mode == Mode::Live && b.health.is_sound() {
                format!("<a href=\"/blob/{0}\"><code>{0}</code></a>", esc(sha))
            } else {
                format!("<code>{}</code>", esc(sha))
            };
            let mut roles: Vec<&str> = refs.iter().map(|r| judge::role(r.2)).collect();
            roles.sort_unstable();
            roles.dedup();
            let mut tasks: Vec<&str> = refs.iter().map(|r| r.1).collect();
            tasks.sort_unstable();
            tasks.dedup();
            let tasks: Vec<String> = tasks.into_iter().map(task_link).collect();
            let _ = write!(
                out,
                "<tr><td>{digest}</td><td>{}</td><td>{}</td><td class=\"n\">{}</td><td>{}</td></tr>",
                health_tag(&b.health),
                roles.join(", "),
                b.recorded_bytes.map_or_else(|| "not recorded".into(), size),
                tasks.join(", ")
            );
        }
        out.push_str("</tbody></table></div></details>");
        out
    }

    fn logs(&self) -> String {
        let m = self.model;
        let chain = |c: &crate::ledger::Chain, name: &str| {
            let state = match &c.broken {
                None => format!(
                    "{} {}, each continues the one before it.",
                    tag("sound", "Unbroken"),
                    count(c.records as usize, "record", "records")
                ),
                Some(why) => format!(
                    "{} {} The {} before that can be followed.",
                    tag("alarm", "Broken"),
                    esc(why),
                    count(c.records as usize, "record", "records")
                ),
            };
            let torn = if c.torn > 0 {
                format!(
                    " {} of an unfinished record follow. Either it is being written, or a crash has cut it off.",
                    size(c.torn as u64)
                )
            } else {
                String::new()
            };
            format!(
                "<dt>{name}</dt><dd>{state}{torn}<span class=\"sub\">Head <code>{}</code></span></dd>",
                esc(&c.head)
            )
        };
        format!(
            "<h2>The logs</h2><dl class=\"pairs logs\">{}{}<dt>Last payment</dt><dd>{}</dd><dt>Signatures</dt><dd>{} The viewer checks SHA-256 links. Private Court inputs, the operator token and signing keys stay closed. Signature verification belongs to the runtime. That takes <code>ivm doctor</code>, which in turn does not read the bodies:{}</dd></dl>",
            chain(&m.spine, "Execution log"),
            chain(&m.budget.chain, "Budget ledger"),
            if m.anchors == 0 {
                tag("away", "No WAG anchor recorded")
            } else if m.anchor_missing {
                format!(
                    "{} A Spine anchor differs from the WAG ledger.",
                    tag("alarm", "Missing")
                )
            } else {
                format!(
                    "{} Every recorded WAG anchor matches.",
                    tag("sound", "Present")
                )
            },
            tag("away", "Not checked here"),
            copyable(&format!("ivm doctor '{}'", m.ledger.replace('\'', "'\\''")))
        )
    }

    fn budget(&self) -> String {
        let grants = &self.model.budget.grants;
        let mut out = format!(
            "<h2 id=\"budget\">The budget</h2><p>In micro-dollars (µ$), a millionth of a dollar each. A settled grant has given back what it did not spend.</p><div class=\"wide\" tabindex=\"0\" role=\"region\" aria-labelledby=\"budget\"><table class=\"budget\"><caption>WAG charges · {} µ$ total. Open child caps reserve parent funds. Settlement releases the cap and transfers only actual spend to the parent. The total counts each charge once.</caption><thead><tr><th scope=\"col\">Grant</th><th scope=\"col\">Use</th><th scope=\"col\" class=\"n\">Spent</th><th scope=\"col\" class=\"n\">Set aside</th><th scope=\"col\" class=\"n\">Left</th><th scope=\"col\" class=\"n\">Cap</th></tr></thead><tbody>",
            self.model.budget.charged
        );
        for g in grants {
            let part = |n: u64| {
                if g.cap == 0 {
                    0.0
                } else {
                    n as f64 / g.cap as f64 * 160.0
                }
            };
            let _ = write!(
                out,
                "<tr{}><th scope=\"row\">{}<span class=\"sub\">{}</span></th><td><svg class=\"use\" width=\"160\" height=\"10\" role=\"img\" aria-label=\"{} of {} spent\"><rect class=\"cap\" width=\"160\" height=\"10\" rx=\"3\"/><rect class=\"aside\" width=\"{:.1}\" height=\"10\" rx=\"3\"/><rect class=\"spent\" width=\"{:.1}\" height=\"10\" rx=\"3\"/></svg></td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
                if g.parent.is_some() {
                    " class=\"child\""
                } else {
                    ""
                },
                esc(&g.jti),
                g.parent
                    .as_ref()
                    .map_or_else(|| "root grant".into(), |p| format!("from {}", esc(p))),
                g.spent,
                g.cap,
                part(g.spent + g.reserved),
                part(g.spent),
                g.spent,
                g.reserved,
                if g.settled {
                    "settled".into()
                } else {
                    g.left().to_string()
                },
                g.cap
            );
        }
        out.push_str("</tbody></table></div>");
        out
    }
}

fn atom_word(a: &Atom) -> &'static str {
    match a.verdict.as_str() {
        "pass" => "passed",
        "fail" => "rejected",
        _ => "undecided",
    }
}

/// The answer of a verifier is its exit status, and what it has printed.
fn host_word(host: &str) -> String {
    if host.starts_with("exit status: 0") {
        "passed".into()
    } else if host.starts_with("exit status: 1") {
        "rejected".into()
    } else {
        "gave no answer".into()
    }
}

fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |c| {
        c.to_uppercase().collect::<String>() + chars.as_str()
    }) + "."
}

fn copyable(command: &str) -> String {
    format!(
        "<span class=\"command\"><code>{0}</code><button type=\"button\" data-copy=\"{0}\">Copy</button></span>",
        esc(command)
    )
}

/// Changed lines with some lines around them.
fn diff_table(lines: &[(Line, &str)]) -> String {
    let near = |i: usize| {
        lines[i.saturating_sub(3)..(i + 4).min(lines.len())]
            .iter()
            .any(|(k, _)| *k != Line::Same)
    };
    if lines.iter().all(|(k, _)| *k == Line::Same) {
        return "<p>The two files are the same.</p>".into();
    }
    let mut out = String::from(
        "<div class=\"diff\" tabindex=\"0\" role=\"region\" aria-label=\"Changed lines\"><table><tbody>",
    );
    let (mut old, mut new, mut skipped) = (0, 0, false);
    for (i, (kind, text)) in lines.iter().enumerate() {
        old += usize::from(*kind != Line::New);
        new += usize::from(*kind != Line::Gone);
        if !near(i) {
            skipped = true;
            continue;
        }
        if skipped {
            out.push_str("<tr class=\"skip\"><td></td><td></td><td>unchanged lines</td></tr>");
            skipped = false;
        }
        let (class, sign, number) = match kind {
            Line::Same => ("same", " ", new),
            Line::Gone => ("gone", "−", old),
            Line::New => ("new", "+", new),
        };
        let _ = write!(
            out,
            "<tr class=\"{class}\"><td class=\"n\">{number}</td><td>{sign}</td><td><code>{}</code></td></tr>",
            esc(text)
        );
    }
    out.push_str("</tbody></table></div>");
    out
}

pub fn base64_sha256(text: &str) -> String {
    use sha2::{Digest, Sha256};
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in Sha256::digest(text.as_bytes()).chunks(3) {
        let mut bits = [0; 3];
        bits[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, bits[0], bits[1], bits[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(DIGITS[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn change_word(change: FileChange) -> &'static str {
    match change {
        FileChange::Added => "added",
        FileChange::Changed => "changed",
        FileChange::Removed => "removed",
    }
}

// HTML parsers normalize CRLF and standalone CR before applying CSP. Also
// handle builds from source archives or working trees with converted assets.
fn inline_hash(text: &str) -> String {
    if text.contains('\r') {
        base64_sha256(&text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        base64_sha256(text)
    }
}

#[test]
fn inline_hash_matches_html_newline_processing() {
    let expected = base64_sha256("a\nb\nc\n");
    assert_eq!(inline_hash("a\r\nb\rc\n"), expected);
    assert_ne!(inline_hash("a\r\nb\rd\n"), expected);
}

pub fn policy(live: bool) -> String {
    let connection = if live { "'self'" } else { "'none'" };
    format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; connect-src {connection}; base-uri 'none'; form-action 'none'",
        inline_hash(STYLE),
        inline_hash(SCRIPT)
    )
}
