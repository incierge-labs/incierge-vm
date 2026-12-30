// SPDX-License-Identifier: Apache-2.0
//! Draws the lines of work of one task. Each line is a machine, and time goes to the
//! right, one column for each step. A copy and a rewound machine leave the line they
//! come from where they have left it, and a handoff stays on its line.

use crate::html::esc;
use crate::model::{Event, Execution, Model, Origin};
use std::collections::HashMap;
use std::fmt::Write;

const GUTTER: usize = 164;
const COLUMN: usize = 57;
const LANE: usize = 72;
const TOP: usize = 34;

struct Mark {
    column: usize,
    lane: usize,
    event: usize,
    /// How many commands in a row it stands for.
    runs: usize,
}

/// What stands below a mark, and how it looks.
fn caption(e: &Event) -> Option<(&'static str, String)> {
    let exit = || match (e.exit_code, e.timed_out) {
        (_, true) => ("ring bad", "timed out".into()),
        (Some(0), _) => ("dot", "exit 0".into()),
        (Some(n), _) => ("ring bad", format!("exit {n}")),
        (None, _) => ("ring odd", "no exit".into()),
    };
    Some(match e.kind.as_str() {
        "vm.create" => ("dot", "start".into()),
        "vm.fork" => ("dot", "copy".into()),
        "vm.rollback" => ("dot", "rewound".into()),
        "task.resume" => ("dot", "taken up".into()),
        "vm.exec" => exit(),
        "vm.snapshot" => ("gem", "checkpoint".into()),
        "vm.submit" => ("box", "handed in".into()),
        "task.verify" => match e.verdict.as_deref() {
            Some("pass") => ("seal good", "passed".into()),
            Some("fail") => ("seal bad", "rejected".into()),
            _ => ("seal odd", "undecided".into()),
        },
        "task.handoff" => ("baton", "handoff".into()),
        "task.complete" => ("seal crown", "accepted".into()),
        _ => return None,
    })
}

fn shape(class: &str, x: usize, y: usize) -> String {
    let tick = format!(
        "<path class=\"glyph\" d=\"M{} {y}l3.5 3.5l6.5 -7\"/>",
        x - 5
    );
    let cross = format!(
        "<path class=\"glyph\" d=\"M{} {}l8 8m0 -8l-8 8\"/>",
        x - 4,
        y - 4
    );
    match class {
        "dot" => format!("<circle class=\"dot\" cx=\"{x}\" cy=\"{y}\" r=\"5\"/>"),
        "ring bad" | "ring odd" => {
            format!("<circle class=\"{class}\" cx=\"{x}\" cy=\"{y}\" r=\"6\"/>")
        }
        "gem" => format!("<path class=\"gem\" d=\"M{x} {}l7 7l-7 7l-7 -7z\"/>", y - 7),
        "box" => format!(
            "<rect class=\"box\" x=\"{}\" y=\"{}\" width=\"12\" height=\"12\" rx=\"2\"/>",
            x - 6,
            y - 6
        ),
        "baton" => format!(
            "<path class=\"dot\" d=\"M{} {}l12 7l-12 7z\"/>",
            x - 5,
            y - 7
        ),
        "seal crown" => format!(
            "<circle class=\"halo\" cx=\"{x}\" cy=\"{y}\" r=\"15\"/><circle class=\"seal good\" cx=\"{x}\" cy=\"{y}\" r=\"11\"/>{tick}"
        ),
        seal => format!(
            "<circle class=\"{seal}\" cx=\"{x}\" cy=\"{y}\" r=\"11\"/>{}",
            match seal {
                "seal good" => tick,
                "seal bad" => cross,
                _ => format!("<path class=\"glyph\" d=\"M{} {y}h8\"/>", x - 4),
            }
        ),
    }
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let head: String = text.chars().take(max - 1).collect();
    format!("{head}…")
}

/// `None` if no machine has ever run for this task.
pub fn draw(model: &Model, task: &str) -> Option<String> {
    let executions: Vec<&Execution> = model.executions.iter().filter(|e| e.task == task).collect();
    let mut lanes: HashMap<&str, usize> = HashMap::new();
    let mut count = 0;
    for e in &executions {
        let kept = (e.origin == Origin::Resumed)
            .then(|| lanes.get(e.parent.as_deref()?).copied())
            .flatten();
        lanes.insert(&e.id, kept.unwrap_or(count));
        count += usize::from(kept.is_none());
    }
    let mut marks: Vec<Mark> = Vec::new();
    for (i, e) in model.events.iter().enumerate() {
        let lane = e.execution.as_deref().and_then(|x| lanes.get(x));
        let (true, Some(&lane), Some(_)) = (e.task == task, lane, caption(e)) else {
            continue;
        };
        if let Some(last) = marks.last_mut() {
            let before = &model.events[last.event];
            let fine = |e: &Event| e.kind == "vm.exec" && e.exit_code == Some(0) && !e.timed_out;
            if before.execution == e.execution {
                // Commands that went well need no mark each, and a verdict says by itself
                // that something was handed in.
                if fine(before) && fine(e) {
                    last.runs += 1;
                    continue;
                }
                if before.kind == "vm.submit" && e.kind == "task.verify" {
                    last.event = i;
                    continue;
                }
            }
        }
        marks.push(Mark {
            column: marks.len(),
            lane,
            event: i,
            runs: 1,
        });
    }
    if marks.is_empty() {
        return None;
    }
    let x = |column: usize| COLUMN / 2 + 2 + column * COLUMN;
    let y = |lane: usize| TOP + lane * LANE;
    let (width, height) = (x(marks.len() - 1) + 48, y(count - 1) + 42);
    let of = |id: &str| -> Vec<&Mark> {
        marks
            .iter()
            .filter(|m| model.events[m.event].execution.as_deref() == Some(id))
            .collect()
    };

    let mut lines = String::new();
    let mut labels: Vec<(Vec<&str>, &Execution)> = Vec::new();
    for e in &executions {
        let lane = lanes[e.id.as_str()];
        match labels.get_mut(lane) {
            Some((agents, _)) => agents.push(&e.agent),
            None => labels.push((vec![&e.agent], e)),
        }
        let own = of(&e.id);
        let (Some(first), Some(last)) = (own.first(), own.last()) else {
            continue;
        };
        let style = if e.may_commit { "line" } else { "line trial" };
        let _ = write!(
            lines,
            "<path class=\"{style}\" d=\"M{} {}H{}\"/>",
            x(first.column),
            y(lane),
            x(last.column) + 24
        );
        // Handed over, a line goes on. Ended, it is closed off.
        let goes_on = executions
            .iter()
            .any(|n| n.origin == Origin::Resumed && n.parent.as_ref() == Some(&e.id));
        if e.ended && !goes_on {
            let _ = write!(
                lines,
                "<path class=\"stop\" d=\"M{} {}v12\"/>",
                x(last.column) + 24,
                y(lane) - 6
            );
        }
        let Some(parent) = e.parent.as_deref() else {
            continue;
        };
        let taken = e.checkpoint.as_ref().and_then(|id| {
            let at = model.checkpoints.iter().find(|c| &c.id == id)?.seq;
            of(parent)
                .into_iter()
                .find(|m| model.events[m.event].seq == at)
        });
        let before = of(parent).into_iter().rfind(|m| m.column < first.column);
        let Some(from) = taken.or(before) else {
            continue;
        };
        let (x1, y1, x2, y2) = (x(from.column), y(from.lane), x(first.column), y(lane));
        if y1 == y2 {
            let _ = write!(lines, "<path class=\"{style}\" d=\"M{x1} {y1}H{x2}\"/>");
        } else {
            let _ = write!(
                lines,
                "<path class=\"{style}\" d=\"M{x1} {y1}H{}C{} {y1} {} {y2} {} {y2}H{x2}\"/>",
                x1 + 20,
                x1 + 42,
                x1 + 30,
                x1 + 54
            );
        }
    }

    let mut out = format!(
        "<div class=\"map\" tabindex=\"0\" role=\"region\" aria-label=\"Map of {}\"><svg class=\"names\" width=\"{GUTTER}\" height=\"{height}\">",
        esc(task)
    );
    for (lane, (agents, e)) in labels.iter().enumerate() {
        let mut agents = agents.clone();
        agents.dedup();
        let kind = match (e.origin, e.may_commit) {
            (Origin::Forked, _) => "copy, cannot commit",
            (Origin::Rewound, true) => "rewound",
            (Origin::Rewound, false) => "rewound copy",
            _ => "main line",
        };
        let _ = write!(
            out,
            "<text class=\"vm\" x=\"0\" y=\"{}\">{}<title>{}</title></text><text class=\"who\" x=\"0\" y=\"{}\">{}</text><text class=\"who\" x=\"0\" y=\"{}\">{kind}</text>",
            y(lane) - 8,
            esc(&clip(&e.vm, 22)),
            esc(&e.vm),
            y(lane) + 8,
            esc(&clip(&agents.join(" → "), 27)),
            y(lane) + 23,
        );
    }
    let _ = write!(
        out,
        "</svg><svg width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\" role=\"group\">{lines}"
    );
    for m in &marks {
        let e = &model.events[m.event];
        let (class, mut words) = caption(e).unwrap_or(("dot", String::new()));
        if m.runs > 1 {
            words = format!("{}× exit 0", m.runs);
        }
        let (x, y) = (x(m.column), y(m.lane));
        let _ = write!(
            out,
            "<a href=\"#e-{}\" aria-label=\"{} in {}\"><rect class=\"hit\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"54\" rx=\"6\"/>{}<text class=\"word\" x=\"{x}\" y=\"{}\">{}</text></a>",
            m.event,
            esc(&words),
            esc(e.vm.as_deref().unwrap_or("no machine")),
            x - COLUMN / 2 + 2,
            y - 19,
            COLUMN - 4,
            shape(class, x, y),
            y + 29,
            esc(&words)
        );
    }
    out.push_str("</svg></div>");
    Some(out)
}
