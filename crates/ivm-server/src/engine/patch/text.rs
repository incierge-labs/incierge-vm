// SPDX-License-Identifier: Apache-2.0
//! What an edit makes of a text. Nothing in here touches a file.
//!
//! A line ends with `\n`, or with the text. An empty text has none.

use std::ops::Range;
use std::time::{Duration, Instant};

use similar::{Algorithm, DiffTag, capture_diff_slices_deadline};

use crate::rpc::{LineRangeEdit, PatchHunk};

/// Longest text that an edit may lead to.
pub(super) const MAX_BYTES: usize = 4 << 20;
/// Each one is searched for in the whole text.
const MAX_HUNKS: usize = 256;
/// Longest excerpt, and longest line in it.
const MAX_EXCERPT: usize = 32 << 10;
const MAX_LINE: usize = 1 << 10;
const GAP: &str = "\n     ...";
/// After this, changes that are close to each other may be shown as one.
const DIFF_TIME: Duration = Duration::from_millis(50);

pub(super) fn lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

fn check_len(text: &str) -> Result<(), String> {
    if text.len() > MAX_BYTES {
        return Err(format!("the result would exceed {MAX_BYTES} bytes"));
    }
    Ok(())
}

/// Apply all hunks, one after the other, or none.
pub(super) fn apply_hunks(text: &str, hunks: &[PatchHunk]) -> Result<String, String> {
    if hunks.len() > MAX_HUNKS {
        return Err(format!("more than {MAX_HUNKS} hunks"));
    }
    let mut text = text.to_owned();
    for (n, PatchHunk { old, new }) in hunks.iter().enumerate() {
        let Some(first) = old.chars().next() else {
            return Err(format!("`old` of hunk {n} is empty"));
        };
        if old == new {
            return Err(format!("hunk {n} changes nothing"));
        }
        let Some(at) = text.find(old.as_str()) else {
            let hint = match old.contains('\n') && !old.contains('\r') && text.contains("\r\n") {
                true => ". The file has lines that end with CR LF",
                false => "",
            };
            return Err(format!("`old` of hunk {n} is not in the file{hint}"));
        };
        // Also one that overlaps with the first: it is not clear either which is meant.
        if text[at + first.len_utf8()..].contains(old.as_str()) {
            return Err(format!("`old` of hunk {n} is in the file more than once"));
        }
        text.replace_range(at..at + old.len(), new);
        check_len(&text)?;
    }
    Ok(text)
}

/// How a line ends. Empty if it is the last one, and the text just stops.
fn ending(line: &str) -> &'static str {
    if line.ends_with("\r\n") {
        "\r\n"
    } else if line.ends_with('\n') {
        "\n"
    } else {
        ""
    }
}

pub(super) fn replace_lines(text: &str, edit: &LineRangeEdit) -> Result<String, String> {
    let lines = lines(text);
    let (start, end) = (edit.start_line, edit.end_line);
    if start == 0 || start > end || end > lines.len() {
        return Err(format!(
            "lines {start} to {end} are not a part of its {} lines",
            lines.len()
        ));
    }
    let last = ending(lines[end - 1]);
    // The last line of a text may have no ending. Then its first one shows which is used.
    let style = match last {
        "" => ending(lines[0]),
        last => last,
    };
    let mut new = edit.replacement.clone();
    if !style.is_empty() {
        new = new.replace("\r\n", "\n");
        if style == "\r\n" {
            new = new.replace('\n', style);
        }
    }
    if !new.is_empty() && !new.ends_with('\n') {
        new.push_str(last);
    }
    let result = [&lines[..start - 1].concat(), &new, &lines[end..].concat()]
        .map(String::as_str)
        .concat();
    check_len(&result)?;
    Ok(result)
}

/// Which lines differ: in the old text, and in the new one. Where lines were only added, the
/// range in the old text is empty, and the other way round.
pub(super) fn changes(old: &[&str], new: &[&str]) -> (Vec<Range<usize>>, Vec<Range<usize>>) {
    let deadline = Some(Instant::now() + DIFF_TIME);
    capture_diff_slices_deadline(Algorithm::Myers, old, new, deadline)
        .into_iter()
        .filter(|op| op.tag() != DiffTag::Equal)
        .map(|op| (op.old_range(), op.new_range()))
        .unzip()
}

/// Show `lines` around `sites`, which are in order, with their numbers.
pub(super) fn excerpt(lines: &[&str], sites: &[Range<usize>], context: usize) -> String {
    let mut shown = String::new();
    // Last complete line with room for a trailing gap if more lines don't fit.
    let mut cut = 0;
    // The first line after what is shown already.
    let mut next = 0;
    for site in sites {
        let from = site.start.saturating_sub(context).max(next);
        let to = site.end.saturating_add(context).min(lines.len());
        if from >= to {
            continue;
        }
        if from > next && !shown.is_empty() {
            shown.push_str(GAP);
        }
        for (n, line) in lines[from..to].iter().enumerate() {
            let line = line.strip_suffix('\n').unwrap_or(line);
            let line = line.strip_suffix('\r').unwrap_or(line);
            let line = format!("{:>4} | {}", from + n + 1, clip(line, MAX_LINE));
            if !shown.is_empty() {
                shown.push('\n');
            }
            shown.push_str(&line);
            if shown.len() > MAX_EXCERPT {
                shown.truncate(cut);
                shown.push_str(GAP);
                return shown;
            }
            if shown.len() + GAP.len() <= MAX_EXCERPT {
                cut = shown.len();
            }
        }
        next = to;
    }
    shown
}

/// The start of a text that is too long, which then ends with an ellipsis.
pub(super) fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.into();
    }
    let mut end = max;
    // The start of a text is always a boundary.
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

#[cfg(test)]
mod tests {
    use std::slice::from_ref;

    use super::*;

    fn hunk(old: &str, new: &str) -> PatchHunk {
        PatchHunk {
            old: old.into(),
            new: new.into(),
        }
    }

    fn range(start_line: usize, end_line: usize, replacement: &str) -> LineRangeEdit {
        LineRangeEdit {
            start_line,
            end_line,
            replacement: replacement.into(),
        }
    }

    #[test]
    fn hunks_apply_in_order_and_only_to_what_is_there_exactly_once() {
        let apply = apply_hunks;
        // The second one only matches what the first one has written.
        let both = [hunk("b", "xy"), hunk("xy\nc", "z")];
        assert_eq!(apply("a\nb\nc\n", &both).unwrap(), "a\nz\n");
        for (text, wrong) in [
            ("a b a", hunk("a", "c")),
            // These overlap.
            ("aaa", hunk("aa", "b")),
            ("ééé", hunk("éé", "b")),
            ("a", hunk("b", "c")),
            ("a", hunk("", "c")),
            ("a", hunk("a", "a")),
        ] {
            let fine = hunk(text, &format!("{text}!"));
            assert!(apply(text, from_ref(&wrong)).is_err(), "{wrong:?}");
            assert!(apply(text, &[wrong, fine.clone()]).is_err());
            // Control.
            assert_eq!(apply(text, &[fine]).unwrap(), format!("{text}!"));
        }
        let hint = apply("a\r\nb\r\n", &[hunk("a\nb", "c")]).unwrap_err();
        assert!(hint.contains("CR LF"), "{hint}");
        let large = "x".repeat(MAX_BYTES);
        assert!(apply("a", &[hunk("a", &large)]).is_ok());
        assert!(apply("ab", &[hunk("a", &large)]).is_err());
    }

    #[test]
    fn line_ranges_keep_the_endings_of_the_lines_that_they_replace() {
        for (text, edit, expected) in [
            ("a\nb\nc\n", range(2, 2, "B"), "a\nB\nc\n"),
            ("a\nb\nc\n", range(2, 2, "B\n"), "a\nB\nc\n"),
            ("a\nb\nc\n", range(2, 2, "B\n\n"), "a\nB\n\nc\n"),
            ("a\nb\nc\n", range(1, 3, "x\ny"), "x\ny\n"),
            ("a\nb\nc\n", range(2, 3, ""), "a\n"),
            ("a\r\nb\r\nc", range(1, 2, "x\ny"), "x\r\ny\r\nc"),
            ("a\r\nb\r\nc", range(2, 2, "x\r\ny\r\n"), "a\r\nx\r\ny\r\nc"),
            // The last line ends with the file, and still does.
            ("a\r\nb", range(2, 2, "x\ny"), "a\r\nx\r\ny"),
            ("a\nb", range(2, 2, "B"), "a\nB"),
            ("a\nb\n", range(1, 1, "x\r\ny"), "x\ny\nb\n"),
        ] {
            assert_eq!(replace_lines(text, &edit).unwrap(), expected, "{edit:?}");
        }
        for (start, end) in [(0, 1), (2, 1), (1, 3), (3, 3), (0, 0)] {
            assert!(replace_lines("a\nb\n", &range(start, end, "x")).is_err());
        }
        assert!(replace_lines("", &range(1, 1, "x")).is_err());
    }

    #[test]
    fn excerpts_number_the_lines_around_each_change() {
        let old: String = (1..=30).map(|n| format!("line {n}\n")).collect();
        let new = old
            .replace("line 3\n", "")
            .replace("line 20\n", "twenty\r\n");
        let (old, new) = (lines(&old), lines(&new));
        let (before, after) = changes(&old, &new);
        assert_eq!(
            (&before[..], &after[..]),
            (&[2..3, 19..20][..], &[2..2, 18..19][..])
        );
        assert_eq!(
            excerpt(&new, &after, 1),
            "   2 | line 2\n   3 | line 4\n     ...\n  18 | line 19\n  19 | twenty\n  20 | line 21"
        );
        assert_eq!(excerpt(&old, &before[..1], 0), "   3 | line 3");
        // Windows that overlap are shown once.
        assert_eq!(excerpt(&old, &before, 30).lines().count(), 30);
        assert_eq!(excerpt(&[], from_ref(&(0..0)), 4), "");
        let long = "é".repeat(MAX_EXCERPT);
        assert!(excerpt(&[&long], from_ref(&(0..1)), 0).len() < 2 * MAX_LINE);
        let many = vec!["some line\n"; MAX_EXCERPT];
        let all = excerpt(&many, from_ref(&(0..many.len())), 0);
        assert!(all.len() <= MAX_EXCERPT && all.ends_with(GAP));
    }

    #[test]
    fn excerpt_budget_includes_gaps_and_separators() {
        let sites: Vec<_> = (0..64).step_by(2).map(|n| n..n + 1).collect();
        // Each numbered line, newline and gap occupies 1024 bytes. The last
        // line has ten extra bytes in place of its missing newline and gap.
        let line = "x".repeat(1007);
        let last = "y".repeat(1017);
        let mut lines = [line.as_str(); 65];
        lines[62] = &last;
        let exact = excerpt(&lines, &sites, 0);
        assert_eq!(exact.len(), MAX_EXCERPT);
        assert!(exact.ends_with(&last));

        let mut more = sites;
        more.push(64..65);
        let truncated = excerpt(&lines, &more, 0);
        assert!(truncated.len() <= MAX_EXCERPT);
        assert!(truncated.ends_with(&format!("  61 | {line}{GAP}")));
    }
}
