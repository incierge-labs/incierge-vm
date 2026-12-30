// SPDX-License-Identifier: Apache-2.0
//! Whether a file can be parsed, by its extension and shell interpreter.
//!
//! A checker that cannot be run has found nothing: its result is neither a pass nor a syntax
//! error. None of them writes to the workspace, or a rejected edit would leave traces there.

use std::sync::LazyLock;

use regex::Regex;

/// Compiles without running anything. Unlike `py_compile`, this writes no bytecode, which
/// would show up as a change of the workspace.
const PYTHON: &str = r#"import sys, traceback
path = sys.argv[1]
try:
    with open(path, "rb") as source:
        compile(source.read(), path, "exec", dont_inherit=True)
except (SyntaxError, ValueError) as error:
    sys.stderr.write("".join(traceback.format_exception_only(type(error), error)))
    sys.exit(3)
"#;

/// Where programs are looked for. The workspace is not among them.
pub(super) const PATH: &str = "/usr/bin:/bin:/usr/local/bin";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Syntax {
    pub checked: bool,
    pub ok: Option<bool>,
    pub diagnostics: String,
    /// Where the error is, counted from 1.
    pub line: Option<usize>,
}

impl Syntax {
    fn passed(note: &str) -> Self {
        Self {
            checked: true,
            ok: Some(true),
            diagnostics: note.into(),
            line: None,
        }
    }

    fn failed(diagnostics: String, line: Option<usize>) -> Self {
        Self {
            checked: true,
            ok: Some(false),
            diagnostics,
            line,
        }
    }
}

pub(super) enum Checker {
    /// The host has looked at the text, which it only parses.
    Done(Syntax),
    /// Only a program in the VM can tell.
    Guest(GuestCheck),
}

pub(super) struct GuestCheck {
    pub argv: Vec<String>,
    /// Exit codes that stand for a syntax error. All others but 0 mean that the program is
    /// missing, or did not get to the file.
    rejects: &'static [i32],
}

impl GuestCheck {
    pub fn judge(&self, exit_code: i32, output: &str) -> Syntax {
        let output = output.trim_end();
        if exit_code == 0 {
            return Syntax::passed("");
        }
        if !self.rejects.contains(&exit_code) {
            return Syntax {
                diagnostics: format!(
                    "not checked, as the checker failed with exit code {exit_code}: {output}"
                ),
                ..Syntax::default()
            };
        }
        // `line 3` in Python and bash, `name: 3: ` in dash.
        static LINE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?:\bline |: )([0-9]+)\b").expect("fixed pattern"));
        let line = LINE.captures(output).and_then(|c| c[1].parse().ok());
        let diagnostics = match output {
            "" => format!("the checker gave no reason, but exit code {exit_code}"),
            output => output.into(),
        };
        Syntax::failed(diagnostics, line)
    }
}

/// `None` if nothing here knows files of this kind.
pub(super) fn checker(path: &str, text: &str) -> Option<Checker> {
    let name = path.rsplit('/').next().unwrap_or_default();
    let (_, extension) = name.rsplit_once('.')?;
    // Never an option, whatever the file is called.
    let file = format!("./{path}");
    let guest = |argv: &[&str], rejects: &'static [i32]| {
        Checker::Guest(GuestCheck {
            argv: argv.iter().copied().map(String::from).collect(),
            rejects,
        })
    };
    Some(match extension {
        // IgnoredAny scans a complete value iteratively, without converting
        // numbers to floats or Unicode escapes to Rust strings.
        "json" => Checker::Done(match serde_json::from_str::<serde::de::IgnoredAny>(text) {
            Ok(_) => Syntax::passed(""),
            Err(e) => Syntax::failed(e.to_string(), Some(e.line()).filter(|n| *n > 0)),
        }),
        "rs" => Checker::Done(match check_delimiters(text) {
            Ok(()) => Syntax::passed("only strings, comments and delimiters were checked"),
            Err((why, line)) => Syntax::failed(format!("line {line}: {why}"), Some(line)),
        }),
        // The shell reports a missing program with an exit code, where a guest can otherwise
        // only fail as a whole.
        "py" => {
            let exec = "exec python3 \"$@\"";
            let argv = [
                "/bin/sh",
                "-c",
                exec,
                "sh",
                "-I",
                "-B",
                "-c",
                PYTHON,
                file.as_str(),
            ];
            guest(&argv, &[3])
        }
        "sh" => match shell_dialect(text)? {
            "sh" => guest(&["/bin/sh", "-n", &file], &[1, 2]),
            "bash" => {
                // A missing Bash yields 127, so an ash-only guest can keep
                // the edit and report that the syntax was not checked.
                let exec = "exec bash --noprofile --norc -n \"$1\"";
                guest(&["/bin/sh", "-c", exec, "sh", &file], &[2])
            }
            _ => return None,
        },
        _ => return None,
    })
}

/// Use only the dialect name. Never run a path or flags supplied by the file.
fn shell_dialect(text: &str) -> Option<&str> {
    let Some(rest) = text.strip_prefix("#!") else {
        return Some("sh");
    };
    let mut words = rest.lines().next()?.split_ascii_whitespace();
    let mut interpreter = words.next()?;
    if interpreter.rsplit('/').next()? == "env" {
        interpreter = match words.next()? {
            "-S" | "--split-string" => words.next()?,
            name => name,
        };
    }
    interpreter.rsplit('/').next()
}

/// Rust has no parser here, and a compiler would also reject a file for what is missing around
/// it. But no file whose delimiters do not match can be parsed, not even as input of a macro.
fn check_delimiters(text: &str) -> Result<(), (String, usize)> {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let line_at = |at: usize| 1 + text[..at].matches('\n').count();
    let unterminated = |what: &str, at: usize| Err((format!("unterminated {what}"), line_at(at)));
    let mut open: Vec<(char, usize)> = Vec::new();
    let mut at = 0;
    if text.starts_with("#!") && !text[2..].trim_start().starts_with('[') {
        at = text.find('\n').unwrap_or(text.len());
    }
    while let Some(c) = text[at..].chars().next() {
        let start = at;
        let rest = &text[at..];
        if rest.starts_with("//") {
            at += rest.find('\n').unwrap_or(rest.len());
        } else if rest.starts_with("/*") {
            let mut depth = 0;
            loop {
                let rest = &text[at..];
                if rest.starts_with("/*") {
                    depth += 1;
                    at += 2;
                } else if rest.starts_with("*/") {
                    depth -= 1;
                    at += 2;
                    if depth == 0 {
                        break;
                    }
                } else if let Some(c) = rest.chars().next() {
                    at += c.len_utf8();
                } else {
                    return unterminated("comment", start);
                }
            }
        } else if c == '"' {
            match closing(&rest[1..], '"') {
                Some(len) => at += 1 + len,
                None => return unterminated("string", start),
            }
        } else if c == '\'' {
            let mut after = rest[1..].chars();
            match (after.next(), after.next()) {
                (Some('\\'), _) => match closing(&rest[1..], '\'') {
                    Some(len) => at += 1 + len,
                    None => return unterminated("character", start),
                },
                (Some(c), Some('\'')) => at += 2 + c.len_utf8(),
                // A lifetime or a label.
                _ => at += 1,
            }
        } else if is_word(c) {
            let len = rest.find(|c: char| !is_word(c)).unwrap_or(rest.len());
            at += len;
            let hashes = text[at..].bytes().take_while(|b| *b == b'#').count();
            if matches!(&rest[..len], "r" | "br" | "cr") && text[at + hashes..].starts_with('"') {
                at += hashes + 1;
                let end = format!("\"{}", "#".repeat(hashes));
                match text[at..].find(&end) {
                    Some(len) => at += len + end.len(),
                    None => return unterminated("raw string", start),
                }
            }
        } else {
            at += c.len_utf8();
            let opened = match c {
                '(' | '[' | '{' => {
                    open.push((c, start));
                    continue;
                }
                ')' => '(',
                ']' => '[',
                '}' => '{',
                _ => continue,
            };
            match open.pop() {
                Some((found, _)) if found == opened => {}
                Some((found, at)) => {
                    let why = format!("`{c}` does not close the `{found}` of line {}", line_at(at));
                    return Err((why, line_at(start)));
                }
                None => return Err((format!("`{c}` closes nothing"), line_at(start))),
            }
        }
    }
    match open.pop() {
        Some((c, at)) => Err((format!("`{c}` is never closed"), line_at(at))),
        None => Ok(()),
    }
}

/// The length up to and including the next `quote` that has no backslash before it.
fn closing(text: &str, quote: char) -> Option<usize> {
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        if c == '\\' {
            chars.next();
        } else if c == quote {
            return Some(at + c.len_utf8());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delimiters_are_only_counted_outside_of_strings_characters_and_comments() {
        for good in [
            "",
            "fn f<'a>(x: &'a str) -> [u8; 2] { [b'(', b'\\''] }",
            "const S: &str = \"} \\\" )\"; // (\n/* { /* [ */ ( */",
            "let c = ['{', '\\\\', '\\u{7D}', '\"', '\\'', 'é'];",
            "let r = (r\"\\\", r#\"\"(\"#, br##\"\"#{\"##, r#fn);",
            "'outer: loop { break 'outer }",
            "#!/usr/bin/env run (\nfn main() {}\n",
            "#![deny(unsafe_code)]\n",
        ] {
            assert_eq!(check_delimiters(good), Ok(()), "{good}");
        }
        for (bad, line) in [
            ("fn f() {\n", 1),
            ("fn f() {\n(]\n}", 2),
            ("}\n", 1),
            ("\n\"abc\n", 2),
            ("/* /* */", 1),
            ("\n\nr#\"abc\"", 3),
            ("let c = '\\'", 1),
        ] {
            let (why, at) = check_delimiters(bad).unwrap_err();
            assert_eq!(at, line, "{bad}: {why}");
        }
    }

    #[test]
    fn a_checker_that_does_not_run_says_nothing_about_the_file() {
        let Some(Checker::Guest(check)) = checker("a/b.py", "") else {
            panic!("Python is checked in the VM")
        };
        assert_eq!(check.argv.last().unwrap(), "./a/b.py");
        let error = "  File \"./a/b.py\", line 12\nSyntaxError: invalid syntax\n";
        let failed = check.judge(3, error);
        assert_eq!((failed.ok, failed.line), (Some(false), Some(12)));
        assert_eq!(check.judge(0, "").ok, Some(true));
        // Python itself, a shell without it, and a sandbox without the shell.
        for code in [1, 126, 127, 71] {
            let unknown = check.judge(code, "not found");
            assert_eq!((unknown.checked, unknown.ok), (false, None));
            assert!(unknown.diagnostics.contains("not found"));
        }
        let Some(Checker::Guest(check)) = checker("-c.sh", "") else {
            panic!("so are shell scripts")
        };
        assert_eq!(check.argv, ["/bin/sh", "-n", "./-c.sh"]);
        let dash = check.judge(2, "./-c.sh: 7: Syntax error: end of file unexpected");
        assert_eq!((dash.ok, dash.line), (Some(false), Some(7)));
        assert!(!check.judge(2, "").diagnostics.is_empty());
        assert_eq!(check.judge(127, "").ok, None);
    }

    #[test]
    fn the_host_checks_json_and_no_unknown_kinds() {
        let json = |text| match checker("a.json", text) {
            Some(Checker::Done(syntax)) => syntax,
            _ => panic!("the host does this"),
        };
        assert_eq!(json("{\"a\": 1}\n").ok, Some(true));
        let failed = json("{\n\"a\": }\n");
        assert_eq!((failed.ok, failed.line), (Some(false), Some(2)));
        for other in ["Makefile", "a.txt", "a.py/b", "json"] {
            assert!(checker(other, "").is_none(), "{other}");
        }
    }
}
