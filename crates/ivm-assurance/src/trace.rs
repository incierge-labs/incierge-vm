// SPDX-License-Identifier: Apache-2.0
//! Which code and which tests each requirement has: `state/traceability_matrix.json`.
//!
//! The links are in [`links`]. The matrix is generated from them and from the documents that
//! state the requirements, with the links also the other way around: from each test and each
//! symbol to its requirements. It is checked against the sources, and after a run of all tests
//! also against their results, so a link that leads nowhere, or to a test that was not
//! executed, is a defect.

mod links;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use ivm_proto::Sha256Digest;
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "incierge-vm.traceability.v1";
const REQUIREMENTS: &str = "docs/DEFINITION_OF_DONE.md";
/// Names the invariants of level 0, which the Definition of Done does not number.
const INVARIANTS: &str = "docs/M16.md";

/// All that have to be there: the 28 mandatory items, and the invariants of level 0.
pub fn required() -> Vec<String> {
    let mandatory = [("S0", 6), ("M0", 5), ("V0", 6), ("D0", 5), ("G0", 6)];
    let all = mandatory.into_iter().chain([("L0-", 5)]);
    all.flat_map(|(prefix, count)| (1..=count).map(move |n| format!("{prefix}{n}")))
        .collect()
}

/// Something that is defined in a file of the repository.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Place {
    pub file: String,
    /// `function`, `Type`, or `Type::method`.
    pub symbol: String,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}#{}", self.file, self.symbol)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    pub id: String,
    pub document: String,
    pub statement: String,
    /// If the statement changes, the links have to be looked at again.
    pub statement_sha256: Sha256Digest,
    pub implementation: Vec<Place>,
    /// Tests in which something correct is done, and accepted.
    pub positive: Vec<Place>,
    /// Tests in which something forbidden or broken is refused, held or stopped.
    pub negative: Vec<Place>,
    /// What the statement asks for and these links do not show. Empty if they show all of it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub not_shown: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matrix {
    pub schema: String,
    pub requirements: Vec<Requirement>,
    /// From each symbol and each test back to the requirements that name it.
    pub backward: BTreeMap<String, BTreeSet<String>>,
}

/// The statement of a requirement, from the document that has it.
fn statement(root: &Path, id: &str) -> Result<(String, String), String> {
    let (document, prefix) = match id.starts_with("L0-") {
        true => (INVARIANTS, format!("| {id} | ")),
        false => (REQUIREMENTS, format!("- [ ] {id}\u{3000}")),
    };
    let text = fs::read_to_string(root.join(document)).map_err(|e| format!("{document}: {e}"))?;
    // The other tables there say how the invariants are tested.
    let text = match id.starts_with("L0-") {
        true => section(&text, "## Containment"),
        false => &text,
    };
    let mut found = text.lines().filter_map(|l| l.strip_prefix(&prefix));
    match (found.next(), found.next()) {
        (Some(statement), None) => Ok((document.into(), statement.trim_end_matches(" |").into())),
        _ => Err(format!("{document} does not state {id} once")),
    }
}

/// From the headline that starts with `title` to the next one.
fn section<'a>(text: &'a str, title: &str) -> &'a str {
    let start = match text.starts_with(title) {
        true => 0,
        false => text
            .find(&format!("\n{title}"))
            .map_or(text.len(), |n| n + 1),
    };
    let text = &text[start..];
    let end = text[1.min(text.len())..].find("\n#");
    end.map_or(text, |n| &text[..n + 1])
}

/// Links as the matrix has them.
fn places(all: &[(&str, &str)]) -> Vec<Place> {
    let all = all.iter().map(|&(file, symbol)| Place {
        file: format!("crates/{file}"),
        symbol: symbol.into(),
    });
    all.collect()
}

fn backward(requirements: &[Requirement]) -> BTreeMap<String, BTreeSet<String>> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for r in requirements {
        for place in r
            .implementation
            .iter()
            .chain(&r.positive)
            .chain(&r.negative)
        {
            let ids = found.entry(place.to_string()).or_default();
            ids.insert(r.id.clone());
        }
    }
    found
}

impl Matrix {
    pub fn path(root: &Path) -> PathBuf {
        root.join("state/traceability_matrix.json")
    }

    pub fn generate(root: &Path) -> Result<Self, String> {
        let mut requirements = Vec::new();
        for link in links::LINKS {
            let (document, statement) = statement(root, link.id)?;
            requirements.push(Requirement {
                id: link.id.into(),
                document,
                statement_sha256: Sha256Digest::of(statement.as_bytes()),
                statement,
                implementation: places(link.implementation),
                positive: places(link.positive),
                negative: places(link.negative),
                not_shown: links::not_shown(link.id).into(),
            });
        }
        Ok(Self {
            schema: SCHEMA.into(),
            backward: backward(&requirements),
            requirements,
        })
    }

    pub fn load(root: &Path) -> Result<Self, String> {
        let path = Self::path(root);
        let text = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_slice(&text).map_err(|e| e.to_string())
    }

    pub fn encode(&self) -> String {
        let text = serde_json::to_string_pretty(self).expect("it has only strings as keys");
        text + "\n"
    }

    /// How many links there are, in one direction.
    pub fn links(&self) -> usize {
        let of = |r: &Requirement| r.implementation.len() + r.positive.len() + r.negative.len();
        self.requirements.iter().map(of).sum()
    }

    /// Everything that is missing, or leads nowhere.
    pub fn defects(&self, root: &Path) -> Vec<String> {
        let mut found = Vec::new();
        let is: Vec<&str> = self.requirements.iter().map(|r| &r.id[..]).collect();
        let mut has: BTreeMap<&str, usize> = BTreeMap::new();
        is.iter().for_each(|id| *has.entry(id).or_default() += 1);
        let required = required();
        for id in &required {
            match has.remove(&id[..]) {
                Some(1) => {}
                Some(n) => found.push(format!("{id} is there {n} times")),
                None => found.push(format!("{id} is missing")),
            }
        }
        found.extend(has.keys().map(|id| format!("nobody requires {id}")));
        if self.schema != SCHEMA {
            found.push(format!("the schema is {}", self.schema));
        }
        if self.backward != backward(&self.requirements) {
            found.push("the links back do not match those forward".into());
        }
        let mut files = Sources::new(root);
        for r in &self.requirements {
            r.defects(root, &mut files, &mut found);
        }
        found
    }

    /// Links to tests that have not passed, by the `results` of the gate: the output of all
    /// test binaries, each after a line `binary PACKAGE/NAME-HASH`. A bare target counts
    /// only if it belongs to one linked package. Each start needs a single status
    /// and both passed and ignored totals must agree with the summary. Tests can
    /// print summaries, too, so nothing counts before the end of what a binary has written.
    /// They can also print the line that a binary begins with, so a failure may be that of any
    /// binary before it. The gate only goes on after a binary without one, so if there is any,
    /// these are no results of a complete run, and nothing in them counts. Tests are executed one
    /// after the other, so if another one seems to begin while nobody knows what has become of
    /// the last one, that has printed it, or its own result cannot be read. Nothing that follows
    /// in this binary counts then. A terminal status without a start may belong
    /// to a test before any apparent boundary and invalidates the entire run.
    pub fn not_executed(&self, results: &str) -> Vec<String> {
        let mut passed = BTreeSet::new();
        let mut block = Block::default();
        // Only a single terminal status can close a start. Unattributed output may
        // interrupt a line, but a second status cannot establish execution.
        let mut running = None;
        let mut is_unclear = false;
        let mut unreliable = false;
        for line in results.lines() {
            let mut end = line;
            if let Some(name) = line.strip_prefix("binary ") {
                // A binary does not end within a test, so that has printed this line.
                // Once a boundary is ambiguous, more output from the same
                // test can simulate any number of complete binaries.
                is_unclear |= running.is_some() || (!block.started.is_empty() && !block.complete());
                let (package, name) = match name.split_once('/') {
                    Some((package, name)) => (Some(package), name),
                    None => (None, name),
                };
                let binary = name.rsplit_once('-').map_or(name, |(name, _)| name);
                let next = Block {
                    package,
                    binary,
                    ..Block::default()
                };
                passed.extend(std::mem::replace(&mut block, next).passed());
                running = None;
                continue;
            } else if let Some(summary) = line.strip_prefix("test result: ") {
                let count = summary.strip_prefix("ok. ").and_then(|s| {
                    let (passed, rest) = s.split_once(" passed; 0 failed; ")?;
                    let (ignored, _) = rest.split_once(" ignored;")?;
                    Some((passed.parse().ok()?, ignored.parse().ok()?))
                });
                unreliable |= count.is_none();
                if running.is_some() {
                    block.invalid = true;
                    continue;
                }
                // More completed tests than the runner reports can also
                // mean that a test fabricated a boundary and statuses.
                unreliable |= count.is_some_and(|(passed, ignored)| {
                    passed < block.pending.len() || ignored < block.ignored
                }) || (block.count.is_some() && block.count != count);
                block.count = count;
                continue;
            } else if let Some((name, rest)) = line
                .strip_prefix("test ")
                .and_then(|l| l.split_once(" ... "))
            {
                if running.is_some() {
                    // A serial runner cannot start another test here. The line is
                    // output of the open test. Only the earlier prefix is attributable.
                    is_unclear = true;
                    unreliable |= rest == "FAILED";
                    continue;
                }
                unreliable |= block.count.is_some() || !block.started.insert(name);
                running = Some(name);
                end = rest;
            }
            let ignored = end == "ignored" || end.starts_with("ignored, ");
            if end == "FAILED" {
                unreliable = true;
            } else if end == "ok" || ignored {
                let Some(name) = running.take() else {
                    // This may close a test that printed the apparent end of
                    // its own binary and any number of subsequent blocks.
                    unreliable = true;
                    block.invalid = true;
                    continue;
                };
                block.invalid |= block.count.is_some();
                if ignored {
                    block.ignored += 1;
                } else {
                    block.pending.insert(name);
                    if is_unclear {
                        block.unclear.insert(name);
                    }
                }
            }
        }
        passed.extend(block.passed());
        if unreliable {
            passed.clear();
        }
        let tests = self.requirements.iter();
        let tests: BTreeMap<_, _> = tests
            .flat_map(|r| r.positive.iter().chain(&r.negative))
            .map(|place| (place, target(&place.file)))
            .collect();
        let mut owners: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (package, binary) in tests.values().flatten() {
            owners.entry(binary).or_default().insert(package);
        }
        let missing = tests.iter().filter(|(place, target)| {
            let Some((package, binary)) = target else {
                return true;
            };
            let binary = binary.as_str();
            let unique = owners[binary].len() == 1;
            let names = test_names(&place.file, &place.symbol);
            !names.iter().any(|name| {
                passed.contains(&(Some(*package), binary, name.as_str()))
                    || (unique && passed.contains(&(None, binary, name.as_str())))
            })
        });
        missing
            .map(|(p, _)| format!("{p} was not executed with success"))
            .collect()
    }
}

/// What one test binary has written.
#[derive(Default)]
struct Block<'a> {
    package: Option<&'a str>,
    binary: &'a str,
    started: BTreeSet<&'a str>,
    ignored: usize,
    invalid: bool,
    unclear: BTreeSet<&'a str>,
    /// Tests that seem to have passed.
    pending: BTreeSet<&'a str>,
    /// How many have, by the last summary.
    count: Option<(usize, usize)>,
}

impl<'a> Block<'a> {
    fn complete(&self) -> bool {
        !self.invalid
            && self.count == Some((self.pending.len(), self.ignored))
            && self.started.len() == self.pending.len() + self.ignored
    }

    /// Binary and name of all tests that have passed, once nothing more follows.
    fn passed(self) -> Vec<(Option<&'a str>, &'a str, &'a str)> {
        if !self.complete() {
            return Vec::new();
        }
        let tests = self.pending.difference(&self.unclear).copied();
        tests.map(|t| (self.package, self.binary, t)).collect()
    }
}

/// The package and test target that a file is compiled into.
fn target(file: &str) -> Option<(&str, String)> {
    let (package, rest) = file.strip_prefix("crates/")?.split_once('/')?;
    match rest.split_once('/')? {
        ("src", _) => Some((package, package.replace('-', "_"))),
        ("tests", name) => {
            let name = name.split_once('/').map_or(name, |(dir, _)| dir);
            Some((package, name.trim_end_matches(".rs").into()))
        }
        _ => None,
    }
}

/// What a test in a file can be called in the output of its binary: by the module that the file
/// is, and there by itself or in the module `tests`.
fn test_names(file: &str, symbol: &str) -> [String; 2] {
    let rest = file.split('/').skip(2);
    let mut modules: Vec<&str> = rest.map(|m| m.trim_end_matches(".rs")).collect();
    // `tests/name.rs` and `tests/name/main.rs` are crates, and so is `src/lib.rs`.
    if file.contains("/tests/") && file.split('/').nth(2) == Some("tests") {
        modules.drain(..2.min(modules.len()));
    } else {
        modules.drain(..1.min(modules.len()));
    }
    if matches!(modules.last(), Some(&("main" | "lib" | "mod"))) {
        modules.pop();
    }
    let name = |inner: &[&str]| [&modules[..], inner, &[symbol]].concat().join("::");
    [name(&[]), name(&["tests"])]
}

/// Compare cfg string values as Rust reads them. Raw strings only undergo
/// source newline normalization. A continued cooked string skips ASCII whitespace.
fn string_value(literal: &str) -> Option<String> {
    let literal = literal.strip_prefix(['b', 'c']).unwrap_or(literal);
    let raw = literal.starts_with('r');
    let quoted = literal.trim_start_matches(['r', '#']).trim_end_matches('#');
    let body = quoted
        .strip_prefix('"')?
        .strip_suffix('"')?
        .replace("\r\n", "\n");
    if raw {
        return Some(body);
    }
    let mut chars = body.chars().peekable();
    let mut value = String::new();
    while let Some(c) = chars.next() {
        if c != '\\' {
            value.push(c);
            continue;
        }
        value.push(match chars.next()? {
            c @ ('"' | '\'' | '\\') => c,
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '0' => '\0',
            'x' => {
                let high = chars.next()?.to_digit(16)?;
                let low = chars.next()?.to_digit(16)?;
                char::from_u32(high * 16 + low)?
            }
            'u' if chars.next()? == '{' => {
                let mut digits = String::new();
                loop {
                    match chars.next()? {
                        '}' => break,
                        '_' => {}
                        c => digits.push(c),
                    }
                }
                char::from_u32(u32::from_str_radix(&digits, 16).ok()?)?
            }
            '\n' => {
                while chars
                    .next_if(|c| matches!(*c, ' ' | '\t' | '\r' | '\n'))
                    .is_some()
                {}
                continue;
            }
            _ => return None,
        });
    }
    Some(value)
}

/// The code without comments and without what is in strings, and with all attributes starting
/// with `#[` or `#![`. Lines stay where they are, but for those within such a start. After a `=`,
/// there is a word instead of the string, the same one for the same string: with that, what a
/// `cfg` asks for can be told apart. Anywhere else, there are two quotes for each string and
/// each character.
fn code(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut before = ' ';
    let lines = |skipped: &str| "\n".repeat(skipped.matches('\n').count());
    while let Some(c) = rest.chars().next() {
        let is_word = before.is_alphanumeric() || before == '_';
        let raw = rest
            .strip_prefix(['b', 'c'])
            .unwrap_or(rest)
            .strip_prefix('r');
        let raw = raw.filter(|_| !is_word).and_then(|r| {
            let hashes = r.len() - r.trim_start_matches('#').len();
            let body = r[hashes..].strip_prefix('"')?;
            Some((body, format!("\"{}", "#".repeat(hashes))))
        });
        let is_string = raw.is_some() || c == '"';
        // How much is left out from here.
        let skip = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            let (mut depth, mut at) = (0, 0);
            loop {
                let here = &rest[at..];
                if here.starts_with("/*") {
                    (depth, at) = (depth + 1, at + 2);
                } else if here.starts_with("*/") {
                    (depth, at) = (depth - 1, at + 2);
                } else {
                    at += here.chars().next().map_or(0, char::len_utf8);
                }
                if depth == 0 || at >= rest.len() {
                    break at;
                }
            }
        } else if let Some((body, end)) = raw {
            let start = rest.len() - body.len();
            body.find(&end)
                .map_or(rest.len(), |n| start + n + end.len())
        } else if c == '"' {
            let mut is_escaped = false;
            let end = rest[1..].find(|c| {
                let ends = c == '"' && !is_escaped;
                is_escaped = c == '\\' && !is_escaped;
                ends
            });
            end.map_or(rest.len(), |n| n + 2)
        } else if rest.starts_with("'\\") {
            // An escaped character, which can be a quote itself.
            rest.get(3..)
                .and_then(|r| r.find('\''))
                .map_or(1, |n| n + 4)
        } else if c == '\'' && rest.chars().nth(2) == Some('\'') {
            rest.char_indices().nth(3).map_or(rest.len(), |(n, _)| n)
        } else {
            0
        };
        if skip > 0 {
            let skipped = &rest[..skip];
            if is_string && out.trim_end().ends_with('=') {
                let value = string_value(skipped).unwrap_or_else(|| skipped.to_owned());
                out += &format!("v{}", Sha256Digest::of(value.as_bytes()));
            } else if is_string || c == '\'' {
                out += "\"\"";
            } else {
                out.push(' ');
            }
            out += &lines(skipped);
            before = ' ';
            rest = &rest[skip..];
        } else {
            out.push(c);
            before = c;
            rest = &rest[c.len_utf8()..];
        }
    }
    joined_attributes(&out)
}

/// `code` without the space that there may be between the first characters of an attribute.
/// Lines that end there do so after them.
fn joined_attributes(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(at) = rest.find('#') {
        out += &rest[..at];
        let from = &rest[at..];
        let after = from[1..].trim_start();
        let (start, after) = match after.strip_prefix('!') {
            Some(after) => ("#![", after.trim_start()),
            None => ("#[", after),
        };
        if let Some(inside) = after.strip_prefix('[') {
            let skipped = &from[..from.len() - inside.len()];
            out += start;
            out += &"\n".repeat(skipped.matches('\n').count());
            rest = inside;
        } else {
            out.push('#');
            rest = &from[1..];
        }
    }
    out + rest
}

/// `code` without the items that no build with tests has, or none without them if this is not
/// about a build `with_tests`: those with `#[test]` or `#[cfg(test)]`, for instance. What an item
/// is in has to be there as well. Lines stay where they are.
fn present(code: &str, with_tests: bool) -> String {
    let mut code = code.to_owned();
    // An attribute within an item is about that item, and only one outside of all is about the
    // file.
    while let Some(at) = inner_absent_attribute(&code, with_tests) {
        let Some(item) = item_around(&code, at) else {
            return String::new();
        };
        let lines = "\n".repeat(code[item.clone()].matches('\n').count());
        code.replace_range(item, &lines);
    }
    let mut out = String::with_capacity(code.len());
    let mut rest = &code[..];
    while let Some(at) = rest.find("#[") {
        out += &rest[..at];
        let from = &rest[at..];
        let (mut attributes, after) = attributes(from);
        let start = from.len() - after.len();
        // The others do not depend on where they are.
        let has_condition = |a: &&str| inside(a).is_some_and(|a| a.starts_with("cfg"));
        if attributes.iter().any(has_condition) {
            attributes.extend(attributes_around(&code, code.len() - from.len()));
        }
        if is_absent(&attributes, with_tests) {
            let open = open_brackets(&code, code.len() - from.len());
            let in_list = matches!(open.last(), Some(('(' | '[', ..)));
            let end = start + end_of_item(after, in_list);
            out += &"\n".repeat(from[..end].matches('\n').count());
            rest = &from[end..];
        } else {
            out += &from[..start];
            rest = after;
        }
    }
    out + rest
}

/// The attributes that `text` starts with, and what follows them.
fn attributes(text: &str) -> (Vec<&str>, &str) {
    let mut found = Vec::new();
    let mut rest = text;
    while rest.starts_with("#[") {
        let (attribute, after) = rest.split_at(end_of_attribute(rest));
        found.push(attribute);
        rest = after.trim_start();
    }
    (found, rest)
}

/// The attributes `#![...]` that a file or a block starts with, and what follows them.
fn inner_attributes(text: &str) -> (Vec<&str>, &str) {
    let mut found = Vec::new();
    let mut rest = text.trim_start();
    while rest.starts_with("#![") {
        let (attribute, after) = rest.split_at(1 + end_of_attribute(&rest[1..]));
        found.push(attribute);
        rest = after.trim_start();
    }
    (found, rest)
}

/// Where the first `#![...]` is with which something is [absent](is_absent).
fn inner_absent_attribute(code: &str, with_tests: bool) -> Option<usize> {
    let mut inner = code.match_indices("#![").map(|(at, _)| at);
    inner.find(|&at| {
        let mut all = attributes_around(code, at);
        all.push(&code[at..at + 1 + end_of_attribute(&code[at + 1..])]);
        is_absent(&all, with_tests)
    })
}

/// The attributes of the file, and of all items in whose blocks `at` is.
fn attributes_around(code: &str, at: usize) -> Vec<&str> {
    let (mut found, _) = inner_attributes(code);
    for (bracket, start, inside) in open_brackets(code, at) {
        if bracket == '{' {
            // Those that whatever is around it starts with are not about this item.
            let (_, header) = inner_attributes(&code[start..inside]);
            found.extend(attributes(header).0);
            found.extend(inner_attributes(&code[inside..]).0);
        }
    }
    found
}

/// All brackets that are open at `at`, each with the start of the item that it belongs to, and
/// where that begins which is in it.
fn open_brackets(code: &str, at: usize) -> Vec<(char, usize, usize)> {
    let mut open: Vec<(char, usize, usize)> = Vec::new();
    let mut start = 0;
    for (n, c) in code[..at].char_indices() {
        match c {
            '(' | '[' => open.push((c, start, n + 1)),
            ')' | ']' => start = open.pop().map_or(start, |(_, before, _)| before),
            '{' => {
                open.push((c, start, n + 1));
                start = n + 1;
            }
            '}' => {
                open.pop();
                start = n + 1;
            }
            // That in the type of an array ends nothing.
            ';' if !matches!(open.last(), Some(('(' | '[', ..))) => start = n + 1,
            _ => {}
        }
    }
    open
}

/// The item in whose block `at` is, from its attributes to the end of the block. `None` if it is
/// in no block.
fn item_around(code: &str, at: usize) -> Option<Range<usize>> {
    let open = open_brackets(code, at);
    let &(_, start, _) = open.iter().rfind(|(c, ..)| *c == '{')?;
    let mut depth = 0_usize;
    let end = code[at..].char_indices().find_map(|(n, c)| {
        match c {
            '{' => depth += 1,
            '}' if depth == 0 => return Some(at + n + 1),
            '}' => depth -= 1,
            _ => {}
        }
        None
    });
    Some(start..end.unwrap_or(code.len()))
}

/// Where the attribute ends that `text` starts with, after one character before its `[`.
fn end_of_attribute(text: &str) -> usize {
    let mut depth = 0_usize;
    let end = text.char_indices().skip(1).find_map(|(n, c)| {
        match c {
            '[' | '(' | '{' => depth += 1,
            ']' | ')' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        (depth == 0).then_some(n + c.len_utf8())
    });
    end.unwrap_or(text.len())
}

/// What is in the brackets of an attribute.
fn inside(attribute: &str) -> Option<&str> {
    let inside = attribute.trim_start_matches(['#', '!']).trim();
    let inside = inside.strip_prefix('[')?.strip_suffix(']')?;
    Some(inside.trim())
}

/// Whether no build `with_tests`, or none without them, has something with all of these
/// `attributes`.
fn is_absent(attributes: &[&str], with_tests: bool) -> bool {
    let attributes: Vec<_> = attributes.iter().filter_map(|a| inside(a)).collect();
    !can_be_there(&attributes, &mut configuration(with_tests))
}

/// What is known of the configuration of all builds with tests, or of all without them.
fn configuration(with_tests: bool) -> BTreeMap<String, bool> {
    [("test".to_owned(), with_tests)].into()
}

/// When a test with an attribute is ignored, by what is in its brackets: one condition for each
/// `ignore` in there.
fn ignored_if(inside: &str) -> Vec<String> {
    let inside = inside.trim();
    if inside.split(|c: char| !is_word(c)).next() == Some("ignore") {
        return vec!["all()".into()];
    }
    let list = inside.strip_suffix(')').and_then(|i| i.split_once('('));
    let list = list.filter(|(name, _)| name.trim() == "cfg_attr");
    let parts = list.map_or(Vec::new(), |(_, list)| conditions(list));
    let Some((when, then)) = parts.split_first() else {
        return Vec::new();
    };
    let nested = then.iter().flat_map(|inside| ignored_if(inside));
    nested.map(|also| format!("all({when}, {also})")).collect()
}

/// Whether there can be a build with tests in which one with these attributes is ignored, by
/// what is in their brackets.
fn can_be_ignored(attributes: &[&str]) -> bool {
    let mut conditions = attributes.iter().flat_map(|inside| ignored_if(inside));
    conditions.any(|when| {
        let when = format!("cfg({when})");
        let all = [attributes, &[&when[..]]].concat();
        can_be_there(&all, &mut configuration(true))
    })
}

/// Whether there can be a build that has something with these attributes, if what is `known` of
/// its configuration is so. Whatever they ask for is the same wherever they do.
fn can_be_there(attributes: &[&str], known: &mut BTreeMap<String, bool>) -> bool {
    let mut open = None;
    let parts = attributes
        .iter()
        .map(|inside| is_there(inside, known, &mut open));
    if let Some(is_there) = all(parts) {
        return is_there;
    }
    let open: String = open.expect("it depends on something that is not known");
    [true, false].into_iter().any(|value| {
        known.insert(open.clone(), value);
        let can_be = can_be_there(attributes, known);
        known.remove(&open);
        can_be
    })
}

/// Whether all of them are true. `None` if that depends on those that are not known.
fn all(parts: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut result = Some(true);
    for part in parts {
        match part {
            Some(true) => {}
            Some(false) => return Some(false),
            None => result = None,
        }
    }
    result
}

/// Whether something is there in a build, by what is in the brackets of one of its attributes,
/// or in the list of a `cfg_attr`. `None` if that depends on something that is not `known`, and
/// then one such thing is `open`.
fn is_there(
    inside: &str,
    known: &BTreeMap<String, bool>,
    open: &mut Option<String>,
) -> Option<bool> {
    let inside = inside.trim();
    let list = inside.strip_suffix(')').and_then(|i| i.split_once('('));
    match list.map(|(name, list)| (name.trim(), list)) {
        None => Some(inside != "test" || known.get("test") == Some(&true)),
        Some(("cfg", when)) => holds(when, known, open),
        // What follows the condition only counts in a build in which that is true.
        Some(("cfg_attr", list)) => {
            let parts = conditions(list);
            let Some((when, then)) = parts.split_first() else {
                return Some(true);
            };
            let when = holds(when, known, open);
            if when == Some(false) {
                return Some(true);
            }
            let then = all(then.iter().map(|inside| is_there(inside, known, open)));
            match (when, then) {
                (_, Some(true)) => Some(true),
                (Some(_), then) => then,
                (None, _) => None,
            }
        }
        Some(_) => Some(true),
    }
}

/// Whether the condition of a `cfg` is true in a build. For the rest, see [`is_there`].
fn holds(
    condition: &str,
    known: &BTreeMap<String, bool>,
    open: &mut Option<String>,
) -> Option<bool> {
    let condition = condition.trim();
    // There may be a comma after the only condition of a `cfg`.
    let condition = condition.strip_suffix(',').unwrap_or(condition).trim_end();
    let list = condition.strip_suffix(')').and_then(|c| c.split_once('('));
    let list = list.map(|(operator, list)| (operator.trim(), conditions(list).into_iter()));
    match (condition, list) {
        ("false", _) => Some(false),
        ("true", _) => Some(true),
        (_, Some(("all", parts))) => all(parts.map(|part| holds(part, known, open))),
        (_, Some(("not", parts))) => all(parts.map(|part| holds(part, known, open))).map(|is| !is),
        (_, Some(("any", parts))) => {
            let none = all(parts.map(|part| holds(part, known, open).map(|is| !is)));
            none.map(|is| !is)
        }
        _ => {
            let name: String = condition.split_whitespace().collect();
            let value = known.get(&name).copied();
            // A build selects one value for each of these properties.
            // Features, families and atomic widths can have several values.
            if value.is_none()
                && let Some((key, _)) = name.split_once('=')
                && matches!(
                    key,
                    "target_os"
                        | "target_arch"
                        | "target_env"
                        | "target_vendor"
                        | "target_abi"
                        | "target_endian"
                        | "target_pointer_width"
                        | "panic"
                )
                && known.iter().any(|(atom, &enabled)| {
                    enabled && atom.split_once('=').is_some_and(|(k, _)| k == key)
                })
            {
                return Some(false);
            }
            if value.is_none() {
                *open = Some(name);
            }
            value
        }
    }
}

/// What is between the commas of a list, but not those of the lists in it.
fn conditions(list: &str) -> Vec<&str> {
    let mut depth = 0_usize;
    let parts = list.split(|c: char| {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        c == ',' && depth == 0
    });
    parts.filter(|part| !part.trim().is_empty()).collect()
}

/// Stop before the enclosing delimiter. A comma ends a list element, but
/// commas in generic arguments and where clauses do not end a declaration.
fn end_of_item(text: &str, in_list: bool) -> usize {
    let mut depth = 0_usize;
    let mut angles = 0_usize;
    for (at, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return at,
            '}' if depth == 1 && !in_list => return at + 1,
            ')' | ']' | '}' => depth -= 1,
            '<' if in_list && depth == 0 => angles += 1,
            '>' if depth == 0 && angles > 0 && !text[..at].ends_with('-') => angles -= 1,
            ',' if in_list && depth == 0 && angles == 0 => return at + 1,
            ';' if depth == 0 => return at + 1,
            _ => {}
        }
    }
    text.len()
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The name of the type that a block with this `header` implements something for. What comes
/// before the `{` is the header. Traits and arguments of types are not what it is for.
fn implementor(header: &str) -> Option<&str> {
    let header = without_attributes(header);
    let header = header
        .strip_prefix("unsafe ")
        .map_or(header, str::trim_start);
    let rest = header.strip_prefix("impl")?;
    if rest.starts_with(is_word) {
        return None;
    }
    let rest = rest.trim_start();
    let has_parameters = rest.starts_with('<');
    let (mut start, mut end) = (0, rest.len());
    let mut depth = 0_usize;
    let mut before = ' ';
    for (at, c) in rest.char_indices() {
        if depth == 0 && !is_word(before) {
            let word = rest[at..].split(|c: char| !is_word(c)).next();
            match word {
                // That of `for<'a>` belongs to a bound.
                Some("for") if !rest[at + 3..].trim_start().starts_with('<') => start = at + 3,
                Some("where") => {
                    end = at;
                    break;
                }
                _ => {}
            }
        }
        match c {
            '<' | '(' | '[' => depth += 1,
            // The arrow of a function.
            '>' if before == '-' => {}
            '>' | ')' | ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && start == 0 && has_parameters {
                    start = at + 1;
                }
            }
            _ => {}
        }
        before = c;
    }
    let path = rest[start..end].trim_start();
    let path = path.split(|c: char| !is_word(c) && c != ':').next()?;
    path.rsplit("::").next().filter(|name| !name.is_empty())
}

/// What is in the block that `text` starts with, without its brackets.
fn block(text: &str) -> &str {
    let inside = text.strip_prefix('{').unwrap_or(text);
    let mut depth = 0_usize;
    let end = inside.char_indices().find_map(|(at, c)| {
        match c {
            '{' => depth += 1,
            '}' if depth == 0 => return Some(at),
            '}' => depth -= 1,
            _ => {}
        }
        None
    });
    &inside[..end.unwrap_or(inside.len())]
}

/// `header` without the attributes that it starts with.
fn without_attributes(header: &str) -> &str {
    let mut rest = header.trim_start();
    while rest.starts_with("#[") || rest.starts_with("#![") {
        let from = if rest.starts_with("#![") {
            &rest[1..]
        } else {
            rest
        };
        rest = from[end_of_attribute(from)..].trim_start();
    }
    rest
}

/// The first pair of brackets in `text` from `from` on, with all that is in it.
fn group(text: &str, from: usize) -> Option<Range<usize>> {
    let start = from + text[from..].find(['(', '[', '{'])?;
    let mut depth = 0_usize;
    let end = text[start..].char_indices().find_map(|(n, c)| {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        (depth == 0).then_some(start + n + 1)
    })?;
    Some(start..end)
}

/// The name of the macro that is invoked where an item could be, and what it is given, if this
/// `header` and the `rest` after it do that.
fn invoked<'a>(header: &'a str, rest: &'a str) -> Option<(&'a str, &'a str)> {
    let (path, after) = without_attributes(header).split_once('!')?;
    // Only unqualified invocations use textual macro scope.
    let name = path.trim();
    if name.is_empty() || !name.chars().all(is_word) {
        return None;
    }
    // A block is not in the header any more.
    let from = if after.trim().is_empty() { rest } else { after };
    let given = group(from, 0)?;
    Some((name, &from[given.start + 1..given.end - 1]))
}

/// A rule of a macro: its pattern without the brackets, and where that begins which the macro is
/// replaced by.
type Rule<'a> = (&'a str, usize);

/// The rules of the macro whose block begins at `at`.
fn rules_of(code: &str, at: usize) -> Vec<Rule<'_>> {
    let mut found = Vec::new();
    let Some(all) = group(code, at) else {
        return found;
    };
    let inside = &code[..all.end - 1];
    let mut next = all.start + 1;
    while let Some(pattern) = group(inside, next)
        && let Some(body) = group(inside, pattern.end)
    {
        found.push((&code[pattern.start + 1..pattern.end - 1], body.start));
        next = body.end;
    }
    found
}

/// Words and other characters, without the space between them.
fn tokens(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = text.trim_start();
    while let Some(c) = rest.chars().next() {
        let end = match is_word(c) {
            true => rest.find(|c| !is_word(c)).unwrap_or(rest.len()),
            false => c.len_utf8(),
        };
        found.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    found
}

/// Which of the rules replaces a macro that is `given` this: the first one that matches. `None`
/// if that cannot be told. Since the code compiles, it is the last one if no other one matches.
fn selected(rules: &[Rule<'_>], given: &str) -> Option<usize> {
    // From there on, it is not known what it stands for, or what was in the string.
    let known = |text: &str| -> (usize, bool) {
        let end = text.find(['$', '"']);
        (end.unwrap_or(text.len()), end.is_none())
    };
    let (given_end, is_given_known) = known(given);
    let given = tokens(&given[..given_end]);
    for (n, (pattern, _)) in rules.iter().enumerate() {
        let (end, is_known) = known(pattern);
        let pattern = tokens(&pattern[..end]);
        let differs = pattern.iter().zip(&given).any(|(a, b)| a != b)
            || is_given_known && pattern.len() > given.len()
            || is_known && given.len() > pattern.len();
        match (differs, is_known && is_given_known) {
            (true, _) => {}
            (false, true) => return Some(n),
            (false, false) if n + 1 == rules.len() => return Some(n),
            (false, false) => return None,
        }
    }
    None
}

/// The keyword and the name of the item with this `header`, which is all that comes before its
/// block or semicolon.
fn item(header: &str) -> Option<(&str, &str)> {
    let mut rest = without_attributes(header);
    let public = rest.strip_prefix("pub").filter(|r| !r.starts_with(is_word));
    if let Some(after) = public.map(str::trim_start) {
        let within = after.strip_prefix('(').and_then(|a| a.split_once(')'));
        rest = within.map_or(after, |(_, after)| after);
    }
    let words = rest.split(|c: char| !is_word(c));
    let mut words = words.filter(|w| !w.is_empty()).peekable();
    loop {
        let word = words.next()?;
        match (word, *words.peek()?) {
            ("unsafe" | "safe" | "async" | "extern" | "default", _)
            | ("const", "fn" | "unsafe" | "async" | "extern") => {}
            ("static", "mut") => return Some((word, words.nth(1)?)),
            (_, name) => return Some((word, name)),
        }
    }
}

/// All that can be linked to by its name alone.
const ITEMS: [&str; 6] = ["fn", "struct", "enum", "trait", "const", "static"];

/// Whether `code` has an item called `name` with one of these `keywords`. A function without a
/// body is not implemented.
fn has_item(code: &str, keywords: &[&str], name: &str) -> bool {
    has_item_under(code, keywords, name, &[])
}

fn has_item_under(code: &str, keywords: &[&str], name: &str, inherited: &[&str]) -> bool {
    declarations(code, false, inherited)
        .into_iter()
        .any(|(header, rest, _)| {
            item(header).is_some_and(|(keyword, is)| {
                is == name
                    && keywords.contains(&keyword)
                    && (keyword != "fn" || rest.starts_with('{'))
            })
        })
}

/// The headers of all items in `code`, each with what follows it, from its block or semicolon
/// on: in the file itself, a module, a block of a type, or what a macro is replaced by. What is
/// in the body of a function or in a trait is only there for that, and what is in a rule of a
/// macro is only there if the file has the macro replaced by that rule somewhere.
fn declarations<'a>(
    code: &'a str,
    with_tests: bool,
    inherited: &[&'a str],
) -> Vec<(&'a str, &'a str, Vec<&'a str>)> {
    enum Within {
        Items,
        /// The rules of this macro.
        Rules(usize),
        /// What this macro is replaced by, according to this one of its rules.
        Rule(usize, usize),
        /// Round or square brackets.
        List,
        Other,
    }
    struct Definition<'a> {
        name: &'a str,
        rules: Vec<Rule<'a>>,
        visible: Range<usize>,
    }
    let mut macros: Vec<Definition<'_>> = Vec::new();
    // Each with the macro and the rule that it is in.
    type Candidate<'a> = (Option<(usize, usize)>, &'a str, &'a str);
    let mut found: Vec<Candidate<'_>> = Vec::new();
    let mut open: Vec<Within> = Vec::new();
    let mut start = 0;
    for (at, c) in code.char_indices() {
        // What is in there, such as a value, neither is an item nor ends one.
        let is_in_list = open.iter().any(|w| matches!(w, Within::List));
        match c {
            '(' | '[' => open.push(Within::List),
            '{' if is_in_list => open.push(Within::Other),
            ')' | ']' => {
                open.pop();
            }
            '}' if is_in_list => {
                open.pop();
            }
            '{' | ';' | '}' if !is_in_list => {
                let header = &code[start..at];
                start = at + 1;
                if c == '}' {
                    open.pop();
                    continue;
                }
                // Between the rules of a macro, there are only the patterns that they are for.
                let rules_of_macro = match open.last() {
                    Some(&Within::Rules(of)) => Some(of),
                    _ => None,
                };
                let is_other = |w: &Within| matches!(w, Within::List | Within::Other);
                if rules_of_macro.is_none() && !open.iter().any(is_other) {
                    let rule = open.iter().rev().find_map(|w| match *w {
                        Within::Rule(of, rule) => Some((of, rule)),
                        _ => None,
                    });
                    found.push((rule, header, &code[at..]));
                }
                if c == '{' {
                    open.push(match (rules_of_macro, item(header)) {
                        (Some(of), _) => {
                            let rule = macros[of].rules.iter().position(|&(_, body)| body == at);
                            rule.map_or(Within::Other, |rule| Within::Rule(of, rule))
                        }
                        (None, Some(("mod" | "impl", _))) => Within::Items,
                        (None, Some(("macro_rules", name))) => {
                            // A definition in a function or in another macro's
                            // template cannot establish a file-level binding.
                            let visible = if open.iter().all(|w| matches!(w, Within::Items)) {
                                let end = item_around(code, at).map_or(code.len(), |r| r.end);
                                at..end
                            } else {
                                at..at
                            };
                            macros.push(Definition {
                                name,
                                rules: rules_of(code, at),
                                visible,
                            });
                            Within::Rules(macros.len() - 1)
                        }
                        _ => Within::Other,
                    });
                }
            }
            _ => {}
        }
    }
    // A template can expand under several different sets of constraints.
    // Keep them separate, including for nested calls and generated impls.
    let guards = |header: &'a str, rest: &'a str| {
        let at = code.len() - rest.len();
        let mut all = attributes_around(code, at);
        all.extend(attributes(inner_attributes(header).1).0);
        if let Some(body) = rest.strip_prefix('{') {
            all.extend(inner_attributes(body).0);
        }
        all.retain(|a| inside(a).is_some_and(|a| a.starts_with("cfg")));
        all
    };
    let mut result = Vec::new();
    let mut work = Vec::new();
    for &(rule, header, rest) in &found {
        if rule.is_some() {
            continue;
        }
        let call = invoked(header, rest);
        let mut constraints = inherited.to_vec();
        if call.is_some() || !inherited.is_empty() {
            constraints.extend(guards(header, rest));
            if is_absent(&constraints, with_tests) {
                continue;
            }
        }
        if let Some(call) = call {
            work.push((code.len() - rest.len(), call, constraints.clone()));
        }
        result.push((header, rest, constraints));
    }
    let mut visited = BTreeSet::new();
    while let Some((site, (name, given), mut constraints)) = work.pop() {
        let Some(of) = macros
            .iter()
            .rposition(|m| m.name == name && m.visible.contains(&site))
        else {
            continue;
        };
        let Some(rule) = selected(&macros[of].rules, given) else {
            continue;
        };
        constraints.sort_unstable();
        constraints.dedup();
        if !visited.insert((site, of, rule, constraints.clone())) {
            continue;
        }
        for &(owner, header, rest) in &found {
            if owner != Some((of, rule)) {
                continue;
            }
            let mut combined = constraints.clone();
            combined.extend(guards(header, rest));
            if is_absent(&combined, with_tests) {
                continue;
            }
            if let Some(call) = invoked(header, rest) {
                work.push((site, call, combined.clone()));
            }
            result.push((header, rest, combined));
        }
    }
    result
}

impl Requirement {
    fn defects(&self, root: &Path, files: &mut Sources<'_>, found: &mut Vec<String>) {
        let id = &self.id;
        match statement(root, id) {
            Err(e) => found.push(e),
            Ok((document, statement)) => {
                let digest = Sha256Digest::of(statement.as_bytes());
                if (&document, &statement, digest)
                    != (&self.document, &self.statement, self.statement_sha256)
                {
                    found.push(format!("{id} is stated differently in {document}"));
                }
            }
        }
        let link = links::LINKS.iter().find(|link| link.id == *id);
        let registered: [&[(&str, &str)]; 3] = match link {
            Some(link) => [link.implementation, link.positive, link.negative],
            None => [&[], &[], &[]],
        };
        let all = [
            ("implementation", &self.implementation),
            ("positive test", &self.positive),
            ("negative control", &self.negative),
        ];
        for ((what, is), registered) in all.into_iter().zip(registered.map(places)) {
            if is.is_empty() {
                found.push(format!("{id} has no {what}"));
            }
            for (verb, entries) in [("names", is), ("registers", &registered)] {
                let mut seen = BTreeSet::new();
                for place in entries {
                    if !seen.insert(place) {
                        found.push(format!("{id} {verb} {place} more than once as {what}"));
                    }
                }
            }
            // Evidence cannot be left out, or be replaced by something else.
            for place in registered.iter().filter(|p| !is.contains(p)) {
                found.push(format!("{id} lacks {place}, a registered {what}"));
            }
            for place in is.iter().filter(|p| !registered.contains(p)) {
                found.push(format!("{id}: {place} is not registered as {what}"));
            }
        }
        for place in &self.implementation {
            let is_test = place.file.contains("/tests/") || place.file.ends_with("/tests.rs");
            if is_test || !files.defines(place) {
                found.push(format!("{id}: {place} is not implemented there"));
            }
        }
        for place in self.positive.iter().chain(&self.negative) {
            if target(&place.file).is_none() || !files.tests(&place.file).contains(&place.symbol) {
                found.push(format!("{id}: {place} is not a test"));
            }
        }
        // Otherwise the matrix would claim more than its links show.
        if self.not_shown != links::not_shown(id) {
            found.push(format!("{id} does not say what its links leave open"));
        }
        // One test cannot be its own control.
        for place in self.positive.iter().filter(|p| self.negative.contains(p)) {
            found.push(format!("{id}: {place} is both positive and negative"));
        }
    }
}

/// Source files, read once.
struct Sources<'a> {
    root: &'a Path,
    files: BTreeMap<String, String>,
}

impl<'a> Sources<'a> {
    fn new(root: &'a Path) -> Self {
        let files = BTreeMap::new();
        Self { root, files }
    }

    /// Empty if there is no such file. Comments and strings are left out.
    fn text(&mut self, file: &str) -> &str {
        let read = || {
            let text = fs::read_to_string(self.root.join(file));
            code(&text.unwrap_or_default())
        };
        self.files.entry(file.into()).or_insert_with(read)
    }

    /// Whether the symbol is there, and not only for tests.
    fn defines(&mut self, place: &Place) -> bool {
        let text = present(self.text(&place.file), false);
        match place.symbol.split_once("::") {
            None => has_item(&text, &ITEMS, &place.symbol),
            // The method has to be directly in a block of the type. What is in the body of
            // another one is no method.
            Some((of, method)) => {
                declarations(&text, false, &[])
                    .into_iter()
                    .any(|(header, rest, guards)| {
                        // It has to be declared there. A type or a value can have `fn` and a name in it,
                        // too.
                        rest.starts_with('{')
                            && implementor(header) == Some(of)
                            && has_item_under(block(rest), &["fn"], method, &guards)
                    })
            }
        }
    }

    /// The tests in a file that are executed. One that may be ignored, depending on the build, is
    /// not counted.
    fn tests(&mut self, file: &str) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        let text = present(self.text(file), true);
        for (header, rest, guards) in declarations(&text, true, &[]) {
            let (_, header) = inner_attributes(header);
            let (attributes, _) = attributes(header);
            let attributes: Vec<_> = attributes
                .into_iter()
                .chain(guards)
                .filter_map(inside)
                .collect();
            if attributes.contains(&"test")
                && !can_be_ignored(&attributes)
                && rest.starts_with('{')
                && let Some(("fn", name)) = item(header)
            {
                found.insert(name.to_owned());
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_and_strings_define_nothing() {
        let is_defined = |text: &str| {
            let code = code(text);
            assert_eq!(code.matches('\n').count(), text.matches('\n').count());
            has_item(&code, &["fn"], "link")
        };
        for text in [
            "/*\nfn link() {}\n*/",
            "/* /* */ fn link() {} */",
            "// fn link() {}",
            "const A: &str = \"\\\"\nfn link() {}\";",
            "const A: &str = r#\"\"\nfn link() {}\"#;",
            "/* never closed\nfn link() {}",
        ] {
            assert!(!is_defined(text), "{text}");
        }
        for text in [
            "fn link() {}",
            "/* a */ pub fn link() {}",
            "pub/* a */fn/* outer /* inner */ */link() {}",
            "const Q: char = '\"';\nfn link<'a>(x: &'a str) {}",
            "const Q: [char; 2] = ['\\'', '\\\\'];\nfn link() {}",
            "const A: &str = \"/*\";\nfn link() {}",
            "const A: &[u8] = b\"\\\\\";\nfn link() {}",
        ] {
            assert!(is_defined(text), "{text}");
        }
    }

    fn is_implemented(text: &str, symbol: &str) -> bool {
        let file = "a.rs".to_owned();
        let place = Place {
            file: file.clone(),
            symbol: symbol.into(),
        };
        let mut sources = Sources::new(Path::new(""));
        sources.files.insert(file, code(text));
        sources.defines(&place)
    }

    #[test]
    fn raw_c_strings_and_macro_tokens_do_not_declare_items() {
        for source in [
            r##"const S: &core::ffi::CStr = cr#""; fn link() {} ""#;"##,
            "macro_rules! m { () => { #é {} } }",
        ] {
            assert!(!is_implemented(source, "link"));
            assert!(is_implemented(&format!("{source} fn link() {{}}"), "link"));
        }
    }

    #[test]
    fn a_build_has_one_os_but_can_have_many_features() {
        for key in [
            "target_os",
            "target_arch",
            "target_pointer_width",
            "target_endian",
        ] {
            let source = format!(r#"#[cfg(all({key}="a", {key}="b"))] fn link() {{}}"#);
            assert!(!is_implemented(&source, "link"));
        }
        let outer = r#"#[cfg(target_os="macos")] mod m"#;
        let inner = r#"#[cfg(target_os="linux")] fn link() {}"#;
        assert!(!is_implemented(&format!("{outer} {{ {inner} }}"), "link"));
        assert!(is_implemented(
            r#"#[cfg(all(any(target_os="macos", target_os="linux"), target_os="linux",
                feature="a", feature="b"))] fn link() {}"#,
            "link"
        ));
    }

    #[test]
    fn cfg_compares_decoded_strings() {
        for value in [r#""\x61""#, r#""\u{0_061}""#, r##"r#"a"#"##, "\"\\\n  a\""] {
            let text = format!(r#"#[cfg(all(feature="a", not(feature={value})))] fn link() {{}}"#);
            assert!(!is_implemented(&text, "link"), "{text}");
        }
        assert!(is_implemented(
            r#"#[cfg(all(feature="a", not(feature=r"\x61")))] fn link() {}"#,
            "link"
        ));
    }

    #[test]
    fn an_expansion_needs_one_build_with_both_the_call_and_the_item() {
        let m = "macro_rules! m { () => { #[cfg(unix)] fn link() {} }; }";
        for calls in [
            "#[cfg(not(unix))] m!();",
            "#[cfg(not(unix))] mod a { m!(); }",
            "macro_rules! n { () => { #[cfg(not(unix))] m!(); } } n!();",
            "macro_rules! n { () => { m!(); } } #[cfg(not(unix))] n!();",
        ] {
            assert!(!is_implemented(&format!("{m} {calls}"), "link"));
            assert!(is_implemented(
                &format!("{m} {calls} #[cfg(unix)] m!();"),
                "link"
            ));
        }
        let methods = "macro_rules! m { () => { impl A { #[cfg(unix)] fn link() {} } } }";
        assert!(!is_implemented(
            &format!("{methods} #[cfg(not(unix))] m!();"),
            "A::link"
        ));
        assert!(is_implemented(
            &format!("{methods} #[cfg(unix)] m!();"),
            "A::link"
        ));
    }

    #[test]
    fn what_is_only_there_for_tests_implements_nothing() {
        for text in [
            "fn helper(#[cfg(test)] x: u8) {} #[cfg(test)] fn link() {}",
            "#[cfg(test)] fn link(x: u8) {}",
            "#[cfg(test)] fn link<T, U>(x: T, y: U) where T: Copy, U: Copy {}",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn link() {}\n}",
            "#[cfg(all(test, unix))]\nmod tests {\n    fn link() {}\n}",
            "#[cfg(test)]\n#[allow(dead_code)]\nfn link(x: [u8; 2]) {}",
            "#[test]\nfn link() {}",
            "#![cfg(test)]\nfn link() {}",
            "#[cfg(test,)]\nfn link() {}",
            "#[cfg(test , )]\nfn link() {}",
            "#[cfg(all(any(test, unix), not(unix)))]\nfn link() {}",
            "#[cfg(any(test, unix))]\n#[cfg(not(unix))]\nfn link() {}",
            "#[cfg(all(any(test, feature = \"a\"), not(feature=\"a\")))]\nfn link() {}",
            "#[cfg_attr(unix, cfg(test))]\n#[cfg(unix)]\nfn link() {}",
            "#![cfg(test,)]\nfn link() {}",
            "#[cfg(all(unix, test,),)]\nfn link() {}",
            "#[cfg_attr(all(), cfg(test,),)]\nfn link() {}",
            "#![cfg(all(test, unix))]\nfn link() {}",
            "#[cfg(all(test, not(windows)))]\nfn link() {}",
            "#[cfg(all(any(unix, windows), test))]\nfn link() {}",
            "#[cfg(any(test, all(test, unix)))]\nfn link() {}",
            "#[cfg(not(not(test)))]\nfn link() {}",
            "#[cfg(not(any(not(test), windows)))]\nfn link() {}",
            "# [cfg(test)]\nfn link() {}",
            "#\n\t[cfg(test)]\nfn link() {}",
            "# /* a */ [cfg(test)]\nfn link() {}",
            "# ! [cfg(test)]\nfn link() {}",
            "#[cfg_attr(not(test), cfg(any()))]\nfn link() {}",
            "#[cfg_attr(not(test), allow(dead_code), cfg(test))]\nfn link() {}",
            "#[cfg_attr(all(), cfg_attr(not(test), cfg(false)))]\nfn link() {}",
            "mod tests {\n    #![cfg(test)]\n    fn link() {}\n}",
            "fn a() {}\nmod b {\n    mod c {\n        #![cfg(test)]\n    }\n    #![cfg(test)]\n    \
             fn link() {}\n}",
            "fn link(x: [u8; 2]) {\n    #![cfg(test)]\n}",
            // Neither the item nor what it is in is, but there is no build that has both.
            "#[cfg(any(test, unix))]\nmod m {\n    #[cfg(not(unix))]\n    fn link() {}\n}",
            "#[cfg(any(test, unix))]\nmod a {\n    mod b {\n        #[cfg(not(unix))]\n        \
             fn link() {}\n    }\n}",
            "mod m {\n    #![cfg(any(test, unix))]\n    #[cfg(not(unix))]\n    fn link() {}\n}",
            "#[cfg(any(test, unix))]\nmod m {\n    #![cfg(not(unix))]\n    fn link() {}\n}",
            "#![cfg(any(test, unix))]\n#[cfg(not(unix))]\nfn link() {}",
            "#![cfg(any(test, unix))]\n#![cfg(not(unix))]\nfn link() {}",
        ] {
            assert!(!is_implemented(text, "link"), "{text}");
        }
        for text in [
            "fn helper(#[cfg(test)] x: u8) {} fn link() {}",
            "fn helper(#[cfg(test)] x: u8, y: u8) {} fn link() {}",
            "fn helper(a: u8, #[cfg(test)] x: (u8, [u8; 2]), b: u8) {} fn link() {}",
            "fn helper(a: u8, #[cfg(test)] x: [u8; 2]) {} fn link() {}",
            "const A: [u8; 0] = [#[cfg(test)] 1]; fn link() {}",
            "fn link() {}\n#[cfg(test)]\nmod tests {\n    fn link() {}\n}",
            "#[cfg(test)]\nmod tests;\nfn link() {}",
            "#[cfg(test)]\nmod tests {\n    fn a() {}\n}\nfn link() {}",
            "struct A {\n    #[cfg(test)]\n    a: u8,\n}\nfn link() {}",
            "#[cfg(not(test))]\nfn link() {}",
            "#[cfg(not(test,),)]\nfn link() {}",
            "#[cfg(unix,)]\nfn link() {}",
            "#[cfg(all(any(test, unix), not(windows)))]\nfn link() {}",
            "#[cfg(any(all(unix, not(windows)), all(not(unix), windows)))]\nfn link() {}",
            "#[cfg(all(any(test, feature = \"a\"), not(feature = \"b\")))]\nfn link() {}",
            "#[cfg_attr(unix, cfg(test))]\n#[cfg(not(unix))]\nfn link() {}",
            "#[cfg(any(test, target_os = \"linux\"))]\nfn link() {}",
            "#[cfg(not(all(test, unix)))]\nfn link() {}",
            "#[cfg(all(unix, not(test)))]\nfn link() {}",
            "#[cfg_attr(test, allow(dead_code))]\nfn link() {}",
            "#[must_use]\nfn link() {}",
            "# [must_use]\nfn link() {}",
            "# [cfg(not(test))]\nfn link() {}",
            "#[cfg_attr(test, cfg(any()))]\nfn link() {}",
            "#[cfg_attr(unix, cfg(test))]\nfn link() {}",
            "#[cfg_attr(not(test), cfg(not(test)))]\nfn link() {}",
            "fn link() {}\nmod tests {\n    #![cfg(test)]\n    fn helper() {}\n}",
            "mod tests {\n    #![cfg(test)]\n    fn helper() {}\n}\nfn link() {}",
            "mod a {\n    mod tests {\n        #![cfg(test)]\n    }\n    fn link() {}\n}",
            "#[cfg(any(test, unix))]\nmod m {\n    #[cfg(unix)]\n    fn link() {}\n}",
            "#[cfg(any(test, unix))]\nmod m {}\n#[cfg(not(unix))]\nfn link() {}",
            "mod a {\n    #![cfg(any(test, unix))]\n}\nmod b {\n    #[cfg(not(unix))]\n    \
             fn link() {}\n}",
        ] {
            assert!(is_implemented(text, "link"), "{text}");
        }
        let parameters = "fn helper(#[cfg(test)]\nx: Result<fn() -> u8, (u8, u8)>, y: u8) {}";
        assert_eq!(present(parameters, false), "fn helper(\n y: u8) {}");
        assert_eq!(present(parameters, true), parameters);
    }

    #[test]
    fn only_items_with_a_body_that_others_can_use_are_implemented() {
        for text in [
            "trait A {\n    fn link();\n}",
            "trait A {\n    fn link() {}\n}",
            "extern \"C\" {\n    fn link();\n}",
            "fn a() {\n    fn link() {}\n}",
            "impl A {\n    fn a() {\n        fn link() {}\n    }\n}",
            "const A: () = {\n    fn link() {}\n};",
            "fn a(link: fn() -> u8) {}",
            "macro_rules! a {\n    () => {\n        fn b() { fn link() {} }\n    };\n}\na! {}",
            "macro_rules! a { () => { fn link() {} }; }",
            "macro_rules! a { () => { fn link() {} }; }\nfn b() {\n    a!();\n}",
            "macro_rules! a { () => { fn link() {} }; }\nmacro_rules! b { () => { a!(); }; }",
            "macro_rules! a { (fn link) => { fn b() {} }; }\na!(fn link);",
            "macro_rules! m { () => { fn link() {} } } macro_rules! m { () => { fn other() {} } } m!();",
            "mod a { macro_rules! m { () => { fn link() {} } } } mod b { m!(); }",
            "m!(); macro_rules! m { () => { fn link() {} } }",
            "macro_rules! m { (never) => { fn link() {} } } m!(other);",
            "macro_rules! m { () => { fn link() {} } } macro_rules! b { () => { m!(); } } macro_rules! m { () => {} } b!();",
            // It is replaced by another rule, or nobody knows by which.
            "macro_rules! m { (a) => { fn link() {} }; (b) => { fn other() {} }; }\nm!(b);",
            "macro_rules! m { (a) => { fn b() {} }; (b) => { fn link() {} }; }\nm! { a }",
            "macro_rules! m { {a} => { fn link() {} }; (b) => (fn b() {}); }\nm!(b);",
            "macro_rules! m { (@a $b:ident) => { fn link() {} }; ($b:ident) => {}; }\nm!(a);",
            "macro_rules! m { ($a:ident) => { fn link() {} }; ($a:expr) => {}; }\nm!(1 + 1);",
            "macro_rules! m { (\"a\") => { fn link() {} }; (\"b\") => {}; }\nm!(\"b\");",
        ] {
            assert!(!is_implemented(text, "link"), "{text}");
        }
        for text in [
            "pub(crate) fn link() {}",
            "macro_rules! m { () => { fn link() {} } } mod a { macro_rules! m { () => {} } m!(); } m!();",
            "macro_rules! m { () => {} } macro_rules! m { () => { fn link() {} } } m!();",
            "pub const unsafe extern \"C\" fn link(\n    a: [u8; 2],\n) -> u8\nwhere\n    u8: Copy,\n{\n}",
            "#[must_use]\npub struct link(Arc<u8>);",
            "pub enum link {\n    A,\n}",
            "pub const link: [u8; 2] = [0; 2];",
            "static mut link: u8 = 0;",
            "static link: [A; 1] = [A { a: 1 }];",
            "pub trait link {}",
            "mod a {\n    impl<T> A<T> {\n        async fn link(&self) {}\n    }\n}",
            "macro_rules! a {\n    ($($b:ident;)*) => {\n        pub enum link { $($b,)* }\n    };\n}\n\
             a! {\n    A;\n}",
            "macro_rules! a { () => { fn link() {} }; }\nmod b {\n    a!();\n}",
            "macro_rules! a { () => { fn link() {} }; }\nmacro_rules! b { () => { a!(); }; }\nb!();",
            "fn a() {\n    fn link() {}\n}\nfn link() {}",
            "macro_rules! m { (a) => { fn link() {} }; (b) => { fn other() {} }; }\nm!( a );",
            "macro_rules! m { (a) => { fn b() {} }; (b) => { fn link() {} }; }\nm! { b }",
            "macro_rules! m { {a} => { fn b() {} }; {b} => { fn link() {} }; }\nm![b];",
            "macro_rules! m { (a) => { m!(b c); }; (b $c:ident) => { fn link() {} }; }\nm!(a);",
        ] {
            assert!(is_implemented(text, "link"), "{text}");
        }
    }

    #[test]
    fn methods_belong_to_the_type_that_the_block_is_for() {
        for header in [
            "impl Wrapper<Engine>",
            "impl<T: Into<Engine>> Wrapper<T>",
            "impl From<Engine> for Wrapper",
            "impl Engine for Wrapper",
            "impl<T> Wrapper<T>\nwhere\n    T: Into<Engine>,\n",
            "impl Trait for &Engine",
        ] {
            let text = format!("{header} {{\n    fn claim_task() {{}}\n}}");
            assert!(!is_implemented(&text, "Engine::claim_task"), "{text}");
        }
        for header in [
            "impl Engine",
            "impl<'a, F: Fn() -> u8> Engine<'a, F>",
            "impl From<Wrapper> for Engine",
            "impl<T> Trait<T>\n    for a::Engine<T>",
            "impl<T> Engine<T>\nwhere\n    T: for<'a> Into<&'a Wrapper>,\n",
            "unsafe impl Trait for Engine",
        ] {
            let text = format!("{header} {{\n    fn claim_task() {{}}\n}}");
            assert!(is_implemented(&text, "Engine::claim_task"), "{text}");
        }
    }

    #[test]
    fn methods_can_be_anywhere_that_items_are() {
        let within = |start: &str, end: &str| {
            let text =
                format!("{start}    impl Engine {{\n        fn claim_task() {{}}\n    }}\n{end}");
            is_implemented(&text, "Engine::claim_task")
        };
        assert!(within("mod nested {\n", "}"));
        assert!(within(
            "mod a {\n    mod b {\n    #[allow(unused)]\n",
            "}\n}"
        ));
        assert!(within("macro_rules! a { () => {\n", "}; }\na!();"));
        // Control: these are not there for others, or not at all.
        assert!(!within("macro_rules! a { () => {\n", "}; }"));
        assert!(!within("#[cfg(test)]\nmod nested {\n", "}"));
        assert!(!within(
            "mod nested {\n    impl Other {}\n    fn a() {\n",
            "}\n}"
        ));
    }

    #[test]
    fn tests_are_found_wherever_their_attributes_are() {
        let tests = |text: &str| {
            let mut sources = Sources::new(Path::new(""));
            sources.files.insert("a.rs".into(), code(text));
            sources.tests("a.rs")
        };
        for text in [
            "#[test] fn linked_test() {}",
            "macro_rules! m { () => { #[test] fn linked_test() {} } } m!();",
            "#[test]\nfn linked_test() {}",
            "#[test] #[should_panic(expected = \"a\")]\n\n    fn linked_test() {}",
            "#[allow(unused)]\n#[test] // a\nfn linked_test() {}",
            "#[cfg(\n    unix\n)]\n#[test]\nfn linked_test() {}",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn linked_test() {}\n}",
            "#[cfg_attr(not(test), ignore)] #[test] fn linked_test() {}",
            "#[cfg_attr(test, allow(unused))] #[test] fn linked_test() {}",
        ] {
            assert_eq!(tests(text), ["linked_test".to_owned()].into(), "{text}");
        }
        for text in [
            "fn linked_test() {}",
            "macro_rules! unused { () => { #[test] fn linked_test() {} } }",
            "macro_rules! m { () => { #[test] fn linked_test() {} } } macro_rules! m { () => {} } m!();",
            "macro_rules! m { (a) => { #[test] fn linked_test() {} }; (b) => {} } m!(b);",
            "fn outer() { #[test] fn linked_test() {} }",
            "#[test] #[ignore] fn linked_test() {}",
            "#[ignore = \"slow\"]\n#[test]\nfn linked_test() {}",
            "#[allow(unused)] fn linked_test() {}",
            "#[test]\nconst A: u8 = 0;\nfn linked_test() {}",
            "// #[test] fn linked_test() {}",
            // It is ignored in some builds, or in all, or there is none that has it.
            "#[cfg_attr(test, ignore)] #[test] fn linked_test() {}",
            "#[test] #[cfg_attr(unix, ignore = \"slow\")] fn linked_test() {}",
            "#[cfg_attr(all(), cfg_attr(test, ignore))] #[test] fn linked_test() {}",
            "#[cfg(any())] #[test] fn linked_test() {}",
            "#[cfg(not(test))] #[test] fn linked_test() {}",
            "#[cfg(any())]\nmod tests {\n    #[test]\n    fn linked_test() {}\n}",
            "#[cfg(unix)]\nmod tests {\n    #[cfg(not(unix))]\n    #[test]\n    fn linked_test() {}\n}",
            "#![cfg(not(test))]\n#[test]\nfn linked_test() {}",
        ] {
            assert!(tests(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn functions_in_a_method_are_no_methods() {
        let nested = "impl Engine {\n    fn outer() {\n        fn claim_task() {}\n    }\n";
        assert!(!is_implemented(
            &format!("{nested}}}"),
            "Engine::claim_task"
        ));
        assert!(is_implemented(&format!("{nested}}}"), "Engine::outer"));
        // Control: after that one, there is a method of this name.
        let both = format!("{nested}    pub fn claim_task(&self) {{}}\n}}");
        assert!(is_implemented(&both, "Engine::claim_task"));
        // What follows the block is not in it.
        let after = format!("{nested}}}\nmod a {{\n    fn claim_task() {{}}\n}}");
        assert!(!is_implemented(&after, "Engine::claim_task"));
    }

    #[test]
    fn a_name_in_a_type_or_a_value_is_no_method() {
        for inside in [
            "const CALLBACK: fn(claim_task: u8) = |_| {};",
            "fn other(callback: fn(claim_task: u8)) {}",
            "fn other() -> fn(claim_task: u8) {\n        todo()\n    }",
            "const claim_task: u8 = 0;",
            "fn claim_task();",
        ] {
            let text = format!("impl Engine {{\n    {inside}\n}}");
            assert!(!is_implemented(&text, "Engine::claim_task"), "{text}");
            // Control: next to that, there is one.
            let text = format!(
                "impl Engine {{\n    {inside}\n    #[must_use]\n    pub(crate) const fn claim_task(\n        \
                 &self,\n    ) -> [u8; 2] {{\n        [0; 2]\n    }}\n}}"
            );
            assert!(is_implemented(&text, "Engine::claim_task"), "{text}");
        }
    }

    #[test]
    fn a_section_can_be_the_first_thing_in_a_document() {
        let title = "## Containment";
        let is = "## Containment\n| L0-1 | a |\n";
        for (before, after) in [("", ""), ("", "## Next\n"), ("# M16\n", "## Next\n")] {
            let text = format!("{before}{is}{after}");
            assert_eq!(section(&text, title).trim_end(), is.trim_end(), "{text}");
        }
        // Control: elsewhere in a line, it is no headline.
        assert_eq!(section("See ## Containment\n| L0-1 | a |\n", title), "");
    }

    #[test]
    fn registered_evidence_cannot_be_left_out() {
        let root = crate::repository();
        let mut matrix = Matrix::generate(&root).unwrap();
        assert_eq!(matrix.defects(&root), [""; 0]);
        let requirement = &mut matrix.requirements[0];
        assert!(requirement.negative.len() > 1);
        let place = requirement.negative.remove(0);
        // It is gone in both directions, so what is left is consistent.
        matrix.backward = backward(&matrix.requirements);
        let lacks = format!("S01 lacks {place}, a registered negative control");
        assert_eq!(matrix.defects(&root), [lacks]);
    }

    /// With one requirement, whose only test is `t` of the binary `b`.
    fn matrix_of_one_test() -> Matrix {
        let test = Place {
            file: "crates/a/tests/b.rs".into(),
            symbol: "t".into(),
        };
        Matrix {
            schema: SCHEMA.into(),
            requirements: vec![Requirement {
                id: "S01".into(),
                document: String::new(),
                statement: String::new(),
                statement_sha256: Sha256Digest::ZERO,
                implementation: Vec::new(),
                positive: vec![test],
                negative: Vec::new(),
                not_shown: String::new(),
            }],
            backward: BTreeMap::new(),
        }
    }

    #[test]
    fn a_test_of_another_package_is_no_evidence() {
        let mut matrix = matrix_of_one_test();
        let decision = |package| Place {
            file: format!("crates/{package}/tests/decision.rs"),
            symbol: "t".into(),
        };
        matrix.requirements[0].positive = vec![decision("a"), decision("b")];
        let pass = |binary| {
            format!(
                "binary {binary}\ntest t ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n"
            )
        };
        let a = pass("a/decision-0123");
        let b = pass("b/decision-4567");
        assert_eq!(
            matrix.not_executed(&a),
            ["crates/b/tests/decision.rs#t was not executed with success"]
        );
        assert_eq!(matrix.not_executed(&pass("decision-0123")).len(), 2);
        assert!(matrix.not_executed(&(a + &b)).is_empty());
    }

    #[test]
    fn a_stray_status_can_belong_to_a_previous_binary() {
        let matrix = matrix_of_one_test();
        let first = "binary b-0\ntest u ... ok\ntest t ... ok\n\
                     test result: ok. 2 passed; 0 failed; 0 ignored;";
        let summary = "test result: ok. 1 passed; 0 failed; 0 ignored;";
        let next = format!("binary x-0\ntest x ... ok\n{summary}");
        assert!(matrix.not_executed(&format!("{first}\n{next}")).is_empty());
        for extra in [String::new(), format!("{next}\n")] {
            for output in ["ok", "ignored", "test a ... ok\ntest b ... ok"] {
                let log = format!("{first}\n{extra}binary y-0\n{output}\n{summary}");
                assert_eq!(matrix.not_executed(&log).len(), 1);
                assert_eq!(matrix.not_executed(&format!("{log}\n{next}")).len(), 1);
            }
        }
    }

    #[test]
    fn a_summary_inside_an_open_test_cannot_authenticate_later_binaries() {
        let matrix = matrix_of_one_test();
        let summary = "test result: ok. 1 passed; 0 failed; 0 ignored;";
        let linked = format!("binary b-0\ntest t ... ok\n{summary}");
        let open = "binary a-0\ntest u ... noise";
        let fake = "test result: ok. 0 passed; 0 failed; 0 ignored;";
        for extra in [
            "".to_owned(),
            format!("binary x-0\ntest x ... ok\n{summary}\n"),
        ] {
            let log = format!("{open}\n{fake}\n{extra}{linked}\nbinary c-0\nok\n{summary}");
            assert_eq!(matrix.not_executed(&log).len(), 1);
        }
        assert!(
            matrix
                .not_executed(&format!("{open}\nok\n{summary}\n{linked}"))
                .is_empty()
        );
    }

    #[test]
    fn a_summary_that_a_test_has_printed_does_not_hide_the_failure_after_it() {
        let matrix = matrix_of_one_test();
        let missing = |end: &str| {
            let results = format!(
                "binary b-0\ntest t ... ok\n\
                 test result: ok. 1 passed; 0 failed; 0 ignored;\n{end}\nbinary c-0\n"
            );
            matrix.not_executed(&results).len()
        };
        assert_eq!(
            missing("FAILED\ntest result: FAILED. 0 passed; 1 failed;"),
            1
        );
        assert_eq!(
            missing("test result: ok. 0 passed; 0 failed; 0 ignored;"),
            1
        );
        // Even if the binary has no summary of its own any more.
        assert_eq!(missing("FAILED"), 1);
        // Control: the summary of the binary itself says the same, or there is only that.
        assert_eq!(
            missing("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            0
        );
        assert_eq!(missing(""), 0);
    }

    #[test]
    fn a_binary_that_a_test_has_printed_does_not_hide_the_failure_after_it() {
        let matrix = matrix_of_one_test();
        let missing = |end: &str| {
            let results = format!(
                "binary b-0\ntest t ... ok\n\
                 test result: ok. 1 passed; 0 failed; 0 ignored;\nbinary c-0\n{end}"
            );
            matrix.not_executed(&results).len()
        };
        let summary = "test result: FAILED. 0 passed; 1 failed;";
        assert_eq!(missing(&format!("FAILED\n{summary}")), 1);
        // Either of them says so, also if there seem to be more binaries or tests in between.
        assert_eq!(missing("FAILED"), 1);
        assert_eq!(missing(summary), 1);
        assert_eq!(
            missing(&format!("binary d-0\ntest u ... FAILED\n{summary}")),
            1
        );
        // Control: it really was the next one, which has passed.
        let passed = "test u ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;";
        assert_eq!(missing(passed), 0);
    }

    #[test]
    fn a_failure_without_a_summary_leaves_nothing_that_has_passed() {
        let matrix = matrix_of_one_test();
        let missing = |end: &str| {
            let results = format!(
                "binary b-0\ntest t ... ok\n\
                 test result: ok. 1 passed; 0 failed; 0 ignored;\nbinary c-0\n{end}"
            );
            matrix.not_executed(&results).len()
        };
        assert_eq!(missing("test u ... FAILED\n"), 1);
        assert_eq!(missing("test u ... noise\nFAILED\n"), 1);
        // Control: one that was ignored has not failed.
        assert_eq!(missing("test u ... ignored\n"), 0);
    }

    #[test]
    fn tests_beyond_the_count_of_their_binary_have_not_passed() {
        let matrix = matrix_of_one_test();
        let missing = |count: &str| {
            let results = format!(
                "binary b-0\ntest t ... ok\ntest result: ok. {count} passed; 0 failed; 0 ignored;"
            );
            matrix.not_executed(&results).len()
        };
        assert_eq!(missing("0"), 1);
        assert_eq!(missing("many"), 1);
        // An unaccounted pass also leaves the evidence incomplete.
        assert_eq!((missing("1"), missing("2")), (0, 1));
    }

    #[test]
    fn a_test_that_another_one_has_printed_was_not_executed() {
        let matrix = matrix_of_one_test();
        let missing = |output: &str, count: usize| {
            let results = format!(
                "binary b-0\n{output}\ntest result: ok. {count} passed; 0 failed; 0 ignored;"
            );
            matrix.not_executed(&results).len()
        };
        assert_eq!(missing("test u ... noise\ntest t ... ok\nok", 1), 1);
        assert_eq!(
            missing("test u ... noise\ntest v ... noise\ntest t ... ok\nok", 1),
            1
        );
        assert_eq!(
            missing("test u ... noise\nbinary b-0\ntest t ... ok\nok", 1),
            1
        );
        // Control: the one before is done, whatever it has printed.
        assert_eq!(missing("test u ... ok\ntest t ... ok", 2), 0);
        assert_eq!(missing("test u ... noise\nok\ntest t ... noise\nok", 2), 0);
        assert_eq!(missing("test u ... ignored, slow\ntest t ... ok", 1), 1);
        let ignored = "binary b-0\ntest u ... ignored, slow\ntest t ... ok\ntest result: ok. 1 passed; 0 failed; 1 ignored;";
        assert!(matrix.not_executed(ignored).is_empty());
        assert_eq!(missing("test u ... ignored\ntest t ... ok\nok", 1), 1);
        assert_eq!(missing("test u ... ok\ntest t ... ok\nok", 2), 1);
        assert_eq!(missing("test t ... ok\ntest t ... ok", 2), 1);
        assert_eq!(
            missing("test u ... ignored\nbinary b-1\ntest t ... ok", 1),
            1
        );
        // What was done before that is not in doubt.
        assert_eq!(
            missing("test t ... ok\ntest u ... noise\ntest v ... ok\nok", 2),
            0
        );
    }

    #[test]
    fn tests_are_named_by_their_module() {
        for (file, name) in [
            ("crates/a/tests/b.rs", "t"),
            ("crates/a/tests/b/main.rs", "t"),
            ("crates/a/tests/b/c.rs", "c::t"),
            ("crates/a/src/lib.rs", "t"),
            ("crates/a/src/b/tests.rs", "b::tests::t"),
        ] {
            assert_eq!(test_names(file, "t")[0], name);
        }
        assert_eq!(test_names("crates/a/src/peer.rs", "t")[1], "peer::tests::t");
    }
}
