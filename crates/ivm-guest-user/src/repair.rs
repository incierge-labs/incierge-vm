// SPDX-License-Identifier: Apache-2.0
//! Changes that may fix a program: one operator or number at a time.
//!
//! This is how the agent in the guest finds candidates. It has no model to ask, and does not
//! need one: what counts is that every candidate is compiled and tested, and that whoever
//! accepts the result does not believe a word of it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::cc::lex::{Failure, Kind, can_merge, tokens};

/// What each operator may have been meant to be. The likeliest first.
const OPERATORS: [(&str, &[&str]); 14] = [
    ("<", &["<=", ">", ">="]),
    ("<=", &["<", ">=", ">"]),
    (">", &[">=", "<", "<="]),
    (">=", &[">", "<=", "<"]),
    ("==", &["!="]),
    ("!=", &["=="]),
    ("+", &["-"]),
    ("-", &["+"]),
    ("*", &["/", "+"]),
    ("/", &["*", "%"]),
    ("%", &["/"]),
    ("&&", &["||"]),
    ("||", &["&&"]),
    ("+=", &["-=", "="]),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub line: u32,
    start: usize,
    end: usize,
    new: String,
}

impl Change {
    /// The file with this change. It has to be the one that the change was found in. One that
    /// is too short for that stays as it is. Where the new text would become one token with
    /// what is next to it, there is a space.
    pub fn apply(&self, file: &[u8]) -> Vec<u8> {
        match (file.get(..self.start), file.get(self.end..)) {
            (Some(before), Some(after)) => {
                let new = self.new.as_bytes();
                let space = |left: &[u8], right: &[u8]| match (left.last(), right.first()) {
                    (Some(&a), Some(&b)) if can_merge(a, b) => &b" "[..],
                    _ => b"",
                };
                [before, space(before, new), new, space(new, after), after].concat()
            }
            _ => file.to_vec(),
        }
    }

    pub fn new_text(&self) -> &str {
        &self.new
    }
}

/// All changes, in the order of the file: always the same for the same file.
pub fn changes(file: &[u8]) -> Result<Vec<Change>, Failure> {
    let mut changes = Vec::new();
    for token in tokens(file)? {
        let texts: Vec<String> = match token.kind {
            Kind::Sign(sign) => {
                let known = OPERATORS.iter().find(|(from, _)| *from == sign);
                let to = known.map_or(&[][..], |(_, to)| to);
                to.iter().map(|&s| s.into()).collect()
            }
            Kind::Number(value) => [value.checked_add(1), value.checked_sub(1)]
                .into_iter()
                .flatten()
                .filter(|&v| v >= 0)
                .map(|v| format!("{v}"))
                .collect(),
            _ => continue,
        };
        changes.extend(texts.into_iter().map(|new| Change {
            line: token.line,
            start: token.start,
            end: token.end,
            new,
        }));
    }
    Ok(changes)
}
