// SPDX-License-Identifier: Apache-2.0
//! Splits a file into tokens.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Name(String),
    Number(i64),
    /// Without the zero at the end.
    Text(Vec<u8>),
    Sign(&'static str),
    End,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub kind: Kind,
    /// Where it is in the file.
    pub start: usize,
    pub end: usize,
    pub line: u32,
}

/// The longest ones first.
const SIGNS: [&str; 45] = [
    "<<=", ">>=", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=",
    "/=", "%=", "&=", "|=", "^=", "->", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", "<", ">",
    "=", "?", ":", ",", ";", "(", ")", "[", "]", "{", "}", ".",
];

/// Whether this can be a part of a name or a number.
fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether two tokens could become another one, or the start of a comment, if the first ends
/// with `a` and the second starts with `b` right after it.
pub fn can_merge(a: u8, b: u8) -> bool {
    if is_word(a) && is_word(b) {
        return true;
    }
    let is_part = |sign: &&str| sign.as_bytes().windows(2).any(|pair| *pair == [a, b]);
    SIGNS.iter().chain(&["//", "/*"]).any(is_part)
}

/// A line, and what is wrong there.
pub type Failure = (u32, String);

struct Lexer<'a> {
    file: &'a [u8],
    at: usize,
    line: u32,
}

/// All tokens of a file. The last one is [`Kind::End`].
pub fn tokens(file: &[u8]) -> Result<Vec<Token>, Failure> {
    let mut lexer = Lexer {
        file,
        at: 0,
        line: 1,
    };
    let mut tokens = Vec::new();
    loop {
        lexer.skip()?;
        let (start, line) = (lexer.at, lexer.line);
        let kind = lexer.token()?;
        let is_end = kind == Kind::End;
        let end = lexer.at;
        tokens.push(Token {
            kind,
            start,
            end,
            line,
        });
        if is_end {
            return Ok(tokens);
        }
    }
}

impl Lexer<'_> {
    fn peek(&self) -> Option<u8> {
        self.file.get(self.at).copied()
    }

    fn fail<T>(&self, why: &str) -> Result<T, Failure> {
        Err((self.line, why.to_string()))
    }

    fn starts_with(&self, what: &str) -> bool {
        self.file[self.at..].starts_with(what.as_bytes())
    }

    /// Go past spaces and comments.
    fn skip(&mut self) -> Result<(), Failure> {
        while let Some(byte) = self.peek() {
            if byte == b'\n' {
                self.line += 1;
                self.at += 1;
            } else if byte.is_ascii_whitespace() {
                self.at += 1;
            } else if self.starts_with("//") {
                while self.peek().is_some_and(|b| b != b'\n') {
                    self.at += 1;
                }
            } else if self.starts_with("/*") {
                let start = self.line;
                self.at += 2;
                while !self.starts_with("*/") {
                    match self.peek() {
                        None => return Err((start, "the comment has no end".to_string())),
                        Some(b'\n') => self.line += 1,
                        Some(_) => {}
                    }
                    self.at += 1;
                }
                self.at += 2;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn token(&mut self) -> Result<Kind, Failure> {
        let Some(first) = self.peek() else {
            return Ok(Kind::End);
        };
        match first {
            b'0'..=b'9' => self.number(),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let name = self.word();
                Ok(Kind::Name(String::from_utf8_lossy(name).into_owned()))
            }
            b'"' => {
                let mut text = Vec::new();
                self.at += 1;
                while self.peek() != Some(b'"') {
                    text.push(self.character()?);
                }
                self.at += 1;
                Ok(Kind::Text(text))
            }
            b'\'' => {
                self.at += 1;
                if self.peek() == Some(b'\'') {
                    return self.fail("there is no character between the quotes");
                }
                let value = self.character()?;
                if self.peek() != Some(b'\'') {
                    return self.fail("there has to be one character between quotes");
                }
                self.at += 1;
                Ok(Kind::Number(value.into()))
            }
            b'#' => self.fail("there is no preprocessor"),
            _ => match SIGNS.iter().find(|sign| self.starts_with(sign)) {
                Some(sign) => {
                    self.at += sign.len();
                    Ok(Kind::Sign(sign))
                }
                None => self.fail("this character has no meaning here"),
            },
        }
    }

    fn word(&mut self) -> &[u8] {
        let start = self.at;
        while self.peek().is_some_and(is_word) {
            self.at += 1;
        }
        &self.file[start..self.at]
    }

    fn number(&mut self) -> Result<Kind, Failure> {
        let line = self.line;
        let fail = |why: &str| Err((line, why.to_string()));
        let word = self.word();
        // All numbers are `long`, so this changes nothing.
        let word = word.strip_suffix(b"L").unwrap_or(word);
        let (digits, radix) = match word {
            [b'0', b'x' | b'X', digits @ ..] => (digits, 16),
            [b'0', _, ..] => return fail("there are no octal numbers"),
            digits => (digits, 10),
        };
        let digits = str::from_utf8(digits).unwrap_or("");
        match i64::from_str_radix(digits, radix) {
            Ok(value) => Ok(Kind::Number(value)),
            Err(_) => fail("this is no number of the type long"),
        }
    }

    /// One character of a string or between quotes.
    fn character(&mut self) -> Result<u8, Failure> {
        let first = match self.peek() {
            None | Some(b'\n') => return self.fail("there is no quote at the end"),
            Some(byte) => byte,
        };
        self.at += 1;
        if first != b'\\' {
            return Ok(first);
        }
        let escape = self.peek();
        self.at += 1;
        Ok(match escape {
            Some(b'n') => b'\n',
            Some(b't') => b'\t',
            Some(b'r') => b'\r',
            Some(b'0') if !self.peek().is_some_and(|b| b.is_ascii_digit()) => 0,
            Some(byte @ (b'\\' | b'\'' | b'"')) => byte,
            _ => return self.fail("this escape sequence is not supported"),
        })
    }
}
