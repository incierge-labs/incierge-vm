//! Bounded JSON for offline guests. Reject ambiguous keys and numbers the browser
//! cannot represent. Both validation and the director consume the same values.
use crate::Result;
use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter};

pub type Map = BTreeMap<String, Value>;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<Value>),
    Object(Map),
}

impl Value {
    pub fn object(&self) -> Result<&Map> {
        match self {
            Self::Object(m) => Ok(m),
            _ => Err("expected a JSON object".into()),
        }
    }

    pub fn array(&self) -> Result<&[Self]> {
        match self {
            Self::Array(a) => Ok(a),
            _ => Err("expected a JSON array".into()),
        }
    }

    pub fn text(&self) -> Result<&str> {
        match self {
            Self::Str(s) if !s.trim().is_empty() => Ok(s),
            _ => Err("expected a non-empty string".into()),
        }
    }
}

pub fn object<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Value::Object(pairs.into_iter().map(|(k,v)| (k.to_owned(),v)).collect())
}

fn quoted(s: &str, f: &mut Formatter<'_>) -> fmt::Result {
    write!(f, "\"")?;
    for c in s.chars() {
        match c {
            '"' | '\\' => write!(f, "\\{c}")?,
            '\0'..='\x1f' => write!(f, "\\u{:04x}", c as u32)?,
            _ => write!(f, "{c}")?,
        }
    }
    write!(f, "\"")
}

impl Display for Value {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => write!(f, "null"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Number(n) => write!(f, "{n}"),
            Self::Str(s) => quoted(s, f),
            Self::Array(a) => {
                write!(f, "[")?;
                for (i,v) in a.iter().enumerate() {
                    if i > 0 { write!(f, ",")?; }
                    write!(f, "{v}")?;
                }
                write!(f, "]")
            }
            Self::Object(m) => {
                write!(f, "{{")?;
                for (i,(k,v)) in m.iter().enumerate() {
                    if i > 0 { write!(f, ",")?; }
                    quoted(k, f)?;
                    write!(f, ":{v}")?;
                }
                write!(f, "}}")
            }
        }
    }
}

pub fn parse(s: &str) -> Result<Value> {
    parse_with_integer_fields(s, &[])
}

// Only the named top-level fields require exact integers. Other numbers retain
// the browser's floating-point semantics, including in application presets.
pub fn parse_with_integer_fields(s: &str, fields: &[&str]) -> Result<Value> {
    let mut p = Parser(s.as_bytes());
    let v = p.value(0, fields)?;
    p.space();
    if !p.0.is_empty() { return Err("trailing JSON content".into()); }
    Ok(v)
}

// The exponent must shift every nonzero fractional digit past the decimal point.
fn is_integer(token: &str) -> bool {
    let (mantissa, exp) = token.split_once(['e', 'E']).unwrap_or((token, "0"));
    if !mantissa.bytes().any(|b| matches!(b, b'1'..=b'9')) { return true; }
    let places = mantissa.split_once('.').map_or(0, |(_, frac)| frac.len());
    let zeros = mantissa.bytes().rev().filter(|&b| b != b'.').take_while(|&b| b == b'0').count();
    exp.parse::<i64>().is_ok_and(|e| e >= places as i64 - zeros as i64)
}

struct Parser<'a>(&'a [u8]);

impl Parser<'_> {
    fn eat(&mut self, prefix: &[u8]) -> bool {
        if let Some(tail) = self.0.strip_prefix(prefix) {
            self.0 = tail;
            true
        } else {
            false
        }
    }

    fn need(&mut self, prefix: &[u8]) -> Result<()> {
        if self.eat(prefix) { Ok(()) } else { Err("invalid JSON delimiter".into()) }
    }

    fn space(&mut self) {
        while matches!(self.0.first(), Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.0 = &self.0[1..];
        }
    }

    fn value(&mut self, depth: usize, integer_fields: &[&str]) -> Result<Value> {
        if depth > 48 { return Err("JSON nesting limit".into()); }
        self.space();
        if self.eat(b"{") {
            let mut m = Map::new();
            self.space();
            if !self.eat(b"}") {
                loop {
                    self.space();
                    let k = self.string()?;
                    self.space();
                    self.need(b":")?;
                    let value = if integer_fields.contains(&k.as_str()) {
                        self.space();
                        self.number(true)?
                    } else {
                        self.value(depth + 1, &[])?
                    };
                    if m.insert(k, value).is_some() {
                        return Err("duplicate JSON key".into());
                    }
                    self.space();
                    if self.eat(b"}") { break; }
                    self.need(b",")?;
                }
            }
            Ok(Value::Object(m))
        } else if self.eat(b"[") {
            let mut a = Vec::new();
            self.space();
            if !self.eat(b"]") {
                loop {
                    a.push(self.value(depth + 1, &[])?);
                    self.space();
                    if self.eat(b"]") { break; }
                    self.need(b",")?;
                }
            }
            Ok(Value::Array(a))
        } else if self.eat(b"true") {
            Ok(Value::Bool(true))
        } else if self.eat(b"false") {
            Ok(Value::Bool(false))
        } else if self.eat(b"null") {
            Ok(Value::Null)
        } else if self.0.first() == Some(&b'"') {
            self.string().map(Value::Str)
        } else {
            self.number(false)
        }
    }

    fn digits(&mut self) -> Result<()> {
        let start = self.0.len();
        while self.0.first().is_some_and(u8::is_ascii_digit) {
            self.0 = &self.0[1..];
        }
        if self.0.len() == start { return Err("expected JSON digit".into()); }
        Ok(())
    }

    fn number(&mut self, integer: bool) -> Result<Value> {
        let start = self.0;
        self.eat(b"-");
        if !self.eat(b"0") { self.digits()?; }
        if self.eat(b".") { self.digits()?; }
        if self.eat(b"e") || self.eat(b"E") {
            if !self.eat(b"+") { self.eat(b"-"); }
            self.digits()?;
        }
        let s = std::str::from_utf8(&start[..start.len()-self.0.len()])?;
        if integer && !is_integer(s) { return Err("expected integer JSON field".into()); }
        let n: f64 = s.parse()?;
        if !n.is_finite() || n.abs() > 9_007_199_254_740_991.0 {
            return Err("number outside supported range".into());
        }
        Ok(Value::Number(n))
    }

    fn hex(&mut self) -> Result<u32> {
        let bytes = self.0.get(..4).ok_or("short Unicode escape")?;
        if !bytes.iter().all(u8::is_ascii_hexdigit) { return Err("bad Unicode escape".into()); }
        self.0 = &self.0[4..];
        Ok(u32::from_str_radix(std::str::from_utf8(bytes)?, 16)?)
    }

    fn string(&mut self) -> Result<String> {
        self.need(b"\"")?;
        let mut out = Vec::new();
        while let Some((&b, tail)) = self.0.split_first() {
            self.0 = tail;
            match b {
                b'"' => return Ok(String::from_utf8(out)?),
                0..=31 => return Err("control byte in JSON string".into()),
                b'\\' => {
                    let (&esc, tail) = self.0.split_first().ok_or("short escape")?;
                    self.0 = tail;
                    match esc {
                        b'"' | b'\\' | b'/' => out.push(esc),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let mut n = self.hex()?;
                            if (0xd800..=0xdbff).contains(&n) {
                                self.need(b"\\u")?;
                                let low = self.hex()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err("invalid low surrogate".into());
                                }
                                n = 65536 + (n - 0xd800) * 1024 + low - 0xdc00;
                            }
                            let c = char::from_u32(n).ok_or("invalid Unicode scalar")?;
                            out.extend_from_slice(c.encode_utf8(&mut [0;4]).as_bytes());
                        }
                        _ => return Err("invalid JSON escape".into()),
                    }
                }
                _ => out.push(b),
            }
        }
        Err("unterminated JSON string".into())
    }
}
