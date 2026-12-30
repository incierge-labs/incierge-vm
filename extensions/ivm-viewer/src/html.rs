// SPDX-License-Identifier: Apache-2.0
//! Small helpers to write HTML. All text of a ledger is foreign, and goes through [`esc`].

use std::fmt::Write;

/// Escape for text and for quoted attributes. Characters that could make text look like
/// something else, such as those that turn its direction, are made visible.
pub fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' | '\t' => out.push(c),
            '\r' => {}
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' => {
                let _ = write!(out, "[U+{:04X}]", c as u32);
            }
            c if c.is_control() => {
                let _ = write!(out, "[U+{:04X}]", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Take the colours of a terminal out of its output.
pub fn without_colours(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Year, month from 1, day, hour, minute and second in UTC.
fn civil(ms: u64) -> (u64, usize, u64, u64, u64, u64) {
    let secs = ms / 1000;
    let z = secs / 86400 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let t = secs % 86400;
    (year, month as usize, day, t / 3600, t / 60 % 60, t % 60)
}

/// In UTC, so that it reads the same without a script. With one, it is shown in the
/// time zone of the reader.
pub fn time(ms: u64) -> String {
    let (y, m, d, h, min, s) = civil(ms);
    format!(
        "<time datetime=\"{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{:03}Z\">{d} {} {y}, {h:02}:{min:02}:{s:02} UTC</time>",
        ms % 1000,
        MONTHS[m - 1]
    )
}

pub fn duration(us: u64) -> String {
    match us {
        0..=999 => format!("{us} µs"),
        1_000..=999_999 => format!("{} ms", us / 1000),
        1_000_000..=119_999_999 => format!("{:.1} s", us as f64 / 1e6),
        _ => format!("{} min {} s", us / 60_000_000, us / 1_000_000 % 60),
    }
}

pub fn size(bytes: u64) -> String {
    match bytes {
        1 => "1 byte".into(),
        0..=9_999 => format!("{bytes} bytes"),
        10_000..=9_999_999 => format!("{} KB", bytes / 1000),
        _ => format!("{:.1} MB", bytes as f64 / 1e6),
    }
}

pub fn money(micro_usd: Option<u64>) -> String {
    match micro_usd {
        None => "not recorded".into(),
        Some(n) => format!("{n} µ$"),
    }
}

/// Usable as an `id` and behind `#`, and different for different names.
pub fn anchor(prefix: &str, name: &str) -> String {
    let mut out = format!("{prefix}-");
    for b in name.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' => out.push(b as char),
            b => {
                let _ = write!(out, "_{b:02x}");
            }
        }
    }
    out
}
