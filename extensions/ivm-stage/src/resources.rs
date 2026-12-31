// SPDX-License-Identifier: Apache-2.0
//! Static checks for single-file applications. The original bytes, never the
//! normalized inspection copy, are hashed and embedded in the stage.
use crate::Result;

// Decode individual numeric references. A stray entity elsewhere on the page
// says nothing about whether an http-equiv attribute is a network reference.
fn references(mut source: &str) -> String {
    let mut result = String::with_capacity(source.len());
    while let Some((prefix, tail)) = source.split_once("&#") {
        result.push_str(prefix);
        let (digits, radix) = match tail.strip_prefix(['x', 'X']) {
            Some(s) => (s, 16),
            None => (tail, 10),
        };
        let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
        if let Some(ch) = u32::from_str_radix(&digits[..end], radix).ok().and_then(char::from_u32) {
            result.push(ch);
            let rest = &digits[end..];
            source = rest.strip_prefix(';').unwrap_or(rest);
        } else {
            result.push_str("&#");
            source = tail;
        }
    }
    result.push_str(source);
    result
}

// Match `const NS =` and later declarators in the same statement. Assignments
// to properties such as img.src and to location remain network references.
fn declaration(lhs: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let keyword = |s: &str| matches!(s, "const" | "let" | "var");
    let lhs = lhs.trim_end();
    let prefix = lhs.trim_end_matches(word);
    if matches!(&lhs[prefix.len()..], "" | "location") {
        return false;
    }
    let prefix = prefix.trim_end();
    let statement = prefix.rsplit(';').next().unwrap_or("");
    let mut words = statement.split(|c| !word(c));
    if prefix.ends_with(',') {
        words.any(keyword)
    } else {
        words.next_back().is_some_and(keyword)
    }
}

// Permit standard namespace identifiers only in declarations and namespace
// API arguments. The same string is still a network URL in fetch() or src.
fn namespace(before: &str, after: &str) -> bool {
    const NAMESPACES: &[&str] = &[
        "http://www.w3.org/2000/svg",
        "http://www.w3.org/1999/xlink",
        "http://www.w3.org/1999/xhtml",
        "http://www.w3.org/1998/math/mathml",
        "http://www.w3.org/xml/1998/namespace",
        "http://www.w3.org/2000/xmlns/",
    ];
    let Some(quote @ ('\'' | '"' | '`')) = before.chars().next_back() else {
        return false;
    };
    if !NAMESPACES.iter().any(|ns| after.strip_prefix(ns).is_some_and(|s| s.starts_with(quote))) {
        return false;
    }
    let context = before[..before.len()-1].trim_end();
    if let Some(lhs) = context.strip_suffix('=') {
        let key = lhs.split_ascii_whitespace().next_back().unwrap_or("");
        return key == "xmlns" || key.starts_with("xmlns:") || declaration(lhs);
    }
    if let Some(receiver) = context.strip_suffix('(') {
        return [".createelementns", ".setattributens", ".getattributens", ".removeattributens",
            ".getelementsbytagnamens", ".hasattributens", ".createattributens"]
            .iter().any(|method| receiver.trim_end().ends_with(method));
    }
    false
}

pub fn offline(source: &str) -> Result<()> {
    let normalized = references(source).to_ascii_lowercase()
        .replace("\\/", "/")
        .replace("&colon;", ":")
        .replace("\\u003a", ":")
        .replace("\\x3a", ":");

    // Preserve tag whitespace until we've identified namespace attributes.
    // Then remove line breaks to catch split schemes in URL values.
    let mut compact = String::with_capacity(normalized.len());
    let mut start = 0;
    for (i, _) in normalized.match_indices("http:") {
        if namespace(&normalized[..i], &normalized[i..]) {
            compact.push_str(&normalized[start..i]);
            compact.push_str("ns:");
            start = i + "http:".len();
        }
    }
    compact.push_str(&normalized[start..]);
    // Keep line boundaries for // so a JS comment cannot join the previous token.
    let relative = ["\"//", "'//", "`//", "(//", "=//"]
        .iter().any(|s| normalized.contains(s));
    compact.retain(|c| !matches!(c, '\t' | '\n' | '\r'));
    if relative || ["http:", "https:", "ws://", "wss://"].iter().any(|s| compact.contains(s)) {
        return Err("external network dependency refused".into());
    }
    // An ICE URL needs a host immediately after the scheme. "Turn: " is a label.
    let ice_url = ["stun:", "stuns:", "turn:", "turns:"].iter().any(|scheme| {
        normalized.match_indices(scheme).any(|(i, _)| {
            let prefix = normalized[..i].trim_end();
            let host = &normalized[i + scheme.len()..];
            (prefix.is_empty() || prefix.ends_with(['\'', '"', '`', '=', '(']))
                && host.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '[' | '_' | '-'))
        })
    });
    if ice_url || compact.contains("rtcpeerconnection") || compact.contains("rtcicegatherer") {
        return Err("WebRTC network dependency refused".into());
    }
    Ok(())
}

fn inline(value: &str) -> bool {
    value.starts_with('#') || value.starts_with("data:")
}

fn css(source: &str) -> Result<()> {
    if source.contains("@import") {
        return Err("inline CSS imports before export".into());
    }
    for tail in source.split("url(").skip(1) {
        let value = tail.trim_start().trim_start_matches(['\'', '"']);
        if !inline(value) {
            return Err("inline CSS resources before export".into());
        }
    }
    Ok(())
}

// Read one attribute value without treating whitespace or '>' inside quotes
// as a tag delimiter.
fn attribute_value(source: &str) -> Result<(&str, &str)> {
    let Some(rest) = source.trim_ascii_start().strip_prefix('=') else {
        return Ok(("", source));
    };
    let rest = rest.trim_ascii_start();
    if let Some(quote @ ('\'' | '"')) = rest.chars().next() {
        return rest[1..].split_once(quote).ok_or_else(|| "unterminated HTML attribute".into());
    }
    let end = rest.find(|c: char| c.is_ascii_whitespace() || c == '>').unwrap_or(rest.len());
    Ok(rest.split_at(end))
}

fn attributes<'a>(tag: &str, mut rest: &'a str) -> Result<&'a str> {
    let mut link_href = false;
    let mut icon = false;
    let mut stylesheet = false;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        if let Some(body) = rest.strip_prefix('>') {
            if link_href && (!icon || stylesheet) {
                return Err("only inline link icons are supported".into());
            }
            return Ok(body);
        }
        let end = rest.find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '/' | '>'))
            .ok_or("unterminated HTML tag")?;
        if end == 0 {
            return Err("invalid HTML attribute".into());
        }
        let key = &rest[..end];
        let (raw, next) = attribute_value(&rest[end..])?;
        rest = next;
        let value = raw.trim_ascii();
        match (tag, key) {
            ("meta", "http-equiv") if references(value) == "refresh" =>
                return Err("redirect refused".into()),
            // Neither policy permits scripts or styles fetched from data URLs.
            ("link", "rel") => {
                for token in references(value).split_ascii_whitespace() {
                    icon |= token == "icon";
                    stylesheet |= token == "stylesheet";
                }
            }
            ("link", "href") if inline(value) => link_href = true,
            ("script", "src" | "href" | "xlink:href") =>
                return Err("inline scripts and styles before export".into()),
            (_, "style" | "fill" | "stroke" | "filter" | "clip-path" | "mask" |
                "marker-start" | "marker-mid" | "marker-end") => css(&references(value))?,
            (_, "src" | "srcset" | "href" | "xlink:href" | "action" | "formaction" | "poster")
                if !inline(value) =>
                return Err(format!("inline all resources before export ({key})").into()),
            _ => {}
        }
    }
}

pub fn application(source: &str) -> Result<()> {
    if source.trim().is_empty() || source.contains('\0') {
        return Err("empty or invalid application".into());
    }
    offline(source)?;
    let lower = source.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some((_, tail)) = rest.split_once('<') {
        rest = tail;
        if let Some(comment) = tail.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or("unterminated HTML comment")?.1;
            continue;
        }
        if !tail.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        let end = tail.find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'))
            .ok_or("unterminated HTML tag")?;
        let tag = &tail[..end];
        if matches!(tag, "iframe" | "object" | "embed" | "base") {
            return Err("nested document refused".into());
        }
        rest = attributes(tag, &tail[end..])?;
        // Script bodies are raw text. Only inspect CSS in actual style contexts.
        if matches!(tag, "script" | "style") {
            let close = if tag == "script" { "</script" } else { "</style" };
            let (body, after) = rest.split_once(close).ok_or("unterminated script or style")?;
            if tag == "style" {
                css(body)?;
            }
            rest = after;
        }
    }
    Ok(())
}
