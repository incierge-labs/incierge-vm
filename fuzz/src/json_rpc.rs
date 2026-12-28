// SPDX-License-Identifier: Apache-2.0
//! Messages of external protocols, and HTTP.

use std::net::{Ipv4Addr, Ipv6Addr};

use ivm_server::adapter::{Ingress, LoopbackUrl, adapters, read_http};
use serde_json::{Value, json};

use crate::Input;

/// More than that is refused.
const MAX_BODY: usize = 4 << 20;

const METHODS: [&str; 12] = [
    "initialize", "ping", "tools/list", "tools/call", "notifications/initialized", "message/send",
    "tasks/get", "tasks/cancel", "tasks/pushNotificationConfig/set", "agent/getAuthenticatedExtendedCard", "", "x",
];
const NAMES: [&str; 16] = [
    "name", "arguments", "id", "message", "parts", "kind", "text", "data", "taskId", "contextId",
    "metadata", "role", "status", "state", "capability", "_meta",
];

/// Any value, in which the names that mean something are likely.
fn value(input: &mut Input, depth: u32) -> Value {
    match input.u8() % if depth == 0 { 5 } else { 8 } {
        0 => Value::Null,
        1 => (input.u8() & 1 == 0).into(),
        2 => (input.u64() as i64).into(),
        3 => NAMES[input.below(16)].into(),
        4 => {
            let len = usize::from(input.u8() % 32);
            String::from_utf8_lossy(input.bytes(len)).into()
        }
        5 => (0..input.u8() % 4).map(|_| value(input, depth - 1)).collect(),
        _ => {
            let fields = (0..input.u8() % 5).map(|_| (NAMES[input.below(16)].to_owned(), value(input, depth - 1)));
            Value::Object(fields.collect())
        }
    }
}

/// The line at the start of `bytes`, without blanks at its end, and what follows.
fn line(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let end = bytes.iter().position(|&b| b == b'\n')?;
    Some((str::from_utf8(&bytes[..end]).ok()?.trim_end(), &bytes[end + 1..]))
}

/// The body that a message has by its own headers. `None` if they contradict it.
fn body_of(bytes: &[u8], is_response: bool) -> Option<Vec<u8>> {
    let (_, mut rest) = line(bytes)?;
    let (mut len, mut chunked) = (None, false);
    loop {
        let (header, after) = line(rest)?;
        rest = after;
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':')?;
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let value = value.trim().parse::<usize>().ok()?;
                // Two that differ leave open where the message ends.
                if len.replace(value).is_some_and(|before| before != value) {
                    return None;
                }
            }
            // Any other encoding, or one on top of another, is not known here.
            "transfer-encoding" if chunked || !value.trim().eq_ignore_ascii_case("chunked") => return None,
            "transfer-encoding" => chunked = true,
            _ => {}
        }
    }
    // Whoever goes by the other one sees the message end somewhere else.
    if chunked && len.is_some() {
        return None;
    }
    if !chunked {
        return match len {
            Some(len) => rest.get(..len).map(<[u8]>::to_vec),
            None if is_response => Some(rest.to_vec()),
            None => Some(Vec::new()),
        };
    }
    let mut body = Vec::new();
    loop {
        let (size, after) = line(rest)?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            // Trailers may follow, and an empty line has to.
            rest = after;
            loop {
                let (trailer, after) = line(rest)?;
                if trailer.is_empty() {
                    return Some(body);
                }
                rest = after;
            }
        }
        body.extend(after.get(..size)?);
        let (nothing, after) = line(&after[size..])?;
        if !nothing.is_empty() {
            return None;
        }
        rest = after;
    }
}

/// Whether `host`, with its port, can only be this one.
fn is_loopback(host: &str) -> bool {
    let Some((name, port)) = host.rsplit_once(':') else {
        return false;
    };
    let is_this = match name.strip_prefix('[') {
        Some(rest) => {
            // An interface may follow the address.
            let address = rest.strip_suffix(']').and_then(|a| a.split('%').next());
            address.is_some_and(|a| a.parse::<Ipv6Addr>() == Ok(Ipv6Addr::LOCALHOST))
        }
        None => name == "localhost" || name.parse::<Ipv4Addr>().is_ok_and(|a| a.octets()[0] == 127),
    };
    is_this && port.parse::<u16>().is_ok()
}

fn http(bytes: &[u8], is_response: bool) {
    if let Ok(body) = read_http(bytes, is_response) {
        assert_eq!(Some(&body), body_of(bytes, is_response).as_ref(), "it is not what was sent");
        assert!(body.len() <= MAX_BODY);
    }
}

/// What is well-formed arrives as it is, and no part of it is taken for all of it.
fn http_round_trip(input: &mut Input) {
    let (is_chunked, cut) = (input.u8() & 1 == 0, input.below(65536));
    let mut body = Vec::new();
    let mut text = b"POST / HTTP/1.1\r\n".to_vec();
    if is_chunked {
        text.extend(b"Transfer-Encoding: chunked\r\n\r\n");
        while !input.is_empty() {
            let len = usize::from(input.u8()) + 1;
            let part = input.bytes(len);
            if !part.is_empty() {
                text.extend(format!("{:x}\r\n", part.len()).bytes());
                text.extend(part);
                text.extend(b"\r\n");
                body.extend(part);
            }
        }
        text.extend(b"0\r\n\r\n");
    } else {
        body.extend(input.0);
        text.extend(format!("Content-Length: {}\r\n\r\n", body.len()).bytes());
        text.extend(&body);
    }
    let is_allowed = body.len() <= MAX_BODY;
    let read = read_http(&text, false).ok();
    assert_eq!(read, is_allowed.then_some(body), "it was not read as it was sent");
    let cut = cut % text.len();
    assert!(read_http(&text[..cut], false).is_err(), "it was cut off after {cut} bytes");
}

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let kind = input.u8();
    match kind % 4 {
        0 if kind & 0x40 != 0 => http_round_trip(&mut input),
        0 => {
            let mut text = match kind >> 2 & 3 {
                0 => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n".to_vec(),
                1 => b"POST / HTTP/1.1\r\nContent-Length: 3\r\nA: b\r\n\r\nabc".to_vec(),
                _ => Vec::new(),
            };
            input.mutate(&mut text);
            http(&text, kind & 0x80 != 0);
        }
        1 => {
            let mut text = b"http://127.0.0.1:80/a".to_vec();
            input.mutate(&mut text);
            if let Ok(url) = str::from_utf8(&text)
                && LoopbackUrl::parse(url).is_ok()
            {
                let host = url.split('/').nth(2).unwrap();
                assert!(is_loopback(host), "{url}");
            }
        }
        _ => {
            let message = if kind & 4 == 0 {
                let method = METHODS[input.below(METHODS.len())];
                json!({"jsonrpc": "2.0", "id": value(&mut input, 0), "method": method, "params": value(&mut input, 4)})
            } else {
                match serde_json::from_slice(input.0) {
                    Ok(message) => message,
                    Err(_) => return,
                }
            };
            for adapter in adapters() {
                if let Ingress::Reply(reply) = adapter.ingress(&message, None) {
                    assert_eq!(reply["jsonrpc"], "2.0");
                    assert!(reply.get("result").is_some() != reply.get("error").is_some());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_that_contradict_each_other_have_no_body() {
        let body = |headers: &str| body_of(format!("POST / HTTP/1.1\r\n{headers}\r\nabc").as_bytes(), false);
        assert_eq!(body("Content-Length: 1\r\nContent-Length: 3\r\n"), None);
        assert_eq!(body("Content-Length: 3\r\ncontent-length: 1\r\n"), None);
        assert_eq!(body("Content-Length: 3\r\n").unwrap(), b"abc");
    }

    #[test]
    fn only_chunks_that_were_declared_and_nothing_contradicts_are_a_body() {
        let body = |headers: &str| {
            let text = format!("POST / HTTP/1.1\r\n{headers}\r\n3\r\nabc\r\n0\r\n\r\n");
            body_of(text.as_bytes(), false)
        };
        for headers in ["Transfer-Encoding: chunked\r\n", "transfer-encoding:  Chunked \r\n"] {
            assert_eq!(body(headers).unwrap(), b"abc", "{headers}");
        }
        for headers in [
            "Transfer-Encoding: gzip\r\n",
            "Transfer-Encoding: gzip, chunked\r\n",
            "Transfer-Encoding:\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 3\r\n",
            "Content-Length: 13\r\nTransfer-Encoding: chunked\r\n",
        ] {
            assert_eq!(body(headers), None, "{headers}");
        }
    }

    #[test]
    fn only_addresses_of_this_host_are_loopback() {
        for host in ["127.0.0.1:80", "127.255.0.1:1", "localhost:80", "[::1]:80", "[0:0::1]:80", "[::1%1]:80"] {
            assert!(is_loopback(host), "{host}");
        }
        for host in [
            "[2001:db8::1]:80", "[::]:80", "[::1]", "[::1:80", "127.example.org:80", "198.51.100.1:80", "localhost", "localhost.org:80",
        ] {
            assert!(!is_loopback(host), "{host}");
        }
    }
}
