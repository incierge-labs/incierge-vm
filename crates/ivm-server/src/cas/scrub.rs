// SPDX-License-Identifier: Apache-2.0
//! Detect values in the original bytes, so masking one occurrence never
//! changes the offsets or recognition of an overlapping one.
use super::Cas;
use ivm_devices::redact;
use regex::bytes::Regex;
use std::sync::LazyLock;

static HOME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(^|[\s"'=:(\[,`]|file://|-[IL])/Users/[^/\s"'<>\x00-\x1f,\])`]+"#).unwrap()
});

static EMAIL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i-u)[a-z0-9._%+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,})\b").unwrap());
static SCALE_ASSET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)^[0-9]+x?\.(?:png|jpe?g|webp|svg|gif|ico|avif|heic|pdf)$").unwrap()
});

static PEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s-u)-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----").unwrap()
});

static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x-u)
        \b(?:AKIA|ASIA)[0-9A-Z]{16}\b
        | \beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+
        | (?i:\b(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-)[a-z0-9_/-]{8,})
    ",
    )
    .unwrap()
});

static AUTH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i-u)\b((?:proxy-)?authorization[ \t]*:[ \t]*)?(?:bearer|basic)[ \t]+([a-z0-9._~+/=-]+)",
    )
    .unwrap()
});

// Digest parameters may contain spaces, commas and quoted strings.
static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i-u)\b(?:proxy-)?authorization[ \t]*:[ \t]*(?:token|apikey|digest)[ \t]+([^\r\n\x00]+)",
    )
    .unwrap()
});

// Quoted values include JSON strings embedded in a second JSON string.
// In that form an interior quote has three backslashes, the delimiter one.
// Keep bare scalars distinct so code exceptions never apply to quoted values.
static LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?ix-u)
        \b(?P<label>[a-z0-9_-]*(?:token|secret|password|passwd|api[_-]?key|access[_-]?key|credential)|authorization)
        (?P<quote>\\?["'])?[\x20\t]*
        (?: :\s*(?:String|Secret|&\s*(?:'[a-z_]+\s+)?str)\s* )?
        (?P<op>[:=])[\x20\t]*
        (?:
            \s*(?:
                \\"(?P<escaped>(?:\\\\\\.|\\\\|[^"\\\r\n])*)\\"
                | "(?P<double>(?:\\.|[^"\\\r\n])*)"
                | '(?P<single>(?:\\.|[^'\\\r\n])*)'
            )
            | (?P<bare>[^\s"',;=>:\x00{}][^\s"',;\x00{}]*)
        )
    "#).unwrap()
});

fn declaration(prefix: &[u8]) -> bool {
    if prefix.ends_with(b"::") {
        return true;
    }
    let word = prefix
        .trim_ascii_end()
        .rsplit(|b| !b.is_ascii_alphanumeric() && *b != b'_')
        .next();
    matches!(
        word,
        Some(b"let" | b"mut" | b"const" | b"var" | b"static" | b"type")
    )
}

fn bare_code(prefix: &[u8], label: &[u8], op: &[u8], value: &[u8], suffix: &[u8]) -> bool {
    if op == b":" {
        if label.eq_ignore_ascii_case(b"x-api-key") {
            return false;
        }
        // AUTH masks only the credential, leaving the scheme readable.
        if label.eq_ignore_ascii_case(b"authorization") {
            return ["basic", "bearer", "token", "apikey", "digest"]
                .iter()
                .any(|scheme| value.eq_ignore_ascii_case(scheme.as_bytes()));
        }
        let ty = value.strip_suffix(b")").unwrap_or(value);
        return matches!(ty, b"String" | b"string" | b"Secret" | b"None" | b"&str")
            || (ty == b"&" && suffix.starts_with(b"'"))
            || (ty.starts_with(b"Option<") && ty.ends_with(b">"))
            || (value.contains(&b'.') && suffix.trim_ascii_start().starts_with(b"}"));
    }
    let arg = value.strip_suffix(b")").unwrap_or(value);
    (label == arg && matches!(prefix.trim_ascii_end().last(), Some(b'(' | b',')))
        || (prefix.ends_with(b"self.") && suffix.starts_with(b";"))
        || (value.contains(&b'(') && value.ends_with(b")"))
}

impl Cas {
    pub fn scrub(&self, input: &[u8]) -> Vec<u8> {
        let mut out = input.to_vec();
        redact(&mut out, self.secrets.iter());
        for capture in EMAIL.captures_iter(input) {
            if !SCALE_ASSET.is_match(&capture[1]) {
                out[capture.get(0).unwrap().range()].fill(b'*');
            }
        }
        for pattern in [&*PEM, &*IDENTIFIER] {
            for value in pattern.find_iter(input) {
                out[value.range()].fill(b'*');
            }
        }
        for capture in AUTH.captures_iter(input) {
            let value = capture.get(2).unwrap();
            if capture.get(1).is_some()
                || (value.len() >= 16 && !value.as_bytes().iter().all(u8::is_ascii_lowercase))
            {
                out[value.range()].fill(b'*');
            }
        }
        for capture in HEADER.captures_iter(input) {
            out[capture.get(1).unwrap().range()].fill(b'*');
        }
        for capture in LABEL.captures_iter(input) {
            let prefix = &input[..capture.get(0).unwrap().start()];
            if let Some(value) = capture.name("bare")
                && capture.name("quote").is_none()
                && (declaration(prefix)
                    || bare_code(
                        prefix,
                        &capture["label"],
                        &capture["op"],
                        value.as_bytes(),
                        &input[value.end()..],
                    ))
            {
                continue;
            }
            let value = ["escaped", "double", "single", "bare"]
                .into_iter()
                .find_map(|name| capture.name(name))
                .unwrap();
            out[value.range()].fill(b'*');
        }
        HOME.replace_all(&out, &b"$1/Users/<USER_HOME>"[..])
            .into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_only_absolute_homes_and_email_domains() {
        let dir = tempfile::tempdir().unwrap();
        let cas = Cas::open(dir.path().join("cas"), 4096, vec![]).unwrap();
        for prefix in [
            "", " ", "\t", "\n", "'", "\"", "=", ":", "(", "[", ",", "`", "file://", "-I", "-L",
        ] {
            let path = ["", "Users", "person", "Login.cs"].join("/");
            assert_eq!(
                cas.text(&format!("{prefix}{path}")),
                format!("{prefix}/Users/<USER_HOME>/Login.cs")
            );
        }
        for name in ["src/Users/Login.cs", "app/Users/Logout.cs"] {
            assert_eq!(cas.text(name), name);
        }
        for suffix in [
            "2x.png", "3x.webp", "12x.avif", "123.png", "2x.jpg", "2x.svg", "2x.gif", "2x.ico",
            "2x.heic", "2x.pdf",
        ] {
            let name = format!("assets/icon@{suffix}");
            assert_eq!(cas.text(&name), name);
        }
        for domain in [
            "2x.example.com",
            "2xhost.com",
            "163.com",
            "2x.com",
            "2x.png.org",
        ] {
            let email = format!("user@{domain}");
            assert_eq!(cas.text(&email), "*".repeat(email.len()));
        }
    }

    #[test]
    fn scrub_sensitive_values_without_dropping_surrounding_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let cas = Cas::open(dir.path().join("cas"), 4096, vec![]).unwrap();
        let mut cases = vec![
            ("token=", "marker", ";"),
            ("export ACCESS_KEY = ", "test-value", "\n"),
            (r#"{"password": "#, "12345", "}"),
            ("Authorization: Bearer ", "aBc_123", ""),
            ("Authorization: Basic ", "eDp5", "\r\n"),
            ("Authorization: Token ", "aBc_123", "\n"),
            ("Authorization: ApiKey ", "abc", "\r\n"),
            (
                "Authorization: Digest ",
                r#"username="u", response="v""#,
                "\r\n",
            ),
            ("const password = \"", "sample pass", "\";"),
            ("const password='", "sample pass", "';"),
            ("Proxy-Authorization: Basic ", "eDp5", ""),
            ("Basic ", "dGVzdDpzYW1wbGU=", ""),
            ("Bearer ", "0123456789abcdef", ""),
            ("spring.datasource.password=", "hunter2", ""),
            ("config.password = \"", "hunter2", "\";"),
            ("X-API-Key: ", "hunter2", "\r\n"),
            ("X-API-Key: ", "<secret>", "\r\n"),
            ("password: ", "hunter2", "\n"),
            ("  password: ", "hunter2", " # comment"),
            ("password: \"", "String", "\""),
            ("X-API-Key: '", "sample data", "'"),
            (r#"{"password":""#, r#"x\"y"#, r#"","ok":1}"#),
            (r#"{\"password\":\""#, "test value", r#"\",\"ok\":1}"#),
            (r#"{\"client_secret\":\""#, r#"x\\\"y"#, r#"\"}"#),
            ("<", "dev+logs@sub.example.com", ">"),
            ("(", "eyJ0.eHl_.X-a_", ")"),
        ];
        let ids = ["AKIA", "ASIA"].map(|prefix| format!("{prefix}{}", "AB12".repeat(4)));
        for id in &ids {
            cases.push(("id ", id, "."));
        }
        let keys = ["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "].map(|kind| {
            format!(
                "-----BEGIN {kind}PRIVATE KEY-----\r\nexample\r\n-----END {kind}PRIVATE KEY-----"
            )
        });
        for key in &keys {
            cases.push(("before\n", key, "\nafter"));
        }
        for (prefix, value, suffix) in cases {
            let mut raw = vec![0xff, 0];
            raw.extend_from_slice(format!("{prefix}{value}{suffix}").as_bytes());
            let mut expected = raw.clone();
            let start = 2 + prefix.len();
            expected[start..start + value.len()].fill(b'*');
            assert_eq!(cas.scrub(&raw), expected, "{prefix}{value}{suffix}");
        }
    }

    #[test]
    fn scrub_declaration_literals_but_preserve_types_and_references() {
        let dir = tempfile::tempdir().unwrap();
        let cas = Cas::open(dir.path().join("cas"), 4096, vec![]).unwrap();
        for name in [
            "let password",
            "let mut password: String",
            "var api_token",
            "static SECRET: &'static str",
            "const token",
            "const api_token",
        ] {
            for quote in ["\"", "'", "\\\""] {
                let source = format!("{name} = {quote}two words{quote};");
                assert_eq!(
                    cas.text(&source),
                    format!("{name} = {quote}*********{quote};")
                );
            }
            let reference = format!("{name} = env_var;");
            assert_eq!(cas.text(&reference), reference);
        }
    }

    #[test]
    fn scrub_preserves_source_identifiers_and_type_annotations() {
        let dir = tempfile::tempdir().unwrap();
        let cas = Cas::open(dir.path().join("cas"), 4096, vec![]).unwrap();
        for source in [
            "Basic usage",
            "a basic block",
            "a basic conceptualization",
            "token = next();",
            "connect(password=password)",
            "connect(user, password=password)",
            "type Token = String;",
            "password: String",
            "password: Option<String>",
            "password: &str",
            "password: None",
            "pub struct Config { token: String, secret: Option<Secret> }",
            "fn parse(password: &str, callback_token: &'a str) -> Token { token::parse(password) }",
            "let opts = Config { api_key: None, secret: defaults.secret };",
            "let token = make_token(); let mut token=old.clone();",
            "{let token = request.token; const password = read();}",
            "interface Record { token: string; secret: Secret | undefined; }",
            "if token==other && self.password==candidate { self.token=next; }",
            "eyJ0.eHl_ AKIA01234567 user@localhost",
            "-----BEGIN PUBLIC KEY-----\nexample\n-----END PUBLIC KEY-----",
        ] {
            assert_eq!(cas.scrub(source.as_bytes()), source.as_bytes(), "{source}");
        }
    }
}
