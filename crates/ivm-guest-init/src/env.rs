// SPDX-License-Identifier: Apache-2.0
//! The environment a command runs in.
//!
//! It is a function of the request alone: a fixed base plus the requested
//! variables that pass [`withhold`]. Nothing is inherited from the supervisor,
//! whose own environment comes from the kernel command line.
//!
//! The rules are applied twice. [`Client`](crate::Client) applies them on the
//! host, before anything is sent: a secret that has reached the guest's memory
//! is disclosed, whether or not a command gets to see it. The supervisor applies
//! them again, as it does not rely on who is at the other end.
//!
//! Withheld are:
//! * names or values that `execve` cannot represent unambiguously;
//! * variables that make programs load or run other code: those of the dynamic
//!   linker and the startup files of shells;
//! * names that suggest a credential. Guests are meant to be secretless and
//!   reach credentials only through the host's `virtio-wag` gate, so one that
//!   shows up here is a mistake. This is a safety net and cannot recognize
//!   secrets under innocuous names.

use std::collections::BTreeMap;

/// Always present unless overridden by the request.
pub const BASE: [(&str, &str); 4] = [
    ("HOME", "/"),
    ("LANG", "C"),
    (
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ),
    ("TZ", "UTC"),
];

const INJECTING_PREFIXES: [&str; 3] = ["LD_", "DYLD_", "BASH_FUNC_"];
const INJECTING_NAMES: [&str; 5] = ["BASH_ENV", "ENV", "PROMPT_COMMAND", "SHELLOPTS", "BASHOPTS"];
/// Anywhere in a name.
const CREDENTIAL_PARTS: [&str; 8] = [
    "ACCESSKEY",
    "APIKEY",
    "CREDENTIAL",
    "PASSPHRASE",
    "PASSWD",
    "PASSWORD",
    "PRIVATEKEY",
    "SECRET",
];
/// Between underscores.
const CREDENTIAL_WORDS: [&str; 7] = ["AUTH", "KEY", "KEYS", "PASS", "PAT", "TOKEN", "TOKENS"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scrubbed {
    /// The complete environment.
    pub env: BTreeMap<String, String>,
    /// Requested names that were withheld, sorted.
    pub removed: Vec<String>,
}

/// Split `requested` into the variables that a command may have and the names,
/// sorted, of the others.
pub fn withhold(requested: BTreeMap<String, String>) -> (BTreeMap<String, String>, Vec<String>) {
    let (allowed, withheld): (BTreeMap<_, _>, BTreeMap<_, _>) = requested
        .into_iter()
        .partition(|(name, value)| is_allowed(name, value));
    (allowed, withheld.into_keys().collect())
}

/// Build the environment for a command that asked for `requested`.
pub fn scrub(requested: &BTreeMap<String, String>) -> Scrubbed {
    let mut env: BTreeMap<String, String> = BASE
        .iter()
        .map(|&(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let (allowed, removed) = withhold(requested.clone());
    env.extend(allowed);
    Scrubbed { env, removed }
}

fn is_allowed(name: &str, value: &str) -> bool {
    let representable = !name.is_empty() && !name.contains(['=', '\0']) && !value.contains('\0');
    let upper = name.to_ascii_uppercase();
    let injecting = INJECTING_PREFIXES.iter().any(|p| upper.starts_with(p))
        || INJECTING_NAMES.contains(&upper.as_str());
    let credential = CREDENTIAL_PARTS.iter().any(|part| upper.contains(part))
        || upper
            .split('_')
            .any(|word| CREDENTIAL_WORDS.contains(&word));
    representable && !injecting && !credential
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    #[test]
    fn ordinary_variables_pass_and_override_the_base() {
        let requested = map(&[
            ("PATH", "/opt/bin"),
            ("CARGO_HOME", "/c"),
            // Similar to withheld names, but not the same.
            ("KEYBOARD", "us"),
            ("TOKENIZERS_PARALLELISM", "false"),
            ("OLD_ENV", ""),
            ("AUTHOR", "me"),
            ("COMPASS_PATH", "/p"),
            ("BUILD_ID", "a=b"),
        ]);
        let scrubbed = scrub(&requested);
        assert!(scrubbed.removed.is_empty(), "{:?}", scrubbed.removed);
        let mut expected = map(&BASE);
        expected.extend(requested);
        assert_eq!(scrubbed.env, expected);
    }

    #[test]
    fn dangerous_variables_are_withheld_and_reported_in_order() {
        let names = [
            "",
            "A\0",
            "A=B",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "BASH_ENV",
            "BASH_FUNC_ls%%",
            "DB_PASS",
            "DYLD_INSERT_LIBRARIES",
            "ENV",
            "GITHUB_PAT",
            "GITHUB_TOKEN",
            "LD_PRELOAD",
            "OPENAI_API_KEY",
            "PGPASSWORD",
            "ld_preload",
            "npm_token",
        ];
        let requested = map(&names.map(|name| (name, "x")));
        let scrubbed = scrub(&requested);
        assert_eq!(scrubbed.removed, names);
        assert_eq!(scrubbed.env, map(&BASE));
        // A NUL would silently truncate the value.
        assert_eq!(scrub(&map(&[("OK", "a\0b")])).removed, ["OK"]);
    }
}
