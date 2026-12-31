// SPDX-License-Identifier: Apache-2.0
//! Portable workspace names. No path is opened during review.

/// Return a case-independent key. Parent components in entry names are ambiguous
/// when the destination already contains a link, so require canonical parents.
pub(super) fn key(path: &str) -> Option<String> {
    key_with_reserved(path, &[])
}

pub(super) fn key_with_reserved(path: &str, reserved: &[&str]) -> Option<String> {
    if path.len() > 4096
        || path.starts_with(['/', '\\'])
        || path.contains(':')
        // APFS compares canonically equivalent names as one entry. Accept
        // only names whose normalization is unambiguous before case folding.
        || path
            .chars()
            .any(|c| c.is_control() || super::unicode::ambiguous(c))
    {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => continue,
            ".." => return None,
            _ if part.ends_with([' ', '.']) => return None,
            // Expand multi-character case mappings before comparing names.
            _ => parts.push(part.to_uppercase().to_lowercase()),
        }
    }
    for name in reserved {
        if name.is_empty()
            || name.contains(['/', '\\'])
            || parts.contains(&name.to_uppercase().to_lowercase())
        {
            return None;
        }
    }
    for (i, part) in parts.iter().enumerate() {
        match part.as_str() {
            ".git" | ".gitmodules" => return None,
            ".vscode" | ".claude" | ".cursor" | ".gemini" => return None,
            ".cargo" if parts.get(i + 1).is_some_and(|p| p.starts_with("config")) => {
                return None;
            }
            name if name.starts_with("rust-toolchain") => return None,
            _ => {}
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Only leading parent steps are meaningful without consulting the filesystem.
/// The caller also requires the result to name a declared regular file.
pub(super) fn target_path(link: &str, target: &str) -> Option<String> {
    if link.contains('\\')
        || target.len() > 4096
        || target.contains('\\')
        || target.starts_with('/')
        || target.ends_with('/')
        || target.ends_with("/.")
    {
        return None;
    }
    let mut parts: Vec<_> = link
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    parts.pop()?;
    let mut descending = false;
    for part in target.split('/') {
        match part {
            "" | "." => continue,
            ".." if !descending => {
                parts.pop()?;
            }
            ".." => return None,
            _ => {
                descending = true;
                parts.push(part);
            }
        }
    }
    descending.then(|| parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_names_have_one_portable_key() {
        assert_eq!(key("./Src//./lib.rs").as_deref(), Some("src/lib.rs"));
        assert!(key(".cargo/examples/config.rs").is_some());
        for path in [
            ".Git/CONFIG",
            "sub/.git/hooks/check",
            ".GITMODULES",
            ".VSCODE//tasks.json",
            ".vſcode/tasks.json",
            "./.claude/settings.json",
            ".cursor/rules",
            ".Gemini/settings",
            ".cargo/./config",
            r"nested\.CARGO\Config.toml",
            "sub/.cargo/config-local",
            "rust-toolchain",
            "nested/Rust-Toolchain.toml",
            "src/../.git/config",
            "/outside",
            "C:/tmp",
            "a\0b",
            "",
        ] {
            assert_eq!(key(path), None, "{path:?}");
        }
    }

    #[test]
    fn reservations_match_whole_components_and_require_single_names() {
        let reserved = &[".other", ".Ext.json"];
        assert_eq!(key("dir/.EXT.json").as_deref(), Some("dir/.ext.json"));
        assert!(key_with_reserved("dir/.ext.json.bak", reserved).is_some());
        for path in [".ext.json", "dir/.EXT.json", r"dir\.ext.json\file"] {
            assert_eq!(key_with_reserved(path, reserved), None, "{path}");
        }
        assert_eq!(key_with_reserved("STRASSE", &["straße"]), None);
        for invalid in ["", "dir/file", r"dir\file"] {
            assert_eq!(key_with_reserved("file", &["other", invalid]), None);
        }
    }

    #[test]
    fn link_targets_are_relative_to_the_containing_directory() {
        let target = target_path("./a//b", "../Src/lib.rs");
        assert_eq!(target.as_deref(), Some("Src/lib.rs"));
        for target in [
            "../../outside",
            "/outside",
            r"..\..\outside",
            "../src/lib.rs/",
            "",
        ] {
            assert_eq!(target_path("a/b", target), None, "{target:?}");
        }
    }
}
