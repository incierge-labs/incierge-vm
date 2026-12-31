// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Check the guest sync payload and apply local textual edits before submission.

use crate::Result;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
#[cfg(unix)]
use std::fs::{Metadata, Permissions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};
use tempfile::NamedTempFile;

const INDEX_MARKER: &str = ".metadata_never_index";
#[cfg(target_os = "macos")]
const BACKUP_ATTRIBUTE: &str = "com.apple.metadata:com_apple_backup_excludeItem";
#[cfg(target_os = "macos")]
const BACKUP_VALUE: &str = "com.apple.backupd";

/// Install the indexing marker before creating any ledger files. Some volumes
/// lack extended attributes, so callers can check backup exclusion separately.
pub fn protect_store_directory(root: &Path) -> Result<()> {
    if !fs::symlink_metadata(root)?.is_dir() {
        return Err("expected a store directory".into());
    }
    let marker = root.join(INDEX_MARKER);
    match File::create_new(&marker) {
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(marker)?.is_file() {
                return Err("expected a regular indexing marker".into());
            }
        }
        Err(e) => return Err(e.into()),
    }
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("/usr/bin/xattr")
        .current_dir(root)
        .args(["-w", BACKUP_ATTRIBUTE, BACKUP_VALUE, "."])
        .output();
    Ok(())
}

/// Read the actual markers without changing the directory.
pub fn store_protection_present(root: &Path) -> bool {
    if !fs::symlink_metadata(root).is_ok_and(|m| m.is_dir())
        || !fs::symlink_metadata(root.join(INDEX_MARKER)).is_ok_and(|m| m.is_file())
    {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/xattr")
            .current_dir(root)
            .args(["-p", BACKUP_ATTRIBUTE, "."])
            .output()
            .is_ok_and(|out| {
                out.status.success()
                    && out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout)
                        == BACKUP_VALUE.as_bytes()
            })
    }
    #[cfg(not(target_os = "macos"))]
    true
}

#[derive(Debug, Serialize)]
pub struct WorkspacePreflight {
    pub files: u64,
    pub bytes: u64,
    pub issues: Vec<String>,
}

impl WorkspacePreflight {
    pub fn inspect(root: &Path, offline: bool) -> Result<Self> {
        Self::scan(root, offline.then(|| root.join("vendor")).as_deref())
    }

    /// Compare the lock against an expanded vendor tree staged separately
    /// from the sync payload, e.g. before archiving that tree.
    pub fn inspect_with_vendor(root: &Path, vendor: &Path) -> Result<Self> {
        Self::scan(root, Some(vendor))
    }

    fn scan(root: &Path, vendor: Option<&Path>) -> Result<Self> {
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err("preflight requires a workspace directory".into());
        }
        let mut report = Self {
            files: 0,
            bytes: 0,
            issues: Vec::new(),
        };
        let mut pending = vec![root.to_owned()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                let relative = path.strip_prefix(root)?;
                let display = || relative.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/");
                let meta = fs::symlink_metadata(&path)?;
                if meta.is_dir() {
                    if matches!(
                        entry.file_name().to_str(),
                        Some("vendor" | "node_modules" | "target")
                    ) || relative.ends_with(".git/objects")
                    {
                        report.issues.push(format!(
                            "archive or exclude {} before sync",
                            display()
                        ));
                    }
                    pending.push(path);
                } else if meta.is_file() {
                    report.files += 1;
                    report.bytes = report
                        .bytes
                        .checked_add(meta.len())
                        .ok_or("workspace size overflow")?;
                } else {
                    report
                        .issues
                        .push(format!("exclude non-regular entry {}", display()));
                }
            }
        }
        if report.files > 2_000 {
            report
                .issues
                .push("sync exceeds 2,000 files; archive dependencies".into());
        }
        if report.bytes > 64 * 1024 * 1024 {
            report
                .issues
                .push("sync exceeds 64 MiB; reduce the payload".into());
        }
        if let Some(vendor) = vendor
            && root.join("Cargo.toml").try_exists()?
            && let Err(error) = check_offline(root, vendor)
        {
            report.issues.push(format!("offline build: {error}"));
        }
        report.issues.sort();
        Ok(report)
    }
}

#[derive(Deserialize)]
struct Lock {
    package: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    dependencies: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Manifest {
    package: Package,
}

fn read_regular(path: &Path) -> Result<String> {
    let mut text = String::new();
    open_regular(path)?.read_to_string(&mut text)?;
    Ok(text)
}

fn check_offline(root: &Path, vendor: &Path) -> Result<()> {
    let lock: Lock = toml::from_str(
        &read_regular(&root.join("Cargo.lock"))
            .map_err(|_| "include a readable Cargo.lock for --offline")?,
    )
    .map_err(|_| "invalid Cargo.lock; regenerate it before syncing")?;
    if lock.package.is_empty() {
        return Err("Cargo.lock contains no packages".into());
    }
    let manifest: toml::Table = toml::from_str(&read_regular(&root.join("Cargo.toml"))?)
        .map_err(|_| "invalid Cargo.toml")?;
    if let Some(name) = manifest
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)
    {
        let version = manifest["package"]
            .get("version")
            .and_then(toml::Value::as_str);
        let root_package = lock
            .package
            .iter()
            .find(|p| {
                p.source.is_none() && p.name == name && version.is_none_or(|v| v == p.version)
            })
            .ok_or("Cargo.lock does not contain the workspace package and version")?;
        check_requirements(&manifest, root_package, &lock)?;
        if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
            for target in targets.values().filter_map(toml::Value::as_table) {
                check_requirements(target, root_package, &lock)?;
            }
        }
    }
    for package in lock.package.iter().filter(|p| p.source.is_some()) {
        if !vendored(vendor, package) {
            return Err(format!(
                "Cargo.lock mismatch: vendor {} {} with its Cargo checksum",
                package.name, package.version
            )
            .into());
        }
    }
    Ok(())
}

fn check_requirements(table: &toml::Table, root: &Package, lock: &Lock) -> Result<()> {
    for section in ["dependencies", "build-dependencies", "dev-dependencies"] {
        let Some(deps) = table.get(section).and_then(toml::Value::as_table) else {
            continue;
        };
        for (alias, spec) in deps {
            if spec.get("path").is_some()
                || spec.get("git").is_some()
                || spec.get("workspace").and_then(toml::Value::as_bool) == Some(true)
            {
                continue;
            }
            let name = spec
                .get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(alias);
            let version = spec
                .as_str()
                .or_else(|| spec.get("version")?.as_str())
                .ok_or_else(|| format!("missing Cargo.toml version for {name}"))?;
            let req = VersionReq::parse(version)
                .map_err(|_| format!("invalid Cargo.toml version requirement for {name}"))?;
            if !lock.package.iter().any(|p| {
                p.name == name
                    && p.source
                        .as_deref()
                        .is_some_and(|s| s.starts_with("registry+") || s.starts_with("sparse+"))
                    && Version::parse(&p.version).is_ok_and(|v| req.matches(&v))
                    && root.dependencies.as_ref().is_some_and(|deps| {
                        deps.iter().any(|dep| {
                            // Cargo adds a version and then a source to disambiguate duplicate names.
                            let mut fields = dep.split_whitespace();
                            fields.next() == Some(name)
                                && fields.next().is_none_or(|v| v == p.version)
                        })
                    })
            }) {
                return Err(format!("Cargo.lock lacks direct dependency {name} matching {version}; regenerate it before syncing").into());
            }
        }
    }
    Ok(())
}

fn vendored(vendor: &Path, locked: &Package) -> bool {
    // Treat names from a supplied lockfile strictly as single path components.
    let basename = |s: &str| matches!(Path::new(s).components().next(), Some(Component::Normal(name)) if name == s);
    if !basename(&locked.name)
        || !basename(&locked.version)
        || !fs::symlink_metadata(vendor).is_ok_and(|m| m.is_dir())
    {
        return false;
    }
    let versioned = format!("{}-{}", locked.name, locked.version);
    [&versioned, &locked.name].iter().any(|name| {
        let path = vendor.join(name);
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            return false;
        }
        let Some(manifest) = read_regular(&path.join("Cargo.toml"))
            .ok()
            .and_then(|s| toml::from_str::<Manifest>(&s).ok())
        else {
            return false;
        };
        if manifest.package.name != locked.name || manifest.package.version != locked.version {
            return false;
        }
        let Some(checksum) = read_regular(&path.join(".cargo-checksum.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        else {
            return false;
        };
        match &locked.checksum {
            Some(hash) => {
                hash.len() == 64
                    && hash.bytes().all(|c| c.is_ascii_hexdigit())
                    && checksum.get("package").and_then(|v| v.as_str()) == Some(hash)
            }
            None => {
                locked
                    .source
                    .as_deref()
                    .is_some_and(|s| s.starts_with("git+"))
                    && checksum.get("package").is_some_and(|v| v.is_null())
            }
        }
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hunk {
    pub old: String,
    pub new: String,
}

pub fn reject_empty_or_unchanged_submission(
    before_bytes: &[u8],
    candidate_bytes: &[u8],
) -> Result<()> {
    if candidate_bytes.trim_ascii().is_empty() {
        return Err("empty submission; provide the replacement contents".into());
    }
    if before_bytes.trim_ascii() == candidate_bytes.trim_ascii() {
        return Err("unchanged submission; replace the TODO or edit the implementation".into());
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn open_regular(path: &Path) -> Result<File> {
    Ok(ivm_windows_fs::open(File::options().read(true), path)?)
}

#[cfg(unix)]
pub(crate) fn open_regular(path: &Path) -> Result<File> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() {
        return Err("expected a regular file, refusing links and special files".into());
    }
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !same_file(&before, &file.metadata()?) {
        return Err("file changed during open; retry".into());
    }
    Ok(file)
}

#[cfg(unix)]
fn same_file(before: &Metadata, after: &Metadata) -> bool {
    after.is_file() && before.dev() == after.dev() && before.ino() == after.ino()
}

pub struct PatchApplier;

impl PatchApplier {
    pub fn check(file: &Path, candidate: &[u8]) -> Result<()> {
        reject_empty_or_unchanged_submission(read_regular(file)?.as_bytes(), candidate)
    }

    /// Evaluate hunks in order. An ambiguous search, even overlapping, fails
    /// the entire submission before any replacement reaches the original file.
    pub fn apply_hunks(file: &Path, hunks: &[Hunk]) -> Result<()> {
        Self::edit(file, |before| {
            let mut candidate = before.to_owned();
            for (i, hunk) in hunks.iter().enumerate() {
                let Some(offset) = candidate
                    .find(&hunk.old)
                    .filter(|&i| !hunk.old.is_empty() && Some(i) == candidate.rfind(&hunk.old))
                else {
                    return Err(format!(
                        "hunk {}: old must match exactly once; include unique context",
                        i + 1
                    )
                    .into());
                };
                candidate.replace_range(offset..offset + hunk.old.len(), &hunk.new);
            }
            Ok(candidate)
        })
    }

    /// Replace an inclusive one-based line range. Preserve the final line
    /// separator if present unless the replacement already supplies one.
    pub fn replace_lines(file: &Path, start: usize, end: usize, new: &str) -> Result<()> {
        Self::edit(file, |before| {
            let lines: Vec<_> = before.split_inclusive('\n').collect();
            if start == 0 || start > end || end > lines.len() {
                return Err(format!("expected 1 <= start <= end <= {}", lines.len()).into());
            }
            let mut candidate = lines[..start - 1].concat();
            candidate.push_str(new);
            let last = lines[end - 1];
            if !new.is_empty() && !new.ends_with('\n') && last.ends_with('\n') {
                candidate.push_str(if last.ends_with("\r\n") { "\r\n" } else { "\n" });
            }
            candidate.extend(lines[end..].iter().copied());
            Ok(candidate)
        })
    }

    fn edit(file: &Path, apply: impl FnOnce(&str) -> Result<String>) -> Result<()> {
        let parent = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut original = open_regular(file)?;
        original.lock()?;
        let metadata = original.metadata()?;
        #[cfg(unix)]
        if metadata.nlink() != 1 {
            return Err("refusing to patch a hard-linked file".into());
        }
        let mut before = String::new();
        original.read_to_string(&mut before)?;
        let candidate = apply(&before)?;
        reject_empty_or_unchanged_submission(before.as_bytes(), candidate.as_bytes())?;

        let mut temp = NamedTempFile::new_in(parent)?;
        temp.write_all(candidate.as_bytes())?;
        #[cfg(unix)]
        temp.as_file()
            .set_permissions(Permissions::from_mode(metadata.mode() & 0o777))?;
        #[cfg(windows)]
        temp.as_file().set_permissions(metadata.permissions())?;
        temp.as_file().sync_all()?;
        #[cfg(unix)]
        let current = fs::symlink_metadata(file)?;
        #[cfg(unix)]
        if !same_file(&metadata, &current) || current.nlink() != 1 || read_regular(file)? != before
        {
            return Err("file changed while preparing the edit; reread and retry".into());
        }
        #[cfg(windows)]
        {
            // LockFileEx blocks reads through other handles. Check identity
            // through the path and re-read through the locked handle.
            use std::io::Seek;
            let current = open_regular(file)?;
            let mut contents = String::new();
            original.rewind()?;
            original.read_to_string(&mut contents)?;
            if ivm_windows_fs::identity(&original)? != ivm_windows_fs::identity(&current)?
                || contents != before
            {
                return Err("file changed while preparing the edit; reread and retry".into());
            }
            // Release both destination handles and the lock before MoveFileExW.
            drop(current);
            drop(original);
        }
        temp.into_temp_path().persist(file)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn payload_thresholds_and_dependency_trees() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        let large = File::create(root.join("archive"))?;
        large.set_len(64 << 20)?;
        for i in 1..2_000 {
            File::create(root.join(i.to_string()))?;
        }
        assert!(WorkspacePreflight::inspect(root, false)?.issues.is_empty());
        large.set_len((64 << 20) + 1)?;
        File::create(root.join("extra"))?;
        for folder in [".git/objects", "vendor", "nested/node_modules", "target"] {
            fs::create_dir_all(root.join(folder))?;
        }
        let report = WorkspacePreflight::inspect(root, false)?;
        assert_eq!(report.files, 2_001);
        for expected in [
            "64 MiB",
            "2,000",
            ".git/objects",
            "vendor",
            "node_modules",
            "target",
        ] {
            assert!(
                report.issues.iter().any(|s| s.contains(expected)),
                "{expected}"
            );
        }
        Ok(())
    }

    #[test]
    fn offline_checks_direct_registry_requirements() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        let lock: Lock = toml::from_str(
            "[[package]]\nname='demo'\nversion='0.1.0'\ndependencies=['sample 1.2.3']\n\
            [[package]]\nname='sample'\nversion='1.2.3'\nsource='registry+example'\n\
            [[package]]\nname='sample'\nversion='2.0.0'\nsource='registry+example'",
        )?;
        let valid = toml::from_str(
            "[dependencies]\nrenamed={package='sample',version='~1.2'}\nlocal={path='sub'}\ninherited.workspace=true",
        )?;
        check_requirements(&valid, &lock.package[0], &lock)?;
        fs::write(
            root.join("Cargo.lock"),
            "[[package]]\nname='demo'\nversion='0.1.0'",
        )?;
        for requirement in [
            "[dependencies]\nmissing='1'",
            "[build-dependencies]\nrenamed={package='sample',version='2'}",
            "[dev-dependencies]\nsample='>=1.2.4, <2'",
        ] {
            let table = toml::from_str(requirement)?;
            assert!(check_requirements(&table, &lock.package[0], &lock).is_err());
        }
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='demo'\nversion='0.1.0'\n[target.'cfg(unix)'.dependencies]\nsample='1'",
        )?;
        assert!(
            WorkspacePreflight::inspect(root, true)?.issues[0].contains("direct dependency sample")
        );
        Ok(())
    }

    #[test]
    fn offline_requires_lock_and_matching_vendor() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        let vendor = tempdir()?;
        let package = vendor.path().join("sample-1.0.0");
        let inspect = || WorkspacePreflight::inspect_with_vendor(root, vendor.path());
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='demo'\nversion='0.1.0'\n[dependencies]\nsample='1'",
        )?;
        assert!(WorkspacePreflight::inspect(root, false)?.issues.is_empty());
        assert!(WorkspacePreflight::inspect(root, true)?.issues[0].contains("Cargo.lock"));
        let hash = "1".repeat(64);
        fs::write(
            root.join("Cargo.lock"),
            format!(
                "version=4\n[[package]]\nname='demo'\nversion='0.1.0'\ndependencies=['sample']\n[[package]]\nname='sample'\nversion='1.0.0'\nsource='registry+example'\nchecksum='{hash}'"
            ),
        )?;
        assert!(inspect()?.issues[0].contains("sample 1.0.0"));
        fs::create_dir(&package)?;
        let manifest = package.join("Cargo.toml");
        let checksum = package.join(".cargo-checksum.json");
        fs::write(&manifest, "[package]\nname='sample'\nversion='1.0.0'")?;
        fs::write(&checksum, serde_json::json!({"package":hash}).to_string())?;
        assert!(inspect()?.issues.is_empty());
        fs::write(&manifest, "[package]\nname='sample'\nversion='1.0.1'")?;
        assert!(!inspect()?.issues.is_empty());
        fs::write(&manifest, "[package]\nname='sample'\nversion='1.0.0'")?;
        fs::write(
            &checksum,
            serde_json::json!({"package":"2".repeat(64)}).to_string(),
        )?;
        assert!(!inspect()?.issues.is_empty());
        Ok(())
    }

    fn hunk(old: &str, new: &str) -> Hunk {
        Hunk {
            old: old.into(),
            new: new.into(),
        }
    }

    #[test]
    fn atomic_edits_preserve_permissions_and_line_boundaries() -> Result<()> {
        let dir = tempdir()?;
        let file = dir.path().join("code");
        fs::write(&file, "aaa\r\nTODO\r\nlast")?;
        #[cfg(unix)]
        fs::set_permissions(&file, Permissions::from_mode(0o751))?;
        #[cfg(unix)]
        let original = File::open(&file)?;
        #[cfg(windows)]
        let original_id = ivm_windows_fs::identity(&File::open(&file)?)?;
        for edits in [
            vec![hunk("TODO", "ok"), hunk("aa", "ambiguous")],
            vec![hunk("", "no context")],
            vec![hunk("missing", "text")],
            vec![hunk("TODO", "TODO")],
        ] {
            assert!(PatchApplier::apply_hunks(&file, &edits).is_err());
        }
        for (start, end) in [(0, 1), (2, 1), (3, 4)] {
            assert!(PatchApplier::replace_lines(&file, start, end, "X").is_err());
        }
        assert!(PatchApplier::replace_lines(&file, 1, 3, " ").is_err());
        assert_eq!(fs::read_to_string(&file)?, "aaa\r\nTODO\r\nlast");
        PatchApplier::apply_hunks(&file, &[hunk("aaa", "λ"), hunk("TODO", "ok")])?;
        #[cfg(windows)]
        assert_ne!(ivm_windows_fs::identity(&File::open(&file)?)?, original_id);
        #[cfg(unix)]
        assert!(!same_file(&original.metadata()?, &fs::metadata(&file)?));
        assert_eq!(fs::read_to_string(&file)?, "λ\r\nok\r\nlast");
        PatchApplier::replace_lines(&file, 2, 2, "done")?;
        assert_eq!(fs::read_to_string(&file)?, "λ\r\ndone\r\nlast");
        #[cfg(unix)]
        assert_eq!(fs::metadata(&file)?.mode() & 0o777, 0o751);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn refuses_links_and_intervening_edits() -> Result<()> {
        let dir = tempdir()?;
        let file = dir.path().join("code");
        fs::write(&file, "before")?;
        assert!(
            PatchApplier::edit(&file, |_| {
                #[cfg(unix)]
                fs::write(&file, "intervening change")?;
                #[cfg(windows)]
                {
                    fs::rename(&file, dir.path().join("original"))?;
                    fs::write(&file, "intervening change")?;
                    fs::remove_file(dir.path().join("original"))?;
                }
                Ok("after".into())
            })
            .is_err()
        );
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        let link = dir.path().join("link");
        #[cfg(unix)]
        {
            symlink(&file, &link)?;
            assert!(PatchApplier::replace_lines(&link, 1, 1, "after").is_err());
            fs::remove_file(&link)?;
        }
        fs::hard_link(&file, &link)?;
        assert!(PatchApplier::replace_lines(&file, 1, 1, "after").is_err());
        assert!(PatchApplier::replace_lines(dir.path(), 1, 1, "after").is_err());
        assert_eq!(fs::read_to_string(&file)?, "intervening change");
        Ok(())
    }
}
