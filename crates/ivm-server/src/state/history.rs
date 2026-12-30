// SPDX-License-Identifier: Apache-2.0
//! RT-11. Rebuild the repository before the private workspace becomes live.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Stdio};

use ivm_proto::BackendError;
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, openat, readlinkat, renameat_with,
    statat,
};

pub(crate) fn strip_git_future_history(workspace: &Path) -> Result<(), BackendError> {
    let workspace = ivm_guest_init::workspace::checked_directory(workspace)?;
    let git_dir = workspace.join(".git");
    match fs::symlink_metadata(&git_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Even a plain workspace can contain nested repositories or gitfiles.
            return scan_workspace(&workspace, None).map_err(Into::into);
        }
        Err(e) => return Err(e.into()),
        Ok(metadata) if !metadata.is_dir() => {
            return Err(BackendError::InvalidRequest(
                ".git must be a directory, links and gitdir pointers are forbidden".into(),
            ));
        }
        Ok(_) => {}
    }

    // Run Git only in a fresh sibling, with neither the original repository nor
    // the checkout visible to its config, attributes, filters or hooks.
    let parent = workspace.parent().ok_or_else(|| {
        BackendError::InvalidRequest("cannot replace a filesystem root's repository".into())
    })?;
    let stage = tempfile::tempdir_in(parent)?;
    let git = || {
        let mut command = Command::new("/usr/bin/git");
        command
            .current_dir(stage.path())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", stage.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(["-c", "core.logAllRefUpdates=false"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    };
    if !git()
        .args(["init", "--template=", "-b", "main"])
        .status()?
        .success()
    {
        return Err(io::Error::other("git init failed").into());
    }
    let mut child = git()
        .args(["fast-import", "--quiet", "--done"])
        .stdin(Stdio::piped())
        .spawn()?;
    let result = write_commit(
        &workspace,
        BufWriter::new(child.stdin.take().expect("piped stdin")),
    );
    let status = child.wait()?;
    result?;
    if !status.success() || !git().args(["read-tree", "HEAD"]).status()?.success() {
        return Err(io::Error::other("could not build the workspace commit and index").into());
    }

    let replacement = stage.path().join(".git");
    renameat_with(CWD, &replacement, CWD, &git_dir, RenameFlags::EXCHANGE)
        .map_err(io::Error::from)?;
    ivm_driver::tree::remove(&replacement)?;
    Ok(())
}

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

fn write_commit(workspace: &Path, mut out: impl Write) -> io::Result<()> {
    // With no author line fast-import takes both identities and dates from
    // the committer. Its byte-counted blobs also preserve ignored/binary files.
    out.write_all(
        b"commit refs/heads/main\ncommitter ivm <ivm@localhost> 0 +0000\ndata 10\nWorkspace\n",
    )?;
    scan_workspace(workspace, Some(&mut out))?;
    out.write_all(b"\ndone\n")?;
    out.flush()
}

// Apply the same metadata rules with or without an import stream. A plain
// workspace only needs a directory walk, without opening the files.
fn scan_workspace(workspace: &Path, mut out: Option<&mut dyn Write>) -> io::Result<()> {
    let root = File::from(openat(
        CWD,
        workspace,
        READ | OFlags::DIRECTORY,
        Mode::empty(),
    )?);
    scan_entries(&root, Path::new(""), &mut out)
}

fn scan_entries(dir: &File, prefix: &Path, out: &mut Option<&mut dyn Write>) -> io::Result<()> {
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let bytes = name.to_bytes();
        if matches!(bytes, b"." | b"..") {
            continue;
        }
        if bytes.eq_ignore_ascii_case(b".git") {
            if out.is_some() && prefix.as_os_str().is_empty() && bytes == b".git" {
                continue;
            }
            return Err(io::Error::other("nested or ambiguous Git metadata"));
        }
        let path = prefix.join(OsStr::from_bytes(bytes));
        let stat = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let kind = FileType::from_raw_mode(stat.st_mode);
        if kind == FileType::Directory {
            let sub = File::from(openat(dir, name, READ | OFlags::DIRECTORY, Mode::empty())?);
            scan_entries(&sub, &path, out)?;
            continue;
        }
        let Some(out) = out else { continue };
        let mode = match kind {
            FileType::RegularFile if stat.st_mode & 0o100 != 0 => "100755",
            FileType::RegularFile => "100644",
            FileType::Symlink => "120000",
            _ => return Err(io::Error::other("unsupported Git workspace entry")),
        };
        // Git's C-quoted octal form is unambiguous even for arbitrary Unix
        // names containing newlines, quotes or non-UTF-8 bytes.
        write!(out, "M {mode} inline \"")?;
        for byte in path.as_os_str().as_bytes() {
            write!(out, "\\{byte:03o}")?;
        }
        writeln!(out, "\"")?;
        if kind == FileType::Symlink {
            let link = readlinkat(dir, name, Vec::new())?;
            writeln!(out, "data {}", link.as_bytes().len())?;
            out.write_all(link.as_bytes())?;
        } else {
            let mut file = File::from(openat(dir, name, READ, Mode::empty())?);
            let before = file.metadata()?;
            if !before.is_file() {
                return Err(io::Error::other(
                    "workspace entry changed type during Git import",
                ));
            }
            let size = before.len();
            writeln!(out, "data {size}")?;
            if io::copy(&mut (&mut file).take(size), out)? != size || file.read(&mut [0])? != 0 {
                return Err(io::Error::other("workspace changed during Git import"));
            }
        }
        writeln!(out)?;
    }
    Ok(())
}
