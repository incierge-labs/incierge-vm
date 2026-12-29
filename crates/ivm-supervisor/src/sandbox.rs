// SPDX-License-Identifier: Apache-2.0
//! What a domain can do as a process, should the guest ever get out of its machine.
//!
//! The kernel of the host enforces it: a domain can write to its own scratch directory and
//! nowhere else, cannot even read what belongs to the supervisor, to another domain or to
//! any user of the host, such as their credentials, has no network, cannot start programs,
//! and cannot inspect or signal other processes. A Virtualization.framework worker
//! may look up only its VM service and the system cache directory helper.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

const PROGRAM: &str = "/usr/bin/sandbox-exec";

/// The directories that the rules are about.
#[derive(Debug, Clone)]
pub struct Sandbox {
    /// Everything of the supervisor is in here, and that of the domains.
    pub root: PathBuf,
    /// The one directory that the domain can write to, and read from although it is in
    /// `root`.
    pub scratch: PathBuf,
    /// Other files in `root` that it can read, and directories with all that is in them.
    pub readable: Vec<PathBuf>,
}

/// As a string in the language of the rules, which are about real paths.
fn quoted(path: &Path) -> io::Result<String> {
    let real = path.canonicalize()?;
    let text = real.to_str().filter(|p| !p.contains(['"', '\\', '\n']));
    let text = text.ok_or_else(|| io::Error::other("this path cannot be in a rule"))?;
    Ok(format!("\"{text}\""))
}

impl Sandbox {
    /// A command that runs `program`, and nothing else, in the sandbox. Without a sandbox,
    /// there is no command.
    pub fn command(&self, program: &Path, args: &[OsString]) -> io::Result<Command> {
        self.domain_command(program, args, false)
    }

    pub(crate) fn domain_command(
        &self,
        program: &Path,
        args: &[OsString],
        uses_virtualization_framework: bool,
    ) -> io::Result<Command> {
        if !Path::new(PROGRAM).is_file() {
            return Err(io::Error::other("this host has no sandbox"));
        }
        let (root, scratch) = (quoted(&self.root)?, quoted(&self.scratch)?);
        // The command starts in another directory, where a relative path is another one.
        let program = program.canonicalize()?;
        let quoted_program = quoted(&program)?;
        // The last rule that matches counts.
        let mut rules = format!(
            "(version 1)
            (allow default)
            (deny network*)
            (deny mach-lookup)
            (deny process-info*)
            (allow process-info* (target self))
            (deny signal)
            (allow signal (target self))
            (deny process-fork)
            (deny process-exec*)
            (allow process-exec* (literal {quoted_program}))
            (deny file-write*)
            (allow file-write* (subpath {scratch}))
            (allow file-write-data (literal \"/dev/null\"))
            (deny file-read-data (subpath \"/Users\") (subpath \"/Volumes\")
                (subpath \"/private/tmp\") (subpath \"/private/var/folders\"))
            (deny file-read-data (subpath {root}))
            (allow file-read-data (literal {quoted_program}))
            (allow file-read-data (subpath {scratch}))"
        );
        if uses_virtualization_framework {
            // The framework starts the VM via XPC and resolves its cache directory
            // through dirhelper. Either missing lookup prevents VM startup.
            rules += r#"(allow mach-lookup
                (xpc-service-name "com.apple.Virtualization.VirtualMachine")
                (global-name "com.apple.bsd.dirhelper"))"#;
        }
        for path in &self.readable {
            let filter = if path.is_dir() { "subpath" } else { "literal" };
            rules += &format!("(allow file-read-data ({filter} {}))", quoted(path)?);
        }
        let mut command = Command::new(PROGRAM);
        command
            .env_clear()
            .env("TMPDIR", &self.scratch)
            .current_dir(&self.scratch)
            .arg("-p")
            .arg(rules)
            .arg(program)
            .args(args);
        Ok(command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relative_path_of_a_program_is_that_of_the_supervisor() {
        let dir = tempfile::tempdir().unwrap();
        let scratch = dir.path().join("scratch");
        std::fs::create_dir(&scratch).unwrap();
        let sandbox = Sandbox {
            root: dir.path().into(),
            scratch,
            readable: Vec::new(),
        };
        let depth = std::env::current_dir().unwrap().components().count() - 1;
        let up: PathBuf = std::iter::repeat_n("..", depth).collect();
        let succeeds = |program: &Path| {
            let mut command = sandbox.command(program, &[]).unwrap();
            command.status().unwrap().success()
        };
        // Controls: the absolute path works, and the result is that of the program.
        assert!(succeeds(Path::new("/usr/bin/true")));
        assert!(!succeeds(Path::new("/usr/bin/false")));
        let relative = up.join("usr/bin/true");
        assert!(relative.is_relative());
        assert!(succeeds(&relative));
        // However deep the two directories are, it does not depend on where it is started.
        let command = sandbox.command(&relative, &[]).unwrap();
        assert_eq!(command.get_args().last().unwrap(), "/usr/bin/true");
        assert!(sandbox.command(Path::new("no/such/program"), &[]).is_err());
    }
}
