// SPDX-License-Identifier: Apache-2.0
//! `ivm-guest-init [DEVICE]`: serve the host on `DEVICE`, a console or other
//! character device, or on standard input and output if it is `-`.
//!
//! The default is `/dev/hvc0` as PID 1 and `-` otherwise. The kernel must not
//! use the same device as its console, or its messages would corrupt the
//! protocol.

use std::error::Error;
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

use ivm_guest_init::{descriptors, pid1, supervisor};
use rustix::fs::OFlags;
use rustix::termios::{OptionalActions, isatty, tcgetattr, tcsetattr};

fn main() -> ExitCode {
    pid1::mount_filesystems();
    // Before anything is opened or run.
    let result = descriptors::seal()
        .map_err(Into::into)
        .and_then(|()| run(std::env::args_os().nth(1)));
    if let Err(error) = &result {
        eprintln!("ivm-guest-init: {error}");
    }
    pid1::power_off();
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run(device: Option<OsString>) -> Result<(), Box<dyn Error>> {
    let default = if pid1::is_pid1() { "/dev/hvc0" } else { "-" };
    let device = device.unwrap_or_else(|| default.into());
    let (mut reader, mut writer) = if device == "-" {
        // Unbuffered duplicates, unlike `io::Stdin` and `io::Stdout`. Commands
        // get neither: theirs are replaced, and the duplicates close on exec.
        (
            File::from(io::stdin().as_fd().try_clone_to_owned()?),
            File::from(io::stdout().as_fd().try_clone_to_owned()?),
        )
    } else {
        let file = File::options()
            .read(true)
            .write(true)
            .custom_flags(OFlags::NOCTTY.bits() as i32)
            .open(&device)
            .map_err(|e| format!("{}: {e}", device.display()))?;
        (file.try_clone()?, file)
    };
    make_raw(&reader)?;
    supervisor::serve(&mut reader, &mut writer)?;
    Ok(())
}

/// A terminal would echo input, translate line endings and act on control
/// characters. Turn that off, and discard what it was applied to already.
fn make_raw(file: &File) -> io::Result<()> {
    if isatty(file) {
        let mut attributes = tcgetattr(file)?;
        attributes.make_raw();
        tcsetattr(file, OptionalActions::Flush, &attributes)?;
    }
    Ok(())
}
