// SPDX-License-Identifier: Apache-2.0
//! The Linux kernel and the only process that the tests run on it.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use ivm_vmm::{Initramfs, LinuxImage};

/// The files next to the crate, and the repository.
fn repository() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// The kernel, which is downloaded if it was not before. There is no test without it:
/// if it cannot be had, the test fails.
pub fn kernel() -> &'static LinuxImage {
    static KERNEL: OnceLock<LinuxImage> = OnceLock::new();
    KERNEL.get_or_init(|| {
        let script = repository().join("scripts/fetch_linux.sh");
        let output = Command::new(script).output().unwrap();
        let why = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "there is no Linux kernel: {why}");
        let path = String::from_utf8(output.stdout).unwrap();
        LinuxImage::parse(&fs::read(path.trim_end()).unwrap()).unwrap()
    })
}

/// `ivm-linux-init`, compiled from its current source, and what it needs.
pub fn initramfs() -> &'static [u8] {
    static ARCHIVE: OnceLock<Vec<u8>> = OnceLock::new();
    ARCHIVE.get_or_init(|| {
        let source = repository().join("crates/ivm-linux-init");
        let target = "aarch64-unknown-none";
        let built = Command::new(env!("CARGO"))
            .args(["build", "--release", "--locked", "--target", target])
            .arg("--manifest-path")
            .arg(source.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(source.join("target"))
            .output()
            .unwrap();
        let why = String::from_utf8_lossy(&built.stderr);
        assert!(built.status.success(), "{why}");
        let path = source.join("target").join(target);
        let init = fs::read(path.join("release/ivm-linux-init")).unwrap();
        Initramfs::new()
            .directory("dev")
            .directory("proc")
            .directory("sys")
            .character_device("dev/console", 5, 1)
            .file("init", 0o755, &init)
            .finish()
    })
}
