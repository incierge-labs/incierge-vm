// SPDX-License-Identifier: Apache-2.0
//! The guest kernel, for the tests of all crates that boot it.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

/// The kernel, compiled from its current source.
pub fn elf() -> &'static [u8] {
    static ELF: OnceLock<Vec<u8>> = OnceLock::new();
    ELF.get_or_init(|| {
        // The crates are next to each other.
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ivm-guest-kernel");
        let target = "aarch64-unknown-none";
        let built = Command::new(env!("CARGO"))
            .args(["build", "--release", "--locked", "--target", target])
            .arg("--manifest-path")
            .arg(source.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(source.join("target"))
            .output()
            .unwrap();
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let path = source.join("target").join(target);
        fs::read(path.join("release/ivm-guest-kernel")).unwrap()
    })
}
