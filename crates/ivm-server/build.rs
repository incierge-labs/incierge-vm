// SPDX-License-Identifier: Apache-2.0
//! Bind the independent verifier image to the installed Court executable.
use std::{env, path::PathBuf, process::Command};
fn main() {
    let guest = "../ivm-guest-kernel";
    for input in ["src", "Cargo.toml", "Cargo.lock", "build.rs", "linker.ld"] {
        println!("cargo:rerun-if-changed={guest}/{input}");
    }
    let target = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("guest");
    if env::var_os("CARGO_CFG_FUZZING").is_some() || env::var_os("CARGO_CFG_KANI").is_some() {
        // The flags of `cargo fuzz` are not for a kernel, and what is fuzzed has no Court.
        // An empty file is no kernel, so nothing can be judged by such a build.
        let release = target.join("aarch64-unknown-none/release");
        std::fs::create_dir_all(&release).unwrap();
        std::fs::write(release.join("ivm-guest-kernel"), "").unwrap();
        return;
    }
    let status = Command::new(env::var_os("CARGO").unwrap())
        .current_dir(guest)
        .args([
            "build",
            "--locked",
            "--release",
            "--target",
            "aarch64-unknown-none",
            "--target-dir",
        ])
        .arg(&target)
        .status()
        .unwrap();
    assert!(status.success(), "cannot build the frozen verifier");
}
