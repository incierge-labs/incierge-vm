// SPDX-License-Identifier: Apache-2.0
//! Cargo runs rustc at this standalone package's root, even with
//! `--manifest-path`. Keep cached linker arguments relative so another
//! checkout sharing the target directory uses its own scripts.

fn main() {
    // Only the kernels themselves are linked, and not what tests on the host use.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        for (bin, script) in [("ivm-guest-kernel", "linker.ld"), ("ivm-guest-os", "os.ld")] {
            println!("cargo:rustc-link-arg-bin={bin}=-T{script}");
        }
    }
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=os.ld");
}
