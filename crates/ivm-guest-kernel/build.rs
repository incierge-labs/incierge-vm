// SPDX-License-Identifier: Apache-2.0
//! Passes the linker scripts by absolute path. A crate-local
//! `.cargo/config.toml` would be ignored here, because Cargo looks it up from
//! the working directory and the gate builds with `--manifest-path` from the
//! repository root.

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("set by cargo");
    // Only the kernels themselves are linked, and not what tests on the host use.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        for (bin, script) in [("ivm-guest-kernel", "linker.ld"), ("ivm-guest-os", "os.ld")] {
            println!("cargo:rustc-link-arg-bin={bin}=-T{dir}/{script}");
        }
    }
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=os.ld");
}
