// SPDX-License-Identifier: Apache-2.0
//! Passes the linker script by absolute path, see the one of `ivm-guest-kernel`.

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("set by cargo");
    // On the host there are only tests of the library, which have no use for it.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo:rustc-link-arg-bins=-T{dir}/user.ld");
    }
    println!("cargo:rerun-if-changed=user.ld");
}
