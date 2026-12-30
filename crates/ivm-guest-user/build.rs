// SPDX-License-Identifier: Apache-2.0
//! Keep the linker script relative to the standalone package, as in ivm-guest-kernel.

fn main() {
    // On the host there are only tests of the library, which have no use for it.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo:rustc-link-arg-bins=-Tuser.ld");
    }
    println!("cargo:rerun-if-changed=user.ld");
}
