// SPDX-License-Identifier: Apache-2.0
//! Makes a static executable that Linux can load at a fixed address.

fn main() {
    for arg in [
        "--image-base=0x400000",
        "-zmax-page-size=0x4000",
        "--entry=_start",
    ] {
        println!("cargo:rustc-link-arg-bins={arg}");
    }
}
