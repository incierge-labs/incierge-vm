// SPDX-License-Identifier: Apache-2.0
//! Compiles `swift/vz-bridge` into a static library and links it.

include!("../../swift/build_bridge.rs");

fn main() {
    build_bridge("vz-bridge", "VZBridge");
}
