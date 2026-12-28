// SPDX-License-Identifier: Apache-2.0
//! Compiles `swift/enclave-bridge` into a static library and links it.

include!("../../swift/build_bridge.rs");

fn main() {
    build_bridge("enclave-bridge", "EnclaveBridge");
}
