// SPDX-License-Identifier: Apache-2.0
// Compiles one of the bridges next to this file into a static library and links it.
// The build scripts of the crates that use one include this file.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// `directory` is the one in `swift`, and `module` the name of the Swift module.
fn build_bridge(directory: &str, module: &str) {
    let var = |name: &str| env::var(name).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(var("CARGO_CFG_TARGET_OS"), "macos", "requires macOS");
    let swift = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("../../swift");
    let bridge = swift.join(directory);
    let library = directory.replace('-', "_");
    let out_dir = var("OUT_DIR");
    let arch = match var("CARGO_CFG_TARGET_ARCH").as_str() {
        "aarch64" => "arm64".to_owned(),
        other => other.to_owned(),
    };
    // Like rustc, whose default is the same.
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    let min_macos = env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| "11.0".to_owned());

    println!("cargo:rerun-if-changed={}", bridge.display());
    let script = swift.join("build_bridge.rs");
    println!("cargo:rerun-if-changed={}", script.display());
    println!("cargo:rerun-if-changed=build.rs");
    let mut sources: Vec<PathBuf> = fs::read_dir(bridge.join("Sources"))
        .expect("bridge sources")
        .map(|entry| entry.expect("bridge source").path())
        .filter(|path| path.extension() == Some(OsStr::new("swift")))
        .collect();
    sources.sort();

    let status = Command::new("xcrun")
        .args(["--sdk", "macosx", "swiftc", "-emit-library", "-static"])
        .args(["-swift-version", "6", "-warnings-as-errors", "-O"])
        .args(["-parse-as-library", "-whole-module-optimization"])
        .args(["-module-name", module])
        .args(["-target", &format!("{arch}-apple-macosx{min_macos}")])
        .arg("-I")
        .arg(bridge.join("include"))
        .args(&sources)
        .arg("-o")
        .arg(PathBuf::from(&out_dir).join(format!("lib{library}.a")))
        .status()
        .expect("run swiftc through xcrun");
    assert!(status.success(), "swiftc failed: {status}");

    println!("cargo:rustc-link-search=native={out_dir}");
    println!("cargo:rustc-link-lib=static={library}");
    // The objects name the Swift libraries and frameworks they need. The Swift
    // runtime is part of macOS; the SDK has the stubs to link against, and the
    // toolchain the compatibility shims for older systems.
    let sdk = xcrun(&["--sdk", "macosx", "--show-sdk-path"]);
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    let swiftc = PathBuf::from(xcrun(&["--sdk", "macosx", "--find", "swiftc"]));
    let toolchain = swiftc.ancestors().nth(2).expect("swiftc is in usr/bin");
    println!(
        "cargo:rustc-link-search=native={}",
        toolchain.join("lib/swift/macosx").display()
    );
}

fn xcrun(args: &[&str]) -> String {
    let output = Command::new("xcrun")
        .args(args)
        .output()
        .expect("run xcrun");
    assert!(output.status.success(), "xcrun {args:?}: {output:?}");
    let path = String::from_utf8(output.stdout).expect("UTF-8 path");
    path.trim_end().to_owned()
}
