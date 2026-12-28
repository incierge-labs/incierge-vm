#!/usr/bin/env bash
# Measure the stack on this machine, and update docs/bench.json and README.md.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo build --manifest-path crates/ivm-guest-kernel/Cargo.toml --target aarch64-unknown-none --release
cargo build --release -p ivm-bench

# Signed as a copy, so that Cargo's own output stays as it was.
BIN="$(mktemp -d)/ivm-bench"
trap 'rm -rf "$(dirname "$BIN")"' EXIT
cp target/release/ivm-bench "$BIN"
codesign --sign - --entitlements entitlements.plist --force "$BIN"

"$BIN" crates/ivm-guest-kernel/target/aarch64-unknown-none/release/ivm-guest-kernel \
  --json docs/bench.json --readme README.md
