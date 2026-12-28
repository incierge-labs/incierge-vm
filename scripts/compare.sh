#!/usr/bin/env bash
# Compare the systems of section 6 on this machine, and write docs/compare.json and
# docs/COMPARE.md. With --quick, there are fewer repetitions, and the results go to
# target/compare.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

QUICK=()
OUT=docs
if [ "${1:-}" = "--quick" ]; then
  QUICK=(--quick)
  OUT=target/compare
  mkdir -p "$OUT"
fi

for crate in ivm-guest-kernel ivm-guest-user ivm-linux-init; do
  cargo build --release --locked --target aarch64-unknown-none \
    --manifest-path "crates/$crate/Cargo.toml" --target-dir "crates/$crate/target"
done
cargo build --release -p ivm-compare
LINUX="$(bash scripts/fetch_linux.sh)"

# Signed as a copy, so that Cargo's own output stays as it was.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cp target/release/ivm-compare "$WORK/ivm-compare"
codesign --sign - --entitlements entitlements.plist --force "$WORK/ivm-compare"
"$WORK/ivm-compare" initramfs \
  crates/ivm-linux-init/target/aarch64-unknown-none/release/ivm-linux-init "$WORK/initramfs"

"$WORK/ivm-compare" run ${QUICK[@]+"${QUICK[@]}"} \
  crates/ivm-guest-kernel/target/aarch64-unknown-none/release/ivm-guest-kernel \
  "$LINUX" "$WORK/initramfs" \
  crates/ivm-linux-init/target/aarch64-unknown-none/release/ivm-linux-init \
  crates/ivm-guest-kernel/target/aarch64-unknown-none/release/ivm-guest-os \
  crates/ivm-guest-user/target/aarch64-unknown-none/release/probe \
  "$OUT/compare.json" "$OUT/COMPARE.md"

if [ "$OUT" = "docs" ]; then
  python3 -B "$ROOT/scripts/sync_m18_results.py" --repo "$ROOT" --write
  python3 -B "$ROOT/scripts/sync_m18_results.py" --repo "$ROOT" --check
fi
