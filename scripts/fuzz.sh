#!/usr/bin/env bash
# The tests of the fuzz crate, fuzzing with libFuzzer and AddressSanitizer, then Miri, and a
# report of what has happened.
#
#   scripts/fuzz.sh [seconds per target] [target...]
#
# Needs `cargo-fuzz` and a nightly toolchain with Miri. Miri needs the sources of the
# standard library: the component `rust-src`, or MIRI_LIB_SRC. Writes only to fuzz/ and
# the report: state/fuzz_report.json, or what FUZZ_REPORT says. The report is made from the output of the tools
# (scripts/fuzz_report.py), and whatever did not run or cannot be read is a failure in it.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/fuzz" || exit 1

SECONDS_EACH="${1:-20}"
[[ "$SECONDS_EACH" =~ ^[1-9][0-9]*$ ]] || { echo "usage: $0 [seconds] [target...]" >&2; exit 2; }
shift || true
SEED=18
JOBS=3
export CARGO_BUILD_JOBS="$JOBS"
export CARGO_TARGET_DIR="$ROOT/fuzz/target"
export CARGO_BUILD_TARGET_DIR="$CARGO_TARGET_DIR"
REPORT="${FUZZ_REPORT:-$ROOT/state/fuzz_report.json}"
# Cargo may have to bring a lock file up to date with the manifests, and these are source, too.
# If this does not succeed, the build does it, and the report says that the source has changed.
for manifest in ../Cargo.toml Cargo.toml; do
  cargo +nightly metadata --format-version 1 --manifest-path "$manifest" >/dev/null 2>&1 || true
done
# What is tested is what is there now, and has to be so until the end.
SOURCE="$(python3 "$ROOT/scripts/evidence.py")" || exit 1

LOGS="$ROOT/fuzz/target/logs"
rm -rf "$LOGS"
mkdir -p "$LOGS"
ALL=()
while read -r target; do ALL+=("$target"); done < <(cargo +nightly fuzz list)
[ "${#ALL[@]}" -gt 0 ] || { echo "FAIL: no fuzz targets" >&2; exit 1; }
TARGETS=("$@")
[ "$#" -gt 0 ] || TARGETS=("${ALL[@]}")

# Inputs that were once a defect or not covered. Some are larger than what is generated below,
# and nothing else runs them, as this crate is not in the workspace.
echo "[fuzz] native tests"
CARGO_TARGET_DIR="$ROOT/fuzz/target/native" cargo test --manifest-path "$ROOT/fuzz/Cargo.toml" --lib --tests >"$LOGS/native_tests" 2>&1 || { cat "$LOGS/native_tests" >&2; exit 1; }
echo "exit status 0" >>"$LOGS/native_tests"

echo "[fuzz] building ${#ALL[@]} targets"
cargo +nightly fuzz build -s address >"$LOGS/build" 2>&1 || { tail -30 "$LOGS/build" >&2; exit 1; }

run_target() {
  local target="$1"
  # From nothing, so that a run does not depend on the ones before.
  rm -rf "corpus/$target"
  mkdir -p "corpus/$target"
  mkdir -p "artifacts/$target"
  # What has stopped a target before is always tried.
  local known=()
  if [ -d "regressions/$target" ]; then
    rm -rf "target/known/$target" && mkdir -p "target/known/$target"
    python3 -c 'import pathlib,sys;
src,dst=pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2])
for p in src.iterdir():
 if p.is_file(): (dst/p.name).write_bytes(bytes.fromhex(p.read_text().strip()))' "regressions/$target" "target/known/$target" || return 1
    known=("target/known/$target")
  fi
  # What `cargo fuzz run` would start. That one builds again, and one after the other.
  "$BIN/$target" "corpus/$target" ${known[@]+"${known[@]}"} -artifact_prefix="artifacts/$target/" -seed="$SEED" \
    -max_total_time="$SECONDS_EACH" -max_len=4096 -rss_limit_mb=2048 -timeout=10 \
    -print_final_stats=1 >"$LOGS/$target.fuzz" 2>&1
  echo "exit status $?" >>"$LOGS/$target.fuzz"
}
export -f run_target
BIN="$ROOT/fuzz/target/$(rustc +nightly -vV | sed -n 's/^host: //p')/release"
export SEED SECONDS_EACH LOGS BIN
echo "[fuzz] ${#TARGETS[@]} targets for ${SECONDS_EACH}s each, $JOBS at a time"
printf '%s\n' "${TARGETS[@]}" | xargs -P "$JOBS" -I{} bash -c 'run_target "$1"' _ {}

# Miri. Isolation is off for the clock and temporary files only.
if [ -z "${MIRI_LIB_SRC:-}" ]; then
  local_src="$ROOT/fuzz/target/rust-src/rust-src-nightly/rust-src/lib/rustlib/src/rust/library"
  if [ -d "$local_src" ]; then export MIRI_LIB_SRC="$local_src"; fi
fi
# Not in ~/Library/Caches, as nothing here writes outside of the repository.
export MIRI_SYSROOT="$ROOT/fuzz/target/miri-sysroot"
export MIRIFLAGS="-Zmiri-disable-isolation"
miri() {
  local name="$1"
  shift
  perl -e 'alarm shift; exec @ARGV' "${MIRI_SECONDS:-240}" "$@" >"$LOGS/$name.miri" 2>&1
  echo "exit status $?" >>"$LOGS/$name.miri"
}
echo "[fuzz] Miri"
if ! cargo +nightly miri setup >"$LOGS/setup" 2>&1; then
  # The tests below then fail, and that is reported.
  cat "$LOGS/setup" >&2
fi
miri properties cargo +nightly miri test --no-default-features --test miri
# The one left out reads two payloads of 1 MiB from JSON, which takes Miri too long.
miri ivm-proto cargo +nightly miri test --manifest-path ../Cargo.toml -p ivm-proto --lib -- \
  bus:: intent:: wire:: blob:: tap:: --skip deserialized_payloads_are_as_long_as_decoded_ones
miri ivm-devices cargo +nightly miri test --manifest-path ../Cargo.toml -p ivm-devices --lib -- \
  ring:: serial:: uart:: rtc:: tap::
# The one left out tries every register, which takes Miri too long.
miri ivm-vmm cargo +nightly miri test --manifest-path ../Cargo.toml -p ivm-vmm --lib -- \
  exit:: fdt:: image:: gic:: --skip no_access_breaks_it

python3 -B "$ROOT/scripts/fuzz_report.py" "$LOGS" "$REPORT" "$SOURCE" \
  "$SEED" "$SECONDS_EACH" "${TARGETS[@]}"
