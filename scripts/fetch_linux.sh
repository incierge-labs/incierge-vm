#!/usr/bin/env bash
# Get the Linux kernel that ivm-vmm is tested with, unless it is there already, and
# print where it is. It is the one that Firecracker tests its ARM64 guests with: an
# unmodified upstream build, pinned by its digest. It is not part of this repository.
#
# IVM_LINUX_KERNEL can name another uncompressed ARM64 image, which is used as it is.
set -euo pipefail

if [ -n "${IVM_LINUX_KERNEL:-}" ]; then
  echo "$IVM_LINUX_KERNEL"
  exit
fi

VERSION=6.1.155
SHA256=e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591
URL="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/aarch64/vmlinux-$VERSION"

DIR="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/.." && pwd)/target}/linux"
FILE="$DIR/vmlinux-$VERSION"

matches() {
  [ "$(shasum -a 256 "$1" | cut -d ' ' -f 1)" = "$SHA256" ]
}

if [ ! -f "$FILE" ] || ! matches "$FILE"; then
  mkdir -p "$DIR"
  PART="$(mktemp "$DIR/part.XXXXXX")"
  trap 'rm -f "$PART"' EXIT
  curl --fail --silent --show-error --location --retry 3 --max-time 300 --output "$PART" "$URL"
  if ! matches "$PART"; then
    echo "$URL is not what it was" >&2
    exit 1
  fi
  mv "$PART" "$FILE"
fi
echo "$FILE"
