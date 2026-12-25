#!/usr/bin/env bash
# Get the released Haskoki module (Linux, x86-64) and check its checksum.
# Haskoki is Apache-2.0 licensed (licenses/ in the archive).
# Usage: fetch.sh OUTPUT_DIR (a new or empty folder). Needs VERSION and SHA256 (of the archive).
set -euo pipefail

out="$(mkdir -p "$1" && cd "$1" && pwd)"
archive="$out/release.tar.gz"
name="haskoki-$VERSION"

curl -sSfL --retry 5 --retry-delay 15 -o "$archive" \
    "https://github.com/mingulov/haskoki/releases/download/v$VERSION/$name-linux-x86_64.tar.gz"
echo "$SHA256  $archive" | sha256sum --check --strict
# The module finds its own libraries next to it, so the folder stays complete.
tar -xzf "$archive" -C "$out" --strip-components=1 "$name"
rm "$archive"
test -f "$out/lib/libhaskoki.so"
