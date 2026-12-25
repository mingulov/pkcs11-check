#!/usr/bin/env bash
# Get the released BouncyHSM server with its PKCS#11 modules and check its checksum.
# BouncyHSM is BSD-3-Clause licensed (License.txt in the archive).
# Usage: fetch.sh OUTPUT_DIR (a new or empty folder).
# Needs VERSION and SHA256 (of the archive).
set -euo pipefail

out="$(mkdir -p "$1" && cd "$1" && pwd)"
archive="$out/release.zip"

curl -sSfL --retry 5 --retry-delay 15 -o "$archive" \
    "https://github.com/harrison314/BouncyHsm/releases/download/v$VERSION/BouncyHsm.zip"
echo "$SHA256  $archive" | sha256sum --check --strict
unzip -q "$archive" -d "$out"
rm "$archive"
test -f "$out/BouncyHsm.dll"
test -f "$out/native/Linux-x64/BouncyHsm.Pkcs11Lib.so"
