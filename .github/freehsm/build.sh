#!/usr/bin/env bash
# Build the FreeHSM PKCS#11 module (C) from a pinned commit.
# FreeHSM is Apache-2.0 licensed (LICENSE in its repository).
# Usage: build.sh OUTPUT_DIR. Needs FREEHSM_COMMIT and OpenSSL 3.5 headers.
set -euo pipefail

out="$(mkdir -p "$1" && cd "$1" && pwd)"
src="$(mktemp -d)"

git -C "$src" init -q
git -C "$src" fetch -q --depth 1 https://github.com/afchine1337/freehsm.git "$FREEHSM_COMMIT"
git -C "$src" checkout -q --detach FETCH_HEAD
# interop: every mechanism the module has, not only the NIST-approved ones.
make -C "$src" generate PROFILE=interop
make -C "$src" -j "$(nproc)" OPENSSL_PREFIX=/usr PROFILE=interop libfreehsm.so
cp "$src/libfreehsm.so" "$out/"
