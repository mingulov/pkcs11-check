#!/usr/bin/env bash
# Build the TesseraHSM PKCS#11 module and its simulator from a pinned commit.
# TesseraHSM is MIT licensed (LICENSE in its repository).
# Usage: build.sh OUTPUT_DIR. Needs TESSERA_COMMIT and rustup.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="$(mkdir -p "$1" && cd "$1" && pwd)"
src="$(mktemp -d)"

git -C "$src" init -q
git -C "$src" fetch -q --depth 1 https://github.com/TesseraHSM/tessera-sw.git "$TESSERA_COMMIT"
git -C "$src" checkout -q --detach FETCH_HEAD
# Upstream commits no lock file. Ours pins the crates, --locked enforces it.
cp "$here/Cargo.lock" "$src/Cargo.lock"
# The toolchain version comes from the rust-toolchain.toml of the source.
(cd "$src" && cargo build --locked --release \
    -p tsra_pkcs11 -p tsra_api_native -p ddi_sock_server)
cp "$src/target/release/tsra_pkcs11.so" "$src/target/release/libtsra_api_native.so" \
    "$src/target/release/ddi_sock_server" "$out/"
