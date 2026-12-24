#!/usr/bin/env bash
# Make fresh FreeHSM tokens in RAM, then run a pkcs11-check command on them.
# Usage: with-tokens.sh MODULE COUNT COMMAND...
# Adds --worker-config and --workers COUNT to the command.
# FreeHSM waits for the disk after every change, so the tokens must be in RAM.
set -euo pipefail

module="$1"
count="$2"
shift 2

ram="$(mktemp -d /dev/shm/freehsm.XXXXXX)"
trap 'rm -r -- "$ram"' EXIT

# Development mode: without the vendor's signature file and FIPS provider the
# module runs on OpenSSL's default provider.
export FHSM_INTEGRITY_ALLOW_UNSIGNED=1
export FHSM_KAT_ALLOW_FAIL=1

workers="$ram/workers.toml"
for i in $(seq 1 "$count"); do
    mkdir "$ram/token$i"
    FHSM_TOKENS_DIR="$ram/token$i" uv run python scripts/init_softhsm2_token.py \
        "$module" "pkcs11-check-$i" 1234 12345678
    cat >>"$workers" <<TOML
[[worker]]
id = "token$i"
slot = 0
env = { FHSM_TOKENS_DIR = "$ram/token$i" }

TOML
done
"$@" --worker-config "$workers" --workers "$count"
