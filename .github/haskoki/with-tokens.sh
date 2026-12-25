#!/usr/bin/env bash
# Make fresh Haskoki tokens in RAM, then run a pkcs11-check command on them.
# Usage: with-tokens.sh DIR COUNT COMMAND...
# DIR is the folder that fetch.sh filled. Adds --worker-config and --workers COUNT to the command.
set -euo pipefail

dir="$(cd "$1" && pwd)"
count="$2"
shift 2

ram="$(mktemp -d /dev/shm/haskoki.XXXXXX)"
trap 'rm -r -- "$ram"' EXIT

workers="$ram/workers.toml"
for i in $(seq 1 "$count"); do
    # Every token has a store of its own, so a worker never waits for another one.
    "$dir/bin/haskoki-ctl" token new --dir "$ram/token$i" --label "pkcs11-check-$i" \
        --user-pin 1234 --so-pin 12345678 >"$ram/token$i.log" 2>&1 || {
        cat "$ram/token$i.log" >&2
        exit 1
    }
    cat >>"$workers" <<TOML
[[worker]]
id = "token$i"
slot = 0
env = { HASKOKI_CONFIG = "$ram/token$i/haskoki.toml" }

TOML
done
"$@" --worker-config "$workers" --workers "$count"
