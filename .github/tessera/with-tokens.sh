#!/usr/bin/env bash
# Start TesseraHSM software simulators, then run a pkcs11-check command on them.
# Usage: with-tokens.sh BUILD_DIR COUNT COMMAND...
# Adds --worker-config and --workers COUNT to the command. Every worker gets its
# own simulator. With COUNT 1 the command runs as it is, for commands without workers.
set -euo pipefail

build="$(cd "$1" && pwd)"
count="$2"
shift 2

# The simulator state and the throw-away owner backup keys stay in RAM.
ram="$(mktemp -d /dev/shm/tessera.XXXXXX)"
servers=()
cleanup() {
    ((${#servers[@]} == 0)) || kill "${servers[@]}" 2>/dev/null || true
    rm -r -- "$ram"
}
trap cleanup EXIT

export LD_LIBRARY_PATH="$build"
export TSRA_PKCS11_ID=01010101010101010101010101010101

workers="$ram/workers.toml"
for i in $(seq 1 "$count"); do
    mkdir "$ram/token$i"
    # The module wants a regular 48-byte file that only the owner can read.
    (umask 077 && head -c 48 /dev/urandom >"$ram/token$i/owner-backup-key.bin")
    "$build/ddi_sock_server" tcp://127.0.0.1:0 >"$ram/token$i/server.log" 2>&1 &
    server=$!
    servers+=("$server")

    endpoint=""
    for _ in $(seq 1 100); do
        endpoint="$(grep -oE 'tcp://127\.0\.0\.1:[1-9][0-9]*' "$ram/token$i/server.log" 2>/dev/null |
            head -n 1 || true)"
        [[ -z "$endpoint" ]] || break
        kill -0 "$server" 2>/dev/null || break
        sleep 0.1
    done
    if [[ -z "$endpoint" ]]; then
        echo "Simulator $i did not start. Its log:" >&2
        cat "$ram/token$i/server.log" >&2
        exit 1
    fi

    cat >>"$workers" <<TOML
[[worker]]
id = "token$i"
slot = 0
# Each simulator is a token of its own, but all describe themselves alike.
independent = true
env = { TSRA_DDI_ARGS = "transport=sock;sock=$endpoint", TSRA_PKCS11_OBK_PATH = "$ram/token$i/owner-backup-key.bin" }

TOML
done

if ((count == 1)); then
    env "TSRA_DDI_ARGS=transport=sock;sock=$endpoint" \
        "TSRA_PKCS11_OBK_PATH=$ram/token1/owner-backup-key.bin" "$@"
else
    "$@" --worker-config "$workers" --workers "$count"
fi
