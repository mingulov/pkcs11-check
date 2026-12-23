#!/usr/bin/env bash
# Start the TesseraHSM software simulator, then run a command against it.
# Usage: with-token.sh BUILD_DIR COMMAND...
set -euo pipefail

build="$(cd "$1" && pwd)"
shift

# The simulator state and the throw-away owner backup key stay in RAM.
ram="$(mktemp -d /dev/shm/tessera.XXXXXX)"
server=""
cleanup() {
    [[ -z "$server" ]] || kill "$server" 2>/dev/null || true
    rm -r -- "$ram"
}
trap cleanup EXIT

# The module wants a regular 48-byte file that only the owner can read.
(umask 077 && head -c 48 /dev/urandom >"$ram/owner-backup-key.bin")

LD_LIBRARY_PATH="$build" "$build/ddi_sock_server" tcp://127.0.0.1:0 >"$ram/server.log" 2>&1 &
server=$!

endpoint=""
for _ in $(seq 1 100); do
    endpoint="$(grep -oE 'tcp://127\.0\.0\.1:[1-9][0-9]*' "$ram/server.log" | head -n 1 || true)"
    [[ -z "$endpoint" ]] || break
    kill -0 "$server" 2>/dev/null || break
    sleep 0.1
done
if [[ -z "$endpoint" ]]; then
    echo "The simulator did not start. Its log:" >&2
    cat "$ram/server.log" >&2
    exit 1
fi

export TSRA_DDI_ARGS="transport=sock;sock=$endpoint"
export TSRA_PKCS11_ID=01010101010101010101010101010101
export TSRA_PKCS11_OBK_PATH="$ram/owner-backup-key.bin"
export LD_LIBRARY_PATH="$build"
"$@"
