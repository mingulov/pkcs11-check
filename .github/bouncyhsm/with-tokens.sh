#!/usr/bin/env bash
# Start one BouncyHSM server with several slots, then run a pkcs11-check command on them.
# Usage: with-tokens.sh DIR COUNT COMMAND...
# DIR is the folder that fetch.sh filled. Needs the ASP.NET Core 10 runtime: `dotnet` on PATH, or the
# program that DOTNET names. Adds --worker-config and --workers COUNT to the command: every
# worker gets a slot of its own, and all slots belong to the same server.
# BOUNCYHSM_LOG=FILE keeps the log of the server. If the server ends before the command,
# the command is stopped, the log is shown and the exit code is 3.
set -euo pipefail

dir="$(cd "$1" && pwd)"
count="$2"
shift 2

ram="$(mktemp -d /dev/shm/bouncyhsm.XXXXXX)"
log="$ram/server.log"
server=""
command=""
cleanup() {
    if [[ -n "$command" ]]; then
        kill "$command" 2>/dev/null || true
        wait "$command" 2>/dev/null || true
    fi
    if [[ -n "$server" ]]; then
        # It keeps nothing, and a thread that is still computing would delay a normal end.
        kill -KILL "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
    fi
    if [[ -n "${BOUNCYHSM_LOG:-}" && -f "$log" ]]; then cp "$log" "$BOUNCYHSM_LOG" || true; fi
    rm -r -- "$ram"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

server_lost() {
    echo "The BouncyHSM server $1. Its log:" >&2
    cat "$log" >&2
    exit 3
}

# The system names two free ports. Another program can take one before the server does;
# then the server ends at once and gets two other ports.
start_server() {
    read -r http rpc < <(python3 -I -c '
import socket
a, b = socket.socket(), socket.socket()
a.bind(("127.0.0.1", 0)), b.bind(("127.0.0.1", 0))
print(a.getsockname()[1], b.getsockname()[1])')
    (
        cd "$dir"
        # Objects stay in memory, and only warnings go to the log.
        exec env ASPNETCORE_URLS="http://127.0.0.1:$http" \
            BouncyHsmSetup__TcpEndpoint__Endpoint="127.0.0.1:$rpc" \
            BouncyHsmSetup__EnableSwagger=false \
            PersistenceStorageType=InMemory \
            Serilog__MinimumLevel__Default=Warning \
            Serilog__MinimumLevel__Override__Microsoft=Warning \
            Serilog__MinimumLevel__Override__System=Warning \
            DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
            DOTNET_EnableDiagnostics=0 \
            "${DOTNET:-dotnet}" BouncyHsm.dll
    ) >"$log" 2>&1 &
    server=$!
    for _ in $(seq 1 600); do
        kill -0 "$server" 2>/dev/null || return 1
        # Any answer will do, also 404. A server without its second port ends a moment later.
        if curl -s -o /dev/null --max-time 5 "http://127.0.0.1:$http/"; then
            sleep 0.3
            kill -0 "$server" 2>/dev/null
            return
        fi
        sleep 0.1
    done
    server_lost "does not answer"
}
for try in 1 2 3; do
    if start_server; then break; fi
    if ((try == 3)) || ! grep -q "Address already in use" "$log"; then
        server_lost "did not start"
    fi
done

workers="$ram/workers.toml"
for i in $(seq 1 "$count"); do
    curl -sS --fail-with-body --max-time 30 -o "$ram/answer" -X POST "http://127.0.0.1:$http/Slot" \
        -H "Content-Type: application/json" -d @- <<JSON || { cat "$ram/answer" >&2; server_lost "made no slot"; }
{"IsHwDevice": false, "Description": "pkcs11-check $i", "Token": {
  "Label": "pkcs11-check-$i", "SerialNumber": "000$i", "UserPin": "1234", "SoPin": "12345678",
  "SimulateHwRng": true, "SimulateHwMechanism": true, "SimulateProtectedAuthPath": false,
  "SimulateQualifiedArea": false, "SpeedMode": "WithoutRestriction"}}
JSON
    # The server chooses the slot number, so the worker finds its token by the label.
    cat >>"$workers" <<TOML
[[worker]]
id = "slot$i"
uri = "pkcs11:token=pkcs11-check-$i"

TOML
done

export BOUNCY_HSM_CFG_STRING="Server=127.0.0.1; Port=$rpc;"
"$@" --worker-config "$workers" --workers "$count" &
command=$!
status=0
wait -n "$server" "$command" || status=$?
if ! kill -0 "$server" 2>/dev/null; then server_lost "ended before the tests"; fi
# The command has ended by itself, and its exit code is the result.
command=""
exit "$status"
