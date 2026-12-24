# Running under a tracer / profiler / observer

When pkcs11-check itself is the workload under an external observer
(`strace`, `perf`, an eBPF call profiler), run it the way it is meant
to be run and let the observer follow the process tree. Do not reshape
the run to fit the observer.

## Processes, not one PID

The default (`--isolation auto`) runs each test file in a fresh
`python -m pytest` subprocess. Files that crash repeatedly are
promoted to per-test subprocesses instead, so one crashing file
fans out further. Files marked `subprocess_per_test` start at
per-test subprocesses immediately, with no prior crashes needed.
Short-lived helper subprocesses also
load the module, for collection and the capability probe. See
`docs/file-isolation.md` for the runner design.

A tool that attaches by PID therefore only sees the runner. Use the
tool's follow-children or system-wide mode instead (`strace -f`,
`perf record -a`, eBPF system scope).

## Do not switch to `--isolation none` for this

`--isolation none` runs all tests in one process, which looks
convenient, but it is not crash-safe: a provider crash is recorded
and ends the whole run, so the remaining tests do not run.

It is not the process that you start either. The command starts
itself again and waits, so that a crash or an exit of the module
cannot decide the exit code. An observer has to follow child
processes here too.

If a single test process is really required, use `--isolation none`
only with a selection that does not crash the provider, and never
treat a provider crash as a reason to drop tests.

## Crashes are recorded results

A provider crash is a recorded result, not a suite failure to work
around. Under the default isolation the crashing unit is recorded
and the run continues; deleting crashing tests with `-k` exclusions
hides provider defects instead of measuring them.

## Reconciling counts against the tracer on crashing runs

Worker roles journal every admitted unit as it happens, so a
crashed producer loses at most the single line being written
when death landed (always flagged incomplete). Exact count
reconciliation against an external tracer on runs that crash
needs no extra setting. Clean runs reconcile exactly.
(SnapshotSink roles such as preflight still batch sidecar
snapshots every K evidence units, default 1; see
`configuration.md`.)

`disabled-tests` files exist for known hangs/crashes you deliberately
exclude up front (documented, reviewable), not as a crash workaround
discovered mid-run.

## Run durations

Plan by profile, slowest first. Rough magnitudes on the SoftHSM
reference module, measured in a single container on a shared host
with `pkcs11-check test -m <softhsm>`: the smoke selection
(`--marker smoke`) takes a couple of minutes, the fast profile
(`--skip-slow`) several minutes, and a full run tens of minutes.
Other providers differ considerably; HSM-class modules can take
several times longer.

To time your own setup, record a receipt, not just a duration:
run each profile once with `time` and the exact selection you
intend to keep, and capture alongside it the provider module path
and version, the host details (`uname -a`, CPU count), the vector
corpus revisions, and the exact vector inventory: the full
selected node list, via `pkcs11-check list-tests` with the same
selection, saved to a file. A bare collected count is not an
inventory -- equal counts can represent different vectors -- so a
duration without the provider, machine, corpus revisions, and node
list is not reproducible, and do not extrapolate these rough
magnitudes across setups.

## #116 finalize-live-threads sanitizer acceptance (opencryptoki ASan lane)

The finalize-with-live-threads check
(`src/pkcs11_check/testcases/test_finalize_live_threads.py`) observes
`C_Finalize` while worker threads are alive-but-idle. The memory-safety
finding it hunts (use-after-free at thread exit) is silent on plain
builds -- hundreds of clean cycles prove nothing -- so acceptance of
the check itself runs on the deterministic opencryptoki-ASan positive
control below. The plain-lane legs stay green and are NOT sensitivity
evidence.

External prerequisite (pinned; lane sources live workspace-side, not
in this repo): workspace commit `e8ca31d` or later with
`docs/execution/2026-12-10-0311-lanepin/` unchanged, image
`ock-asan-pin-probe:latest` ID
`sha256:cefbe2b27fff2a8f1e656e55778810dc5d7daa2aa2766cf00f9fe7592ea0ed63`
(opencryptoki `cb3c2e0a2cbf380fafb7b17e95e959570c0e184a`, OpenSSL 4.0.2,
ASan+UBSan). Rebuild from the pinned tree with:
`docker build -f docker/opencryptoki/Dockerfile.master-asan --build-arg
PKCS11_CHECK_BUILD_JOBS=8 --build-arg
OPENCRYPTOKI_COMMIT=cb3c2e0a2cbf380fafb7b17e95e959570c0e184a -t
ock-asan-pin-probe .`
(run from the root of the pinned tree; the pin mechanism is
`docker/opencryptoki/checkout-opencryptoki.sh`).

Each leg is one fresh container with a fresh token. The framework
checkout under test is bind-mounted (identify it per run: branch +
commit + `git status`); the image's own `/app/src` tree is NOT the
subject. The whole pytest process MUST run under
`/usr/local/bin/run-with-asan` (LD_PRELOADs libasan): without the
preload the instrumented module loads late and the legs pass
silently, which proves nothing.

Legs (from a host shell; `FW` = the framework checkout under test,
`OUTD` = an empty host dir for transcripts):

```
export FW=/path/to/pkcs11-check OUTD=/tmp/116-asan
IMG=ock-asan-pin-probe:latest
docker run --rm -v "$FW/src":/priv/fw:ro "$IMG" bash -c '
set -u
mkdir -p /var/lib/opencryptoki/swtok/TOK_OBJ /run/lock/opencryptoki
chown -R root:pkcs11 /var/lib/opencryptoki /run/lock/opencryptoki
chmod -R 770 /var/lib/opencryptoki /run/lock/opencryptoki
pkcsslotd
sleep 2
echo "pkcs11-check" | /usr/local/bin/run-with-asan pkcsconf -I -c 0 -S 87654321
printf "87654321\n1234\n1234\n" | /usr/local/bin/run-with-asan pkcsconf -u -c 0
export PYTHONPATH=/priv/fw P11TEST_PIN=1234
export ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=0:abort_on_error=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
/usr/local/bin/run-with-asan /app/.venv/bin/python -c \
  "import pkcs11_check; print(pkcs11_check.__version__, pkcs11_check.__file__)"
timeout 280 /usr/local/bin/run-with-asan /app/.venv/bin/python -m pytest \
  /priv/fw/pkcs11_check/testcases/test_finalize_live_threads.py \
  -p no:cacheprovider --timeout 300 \
  --p11-module /usr/lib64/pkcs11/PKCS11_API.so --p11-destructive
echo "PYTEST_RC=$?"
' > "$OUTD/e2e-asan.stdout" 2> "$OUTD/e2e-asan.stderr"
```

Expected (positive control): the FW line names the mounted checkout;
`test_finalize_n4_closed_sessions` and `test_finalize_n16_closed_sessions`
FAIL LOUD -- per-node `crash` verdicts (`module crashed with signal 6`)
with the phase markers and the AddressSanitizer heap-use-after-free
(read at thread exit, freed in `C_Finalize api_interface.c:1835`) in
evidence; `test_finalize_join_first_control` on the SAME image is GREEN
(liveness is the single variable). A green main leg here is either a
missing preload (re-check the wrapper) or a fixed provider -- never a
pass of an unexercised path: retained evidence must distinguish the
expected finding from setup failure, selection skip, or an unrelated
sanitizer abort.

Acceptance evidence renews after ANY review or CI fix touching probe
code, helpers, or lane inputs; the opencryptoki commit pin never
re-floats. Run-specific attestations (transcripts, digests, checkout
identity) live in the release ledger, not here.
