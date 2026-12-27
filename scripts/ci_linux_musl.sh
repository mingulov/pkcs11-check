#!/usr/bin/env bash
# CI job linux-musl: runs inside an Alpine Linux container, on the CPU of the x86-64 host.
# The repository is mounted at /src. musl is the C library of Alpine. Its threads have small
# stacks, it knows no malloc settings, and it never takes a library out of memory again.
set -euo pipefail

apk_add() {
    local attempt=0
    until apk add -q "$@"; do
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 5 ]; then return 1; fi
        sleep 30
    done
}
apk_add git python3 uv softhsm gcc musl-dev

cd /src
git config --global --add safe.directory /src
export UV_PROJECT_ENVIRONMENT=/tmp/venv UV_PYTHON=/usr/bin/python3 UV_LINK_MODE=copy
uv sync --quiet --frozen --extra dev
python=/tmp/venv/bin/python
"$python" -c 'from pkcs11_check.provenance import detect_libc
assert (detect_libc() or {}).get("name") == "musl"'

# The meta tests that can differ on another platform, and those of the unload.
files="$("$python" -m tests._platform_files platform)"
meta="$(mktemp -d)/meta.xml"
# shellcheck disable=SC2086
PKCS11_CHECK_REQUIRE_GIT_GUARDS=1 "$python" -m pytest $files \
    tests/test_unload_a{t_exit,fter_finalize}.py tests/test_{memory_use,results_provenance}.py \
    -q -rs --tb=short --timeout=120 \
    -o addopts= -n 4 --dist=loadfile --max-worker-restart=0 \
    --junitxml="$meta"
"$python" scripts/check_run_floor.py "$meta" 8000

# Functional tests with SoftHSM2, without test vectors: each file in a process of its own, and
# many of them start further ones. SoftHSM2 passes all of them, except for the two tests that are
# left out: it does not pass them on other systems either.
module=/usr/lib/softhsm/libsofthsm2.so
work="$(mktemp -d)"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$work" > "$work.conf"
export SOFTHSM2_CONF="$work.conf"
softhsm2-util --init-token --slot 0 --label pkcs11-check --so-pin 87654321 --pin 1234
smoke="$(mktemp -d)/results.json"
tests=src/pkcs11_check/testcases
export P11TEST_DISABLED_TESTS_FILE="$work.left-out"
cat > "$P11TEST_DISABLED_TESTS_FILE" << LEFT_OUT
$tests/test_threading.py::TestConcurrentUnderOSLocking::test_objects_and_sessions_change_meanwhile[token-objects]
$tests/test_attribute_enforcement.py::TestCheckValue::test_check_value_by_function[derive]
LEFT_OUT
"$python" -m pkcs11_check test \
    $tests/test_{attribute_defaults,attribute_enforcement,buffers,digest,encrypt,sign}.py \
    $tests/test_{object,object_handles,session_info,slot,access_control}.py \
    $tests/test_mech_{digest,encrypt,sign,derive,keygen,wrap,multipart}.py \
    $tests/test_{threading,finalize_live_threads,initialize_args,mutex_callback_safety}.py \
    $tests/test_{subprocess_safety,resource,stress,fuzz,operation_state,remaining_gaps}.py \
    $tests/security/test_{operation_state_uaf,ffi_null_pointer,api_boundary}.py \
    $tests/security/test_large_output_buffer.py \
    --module "$module" --pin 1234 --so-pin 87654321 --timeout 60 --isolation auto \
    --output json --output-file "$smoke"
"$python" scripts/check_smoke_results.py "$smoke"
"$python" scripts/check_run_floor.py "$smoke" 500
