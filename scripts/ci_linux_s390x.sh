#!/usr/bin/env bash
# CI job linux-s390x: runs inside a linux/s390x container that QEMU emulates on the x86-64
# host. The repository is mounted at /src. Python is about 20 times slower than natively, and
# each start of the program needs about 30 s, so the functional tests run in one process.
set -euo pipefail

dnf_install() {
    local attempt=0
    until dnf install -y -q --setopt=install_weak_deps=False "$@" > /dev/null; do
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 5 ]; then return 1; fi
        sleep 30
    done
}
# PyPI has no s390x wheel for cryptography, and compiling it here takes too long: it comes from
# the distribution, which must have one that is new enough.
dnf_install python3 python3-pip python3-cryptography softhsm git-core gcc uv

cd /src
git config --global --add safe.directory /src
python3 -m venv --system-site-packages /tmp/venv
python=/tmp/venv/bin/python
export UV_PYTHON="$python" UV_LINK_MODE=copy
uv export --frozen --quiet --no-emit-project --no-header --extra dev \
    --prune cryptography --prune mypy --prune ruff --prune pytest-cov \
    > /tmp/requirements.txt
uv pip install --quiet --require-hashes --no-build --no-deps -r /tmp/requirements.txt
uv pip install --quiet --no-deps -e .
"$python" -m pip check

module=/usr/lib64/pkcs11/libsofthsm2.so
"$python" scripts/check_native_arch.py s390x "$module"
"$python" -c 'import sys; assert sys.byteorder == "big"'

# The meta tests of layouts, byte order and memory. One test that is left out would compile
# cryptography, and the other one only reads the source. None of them uses hypothesis. Its plugin
# would import it at the end, and that takes longer here than a worker of xdist has to finish.
meta="$(mktemp -d)/meta.xml"
"$python" -m pytest \
    tests/test_{raw_pack,raw_pack_mechanisms,attribute_encoding_contract,ckr_ctypes_abi}.py \
    tests/test_{red_zones,forbidden_pages,watched_memory,output_fields_written_contract}.py \
    tests/test_{search_lifecycle_contract,check_native_arch,ck_ulong_endianness}.py \
    tests/test_{leftovers,target_binding,same_object,mechanism_list_evidence,memory_use}.py \
    --deselect tests/test_raw_pack.py::test_sdist_and_wheel_ship_generated_raw_modules_without_the_vendored_header \
    --deselect tests/test_same_object.py::test_no_test_destroys_search_results_unseen \
    -q -rs --tb=short --timeout=600 -o addopts= -n 4 --dist=loadfile --max-worker-restart=0 \
    -p no:hypothesispytest --junitxml="$meta"
"$python" scripts/check_run_floor.py "$meta" 1000

# Functional tests with SoftHSM2, without test vectors. SoftHSM2 passes all of them, except for the
# test that is left out: it does not pass it on other systems either.
work="$(mktemp -d)"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$work" > "$work.conf"
export SOFTHSM2_CONF="$work.conf"
softhsm2-util --init-token --slot 0 --label pkcs11-check --so-pin 87654321 --pin 1234
smoke="$(mktemp -d)/results.json"
tests=src/pkcs11_check/testcases
export P11TEST_DISABLED_TESTS_FILE="$work.left-out"
cat > "$P11TEST_DISABLED_TESTS_FILE" << LEFT_OUT
$tests/test_attribute_enforcement.py::TestCheckValue::test_check_value_by_function[derive]
LEFT_OUT
"$python" -m pkcs11_check test \
    $tests/test_{attribute_defaults,attribute_enforcement,buffers,digest,encrypt,sign}.py \
    $tests/test_{object,output_fields_written,session_info,slot}.py \
    $tests/test_mech_{digest,encrypt,sign,derive,keygen,wrap}.py \
    --module "$module" --pin 1234 --so-pin 87654321 --timeout 120 --isolation none \
    --output json --output-file "$smoke"
"$python" scripts/check_smoke_results.py "$smoke"
"$python" scripts/check_run_floor.py "$smoke" 300
