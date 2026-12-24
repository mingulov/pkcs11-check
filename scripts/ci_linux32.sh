#!/usr/bin/env bash
# CI job linux-32bit: runs inside a linux/386 container, on the CPU of the x86-64 host.
# The repository is mounted at /src and a cache for built wheels at /uv-cache.
set -euo pipefail

apt_get() {
    local attempt=0
    until apt-get "$@"; do
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 5 ]; then return 1; fi
        sleep 30
    done
}
# PyPI has no i686 wheel for cryptography and psutil: the compilers and headers build them.
apt_get update -qq
apt_get install -y -qq --no-install-recommends \
    softhsm2 gcc libc6-dev libssl-dev libffi-dev pkg-config git rustc cargo > /dev/null

cd /src
git config --global --add safe.directory /src
pip install -q --root-user-action=ignore uv==0.12.7
export UV_PROJECT_ENVIRONMENT=/tmp/venv UV_CACHE_DIR=/uv-cache UV_PYTHON=/usr/local/bin/python3
export UV_LINK_MODE=copy
uv sync --frozen --extra dev
python=/tmp/venv/bin/python

module=/usr/lib/softhsm/libsofthsm2.so
"$python" scripts/check_native_arch.py i386 "$module"

# The meta tests of ctypes layouts, integer widths and native modules.
files="$("$python" -m tests._platform_files layout)"
meta="$(mktemp -d)/meta.xml"
# shellcheck disable=SC2086
PKCS11_CHECK_REQUIRE_GIT_GUARDS=1 "$python" -m pytest $files -q -rs --tb=short --timeout=120 \
    -o addopts= -n 4 --dist=loadfile --max-worker-restart=0 -o faulthandler_timeout=100 \
    --junitxml="$meta"
"$python" scripts/check_run_floor.py "$meta" 4500

# The SoftHSM2 smoke run of the smoke-softhsm2 job: same selection and limits.
work="$(mktemp -d)"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$work" > "$work.conf"
export SOFTHSM2_CONF="$work.conf"
softhsm2-util --init-token --slot 0 --label pkcs11-check --so-pin 87654321 --pin 1234
smoke="$(mktemp -d)/results.json"
"$python" -m pkcs11_check test --module "$module" --pin 1234 \
    --timeout 60 --isolation auto --marker "not security" \
    --match "test_encrypt or test_sign or test_digest" \
    --output json --output-file "$smoke"
"$python" scripts/check_smoke_results.py "$smoke"
"$python" scripts/check_run_floor.py "$smoke" 170
