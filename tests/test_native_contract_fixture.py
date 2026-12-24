"""QE3-minimal native contract fixture controls.

Compiles tests/native/contract_fixture.c (a tiny mode-selectable
PKCS#11 module) and drives it through pkcs11-check's real loader in a
subprocess per leg. The modes distinguish returned errors from process
termination: healthy, returned-error, abrupt (SIGSEGV), hang,
exit(0) inside C_CloseSession, exit(0) inside C_Finalize.

These controls must EXECUTE on the meta-tests CI lane (gcc present);
a skip there fails the CI4 receipt. Locally without a compiler the
module-scoped fixture skips visibly instead of passing silently.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests._native_cc import native_compiler

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="QE3 host lane only; LLP64 lane is IN5d"
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_FIXTURE_C = _REPO_ROOT / "tests" / "native" / "contract_fixture.c"
_HEADER_DIR = _REPO_ROOT / "third_party" / "pkcs11-headers" / "3.2"

_DRIVER = """
import sys
from pathlib import Path
from typing import Any

from pkcs11_check.core.loader import load_module
from pkcs11_check.raw import bootstrap
from pkcs11_check.raw.types_std import CKU_USER

module = load_module(Path(sys.argv[1]))
raw = module.raw
print("INIT-OK", flush=True)
slots = bootstrap.get_slot_ids(raw)
print(f"SLOTS={slots}", flush=True)
try:
    handle = bootstrap.open_session(raw, slots[0], 0x6)
except Exception as exc:
    print(f"OPEN-RV={int(getattr(exc, 'rv', -1)):#010x}", flush=True)
    raise SystemExit(0)
print("OPEN-OK", flush=True)
bootstrap.login_user(raw, handle, CKU_USER, b"1234")
print("LOGIN-OK", flush=True)
bootstrap.close_session_quietly(raw, handle)
print("CLOSE-OK", flush=True)
raw.C_Finalize(None)
print("FINAL-OK", flush=True)
"""


@pytest.fixture(scope="module")
def contract_fixture_so(tmp_path_factory: pytest.TempPathFactory) -> Path:
    compiler = native_compiler()
    if compiler is None:
        pytest.skip("no C compiler (gcc/cc/clang) -- QE3 native controls cannot execute")
    out = tmp_path_factory.mktemp("qe3-fixture") / "contract_fixture.so"
    result = subprocess.run(
        [
            compiler,
            "-shared",
            *(["-static-libgcc", "-static-libstdc++"] if sys.platform == "win32" else []),
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-Wno-cast-function-type",
            f"-I{_HEADER_DIR}",
            "-o",
            str(out),
            str(_FIXTURE_C),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert result.returncode == 0, f"fixture compile failed:\n{result.stderr}"
    return out


def _leg(so_path: Path, tmp_path: Path, mode: str) -> dict[str, Any]:
    """The command of one leg, with the options to start it."""
    driver = tmp_path / f"qe3_driver_{mode.replace('-', '_')}.py"
    driver.write_text(_DRIVER, encoding="utf-8")
    env = dict(os.environ)
    env["PKCS11_CONTRACT_FIXTURE_MODE"] = mode
    env["PYTHONPATH"] = str(_REPO_ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return {
        "args": [sys.executable, str(driver), str(so_path)],
        "text": True,
        "encoding": "utf-8",
        "env": env,
        "cwd": str(_REPO_ROOT),
    }


def _run_leg(so_path: Path, tmp_path: Path, mode: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(**_leg(so_path, tmp_path, mode), capture_output=True, timeout=60)


def test_native_healthy_roundtrip(contract_fixture_so: Path, tmp_path: Path) -> None:
    result = _run_leg(contract_fixture_so, tmp_path, "healthy")
    assert result.returncode == 0, result.stderr
    for marker in ("INIT-OK", "SLOTS=[4242]", "OPEN-OK", "LOGIN-OK", "CLOSE-OK", "FINAL-OK"):
        assert marker in result.stdout, result.stdout


def test_native_returned_error_is_not_termination(
    contract_fixture_so: Path, tmp_path: Path
) -> None:
    result = _run_leg(contract_fixture_so, tmp_path, "returned-error")
    assert result.returncode == 0, result.stderr
    # CKR_FUNCTION_FAILED = 0x00000006, returned -- process alive.
    assert "OPEN-RV=0x00000006" in result.stdout, result.stdout
    assert "OPEN-OK" not in result.stdout


def test_native_abrupt_segv_kills_driver(contract_fixture_so: Path, tmp_path: Path) -> None:
    result = _run_leg(contract_fixture_so, tmp_path, "abrupt")
    assert result.returncode == -11, result.stdout  # SIGSEGV
    assert "INIT-OK" in result.stdout
    assert "OPEN-OK" not in result.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="QE3 host lane only; LLP64 lane is IN5d")
@pytest.mark.timeout(60)
def test_native_hang_times_out(contract_fixture_so: Path, tmp_path: Path) -> None:
    leg = _leg(contract_fixture_so, tmp_path, "hang")
    with subprocess.Popen(**leg, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        try:
            assert child.stdout is not None
            # The time counts from the call before the hang, not from the start of the process.
            text = child.stdout.readline() + child.stdout.readline()
            with pytest.raises(subprocess.TimeoutExpired):
                child.wait(timeout=2)
        finally:
            child.kill()
        text += child.stdout.read()
    # Hang is pinned to C_OpenSession: init+slots printed, open never did.
    assert "INIT-OK" in text and "SLOTS=[4242]" in text and "OPEN" not in text


def test_native_exit0_inside_close(contract_fixture_so: Path, tmp_path: Path) -> None:
    result = _run_leg(contract_fixture_so, tmp_path, "exit0-close")
    # Process exits 0 from inside C_CloseSession: CLOSE-OK never printed,
    # yet the exit code alone looks clean -- the marker absence is the proof.
    assert result.returncode == 0, result.stderr
    assert "OPEN-OK" in result.stdout
    assert "CLOSE-OK" not in result.stdout


def test_native_exit0_inside_finalize(contract_fixture_so: Path, tmp_path: Path) -> None:
    result = _run_leg(contract_fixture_so, tmp_path, "exit0-finalize")
    assert result.returncode == 0, result.stderr
    assert "CLOSE-OK" in result.stdout
    assert "FINAL-OK" not in result.stdout
