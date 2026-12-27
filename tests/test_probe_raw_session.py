"""Meta-tests for _probes/raw_session.py: the ctypes.CDLL child entry point.

Exercises probe_main_raw end-to-end via subprocess against the pkcs11-mock shared
library.  The raw CDLL path drives the module through ctypes without RawPKCS11, so:

  - call_log is always empty (no automatic call interceptor).
  - mechanism_counts is always empty.
  - rv-trace is always empty unless the probe explicitly records calls itself.

I6 and I7 tests assert the correct *shape* of the emitted data, not the content.

Mock module requirements: pkcs11-mock (https://github.com/Pkcs11Interop/pkcs11-mock)
is a minimal C stub that returns CKR_OK for all operations.
Build from upstream and set P11TEST_MOCK_MODULE=/path/to/pkcs11-mock.so.
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.raw.types_std import CKR_GENERAL_ERROR
from pkcs11_check.testcases._probes import raw_session


@pytest.fixture(autouse=True)
def _probe_params_argument(monkeypatch: pytest.MonkeyPatch) -> None:
    """Direct probe calls must not depend on pytest's own command-line arguments."""
    monkeypatch.setattr(sys, "argv", ["raw-session-probe", "params.json"])


def _write_raw_probe(tmp_path: Path) -> Path:
    """Write a tiny child script that calls probe_main_raw and reports ctx state."""
    probe = tmp_path / "raw_probe.py"
    probe.write_text(
        textwrap.dedent(
            """
            from pkcs11_check.testcases._probes.raw_session import (
                probe_main_raw,
                RawCtypesContext,
            )

            def run(ctx: RawCtypesContext, extra: dict) -> None:
                print("RAW_OK:" + str(ctx.func_list is not None))

            if __name__ == "__main__":
                probe_main_raw(run)
            """
        ),
        encoding="utf-8",
    )
    return probe


def test_raw_session_probe_loads_and_runs(tmp_path: Path, mock_module_path: str) -> None:
    """probe_main_raw loads the CDLL, bootstraps the function list, and runs run_fn."""
    params = tmp_path / "params.json"
    params.write_text(json.dumps({"module_path": mock_module_path}), encoding="utf-8")
    probe = _write_raw_probe(tmp_path)

    proc = subprocess.run(
        [sys.executable, str(probe), str(params)],
        capture_output=True,
        text=True,
        env={"PATH": ""},
        timeout=30,
        encoding="utf-8",
    )
    assert proc.returncode == 0, proc.stderr
    assert "RAW_OK:True" in proc.stdout


def test_raw_session_probe_writes_coverage(tmp_path: Path, mock_module_path: str) -> None:
    """I6 round-trip: _P11CHECK_SUBPROCESS_COVERAGE is written with the correct shape.

    The raw CDLL path has no automatic call interceptor, so call_log is empty.
    The test asserts the *shape* (both keys present, correct types) rather than
    the content — an empty call_log is the legitimate, expected value for this path.
    """
    params = tmp_path / "params.json"
    params.write_text(json.dumps({"module_path": mock_module_path}), encoding="utf-8")
    probe = _write_raw_probe(tmp_path)
    cov_path = tmp_path / "cov.json"

    proc = subprocess.run(
        [sys.executable, str(probe), str(params)],
        capture_output=True,
        text=True,
        env={"PATH": "", "_P11CHECK_SUBPROCESS_COVERAGE": str(cov_path)},
        timeout=30,
        encoding="utf-8",
    )
    assert proc.returncode == 0, proc.stderr

    assert cov_path.exists(), "coverage file was not written by probe_main_raw"
    data = json.loads(cov_path.read_text(encoding="utf-8"))

    # Shape check (I6): both keys must be present.
    assert "call_log" in data, f"missing 'call_log' key; got: {list(data)}"
    assert "mechanism_counts" in data, f"missing 'mechanism_counts' key; got: {list(data)}"

    # Type check: both values must be dicts (even if empty).
    assert isinstance(data["call_log"], dict), (
        f"'call_log' must be a dict; got {type(data['call_log'])!r}: {data['call_log']!r}"
    )
    assert isinstance(data["mechanism_counts"], dict), (
        f"'mechanism_counts' must be a dict; got {type(data['mechanism_counts'])!r}"
    )
    # Note: call_log IS empty for the raw CDLL path — this is correct behaviour.
    # The parent's get_raw_subprocess_coverage() accumulates zero counts from it.


def test_raw_session_probe_emits_rv_trace(tmp_path: Path, mock_module_path: str) -> None:
    """I7 round-trip: PKCS11_CHECK_RV_TRACE=1 causes P11_RV_TRACE_JSON: in stdout.

    The raw CDLL path emits an empty list because there is no automatic RV interceptor.
    The test verifies the marker is present and the JSON payload is a list.
    """
    params = tmp_path / "params.json"
    params.write_text(json.dumps({"module_path": mock_module_path}), encoding="utf-8")
    probe = _write_raw_probe(tmp_path)

    proc = subprocess.run(
        [sys.executable, str(probe), str(params)],
        capture_output=True,
        text=True,
        env={"PATH": "", "PKCS11_CHECK_RV_TRACE": "1"},
        timeout=30,
        encoding="utf-8",
    )
    assert proc.returncode == 0, proc.stderr

    marker = "P11_RV_TRACE_JSON:"
    assert marker in proc.stdout, f"marker {marker!r} not found in stdout: {proc.stdout!r}"

    # Extract the JSON after the last occurrence of the marker.
    last_json_str = next(
        line.split(marker, 1)[1] for line in reversed(proc.stdout.splitlines()) if marker in line
    )
    trace = json.loads(last_json_str)
    assert isinstance(trace, list), f"rv_trace payload must be a list; got: {trace!r}"
    # Note: trace IS empty for the raw CDLL path — this is correct behaviour.
    # Probes that need RV recording must implement their own interceptor.


def _raw_params() -> SimpleNamespace:
    return SimpleNamespace(module_path="provider.so", extra={})


def test_raw_session_clean_function_list_reject_preserves_exact_ckr(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A clean bootstrap CKR is terminal provider evidence, not a child error."""
    monkeypatch.setattr(raw_session.ProbeParams, "load", lambda _path: _raw_params())
    monkeypatch.setattr(raw_session, "_load_cdll", lambda _path: object())
    seen: dict[str, object] = {}

    def _reject(_lib: object, module: str = "") -> tuple[None, int]:
        seen["module"] = module
        return (None, int(CKR_GENERAL_ERROR))

    monkeypatch.setattr(raw_session, "_get_function_list", _reject)

    raw_session.probe_main_raw(lambda _ctx, _extra: pytest.fail("probe must not run"))

    assert seen == {"module": "provider.so"}
    assert (
        "SETUP_XFAIL:C_GetFunctionList rejected with CKR_GENERAL_ERROR" in capsys.readouterr().out
    )


def test_a_module_without_the_symbol_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(raw_session.ProbeParams, "load", lambda _path: _raw_params())
    monkeypatch.setattr(raw_session, "_load_cdll", lambda _path: object())
    raw_session.probe_main_raw(lambda _ctx, _extra: pytest.fail("probe must not run"))
    told = capsys.readouterr().out
    assert "SETUP_XFAIL:C_GetFunctionList is not exported by the module" in told


def test_raw_session_python_bootstrap_error_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Python/bootstrap defect must remain available for harness attribution."""
    monkeypatch.setattr(raw_session.ProbeParams, "load", lambda _path: _raw_params())
    monkeypatch.setattr(raw_session, "_load_cdll", lambda _path: object())

    def broken_get_function_list(_lib: object, module: str = "") -> tuple[None, int]:
        raise RuntimeError("bootstrap bug")

    monkeypatch.setattr(raw_session, "_get_function_list", broken_get_function_list)
    with pytest.raises(RuntimeError, match="bootstrap bug"):
        raw_session.probe_main_raw(lambda _ctx, _extra: None)


def test_raw_session_access_violation_is_not_setup_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ctypes-translated SEH must escape so the parent records a crash."""
    monkeypatch.setattr(raw_session.ProbeParams, "load", lambda _path: _raw_params())

    def access_violation(_path: str) -> object:
        raise OSError("Exception: access violation reading 0x00000000")

    monkeypatch.setattr(raw_session, "_load_cdll", access_violation)
    with pytest.raises(OSError, match="access violation"):
        raw_session.probe_main_raw(lambda _ctx, _extra: None)


def test_raw_session_ordinary_load_error_is_harness_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A normal CDLL load error is a harness defect, not an SEH crash."""
    monkeypatch.setattr(raw_session.ProbeParams, "load", lambda _path: _raw_params())

    def missing_library(_path: str) -> object:
        raise OSError("No such file or directory")

    monkeypatch.setattr(raw_session, "_load_cdll", missing_library)
    raw_session.probe_main_raw(lambda _ctx, _extra: pytest.fail("probe must not run"))

    assert "HARNESS_ERROR:CDLL load" in capsys.readouterr().out


def test_raw_session_announces_spawn_before_module_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#88R23-1: the raw path announces its launch before CDLL load too."""
    from pkcs11_check.core import _counters_durability as durability
    from pkcs11_check.core import call_counters

    counters = tmp_path / "counters"
    counters.mkdir()
    monkeypatch.setenv(durability.PROBE_SIDECAR_ENV, str(counters / "probe-aaaaaaaa-5-bead01.json"))
    monkeypatch.setenv(durability.PROBE_SEQ_ENV, "5")
    monkeypatch.setenv(durability.PROBE_PARENT_ENV, "a" * 32)
    order: list[str] = []
    real_note = call_counters.note_own_probe_spawn

    def _note() -> object:
        order.append("spawn")
        return real_note()

    def _load_cdll(path: str) -> object:
        order.append("load")
        return object()

    def _reject(_lib: object, module: str = "") -> tuple[None, int]:
        return (None, int(CKR_GENERAL_ERROR))

    monkeypatch.setattr(raw_session.ProbeParams, "load", lambda _path: _raw_params())
    monkeypatch.setattr(raw_session, "_load_cdll", _load_cdll)
    monkeypatch.setattr(raw_session, "_get_function_list", _reject)
    monkeypatch.setattr(raw_session, "note_own_probe_spawn", _note, raising=False)
    raw_session.probe_main_raw(lambda _ctx, _extra: pytest.fail("probe must not run"))
    assert order == ["spawn", "load"]
    assert len(list(counters.glob("spawn-*.json"))) == 1
