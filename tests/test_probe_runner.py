"""Meta-tests for the parent-side run_probe launcher (runner.py).

Covers: env injection (PIN via _P11CHECK_PIN only), PIN-in-params rejection,
timeout -> rc 124 + marker, and coverage routing to the correct accumulator (I6).
"""

from __future__ import annotations

import json
import signal
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.core import process_observation
from pkcs11_check.core.process_observation import drain_process_observations
from pkcs11_check.testcases._probes.runner import ProbeResult, run_probe
from pkcs11_check.testcases._raw_subprocess import get_raw_subprocess_coverage
from pkcs11_check.testcases._subprocess_preamble import get_preamble_subprocess_coverage


def _fake_popen_factory(
    *,
    on_spawn: Any = None,
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
    pid: int = 424242,
    communicate_hook: Any = None,
) -> Any:
    """Build a subprocess.Popen double honoring the runner's call shape."""

    class _FakePopen:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args = args
            self.kwargs = kwargs
            self.pid = pid
            self.returncode: int | None = None
            if on_spawn is not None:
                on_spawn(*args, **kwargs)

        def __enter__(self) -> _FakePopen:
            return self

        def __exit__(self, *exc: Any) -> bool:
            self.wait()
            return False

        def communicate(self, timeout: Any = None) -> tuple[str, str]:
            if communicate_hook is not None:
                return communicate_hook(self, timeout)
            if self.returncode is None:
                self.returncode = returncode
            return (stdout, stderr)

        def kill(self) -> None:
            self.returncode = -9

        def wait(self, timeout: Any = None) -> int:
            if self.returncode is None:
                self.returncode = returncode
            return self.returncode

        def poll(self) -> int | None:
            return self.returncode

    return _FakePopen


# ---------------------------------------------------------------------------
# Env injection & basic echo
# ---------------------------------------------------------------------------


def test_run_probe_passes_extra_and_injects_pin_via_env() -> None:
    """PIN travels only via _P11CHECK_PIN env; probe params carry the marker only."""
    result = run_probe(
        "_echo",
        {"module_path": "/nonexistent.so", "marker": "hello"},
        pin="1234",
        timeout=30,
    )
    assert isinstance(result, ProbeResult)
    assert result.returncode == 0, result.stderr
    assert "ECHO_MARKER:hello" in result.stdout
    assert "ECHO_PIN_PRESENT:True" in result.stdout  # PIN reached child via env only


def test_run_probe_serializes_explicit_interface_without_mutating_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The selected interface crosses the parent/child JSON boundary explicitly."""
    original = {"module_path": "/nonexistent.so", "marker": "hello"}
    captured: dict[str, object] = {}

    def _capture(args: list[str], **kwargs: object) -> None:
        captured["payload"] = json.loads(Path(args[-1]).read_text(encoding="utf-8"))
        captured["env"] = kwargs["env"]

    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(on_spawn=_capture),
    )

    run_probe("_echo", original, interface="3.1")

    assert original == {"module_path": "/nonexistent.so", "marker": "hello"}
    assert captured["payload"] == {
        "module_path": "/nonexistent.so",
        "marker": "hello",
        "interface": "3.1",
    }


@pytest.mark.parametrize(
    ("existing", "requested", "expected"),
    ((None, " auto ", "auto"), (" 3.1 ", "3.1", "3.1"), ("", "AUTO", "auto")),
)
def test_run_probe_accepts_equivalent_normalized_interfaces(
    monkeypatch: pytest.MonkeyPatch,
    existing: str | None,
    requested: str,
    expected: str,
) -> None:
    params = {"module_path": "/x.so", "interface": existing}
    captured: dict[str, object] = {}

    def _capture(args: list[str], **_kwargs: object) -> None:
        captured["payload"] = json.loads(Path(args[-1]).read_text(encoding="utf-8"))

    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(on_spawn=_capture),
    )

    run_probe("_echo", params, interface=requested)

    assert params == {"module_path": "/x.so", "interface": existing}
    assert captured["payload"]["interface"] == expected  # type: ignore[index]


def test_run_probe_rejects_unknown_interface_before_launch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    launched = False

    def _spy(*_args: object, **_kwargs: object) -> None:
        nonlocal launched
        launched = True

    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(on_spawn=_spy),
    )

    with pytest.raises(ValueError, match="Unknown PKCS#11 interface"):
        run_probe("_echo", {"module_path": "/x.so"}, interface="4.0")
    assert not launched


def test_run_probe_rejects_conflicting_interface_selection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caller cannot silently replace a selector already present in params."""
    launched = False

    def _spy(*_args: object, **_kwargs: object) -> None:
        nonlocal launched
        launched = True

    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(on_spawn=_spy),
    )

    with pytest.raises(ValueError, match="conflicting interface"):
        run_probe("_echo", {"module_path": "/x.so", "interface": "2.40"}, interface="3.1")
    assert not launched


def test_run_probe_rejects_present_auto_interface_selection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A present ``None`` selector means auto and cannot be replaced silently."""
    params = {"module_path": "/x.so", "interface": None}
    launched = False

    def _spy(*_args: object, **_kwargs: object) -> None:
        nonlocal launched
        launched = True

    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(on_spawn=_spy),
    )

    with pytest.raises(ValueError, match="conflicting interface"):
        run_probe("_echo", params, interface="3.1")
    assert params == {"module_path": "/x.so", "interface": None}
    assert not launched


def test_run_probe_allows_matching_interface_in_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(),
    )

    run_probe("_echo", {"module_path": "/x.so", "interface": "3.1"}, interface="3.1")


def test_run_probe_preserves_unflushed_output_before_abrupt_exit() -> None:
    """A real abruptly exiting child retains plain print output from the runner."""
    result = run_probe(
        "_abrupt_exit",
        {"module_path": "/nonexistent.so"},
        timeout=30,
    )

    assert result.returncode == 17
    assert result.stdout == "ABRUPT_MARKER\n"


def _assert_probe_observation(result: ProbeResult, *, returncode: int, kind: str) -> None:
    observation = result.observation
    assert observation is not None
    assert observation["parent_nodeid"] is None
    assert observation["role"] == "probe"
    assert observation["target"] == "_echo"
    assert observation["termination"] == {
        "kind": kind,
        "raw_code": returncode,
        "signal_name": "SIGKILL" if returncode == -9 else None,
        "windows_status": 0xC0000005 if returncode == -1073741819 else None,
    }


def test_run_probe_records_passing_process_observation() -> None:
    drain_process_observations()
    result = run_probe("_echo", {"module_path": "/nonexistent.so"}, timeout=30)

    _assert_probe_observation(result, returncode=0, kind="exit")
    _drained = drain_process_observations()
    assert len(_drained) == 1 and isinstance(_drained[0].pop("obs_seq", None), int)
    _drained[0].pop("active_item", None)
    _drained[0].pop("pid", None)
    assert _drained == [result.observation]


@pytest.mark.skipif(not hasattr(signal, "SIGKILL"), reason="SIGKILL is POSIX-only")
def test_run_probe_records_sigkill_process_observation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drain_process_observations()
    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(returncode=-9),
    )

    result = run_probe("_echo", {"module_path": "/x.so"})

    _assert_probe_observation(result, returncode=-9, kind="external-kill")
    _drained = drain_process_observations()
    assert len(_drained) == 1 and isinstance(_drained[0].pop("obs_seq", None), int)
    _drained[0].pop("active_item", None)
    _drained[0].pop("pid", None)
    assert _drained == [result.observation]


def test_run_probe_records_timeout_process_observation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drain_process_observations()
    ended: list[bool] = []

    def time_out(proc: Any, timeout: object) -> tuple[str, str]:
        ended.append(proc.returncode is not None)
        raise subprocess.TimeoutExpired([], 1)

    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(communicate_hook=time_out),
    )
    result = run_probe("_echo", {"module_path": "/x.so"}, timeout=1)

    assert result.returncode == 124
    _assert_probe_observation(result, returncode=124, kind="timeout")
    _drained = drain_process_observations()
    assert len(_drained) == 1 and isinstance(_drained[0].pop("obs_seq", None), int)
    _drained[0].pop("active_item", None)
    _drained[0].pop("pid", None)
    assert _drained == [result.observation]
    # The output is in files, so nothing is read from the child after the kill, on any platform.
    assert ended and not any(ended)


def test_run_probe_records_windows_access_violation_process_observation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drain_process_observations()
    monkeypatch.setattr(process_observation.sys, "platform", "win32")
    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(returncode=-1073741819),
    )

    result = run_probe("_echo", {"module_path": "/x.so"})

    _assert_probe_observation(result, returncode=-1073741819, kind="exception")
    _drained = drain_process_observations()
    assert len(_drained) == 1 and isinstance(_drained[0].pop("obs_seq", None), int)
    _drained[0].pop("active_item", None)
    _drained[0].pop("pid", None)
    assert _drained == [result.observation]


def test_run_probe_records_ctypes_windows_access_violation_from_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drain_process_observations()
    monkeypatch.setattr(process_observation.sys, "platform", "win32")
    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(
            returncode=1,
            stderr=(
                "Traceback (most recent call last):\nOSError: exception: access violation reading 0"
            ),
        ),
    )

    result = run_probe("_echo", {"module_path": "/x.so"})

    assert result.observation is not None
    assert result.observation["termination"] == {
        "kind": "exception",
        "raw_code": 1,
        "signal_name": None,
        "windows_status": 0xC0000005,
    }
    _drained = drain_process_observations()
    assert len(_drained) == 1 and isinstance(_drained[0].pop("obs_seq", None), int)
    _drained[0].pop("active_item", None)
    _drained[0].pop("pid", None)
    assert _drained == [result.observation]


# ---------------------------------------------------------------------------
# PIN-in-params rejection (Invariant I3)
# ---------------------------------------------------------------------------


def test_run_probe_rejects_pin_in_params() -> None:
    """PinInParamsError is raised before the subprocess is launched."""
    from pkcs11_check.testcases._probes.params import PinInParamsError

    with pytest.raises(PinInParamsError):
        run_probe("_echo", {"module_path": "/x.so", "pin": "1234"})


# ---------------------------------------------------------------------------
# Timeout handling (Invariant I8)
# ---------------------------------------------------------------------------


def test_run_probe_timeout_marks_rc_124() -> None:
    """A hanging probe gets rc=124 and the timeout marker on stderr (I8)."""
    result = run_probe("_echo", {"module_path": "/x.so", "sleep": 5}, timeout=1)
    assert result.returncode == 124
    assert "_P11CHECK_SUBPROCESS_TIMEOUT" in result.stderr


# ---------------------------------------------------------------------------
# Coverage routing (Invariant I6)
# ---------------------------------------------------------------------------


def test_run_probe_coverage_session_routes_to_preamble_accumulator() -> None:
    """coverage='session' ingests into preamble accumulators, not raw ones."""
    # Drain both accumulators before the test to avoid bleed from earlier tests.
    get_preamble_subprocess_coverage()
    get_raw_subprocess_coverage()

    run_probe(
        "_echo",
        {"module_path": "/nonexistent.so"},
        coverage="session",
        timeout=30,
    )

    preamble_call, _, _, _ = get_preamble_subprocess_coverage()
    raw_call, _, _, _ = get_raw_subprocess_coverage()

    assert preamble_call.get("C_Echo") == 1, f"preamble counter: {dict(preamble_call)}"
    assert not raw_call, f"raw counter should be empty but got: {dict(raw_call)}"


def test_run_probe_coverage_raw_routes_to_raw_accumulator() -> None:
    """coverage='raw' ingests into raw accumulators, not preamble ones."""
    # Drain both accumulators before the test to avoid bleed from earlier tests.
    get_preamble_subprocess_coverage()
    get_raw_subprocess_coverage()

    run_probe(
        "_echo",
        {"module_path": "/nonexistent.so"},
        coverage="raw",
        timeout=30,
    )

    raw_call, _, _, _ = get_raw_subprocess_coverage()
    preamble_call, _, _, _ = get_preamble_subprocess_coverage()

    assert raw_call.get("C_Echo") == 1, f"raw counter: {dict(raw_call)}"
    assert not preamble_call, f"preamble counter should be empty but got: {dict(preamble_call)}"


# ---------------------------------------------------------------------------
# Params temp-file retention (deferred minor #5)
# ---------------------------------------------------------------------------


def _run_failing_probe() -> None:
    """Drive a failed probe (rc 124) via the _echo sleep+timeout path."""
    result = run_probe("_echo", {"module_path": "/nonexistent.so", "sleep": 3}, timeout=1)
    assert result.returncode == 124, result.stderr


def test_run_probe_deletes_params_temp_file_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """By default the params temp file is removed even when the probe fails, so
    expected crash/timeout outcomes do not accumulate p11probe-*.json in TMPDIR."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.delenv("PKCS11_CHECK_KEEP_PROBE_PARAMS", raising=False)

    _run_failing_probe()

    assert not list(tmp_path.glob("p11probe-*.json")), "params temp file not deleted by default"
    assert not list(tmp_path.glob("p11cov-*.json")), "coverage temp file leaked"


def test_run_probe_retains_params_temp_file_when_debug_env_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With PKCS11_CHECK_KEEP_PROBE_PARAMS set, a failed probe keeps its params
    temp file for standalone repro; the coverage temp is still removed."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setenv("PKCS11_CHECK_KEEP_PROBE_PARAMS", "1")

    _run_failing_probe()

    retained = list(tmp_path.glob("p11probe-*.json"))
    assert len(retained) == 1, f"expected exactly one retained params file, got {retained}"
    assert not list(tmp_path.glob("p11cov-*.json")), "coverage temp file must still be removed"


def test_run_probe_marks_zero_exit_without_finalizer_as_abrupt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A C exit(0) from inside a PKCS#11 call is an abrupt termination.

    The fake child exits 0 but never wrote its coverage file (mkstemp leaves it
    empty) and printed no traceback -- exactly what a module exit(0) looks like.
    The launcher must publish the abrupt marker so downstream classifiers report
    a crash instead of falling through to a missing-marker branch.
    """
    drain_process_observations()
    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(),
    )

    result = run_probe("_echo", {"module_path": "/x.so"})

    assert result.returncode == 0
    assert process_observation.SUBPROCESS_ABRUPT_EXIT_MARKER in result.stderr
    _assert_probe_observation(result, returncode=0, kind="abrupt_exit")
    _drained = drain_process_observations()
    assert len(_drained) == 1 and isinstance(_drained[0].pop("obs_seq", None), int)
    _drained[0].pop("active_item", None)
    _drained[0].pop("pid", None)
    assert _drained == [result.observation]


def test_run_probe_zero_exit_with_traceback_is_not_abrupt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Python-level death that exits 0 keeps its traceback-based exclusion.

    The traceback half of the conjunction still applies at rc 0: only a silent
    exit without the finalizer counts as module termination.
    """
    drain_process_observations()
    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.run",
        lambda *a, **k: subprocess.CompletedProcess(
            [], 0, "", "Traceback (most recent call last)\nValueError: boom\n"
        ),
    )

    result = run_probe("_echo", {"module_path": "/x.so"})

    assert result.returncode == 0
    assert process_observation.SUBPROCESS_ABRUPT_EXIT_MARKER not in result.stderr
    _assert_probe_observation(result, returncode=0, kind="exit")


@pytest.mark.parametrize(
    "why", ["rejected with CKR_GENERAL_ERROR", "is not exported by the module"]
)
def test_a_probe_without_a_function_list_ends_the_test_alike_in_every_file(
    monkeypatch: pytest.MonkeyPatch, why: str
) -> None:
    """Nothing was tested then. Some files took the line for a broken probe, which is HIGH."""
    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(stdout=f"SETUP_XFAIL:C_GetFunctionList {why}\n"),
    )
    classification.clear()
    with pytest.raises(pytest.xfail.Exception, match=f"C_GetFunctionList {why}"):
        run_probe("_echo", {"module_path": "/x.so"}, coverage="raw")
    (record,) = classification.get_records()
    assert (record.reason, record.severity) == ("not_operational", "LOW")
    classification.clear()


def test_the_text_of_a_crash_names_the_call_that_was_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "pkcs11_check.testcases._probes.runner.subprocess.Popen",
        _fake_popen_factory(stderr="Fatal Python error: Segmentation fault\n", returncode=-11),
    )
    running = [{"function": "C_Digest", "mechanism": "0x00000250", "since_monotonic_ns": 1}]
    monkeypatch.setattr("pkcs11_check.testcases._probes.runner.running_calls", lambda _pid: running)
    result = run_probe("_echo", {"module_path": "/x.so"})
    assert result.stderr.startswith(
        "This call of the module had not returned: C_Digest (CKM_SHA256)\nFatal Python error"
    )
