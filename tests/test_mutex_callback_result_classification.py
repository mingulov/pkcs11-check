"""Runtime classification regressions for raw mutex callback probes."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.types_std import CK_C_INITIALIZE_ARGS, CKR_CANT_LOCK, CKR_FUNCTION_FAILED
from pkcs11_check.testcases import test_mutex_callback_safety as mutex
from pkcs11_check.testcases._probes import mutex_callback_safety as probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from tests._skip_assert import assert_skips


def test_mutex_missing_rv_is_not_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(returncode=0, stdout="OK\n", stderr=""),
    )
    with pytest.raises(pytest.fail.Exception, match="missing RV"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert get_records()[-1].reason == "probe_incomplete"


def test_mutex_missing_rv_after_signal_is_not_harness(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(returncode=-11, stdout="", stderr=""),
    )
    with pytest.raises(pytest.fail.Exception, match="crashed"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["crash"]


def test_mutex_cleanup_preserves_setup_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout=(
                "SETUP_XFAIL:provider refused initialization\n"
                "HARNESS_ERROR:cleanup failed after setup\n"
            ),
            stderr="",
        ),
    )
    mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
        SimpleNamespace(module="x", slot=0, pin=None)
    )
    assert [item.reason for item in get_records()] == ["harness_error", "harness_error"]


def test_mutex_cleanup_preserves_provider_rv_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout=(
                "RV=0x00000000\nCALLED=C_Initialize:1\nHARNESS_ERROR:cleanup failed after result\n"
            ),
            stderr="",
        ),
    )
    mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
        SimpleNamespace(module="x", slot=0, pin=None)
    )
    assert [item.reason for item in get_records()] == ["honest_deviation", "harness_error"]


def test_mutex_provider_rv_survives_outer_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=-11, stdout="RV=0x00000000\nCALLED=C_Initialize:1\n", stderr=""
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="crashed"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["honest_deviation", "crash"]


def test_mutex_duplicate_rv_is_one_harness_record(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout="RV=0x00000000\nRV=0x00000000\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="duplicate RV"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error"]


def test_mutex_duplicate_setup_has_no_provider_attribution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout="SETUP_XFAIL:provider refused\nSETUP_XFAIL:provider refused again\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="duplicate setup"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error"]


def test_mutex_setup_and_rv_conflict_is_harness_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout="SETUP_XFAIL:provider refused\nRV=0x00000000\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="setup/result"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error"]


def test_mutex_setup_marker_is_always_harness_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout="SETUP_XFAIL:provider refused\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="unexpected setup"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error"]


def test_mutex_non_hex_rv_marker_is_harness_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(returncode=0, stdout="RV=7\n", stderr=""),
    )
    with pytest.raises(pytest.fail.Exception, match="malformed RV"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error"]


def test_mutex_64bit_shaped_undefined_create_rv_is_provider_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout="RV=0x1000000000000000\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="undefined CK_RV"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["self_contradiction"]


def test_mutex_64bit_shaped_undefined_lock_rv_is_provider_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout=("INIT_RV=0x00000000\nCALL_RV=0x1000000000000000\n"),
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="undefined CK_RV"):
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["self_contradiction"]


@pytest.mark.parametrize("marker", ["RV=0x00000000 ", "RV= 0x00000000"])
def test_mutex_whitespace_in_rv_marker_is_harness_error(
    monkeypatch: pytest.MonkeyPatch, marker: str
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(returncode=0, stdout=f"{marker}\n", stderr=""),
    )
    with pytest.raises(pytest.fail.Exception, match="malformed RV"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error"]


@pytest.mark.parametrize(
    ("marker", "expected"),
    [
        ("INIT_RV= 0x00000000", "malformed INIT_RV"),
        ("CALL_RV=0x00000000 ", "malformed CALL_RV"),
    ],
)
def test_mutex_whitespace_in_lock_marker_is_harness_error(
    monkeypatch: pytest.MonkeyPatch, marker: str, expected: str
) -> None:
    stdout = marker if marker.startswith("INIT_RV=") else f"INIT_RV=0x00000000\n{marker}"
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(returncode=0, stdout=f"{stdout}\n", stderr=""),
    )
    with pytest.raises(pytest.fail.Exception, match=expected):
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error"]


def test_mutex_reversed_lock_markers_are_harness_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout="CALL_RV=0x00000006\nINIT_RV=0x00000000\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="marker order"):
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error"]


def test_mutex_call_only_protocol_is_recorded_before_signal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=-11,
            stdout="CALL_RV=0x00000006\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="crashed"):
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error", "crash"]


def test_mutex_lock_ok_call_ok_records_ignored_callback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout=(
                "INIT_RV=0x00000000\nCALL_RV=0x00000000\n"
                "CALLED=C_Initialize:0\nCALLED=C_GetInfo:1\n"
            ),
            stderr="",
        ),
    )
    with pytest.raises(pytest.xfail.Exception):
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    records = get_records()
    assert [item.reason for item in records] == ["honest_deviation"]
    assert records[0].kind == "lifecycle"


def test_mutex_lock_defined_nonzero_call_result_is_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout=(
                f"INIT_RV=0x00000000\nCALL_RV=0x{int(CKR_FUNCTION_FAILED):08x}\n"
                "CALLED=C_Initialize:0\nCALLED=C_GetInfo:1\n"
            ),
            stderr="",
        ),
    )
    mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
        SimpleNamespace(module="x", slot=0, pin=None)
    )
    assert get_records() == []


def test_mutex_duplicate_lock_result_is_harness_only_before_signal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=-11,
            stdout="INIT_RV=0x00000000\nCALL_RV=0x00000000\nCALL_RV=0x00000006\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="crashed"):
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error", "crash"]


def test_mutex_lock_missing_init_rv_is_harness_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout="CALL_RV=0x00000006\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="marker order"):
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error"]


def test_mutex_lock_defined_init_refusal_is_not_skipped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout=f"INIT_RV=0x{int(CKR_FUNCTION_FAILED):08x}\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.xfail.Exception):
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["nonspec_reject"]


def test_mutex_lock_cant_lock_is_the_only_capability_skip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout=f"INIT_RV=0x{int(CKR_CANT_LOCK):08x}\n",
            stderr="",
        ),
    )
    assert_skips(
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call,
        SimpleNamespace(module="x", slot=0, pin=None),
    )
    assert get_records() == []


def test_mutex_create_defined_nonzero_callback_result_is_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout=f"RV=0x{int(CKR_FUNCTION_FAILED):08x}\nCALLED=C_Initialize:1\n",
            stderr="",
        ),
    )
    mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
        SimpleNamespace(module="x", slot=0, pin=None)
    )
    assert get_records() == []


def test_mutex_lock_undefined_init_refusal_fails_as_protocol_violation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=0,
            stdout="INIT_RV=0x7fffffff\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="undefined CK_RV"):
        mutex.TestMutexCallbackErrorHandling().test_lock_mutex_callback_returning_general_error_during_call(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["self_contradiction"]


def test_mutex_protocol_error_is_recorded_before_signal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(
            returncode=-11,
            stdout="RV=0x00000000\nRV=0x00000000\n",
            stderr="",
        ),
    )
    with pytest.raises(pytest.fail.Exception, match="crashed"):
        mutex.TestMutexCallbackErrorHandling().test_create_mutex_callback_returning_general_error(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["harness_error", "crash"]


def test_mutex_python_exception_requires_exact_result_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        mutex,
        "run_probe",
        lambda *_a, **_k: ProbeResult(returncode=0, stdout="", stderr="traceback"),
    )
    with pytest.raises(pytest.fail.Exception, match="missing RV"):
        mutex.TestMutexCallbackErrorHandling().test_python_exception_in_create_mutex_callback(
            SimpleNamespace(module="x", slot=0, pin=None)
        )
    assert [item.reason for item in get_records()] == ["probe_incomplete"]


_CREATE = "test_create_mutex_callback_returning_general_error"
_LOCK = "test_lock_mutex_callback_returning_general_error_during_call"
_RAISES = "test_python_exception_in_create_mutex_callback"


def _run_check(monkeypatch: pytest.MonkeyPatch, check: str, stdout: str) -> None:
    result = ProbeResult(returncode=0, stdout=stdout, stderr="")
    monkeypatch.setattr(mutex, "run_probe", lambda *_a, **_k: result)
    config = SimpleNamespace(module="x", slot=0, pin=None)
    getattr(mutex.TestMutexCallbackErrorHandling(), check)(config)


@pytest.mark.parametrize(
    ("check", "stdout", "operation"),
    [
        (_CREATE, "RV=0x00000000\nCALLED=C_Initialize:2\n", "C_Initialize"),
        (
            _LOCK,
            "INIT_RV=0x00000000\nCALL_RV=0x00000000\nCALLED=C_Initialize:3\nCALLED=C_GetInfo:0\n",
            "C_Initialize",
        ),
    ],
)
def test_ignored_callback_failure_names_the_call_that_ignored_it(
    monkeypatch: pytest.MonkeyPatch, check: str, stdout: str, operation: str
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_check(monkeypatch, check, stdout)
    (record,) = get_records()
    assert (record.reason, record.operation) == ("honest_deviation", operation)


@pytest.mark.parametrize(
    ("check", "stdout"),
    [
        (_CREATE, "RV=0x00000000\nCALLED=C_Initialize:0\n"),
        (_CREATE, "RV=0x00000006\nCALLED=C_Initialize:0\n"),
        (
            _LOCK,
            "INIT_RV=0x00000000\nCALL_RV=0x00000006\nCALLED=C_Initialize:0\nCALLED=C_GetInfo:0\n",
        ),
        (
            _LOCK,
            "INIT_RV=0x00000000\nCALL_RV=0x00000000\nCALLED=C_Initialize:0\nCALLED=C_GetInfo:0\n",
        ),
    ],
)
def test_module_that_never_calls_the_callback_is_not_blamed(
    monkeypatch: pytest.MonkeyPatch, check: str, stdout: str
) -> None:
    assert_skips(_run_check, monkeypatch, check, stdout, match="never called")
    assert get_records() == []


@pytest.mark.parametrize(
    ("check", "stdout"),
    [
        (_CREATE, "RV=0x00000000\n"),
        (_CREATE, "RV=0x00000000\nCALLED=C_Initialize:x\n"),
        (_CREATE, "RV=0x00000006\n"),
        (_LOCK, "INIT_RV=0x00000000\nCALL_RV=0x00000000\nCALLED=C_GetInfo:1\n"),
    ],
)
def test_success_without_a_callback_count_is_incomplete(
    monkeypatch: pytest.MonkeyPatch, check: str, stdout: str
) -> None:
    with pytest.raises(pytest.fail.Exception, match="callback count"):
        _run_check(monkeypatch, check, stdout)
    assert [item.reason for item in get_records()] == ["probe_incomplete"]


def test_success_after_a_python_exception_is_not_a_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ctypes returns 0 for a callback that raises, so the module was told CKR_OK."""
    _run_check(monkeypatch, _RAISES, "RV=0x00000000\n")
    assert get_records() == []


class _CallingLibrary:
    """A module that calls its CreateMutex and LockMutex callbacks a chosen number of times."""

    def __init__(self, create: int, lock: int) -> None:
        self.create, self.lock = create, lock
        self.args: Any = None
        self.handles: list[int | None] = []
        self.C_Initialize = _Function(self._initialize)
        self.C_GetInfo = _Function(self._get_info)
        self.C_Finalize = _Function(lambda _reserved: 0)

    def _initialize(self, pointer: Any) -> int:
        self.args = ctypes.cast(pointer, ctypes.POINTER(CK_C_INITIALIZE_ARGS)).contents
        handle = ctypes.c_void_p()
        for _ in range(self.create):
            self.args.CreateMutex(ctypes.pointer(handle))
            self.handles.append(handle.value)
        return 0

    def _get_info(self, _info: Any) -> int:
        for _ in range(self.lock):
            self.args.LockMutex(None)
        return 0


class _Function:
    def __init__(self, body: Any) -> None:
        self.body = body

    def __call__(self, argument: Any) -> int:
        return int(self.body(argument))


@pytest.mark.parametrize("calls", [0, 2])
def test_probe_counts_real_callback_calls(capsys: pytest.CaptureFixture[str], calls: int) -> None:
    probe._create_returns_general_error(_CallingLibrary(calls, 0))
    assert f"CALLED=C_Initialize:{calls}\n" in capsys.readouterr().out
    library = _CallingLibrary(1, calls)
    probe._lock_returns_general_error(library)
    assert all(library.handles), "a successful CreateMutex must store a mutex"
    out = capsys.readouterr().out
    assert "CALLED=C_Initialize:0\n" in out
    assert f"CALLED=C_GetInfo:{calls}\n" in out


@pytest.mark.parametrize(
    ("call_rv", "outcome", "reasons"),
    [
        (int(CKR_FUNCTION_FAILED), pytest.xfail.Exception, ["honest_deviation"]),
        (0x7FFFFFFF, pytest.fail.Exception, ["honest_deviation", "self_contradiction"]),
    ],
)
def test_a_later_error_does_not_hide_an_ignored_callback(
    monkeypatch: pytest.MonkeyPatch, call_rv: int, outcome: Any, reasons: list[str]
) -> None:
    stdout = (
        f"INIT_RV=0x00000000\nCALL_RV=0x{call_rv:08x}\nCALLED=C_Initialize:1\nCALLED=C_GetInfo:1\n"
    )
    with pytest.raises(outcome):
        _run_check(monkeypatch, _LOCK, stdout)
    records = get_records()
    assert [r.reason for r in records] == reasons
    assert records[0].operation == "C_Initialize"


def test_probe_gives_every_mutex_its_own_handle() -> None:
    library = _CallingLibrary(2, 0)
    probe._lock_returns_general_error(library)
    assert len(set(library.handles)) == 2 and all(library.handles)
