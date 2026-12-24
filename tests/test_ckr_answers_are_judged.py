"""The ckr tests judge the code that a module answers, not only that it answered."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKM_SHA256,
    CKR_ARGUMENTS_BAD,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
)
from pkcs11_check.testcases._probes import (
    ckr_destructive,
    ckr_general,
    ckr_raw_state,
    ckr_universal,
)
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.ckr import (
    test_ckr_destructive,
    test_ckr_general,
    test_ckr_null_params,
    test_ckr_raw_state,
    test_ckr_universal,
)

UNDEFINED = 0x1234
VENDOR = 0x80000001
CONFIG = SimpleNamespace(module="module.so", slot=0, pin=None, interface="auto")


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    clear_notes()
    yield
    classification.clear()
    clear_notes()


def _verdict(test: Callable[[], None]) -> str:
    try:
        test()
    except pytest.skip.Exception:
        return "skip"
    except pytest.xfail.Exception:
        return "xfail"
    except pytest.fail.Exception:
        return "fail"
    return "pass"


def _prints(monkeypatch: pytest.MonkeyPatch, module: Any, stdout: str) -> None:
    result = ProbeResult(0, stdout, "")
    monkeypatch.setattr(module, "run_probe", lambda *_args, **_kwargs: result)


class _Answers:
    """The functions of a module that gives these answers, one after the other."""

    def __init__(self, *answers: int) -> None:
        self.answers = list(answers)
        self.calls: list[str] = []

    def __call__(self, name: str, *_args: Any) -> int:
        self.calls.append(name)
        return self.answers.pop(0) if self.answers else int(CKR_OK)


@pytest.mark.parametrize(
    ("rv", "verdict"),
    [
        (int(CKR_CRYPTOKI_ALREADY_INITIALIZED), "pass"),
        (int(CKR_OK), "xfail"),
        (int(CKR_GENERAL_ERROR), "xfail"),
        (VENDOR, "xfail"),
        (UNDEFINED, "fail"),
    ],
)
def test_second_initialize(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], rv: int, verdict: str
) -> None:
    ckr_general._double_initialize(_Answers(0, rv))
    _prints(monkeypatch, test_ckr_general, capsys.readouterr().out)

    test = test_ckr_general.TestInitializeErrors().test_double_initialize
    assert _verdict(lambda: test(CONFIG)) == verdict


@pytest.mark.parametrize(
    ("rv", "verdict"),
    [
        (int(CKR_CRYPTOKI_NOT_INITIALIZED), "pass"),
        (int(CKR_OK), "xfail"),
        (int(CKR_GENERAL_ERROR), "xfail"),
        (VENDOR, "xfail"),
        (UNDEFINED, "fail"),
    ],
)
def test_finalize_without_initialize(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], rv: int, verdict: str
) -> None:
    ckr_general._finalize_not_initialized(_Answers(0, 0, rv))
    _prints(monkeypatch, test_ckr_general, capsys.readouterr().out)

    test = test_ckr_general.TestInitializeErrors().test_finalize_not_initialized
    assert _verdict(lambda: test(CONFIG)) == verdict


@pytest.mark.parametrize(("rv", "verdict"), [(int(CKR_GENERAL_ERROR), "xfail"), (0x1234, "fail")])
@pytest.mark.parametrize("before", [(), (0,)])
def test_refused_preparation_is_named(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    before: tuple[int, ...],
    rv: int,
    verdict: str,
) -> None:
    """The first C_Initialize or C_Finalize was refused, so the call under test never ran."""
    module = _Answers(*before, rv)
    ckr_general._finalize_not_initialized(module)
    _prints(monkeypatch, test_ckr_general, capsys.readouterr().out)

    test = test_ckr_general.TestInitializeErrors().test_finalize_not_initialized
    assert _verdict(lambda: test(CONFIG)) == verdict
    refused = "C_Finalize" if before else "C_Initialize"
    assert classification.get_records()[-1].operation == refused


@pytest.mark.parametrize(
    ("printed", "verdict"),
    [
        (f"0x{int(CKR_OK):08x}", "pass"),
        ("NO_METHOD", "pass"),
        (f"0x{int(CKR_FUNCTION_NOT_SUPPORTED):08x}", "pass"),
        (f"0x{int(CKR_GENERAL_ERROR):08x}", "xfail"),
        (f"0x{UNDEFINED:08x}", "fail"),
    ],
)
def test_interface_list(monkeypatch: pytest.MonkeyPatch, printed: str, verdict: str) -> None:
    _prints(monkeypatch, test_ckr_general, f"CKR:{printed}\nOK\n")

    test = test_ckr_general.TestInitializeErrors().test_get_interface_list
    assert _verdict(lambda: test(CONFIG)) == verdict


NULL_TESTS = [
    test_ckr_null_params.TestNullParameters().test_get_info_null,
    test_ckr_null_params.TestNullParameters().test_get_slot_list_null_count,
    test_ckr_null_params.TestNullParameters().test_open_session_null_handle,
]


@pytest.mark.parametrize("test", NULL_TESTS)
@pytest.mark.parametrize(
    ("rv", "verdict", "notes"),
    [
        (int(CKR_ARGUMENTS_BAD), "pass", 0),
        (int(CKR_OK), "pass", 1),
        (int(CKR_GENERAL_ERROR), "xfail", 0),
        (VENDOR, "xfail", 0),
        (UNDEFINED, "fail", 0),
    ],
)
def test_null_argument(
    monkeypatch: pytest.MonkeyPatch,
    test: Callable[[Any], None],
    rv: int,
    verdict: str,
    notes: int,
) -> None:
    _prints(monkeypatch, test_ckr_null_params, f"CKR:0x{rv:08x}\n")

    assert _verdict(lambda: test(CONFIG)) == verdict
    assert len(get_notes()) == notes


def test_null_argument_of_a_function_that_is_not_exported(monkeypatch: pytest.MonkeyPatch) -> None:
    _prints(monkeypatch, test_ckr_null_params, "CKR:0x00000000:not_exported\n")

    assert _verdict(lambda: NULL_TESTS[2](CONFIG)) == "skip"
    assert not get_notes()


@pytest.mark.parametrize(
    ("rv", "has_generator", "verdict"),
    [
        (int(CKR_RANDOM_NO_RNG), False, "skip"),
        (int(CKR_RANDOM_NO_RNG), True, "xfail"),
        (UNDEFINED, False, "fail"),
    ],
)
def test_null_buffer_for_a_generator(
    monkeypatch: pytest.MonkeyPatch, rv: int, has_generator: bool, verdict: str
) -> None:
    _prints(monkeypatch, test_ckr_null_params, f"CKR:0x{rv:08x}\n")
    monkeypatch.setattr(
        "pkcs11_check.testcases._well_formed.token_has_no_generator",
        lambda _where: not has_generator,
    )

    test = test_ckr_null_params.TestNullParameters().test_generate_random_null_buffer
    assert _verdict(lambda: test(CONFIG, object())) == verdict  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("finalize", "rv", "verdict"),
    [
        (0, int(CKR_CRYPTOKI_NOT_INITIALIZED), "pass"),
        (0, int(CKR_OK), "xfail"),
        (0, int(CKR_GENERAL_ERROR), "xfail"),
        (0, UNDEFINED, "fail"),
        (UNDEFINED, int(CKR_CRYPTOKI_NOT_INITIALIZED), "fail"),
    ],
)
def test_slot_list_after_finalize(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    finalize: int,
    rv: int,
    verdict: str,
) -> None:
    raw = SimpleNamespace(C_Finalize=lambda _arg: finalize, C_GetSlotList=lambda *_args: rv)
    ckr_universal._not_initialized(SimpleNamespace(raw=raw), {})  # type: ignore[arg-type]
    _prints(monkeypatch, test_ckr_universal, capsys.readouterr().out)

    test = test_ckr_universal.TestUniversalRealTriggers()
    assert _verdict(lambda: test.test_cryptoki_not_initialized_via_subprocess(CONFIG)) == verdict


@pytest.mark.parametrize(
    ("probe", "printed", "verdict"),
    [
        ("encrypt_then_sign_init", "0x00000000", "pass"),
        ("encrypt_then_sign_init", f"0x{int(CKR_GENERAL_ERROR):08x}", "pass"),
        ("encrypt_then_sign_init", f"0x{VENDOR:08x}", "pass"),
        ("encrypt_then_sign_init", f"0x{UNDEFINED:08x}", "fail"),
        ("double_sign_init", f"0x{int(CKR_GENERAL_ERROR):08x}:first_init_failed", "pass"),
        ("double_sign_init", f"0x{UNDEFINED:08x}:first_init_failed", "fail"),
    ],
)
def test_undefined_code_of_a_start_beside_another_one(
    monkeypatch: pytest.MonkeyPatch, probe: str, printed: str, verdict: str
) -> None:
    _prints(monkeypatch, test_ckr_raw_state, f"CKR:{printed}\nOK\n")

    test = getattr(test_ckr_raw_state.TestOperationActive(), f"test_{probe}")
    assert _verdict(lambda: test(CONFIG)) == verdict


def test_refused_first_digest_is_reported_with_its_code(monkeypatch: pytest.MonkeyPatch) -> None:
    """The common rule judges this error; a bare assertion would hide the function and code."""
    monkeypatch.setattr(ckr_raw_state, "get_mechanism_list", lambda *_args: [int(CKM_SHA256)])
    raw = SimpleNamespace(C_DigestInit=lambda *_args: int(CKR_MECHANISM_INVALID))

    with pytest.raises(CkrAssertionError) as refused:
        ckr_raw_state._double_digest_init(
            SimpleNamespace(raw=raw, sh=1, slot_id=0),  # type: ignore[arg-type]
            1,
        )

    assert refused.value.rv == CKR_MECHANISM_INVALID
    assert refused.value.wanted_ok


def _one_slot(_present: int, slots: Any, count: Any) -> int:
    count._obj.value = 1
    if slots is not None:
        slots[0] = CK_ULONG(7)
    return int(CKR_OK)


@pytest.mark.parametrize("refused", ["C_GetSlotList", "C_OpenSession", "C_Login"])
@pytest.mark.parametrize(("rv", "verdict"), [(int(CKR_GENERAL_ERROR), "xfail"), (0x1234, "fail")])
def test_refused_preparation_of_a_destructive_test(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    refused: str,
    rv: int,
    verdict: str,
) -> None:
    calls: dict[str, Any] = {
        "C_GetSlotList": _one_slot,
        "C_OpenSession": lambda *_args: 0,
        "C_Login": lambda *_args: 0,
    }
    calls[refused] = lambda *_args: rv
    ckr_destructive._run(
        SimpleNamespace(raw=SimpleNamespace(**calls)),  # type: ignore[arg-type]
        {"probe": "init_pin_short_pin"},
    )
    printed = capsys.readouterr().out
    monkeypatch.setattr(
        test_ckr_destructive, "_run_destructive", lambda *_args, **_kwargs: (0, printed, "")
    )

    test = test_ckr_destructive.TestInitPINErrors().test_init_pin_short_pin
    assert _verdict(lambda: test(CONFIG)) == verdict
    assert classification.get_records()[-1].operation == refused
