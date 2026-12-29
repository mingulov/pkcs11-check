"""The tests of the end of a module: a crash is never OK, and every step has to work."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_subprocess_safety as subject
from pkcs11_check.testcases._probes import subprocess_safety as probe
from pkcs11_check.testcases._probes.session import ProbeContext
from tests.test_unnamed_refusals import outcome

_CLOSED = int(ck.CKR_CRYPTOKI_NOT_INITIALIZED)
_REFUSED = int(ck.CKR_FUNCTION_FAILED)
_UNDEFINED = 0x00123456


class Module:
    """``codes`` answer the start, the end and the second start; ``after`` a call at the end."""

    def __init__(self, codes: tuple[int, ...] = (0, 0, 0), after: int = _CLOSED) -> None:
        self.codes, self.after, self.ended = list(codes), after, False

    def C_Initialize(self, _args: Any) -> int:  # noqa: N802
        self.ended = False
        return self.codes.pop(0)

    def C_Finalize(self, _reserved: Any) -> int:  # noqa: N802
        self.ended = True
        return self.codes.pop(0) if self.codes else 0

    def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:  # noqa: N802
        if self.ended:
            if self.after < 0:
                raise OSError("exception: access violation reading 0x0000000000000008")
            return self.after
        if slots:
            slots[0] = 0
        ctypes.cast(count, ctypes.POINTER(ctypes.c_ulong)).contents.value = 1
        return 0


def _run(module: Module, name: str, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> str:
    def run(*_args: Any, **_options: Any) -> tuple[int, str, str]:
        context = ProbeContext(
            raw=module,  # type: ignore[arg-type]
            sh=None,
            slot_id=0,
            cleanup=lambda: None,
            module_path="",
        )
        try:
            probe._PROBES[name](context, {})
        except OSError as exc:
            return 1, capsys.readouterr().out, f"Traceback\nOSError: {exc}\n"
        return 0, capsys.readouterr().out, ""

    monkeypatch.setattr(subject, "_run_probe", run)
    test = getattr(subject.TestPostFinalize(), f"test_{name}")
    return outcome(lambda: test(SimpleNamespace(module="module", slot=0)))


@pytest.mark.parametrize(
    ("codes", "after", "wanted"),
    [
        ((0, 0), _CLOSED, "pass"),
        ((0, 0), 0, "pass"),  # it starts by itself: another test judges that
        ((0, 0), _UNDEFINED, "fail"),
        ((0, 0), -1, "fail"),  # a crash on Windows
        ((0, _REFUSED), _CLOSED, "xfail"),
    ],
)
def test_a_call_after_the_end(
    codes: tuple[int, ...], after: int, wanted: str, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    module = Module(codes, after)
    assert _run(module, "post_finalize_get_slot_list", monkeypatch, capsys) == wanted


@pytest.mark.parametrize(
    ("codes", "wanted"),
    [
        ((0, 0, 0), "pass"),
        ((0, _REFUSED, int(ck.CKR_CRYPTOKI_ALREADY_INITIALIZED)), "xfail"),
        ((0, 0, _REFUSED), "xfail"),
        ((0, _UNDEFINED, 0), "fail"),
    ],
)
def test_a_second_start(
    codes: tuple[int, ...], wanted: str, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    assert _run(Module(codes), "reinitialize_after_finalize", monkeypatch, capsys) == wanted
