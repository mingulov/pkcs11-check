"""Runtime classification meta-tests for ckr/test_ckr_raw_multipart (Phase 4 N2).

C_*Update/Final without the matching C_*Init must reject with
CKR_OPERATION_NOT_INITIALIZED. The probe runs in a subprocess; previously the
spec CKR was asserted *inside* the child script, so a non-spec clean reject
crashed the child (rc != 0) and was mislabeled as a "Crash". The negative
classification now happens in the parent via ``_classify_multipart_ckr`` over
the printed ``CKR:0x...`` line:

- ``CKR_OK`` (the multipart op ran without init) -> ``fail``,
- ``CKR_OPERATION_NOT_INITIALIZED`` (spec) -> ``pass``,
- any other clean reject code -> ``xfail``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.raw.types_std import (
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import _well_formed
from pkcs11_check.testcases.ckr import test_ckr_raw_multipart as trm
from tests._skip_assert import assert_skips, assert_xfails


def _cfg() -> Any:
    return type("Cfg", (), {"module": "x", "pin": None})()


def _patch(monkeypatch: pytest.MonkeyPatch, rv: int, out: str = "") -> None:
    out = out or f"CKR:0x{int(rv):08x}\nOK"
    monkeypatch.setattr(
        trm,
        "run_probe",
        lambda *_a, **_k: SimpleNamespace(returncode=0, stdout=out, stderr=""),
    )
    monkeypatch.setattr(trm, "assert_ckr_subprocess_ok", lambda *_a, **_k: None)


def test_multipart_accepted_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, int(CKR_OK))
    with pytest.raises(Failed) as ei:
        trm.TestMultipartNotInitialized().test_encrypt_update_no_init(_cfg())
    assert not isinstance(ei.value, XFailed)


def test_multipart_spec_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, int(CKR_OPERATION_NOT_INITIALIZED))
    trm.TestMultipartNotInitialized().test_encrypt_update_no_init(_cfg())


def test_multipart_other_reject_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, int(CKR_FUNCTION_FAILED))
    with pytest.raises(pytest.xfail.Exception):
        trm.TestMultipartNotInitialized().test_encrypt_update_no_init(_cfg())


@pytest.mark.parametrize("worked", [False, True])
def test_a_module_without_the_function_is_skipped(
    monkeypatch: pytest.MonkeyPatch, worked: bool
) -> None:
    """If it worked earlier, the code is only the wrong one for this mistake."""
    accepted = {("C_EncryptUpdate", None)} if worked else set()
    monkeypatch.setattr(_well_formed, "ever_accepted", accepted)
    _patch(monkeypatch, int(CKR_FUNCTION_NOT_SUPPORTED))
    test = trm.TestMultipartNotInitialized().test_encrypt_update_no_init
    if worked:
        assert_xfails(test, _cfg())
    else:
        assert_skips(test, _cfg(), match="C_EncryptUpdate is not supported by the module")


@pytest.mark.parametrize("name", ["digest", "encrypt"])
def test_a_function_that_the_probe_just_used_is_not_missing(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(_well_formed, "ever_accepted", set())
    _patch(monkeypatch, int(CKR_FUNCTION_NOT_SUPPORTED))
    test = getattr(trm.TestUpdateAfterFinal(), f"test_{name}_update_after_final")
    assert_xfails(test, _cfg())


@pytest.mark.parametrize("name", ["Digest", "Encrypt"])
@pytest.mark.parametrize(
    ("step", "rv", "worked", "skipped"),
    [
        ("Update", CKR_FUNCTION_NOT_SUPPORTED, False, True),
        ("Update", CKR_FUNCTION_NOT_SUPPORTED, True, False),
        ("Update", CKR_FUNCTION_FAILED, False, False),
        ("Init", CKR_FUNCTION_NOT_SUPPORTED, False, False),
    ],
)
def test_the_setup_needs_the_function_under_test(
    monkeypatch: pytest.MonkeyPatch, name: str, step: str, rv: int, worked: bool, skipped: bool
) -> None:
    """Only a missing function is a skip: the setup is a right request."""
    accepted = {(f"C_{name}Update", None)} if worked else set()
    monkeypatch.setattr(_well_formed, "ever_accepted", accepted)
    judge = trm.assert_ckr_subprocess_ok
    _patch(monkeypatch, 0, out=f"SETUP_REFUSED:C_{name}{step}:0x{int(rv):x}")
    monkeypatch.setattr(trm, "assert_ckr_subprocess_ok", judge)
    test = getattr(trm.TestUpdateAfterFinal(), f"test_{name.lower()}_update_after_final")
    if skipped:
        assert_skips(test, _cfg(), match=f"C_{name}Update is not supported by the module")
    else:
        assert_xfails(test, _cfg())
