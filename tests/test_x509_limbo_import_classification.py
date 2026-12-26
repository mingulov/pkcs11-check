"""Classification meta-tests for x509/test_limbo_import (Phase 5 P1a).

A clean CKR rejection of a Limbo-*valid* cert on raw import is provider-
incompleteness (the module is stricter than required for mere storage) ->
``xfail``, not a hard ``fail``. A non-CKR error still propagates.
"""

from __future__ import annotations

from typing import Any

import pytest
from _pytest.outcomes import XFailed

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_TRUSTED,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases.conftest import TRUSTED_USER_SET_REJECT_RVS
from pkcs11_check.testcases.x509 import test_limbo_import as tli


class _RawSession:
    raw = object()
    sh = 1
    slot_id = 0


def _run(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> None:
    def _raise_import(*_a: Any, **_k: Any) -> tuple[int, list[int]]:
        raise exc

    monkeypatch.setattr(tli, "pem_to_der", lambda _pem: b"der")
    monkeypatch.setattr(tli, "import_cert_raw", _raise_import)
    monkeypatch.setattr(tli, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(tli, "skip_unless_cert_storage", lambda _rs: None)
    tc = {"id": "tc-valid", "peer_certificate": "pem", "expected_result": "SUCCESS"}
    tli.TestLimboCertImport().test_import_peer_cert(tc, _RawSession(), object())


def test_valid_cert_clean_reject_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    exc = CkrAssertionError("CKR_ATTRIBUTE_VALUE_INVALID", int(CKR_ATTRIBUTE_VALUE_INVALID))
    with pytest.raises(XFailed):
        _run(monkeypatch, exc)


def test_non_ckr_error_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="harness bug"):
        _run(monkeypatch, ValueError("harness bug"))


@pytest.mark.parametrize(
    "rv", [*map(int, TRUSTED_USER_SET_REJECT_RVS), int(CKR_USER_NOT_LOGGED_IN), 0x80000010]
)
def test_a_refused_trusted_flag_is_left_out(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    """A vendor code may mean the flag too, so the certificate is tried without it."""
    trusted = []

    def _import(_rs: Any, _der: bytes, *, extra_attrs: dict[Any, Any]) -> int:
        trusted.append(CKA_TRUSTED in extra_attrs)
        if trusted[-1]:
            raise CkrAssertionError("refused", rv)
        return 5

    monkeypatch.setattr(tli, "pem_to_der", lambda _pem: b"der")
    monkeypatch.setattr(tli, "import_cert_raw", _import)
    monkeypatch.setattr(tli, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(tli, "skip_unless_cert_storage", lambda _rs: None)
    looked = []
    monkeypatch.setattr(tli, "left_with_label", lambda *args: looked.append(args[2]) or "")
    tc = {"id": "tc-valid", "trusted_certs": ["pem"]}
    tli.TestLimboCertImport().test_import_trusted_certs(tc, _RawSession(), object())
    assert trusted == [True, False]
    assert looked == [5] * (rv == 0x80000010), "only an unknown code needs a look"
