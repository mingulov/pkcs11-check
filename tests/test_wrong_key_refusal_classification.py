"""An accepted forbidden start is a classified finding; a refusal passes."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CKR_GENERAL_ERROR, CKR_KEY_TYPE_INCONSISTENT, CKR_OK
from pkcs11_check.testcases import test_mech_negative as module
from tests._skip_assert import assert_xfails


def _run(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    monkeypatch.setattr(module, "gen_rsa_keypair_or_xfail", lambda *args: (1, 2))
    monkeypatch.setattr(module, "destroy_quietly", lambda *args: None)
    session: Any = SimpleNamespace(
        sh=1,
        raw=SimpleNamespace(C_SignInit=lambda *args: rv),
        has_mechanism=lambda name: True,
    )
    module.TestWrongKeyType().test_ecdsa_with_rsa_key_rejected(session)


def test_accepted_start_is_recorded_as_accepted_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, CKR_OK)
    (record,) = classification.get_records()
    assert record.reason == "accepted_invalid"
    assert (record.operation, record.mechanism) == ("C_SignInit", "CKM_ECDSA")
    classification.clear()


def test_a_refusal_passes_without_a_record(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    _run(monkeypatch, CKR_KEY_TYPE_INCONSISTENT)
    assert classification.get_records() == []


def test_a_general_error_is_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_xfails(_run, monkeypatch, CKR_GENERAL_ERROR, match="CKR_GENERAL_ERROR")
