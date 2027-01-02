"""CKR_MECHANISM_INVALID for a mechanism that CKA_ALLOWED_MECHANISMS of the key does not name."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_ALLOWED_MECHANISMS,
    CKR_DEVICE_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_INVALID,
)
from pkcs11_check.testcases import _allowed_mechanisms
from pkcs11_check.testcases._block_cipher import AES_ECB
from tests import test_copy_attribute_contract as contract

_RS: Any = SimpleNamespace(raw=object(), sh=1)


@pytest.mark.parametrize(
    ("rv", "works", "shown"),
    [
        (CKR_KEY_FUNCTION_NOT_PERMITTED, False, True),
        (CKR_MECHANISM_INVALID, True, True),
        (CKR_MECHANISM_INVALID, False, False),  # the token has it for no key
        (CKR_DEVICE_ERROR, True, False),
        (None, True, False),
    ],
)
def test_the_list_of_the_key_is_the_reason(
    monkeypatch: pytest.MonkeyPatch, rv: int | None, works: bool, shown: bool
) -> None:
    destroyed: list[int] = []

    def encrypt(*_args: Any, **_more: Any) -> bytes:
        if not works:
            raise CkrAssertionError("", int(CKR_MECHANISM_INVALID), "C_EncryptInit")
        return bytes(16)

    monkeypatch.setattr(_allowed_mechanisms, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(_allowed_mechanisms, "encrypt_single", encrypt)
    monkeypatch.setattr(
        _allowed_mechanisms, "destroy_quietly", lambda _raw, _sh, key: destroyed.append(key)
    )
    assert _allowed_mechanisms.refused_by_the_list(_RS, rv, AES_ECB) is shown
    assert destroyed == ([7] if rv == CKR_MECHANISM_INVALID else [])


class _NamesTheMechanism(contract._CopyFake):
    """A token that answers CKR_MECHANISM_INVALID to a mechanism that the list does not name."""

    def _crypto_key(self, handle: int, mech_id: int, *, op: str) -> tuple[bytes, bytes] | int:
        listed = self.objects[int(handle)].attrs.get(int(CKA_ALLOWED_MECHANISMS))
        if listed is not None and mech_id not in listed:
            return int(CKR_MECHANISM_INVALID)
        return super()._crypto_key(handle, mech_id, op=op)


def _change(operation: str, probe: str, mode: str) -> classification.Classification:
    classification.clear()
    modes: dict[str, Any] = {f"{operation}_mode": mode}
    try:
        contract._qc3b(operation, probe, contract._rs(_NamesTheMechanism(**modes)))
    except (pytest.fail.Exception, pytest.xfail.Exception):
        pass
    return classification.get_records()[-1]


@pytest.mark.parametrize("operation", ["copy", "set"])
def test_a_longer_list_is_ignored_if_the_mechanism_stays_refused(operation: str) -> None:
    record = _change(operation, "allowed_mechanisms_widen", "ignore")
    assert (record.outcome, record.reason) == ("xfail", "honest_deviation")
    assert (record.detail or {}).get("disposition") == "ignored-input", record.summary


@pytest.mark.parametrize("operation", ["copy", "set"])
def test_a_shorter_list_works_if_the_mechanism_is_refused_now(operation: str) -> None:
    record = _change(operation, "allowed_mechanisms_narrow", "apply")
    assert (record.outcome, record.reason) == ("fail", "self_contradiction")
    assert (record.detail or {}).get("disposition") == "forbidden-mutation", record.summary
