"""Mechanisms whose output is longer than the data: the length query has to say so.

The other tests know the tag of AES-GCM or the padding of a wrapped key, give the room for it and
never ask. So a module that names too little passed them all.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKK_AES,
    CKM_AES_CBC,
    CKM_AES_GCM,
    CKM_AES_KEY_WRAP_KWP,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import test_mech_encrypt as mech_encrypt
from pkcs11_check.testcases import test_mech_wrap as mech_wrap
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY
from pkcs11_check.testcases.mechanism_selection import AEAD_ROUNDTRIP, select_for_scenario

_BOTH = int(CKF_ENCRYPT) | int(CKF_DECRYPT)


def _entry(mechanism: int, name: str, flags: int = _BOTH) -> MechEntry:
    return MechEntry(
        mech_id=int(mechanism),
        mech_name=name,
        flags=flags,
        min_key_size=16,
        max_key_size=32,
        config=MECHANISM_REGISTRY[int(mechanism)],
    )


class _Module:
    """C_Encrypt and C_WrapKey add ``more`` bytes; a query names ``named`` more than the data."""

    def __init__(self, named: int, *, query_rv: int = CKR_OK, ends: bool = False) -> None:
        self.named, self.query_rv, self.ends = named, int(query_rv), ends
        self.active = False
        self.queries = 0

    def C_EncryptInit(self, *_args: Any) -> int:  # noqa: N802
        self.active = True
        return int(CKR_OK)

    def C_SessionCancel(self, *_args: Any) -> int:  # noqa: N802
        self.active = False
        return int(CKR_OK)

    def _output(self, size: int, more: int, out: Any, length: Any) -> int:
        if out is None:
            self.queries += 1
            length._obj.value = size + self.named
            self.active = self.active and not self.ends
            return self.query_rv
        if not self.active:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        if length._obj.value < size + more:
            length._obj.value = size + self.named
            return int(CKR_BUFFER_TOO_SMALL)
        length._obj.value = size + more
        self.active = False
        return int(CKR_OK)

    def C_Encrypt(self, _sh: int, _data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        return self._output(size, 16, out, length)

    def C_WrapKey(self, *args: Any) -> int:  # noqa: N802
        self.active = True
        return self._output(16, 8, *args[-2:])


def _encrypt(monkeypatch: pytest.MonkeyPatch, module: _Module) -> None:
    monkeypatch.setattr(mech_encrypt, "generate_key_for_encrypt", lambda *_a: (1, None))
    monkeypatch.setattr(mech_encrypt, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda _name: True)
    test = mech_encrypt.TestMechEncryptLengthQuery().test_query_names_enough
    test(rs, _entry(CKM_AES_GCM, "AES_GCM"))


def _wrap(monkeypatch: pytest.MonkeyPatch, module: _Module) -> None:
    monkeypatch.setattr(mech_wrap, "_build_aes_wrap_key", lambda *_a: 1)
    monkeypatch.setattr(mech_wrap, "_build_target_aes_key", lambda *_a: 2)
    monkeypatch.setattr(mech_wrap, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(
        raw=module,
        sh=1,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda *_a: True,
        mechanisms={"AES_KEY_WRAP_KWP"},
    )
    mech_wrap.TestKwpLengthQuery().test_query_names_enough(rs)


_RUNS = pytest.mark.parametrize(
    ("run", "function", "size", "more"),
    [(_encrypt, "C_Encrypt", 32, 16), (_wrap, "C_WrapKey", 16, 8)],
    ids=["encrypt", "wrap"],
)


@_RUNS
@pytest.mark.parametrize("above", [0, 16, 64])
def test_a_length_that_is_enough_passes(
    monkeypatch: pytest.MonkeyPatch, run: Any, function: str, size: int, more: int, above: int
) -> None:
    module = _Module(more + above)
    run(monkeypatch, module)
    assert module.queries == 1
    assert classification.get_records() == []


@_RUNS
def test_a_length_without_the_addition_fails(
    monkeypatch: pytest.MonkeyPatch, run: Any, function: str, size: int, more: int
) -> None:
    with pytest.raises(pytest.fail.Exception, match=f"needs {size + more} bytes"):
        run(monkeypatch, _Module(0))
    record = classification.get_records()[-1]
    assert (record.reason, record.outcome) == ("self_contradiction", "fail")
    assert record.operation == function
    assert f"is {size}, but" in str(record.summary)


@pytest.mark.parametrize("rv", [CKR_FUNCTION_FAILED, CKR_DEVICE_ERROR])
def test_a_refused_query_is_not_a_wrong_length(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    with pytest.raises((pytest.xfail.Exception, AssertionError)):
        _encrypt(monkeypatch, _Module(16, query_rv=rv))
    assert all(each.reason != "self_contradiction" for each in classification.get_records())


def test_an_operation_that_the_query_ended_is_no_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception, AssertionError)):
        _encrypt(monkeypatch, _Module(16, ends=True))


def test_only_mechanisms_with_a_tag_are_selected() -> None:
    assert select_for_scenario(_entry(CKM_AES_GCM, "AES_GCM"), AEAD_ROUNDTRIP).selected
    assert not select_for_scenario(_entry(CKM_AES_GCM, "AES_GCM", 0), AEAD_ROUNDTRIP).selected
    decision = select_for_scenario(_entry(CKM_AES_CBC, "AES_CBC"), AEAD_ROUNDTRIP)
    assert not decision.selected
    assert [each.code for each in decision.reasons] == ["no_authentication_tag"]


def test_the_registry_has_the_mechanisms() -> None:
    assert MECHANISM_REGISTRY[int(CKM_AES_KEY_WRAP_KWP)].key_type == CKK_AES
    assert sum(config.auth_tag_included for config in MECHANISM_REGISTRY.values()) >= 4
