"""Verdicts of the test that a user cannot make a trusted key, with a scripted module."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKA_TRUSTED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)
from pkcs11_check.testcases import test_access_levels as access_tests
from tests._scripted_objects import Attributes, ObjectStore, parse, session
from tests._skip_assert import assert_skips

NO_SKIP_OR_XFAIL = True

_WAYS = {
    "copy": "C_CopyObject",
    "create": "C_CreateObject",
    "unwrap": "C_UnwrapKey",
    "derive": "C_DeriveKey",
}
_TRUSTED = int(CKA_TRUSTED)


class _Module(ObjectStore):
    """``fault`` applies to the key that *operation* makes, not to the setup keys."""

    def __init__(self, fault: str, operation: str) -> None:
        super().__init__(fault)
        self.operation = operation

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if operation == self.operation:
            if self.fault == "control_refused":
                return int(CKR_FUNCTION_FAILED)
            if self.fault == "not_supported":
                return int(CKR_FUNCTION_NOT_SUPPORTED)
            if self.fault == "refused_with_other_code" and _TRUSTED in attributes:
                return int(CKR_FUNCTION_FAILED)
            if self.fault == "attribute_dropped" and _TRUSTED in attributes:
                attributes = attributes | {_TRUSTED: b"\0"}
            if self.fault == "attribute_unreadable":
                attributes = {k: v for k, v in attributes.items() if k != _TRUSTED}
            if self.fault == "trusted":
                return super().add(attributes, out, operation)
        if attributes.get(_TRUSTED) == b"\1":
            return int(CKR_ATTRIBUTE_READ_ONLY)
        return super().add(attributes, out, operation)

    def C_WrapKey(self, *args: Any) -> int:  # noqa: N802
        if self.fault == "wrap_refused":
            return int(CKR_FUNCTION_FAILED)
        args[-1]._obj.value = 24
        return int(CKR_OK)

    def C_UnwrapKey(self, *args: Any) -> int:  # noqa: N802
        return self.add(parse(args[5], args[6]), args[7], "C_UnwrapKey")

    def C_DeriveKey(self, *args: Any) -> int:  # noqa: N802
        return self.add(parse(args[3], args[4]), args[5], "C_DeriveKey")


def _run(fault: str, way: str) -> None:
    C.clear()
    module = _Module(fault, _WAYS[way])
    try:
        access_tests.TestTrustedAttribute().test_user_cannot_make_trusted_key(session(module), way)
    finally:
        assert not module.objects


@pytest.fixture(autouse=True)
def _operational_keygen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(access_tests, "require_operational_aes_keygen", lambda rs: None)


@pytest.mark.parametrize("way", list(_WAYS))
def test_correct_module_passes(way: str) -> None:
    _run("", way)
    assert not C.get_records()


@pytest.mark.parametrize("way", ["copy", "unwrap", "derive"])
def test_missing_function_is_skipped(way: str) -> None:
    assert_skips(_run, "not_supported", way, match="is not supported")


@pytest.mark.parametrize("way", list(_WAYS))
@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("trusted", "self_contradiction"),
        ("attribute_dropped", "honest_deviation"),
        ("refused_with_other_code", "nonspec_reject"),
        ("control_refused", "not_operational"),
    ],
)
def test_one_fault(way: str, fault: str, reason: str) -> None:
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        _run(fault, way)
    (record,) = C.get_records()
    assert (record.reason, record.operation) == (reason, _WAYS[way])


def test_unreadable_attribute_is_recorded() -> None:
    _run("attribute_unreadable", "copy")
    (record,) = C.get_records()
    assert record.outcome == "xfail"


def test_refused_wrapping_is_no_verdict_on_unwrapping() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run("wrap_refused", "unwrap")
    (record,) = C.get_records()
    assert record.operation == "C_WrapKey"
