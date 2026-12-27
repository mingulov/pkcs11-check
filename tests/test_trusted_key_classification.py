"""Verdicts of the test that a user cannot make a trusted key, with a scripted module."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKA_KEY_TYPE,
    CKA_TRUSTED,
    CKA_VALUE,
    CKF_LOGIN_REQUIRED,
    CKK_GENERIC_SECRET,
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_USER_NOT_LOGGED_IN,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS,
)
from pkcs11_check.testcases import test_access_levels as access_tests
from tests._scripted_objects import Attributes, ObjectStore, parse, session, ulong
from tests._skip_assert import assert_skips

NO_SKIP_OR_XFAIL = True

_WAYS = {
    "copy": "C_CopyObject",
    "create": "C_CreateObject",
    "unwrap": "C_UnwrapKey",
    "derive": "C_DeriveKey",
    "encapsulate": "C_EncapsulateKey",
    "decapsulate": "C_DecapsulateKey",
}
_TRUSTED = int(CKA_TRUSTED)


class _Module(ObjectStore):
    """``fault`` applies to the key that *operation* makes, not to the setup keys."""

    def __init__(self, fault: str, operation: str, refusal: int = CKR_ATTRIBUTE_READ_ONLY) -> None:
        super().__init__(fault)
        self.operation = operation
        self.refusal = refusal
        self.state = CKS_RW_USER_FUNCTIONS
        self.token_flags = CKF_LOGIN_REQUIRED
        self.derived_from: Attributes = {}

    def C_GetSessionInfo(self, session: int, info: Any) -> int:  # noqa: N802
        info._obj.state = self.state
        return int(CKR_OK)

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = self.token_flags
        return int(CKR_OK)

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
            return int(self.refusal)
        return super().add(attributes, out, operation)

    def C_WrapKey(self, *args: Any) -> int:  # noqa: N802
        if self.fault == "wrap_refused":
            return int(CKR_FUNCTION_FAILED)
        args[-1]._obj.value = 24
        return int(CKR_OK)

    def C_UnwrapKey(self, *args: Any) -> int:  # noqa: N802
        return self.add(parse(args[5], args[6]), args[7], "C_UnwrapKey")

    def C_DeriveKey(self, *args: Any) -> int:  # noqa: N802
        self.derived_from = self.objects[args[2]]
        return self.add(parse(args[3], args[4]), args[5], "C_DeriveKey")

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
        for template, handle in ((args[2:4], args[6]), (args[4:6], args[7])):
            self.add(parse(*template), handle, "C_GenerateKeyPair")
        return int(CKR_OK)

    def C_EncapsulateKey(self, *args: Any) -> int:  # noqa: N802
        if args[5] is None:
            args[6]._obj.value = 1088
            return int(CKR_OK)
        return self.add(parse(args[3], args[4]), args[7], "C_EncapsulateKey")

    def C_DecapsulateKey(self, *args: Any) -> int:  # noqa: N802
        return self.add(parse(args[3], args[4]), args[7], "C_DecapsulateKey")


def _run(fault: str, way: str, module: _Module | None = None, **changes: Any) -> None:
    C.clear()
    module = module or _Module(fault, _WAYS[way])
    rs = session(module)
    vars(rs).update(changes)
    try:
        access_tests.TestTrustedAttribute().test_user_cannot_make_trusted_key(rs, way)
    finally:
        assert not module.objects


@pytest.fixture(autouse=True)
def _operational_keygen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(access_tests, "require_operational_aes_keygen", lambda rs: None)


@pytest.mark.parametrize("way", list(_WAYS))
def test_correct_module_passes(way: str) -> None:
    _run("", way)
    assert not C.get_records()


@pytest.mark.parametrize("way", ["copy", "unwrap", "derive", "encapsulate", "decapsulate"])
def test_missing_function_is_skipped(way: str) -> None:
    assert_skips(_run, "not_supported", way, match="CKA_TRUSTED was not tested .* not supported")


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
    untested = f"CKA_TRUSTED was not tested for {_WAYS[way]}"
    assert (untested in str(record.summary)) == (fault == "control_refused")


def test_unreadable_attribute_is_recorded() -> None:
    _run("attribute_unreadable", "copy")
    (record,) = C.get_records()
    assert record.outcome == "xfail"


def test_refused_wrapping_is_no_verdict_on_unwrapping() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run("wrap_refused", "unwrap")
    (record,) = C.get_records()
    assert record.operation == "C_WrapKey"
    assert "CKA_TRUSTED was not tested for C_UnwrapKey" in str(record.summary)


@pytest.mark.parametrize(
    "refusal",
    [
        CKR_ACTION_PROHIBITED,
        CKR_ATTRIBUTE_READ_ONLY,
        CKR_ATTRIBUTE_TYPE_INVALID,
        CKR_ATTRIBUTE_VALUE_INVALID,
        CKR_TEMPLATE_INCOMPLETE,
        CKR_TEMPLATE_INCONSISTENT,
        CKR_USER_NOT_LOGGED_IN,
    ],
)
def test_every_refusal_of_the_attribute_passes(refusal: int) -> None:
    _run("", "create", _Module("", "C_CreateObject", refusal))
    assert not C.get_records()


def test_hkdf_derives_from_a_generic_secret_of_the_hash_size() -> None:
    module = _Module("", "C_DeriveKey")
    _run("", "derive", module, has_mechanism_flag=lambda name, flag: name == "HKDF_DERIVE")
    assert module.derived_from[int(CKA_KEY_TYPE)] == ulong(CKK_GENERIC_SECRET)
    assert len(module.derived_from[int(CKA_VALUE)]) == 32


@pytest.mark.parametrize(
    ("state", "who"), [(CKS_RW_USER_FUNCTIONS, "USER"), (CKS_RW_PUBLIC_SESSION, "public")]
)
def test_label_names_who_uses_the_session(state: int, who: str) -> None:
    module = _Module("trusted", "C_CreateObject")
    module.state = state
    with pytest.raises(pytest.fail.Exception):
        _run("trusted", "create", module)
    (record,) = C.get_records()
    assert f"from a {who} session" in str(record.label)


@pytest.mark.parametrize(
    ("pin", "state", "flags", "skips"),
    [
        (None, CKS_RW_PUBLIC_SESSION, CKF_LOGIN_REQUIRED, True),
        (None, CKS_RW_PUBLIC_SESSION, 0, False),
        (None, CKS_RW_USER_FUNCTIONS, CKF_LOGIN_REQUIRED, False),
        # With a PIN there was a login, so a refusal is one of the module.
        (b"1234", CKS_RW_PUBLIC_SESSION, CKF_LOGIN_REQUIRED, False),
    ],
)
def test_only_a_missing_pin_skips(pin: bytes | None, state: int, flags: int, skips: bool) -> None:
    module = _Module("", "")
    module.state, module.token_flags = state, flags
    if skips:
        assert_skips(
            access_tests._skip_without_needed_login, session(module), pin, match="needs a login"
        )
    else:
        access_tests._skip_without_needed_login(session(module), pin)


@pytest.mark.parametrize(
    "name",
    [
        "test_user_cannot_set_trusted",
        "test_user_cannot_setattr_trusted",
        "test_user_cannot_make_trusted_key",
        "test_wrap_with_trusted_cannot_be_cleared_once_true",
        "test_wrap_with_trusted_rejects_untrusted",
    ],
)
def test_user_tests_check_the_login_first(name: str) -> None:
    marks = getattr(access_tests.TestTrustedAttribute, name).pytestmark
    assert ("user_login",) in [mark.args for mark in marks if mark.name == "usefixtures"]
