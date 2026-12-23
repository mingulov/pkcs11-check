"""Verdict contracts of CKM_CONCATENATE_BASE_AND_KEY with a private key as the second key.

A scripted module that refuses the private key must pass, and one that derives from it must
fail, saying whether the new key holds the private key's value.
"""

from __future__ import annotations

import ctypes
import itertools
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_DERIVE,
    CKA_KEY_TYPE,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_PRIVATE_EXPONENT,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.ckr import test_ckr_object as subject
from tests._skip_assert import assert_skips

_SCALAR = bytes(range(0x40, 0x60))


class _Module:
    """The raw module and the session wrapper (``rs``) in one object."""

    def __init__(
        self, *bugs: str, refusal: int = CKR_KEY_TYPE_INCONSISTENT, flag: bool = True
    ) -> None:
        self.bugs, self.refusal, self.flag = set(bugs), int(refusal), flag
        self.raw, self.sh = self, 1
        self.handles = itertools.count(10)
        self.objects: dict[int, dict[int, bytes]] = {}
        self.private: set[int] = set()
        self.derived: dict[int, str] = {}
        self.asked_derive: list[bool] = []

    def has_mechanism(self, _name: str) -> bool:
        return True

    def has_mechanism_flag(self, _mechanism: Any, _flag: int) -> bool:
        return self.flag

    def _new(self, attrs: dict[int, bytes], out: Any) -> int:
        handle = next(self.handles)
        self.objects[handle] = attrs
        out._obj.value = handle
        return int(CKR_OK)

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        if not count:
            return int(CKR_FUNCTION_FAILED)
        attrs = {
            int(tmpl[i].type): ctypes.string_at(tmpl[i].pValue, tmpl[i].ulValueLen)
            for i in range(count)
        }
        return self._new(attrs, out)

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, _mech: Any, _pub: Any, _n: int, priv: Any, count: int, *out: Any
    ) -> int:
        types = {int(priv[i].type) for i in range(count)}
        self.asked_derive.append(int(CKA_DERIVE) in types)
        if "no_derive_attribute" in self.bugs and int(CKA_DERIVE) in types:
            return int(CKR_TEMPLATE_INCONSISTENT)
        self._new({}, out[0])
        parts = (CKA_VALUE, CKA_PRIVATE_EXPONENT, CKA_PRIME_1, CKA_PRIME_2)
        self._new({int(part): _SCALAR for part in parts}, out[1])
        self.private.add(out[1]._obj.value)
        return int(CKR_OK)

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mech: Any, base: int, tmpl: Any, count: int, out: Any
    ) -> int:
        types = {int(tmpl[i].type) for i in range(count)}
        if int(CKA_KEY_TYPE) in types and int(CKA_VALUE_LEN) not in types:
            return int(
                CKR_TEMPLATE_INCOMPLETE
            )  # v3.2 section 6.43.3: a generic secret has no length
        second = CK_OBJECT_HANDLE.from_address(mech._obj.pParameter).value
        if "derive_broken" in self.bugs:
            return int(CKR_DEVICE_ERROR)
        if second in self.private:
            if not self.bugs & {"leaks", "accepts", "sealed_result"}:
                return self.refusal
            tail = self.objects[second][int(CKA_VALUE)] if "leaks" in self.bugs else bytes(32)
        else:
            tail = self.objects[second][int(CKA_VALUE)]
        value = self.objects[base][int(CKA_VALUE)] + tail
        if "wrong_control" in self.bugs:
            value = value[::-1]
        attrs = {int(CKA_VALUE): value}
        if second in self.private and "sealed_result" in self.bugs:
            attrs = {}
        rv = self._new(attrs, out)
        self.derived[out._obj.value] = "private" if second in self.private else "control"
        return rv

    def C_GetAttributeValue(  # noqa: N802
        self, _sh: int, handle: int, tmpl: Any, _count: int
    ) -> int:
        attr = tmpl._obj if hasattr(tmpl, "_obj") else tmpl[0]
        derived = self.derived.get(handle)
        if derived is not None and f"{derived}_unreadable" in self.bugs:
            return int(CKR_KEY_HANDLE_INVALID)
        value = self.objects[handle].get(int(attr.type))
        if value is None:
            return int(CKR_ATTRIBUTE_SENSITIVE)
        if attr.pValue:
            ctypes.memmove(attr.pValue, value, len(value))
        attr.ulValueLen = len(value)
        return int(CKR_OK)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        del self.objects[handle]
        return int(CKR_OK)


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _run(module: _Module, family: str) -> str:
    method = subject.TestConcatenateSecondKeyClass().test_private_key_as_second_key_is_refused
    try:
        method(module, family)
    except pytest.skip.Exception:
        return "skip"
    except pytest.fail.Exception as exc:
        outcome = "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    else:
        outcome = "pass"
    assert not module.objects
    return outcome


@pytest.mark.parametrize("family", ["ec", "rsa"])
@pytest.mark.parametrize(
    "refusal",
    [CKR_KEY_TYPE_INCONSISTENT, CKR_KEY_HANDLE_INVALID, CKR_MECHANISM_PARAM_INVALID],
)
def test_a_refusal_passes(family: str, refusal: int) -> None:
    assert _run(_Module(refusal=refusal), family) == "pass"


@pytest.mark.parametrize("family", ["ec", "rsa"])
def test_a_module_without_derive_on_private_keys_is_still_probed(family: str) -> None:
    assert _run(_Module("no_derive_attribute", "leaks"), family) == "fail"


@pytest.mark.parametrize("family", ["ec", "rsa"])
@pytest.mark.parametrize(
    ("bug", "leaked"), [("leaks", True), ("accepts", False), ("sealed_result", False)]
)
def test_a_derivation_from_a_private_key_fails(family: str, bug: str, leaked: bool) -> None:
    assert _run(_Module(bug), family) == "fail"
    record = C.get_records()[-1]
    assert record.reason == "accepted_invalid"
    assert record.kind == ("crypto" if leaked else "policy")
    assert ("holds the private key value" in record.label) is leaked


@pytest.mark.parametrize(
    ("bug", "outcome"), [("derive_broken", "xfail"), ("wrong_control", "fail")]
)
def test_the_control_is_judged(bug: str, outcome: str) -> None:
    assert _run(_Module(bug), "ec") == outcome


def test_another_refusal_code_xfails() -> None:
    assert _run(_Module(refusal=CKR_FUNCTION_FAILED), "ec") == "xfail"


def test_skips_without_the_derive_flag() -> None:
    assert_skips(
        subject.TestConcatenateSecondKeyClass().test_private_key_as_second_key_is_refused,
        _Module(flag=False),
        "ec",
        match="lacks required capability",
    )


@pytest.mark.parametrize("family", ["ec", "rsa"])
def test_the_private_key_is_first_asked_to_allow_derivation(family: str) -> None:
    module = _Module()
    assert _run(module, family) == "pass"
    assert module.asked_derive == [True]


@pytest.mark.parametrize("family", ["ec", "rsa"])
def test_a_refused_readback_does_not_turn_success_into_a_refusal(family: str) -> None:
    assert _run(_Module("accepts", "private_unreadable"), family) == "fail"
    assert C.get_records()[-1].reason == "accepted_invalid"


def test_a_refused_control_readback_is_recorded() -> None:
    assert _run(_Module("control_unreadable"), "ec") == "pass"
    strongest = C.strongest_record(C.get_records())
    assert strongest is not None
    assert (strongest.outcome, strongest.operation) == ("xfail", "C_GetAttributeValue")
