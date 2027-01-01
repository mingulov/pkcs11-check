# ruff: noqa: N802 - the functions of a module
"""The tests for refused derivations, with every mechanism that they have a request for."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from ctypes import POINTER, c_ulong, cast
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.testcases import test_mech_negative
from pkcs11_check.testcases._derivation_refusals import DERIVATIONS
from pkcs11_check.testcases._well_formed import reset_well_formed_cache
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY, get_config
from tests._scripted_objects import KeyMakingStore, parse, session, ulong

_OK, _WRONG_TYPE = int(ck.CKR_OK), int(ck.CKR_KEY_TYPE_INCONSISTENT)
_DENIED, _BAD_PARAMETER = (
    int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED),
    int(ck.CKR_MECHANISM_PARAM_INVALID),
)
_KEY_TYPE, _DERIVE = int(ck.CKA_KEY_TYPE), int(ck.CKA_DERIVE)
_GENERIC, _EC = int(ck.CKK_GENERIC_SECRET), int(ck.CKK_EC)
_TYPES = {
    "ARIA": ck.CKK_ARIA,
    "CAMELLIA": ck.CKK_CAMELLIA,
    "DES": ck.CKK_DES,
    "DES3": ck.CKK_DES3,
    "SEED": ck.CKK_SEED,
    "AES": ck.CKK_AES,
}
_TYPE_OF_GENERATOR = {
    int(config.keygen_mech): int(config.key_type)
    for config in MECHANISM_REGISTRY.values()
    if config.keygen_mech is not None and config.key_type is not None
} | {int(ck.CKM_GENERIC_SECRET_KEY_GEN): _GENERIC}
_FROM_A_GENERIC_SECRET = re.compile(r"(MASTER_KEY_DERIVE|KEY_AND_MAC_DERIVE|KEY_SAFE|IKE_PRF|WTLS)")


def _right_types(name: str) -> set[int] | None:
    """The types of a base key that the standard names, or None for every secret key."""
    if name.endswith("_ENCRYPT_DATA"):
        return {int(_TYPES[name.split("_")[1]])}
    if "_IKE1_" in name or "_IKE2_" in name:
        return {int(ck.CKK_SHA256_HMAC)}
    if "_HKDF_" in name:
        return {_GENERIC, int(ck.CKK_HKDF)}
    return {_GENERIC} if _FROM_A_GENERIC_SECRET.search(name) else None


class _Module(KeyMakingStore):
    """Right without a fault. A fault leaves out one check, or gives another code for it."""

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self.asked = 0

    def C_GenerateKey(self, sh: int, mechanism: Any, template: Any, count: int, out: Any) -> int:
        kind = {_KEY_TYPE: ulong(_TYPE_OF_GENERATOR[mechanism._obj.mechanism])}
        return self.add(kind | parse(template, count), out, "C_GenerateKey")

    def _pair(self, templates: Any, outs: Any) -> int:
        for half in (0, 1):
            made = {_KEY_TYPE: ulong(_EC)} | parse(*templates[2 * half : 2 * half + 2])
            self.add(made, outs[half], "C_GenerateKeyPair")
        return _OK

    def _look(self, mechanism: Any, base: int) -> int:
        name = ckm_name(int(mechanism.mechanism))
        key = self.objects[base]
        kind = c_ulong.from_buffer_copy(key[_KEY_TYPE]).value
        right = _right_types(name)
        wrong = kind == _EC if right is None else kind not in right
        if wrong and self.fault != "any type":
            return _WRONG_TYPE
        if key.get(_DERIVE) == b"\0" and self.fault != "any permission":
            return _DENIED
        needs = MECHANISM_REGISTRY[mechanism.mechanism].param_required
        if needs and not mechanism.pParameter and self.fault != "no parameter":
            return _BAD_PARAMETER
        short = mechanism.pParameter and mechanism.ulParameterLen < 2
        if needs and short and self.fault != "short parameter":
            return _BAD_PARAMETER
        return _OK

    def C_DeriveKey(self, *args: Any) -> int:
        self.asked += 1
        mechanism = args[1]._obj
        rv = int(ck.CKR_FUNCTION_FAILED) if self.fault == "refuses all" else 0
        rv = rv or self._look(mechanism, args[2])
        if rv:
            return int(ck.CKR_DEVICE_ERROR) if self.fault == "other code" else rv
        if args[5]:
            return self.add(parse(*args[3:5]), args[5], "C_DeriveKey")
        self._fill(mechanism)
        return _OK

    def _fill(self, mechanism: Any) -> None:
        """Key material goes to the parameter, and bytes of a PRF have no handle."""
        name = ckm_name(int(mechanism.mechanism))
        if "PRF" in name or not mechanism.ulParameterLen > 1:
            return
        structure = (
            ck.CK_WTLS_KEY_MAT_PARAMS
            if "WTLS" in name
            else ck.CK_TLS12_KEY_MAT_PARAMS
            if "TLS12" in name
            else ck.CK_SSL3_KEY_MAT_PARAMS
        )
        place = structure.from_address(mechanism.pParameter).pReturnedKeyMaterial
        kind = ck.CK_WTLS_KEY_MAT_OUT if "WTLS" in name else ck.CK_SSL3_KEY_MAT_OUT
        out = cast(place, POINTER(kind)).contents
        for field in [each[0] for each in out._fields_ if each[0].startswith("h")]:
            self._next_handle += 1
            self.objects[self._next_handle] = {}
            setattr(out, field, self._next_handle)


def _entry(mechanism: int) -> MechEntry:
    name = ckm_name(mechanism).removeprefix("CKM_")
    return MechEntry(mechanism, name, int(ck.CKF_DERIVE), 0, 0, get_config(mechanism))


_KEY = test_mech_negative.TestWrongKeyType()
_PARAMETER = test_mech_negative.TestBadParameters()
_PERMISSION = test_mech_negative.TestMissingPermission()
type _Test = Callable[[Any, MechEntry], None]
#: Each test, and the fault of a module that it must find.
_TESTS: dict[str, _Test] = {
    "any type": _KEY.test_registry_derive_wrong_key_type,
    "any permission": _PERMISSION.test_registry_derive_without_flag,
    "no parameter": _PARAMETER.test_registry_derive_missing_required_param,
    "short parameter": _PARAMETER.test_registry_derive_malformed_required_param,
}
_MECHANISMS = pytest.mark.parametrize(
    "mechanism", [int(each) for each in DERIVATIONS], ids=[ckm_name(int(m)) for m in DERIVATIONS]
)
_FAULTS = pytest.mark.parametrize("fault", list(_TESTS))


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    for reset in (classification.clear, reset_well_formed_cache):
        reset()
    yield
    for reset in (classification.clear, reset_well_formed_cache):
        reset()


def _run(test: _Test, module: _Module, mechanism: int) -> None:
    try:
        test(session(module), _entry(mechanism))
    finally:
        assert not module.objects  # no key is left


def _leave_out_what_has_no_rule(mechanism: int, fault: str) -> None:
    if "parameter" in fault and not MECHANISM_REGISTRY[mechanism].param_required:
        pytest.skip("it needs no parameter")
    if fault == "any permission" and not DERIVATIONS[mechanism].keys:
        pytest.skip("it makes no key")


@_FAULTS
@_MECHANISMS
def test_a_right_module_passes(mechanism: int, fault: str) -> None:
    _leave_out_what_has_no_rule(mechanism, fault)
    module = _Module()
    _run(_TESTS[fault], module, mechanism)
    assert module.asked == 2  # the bad request, and the right one
    assert not classification.get_records()


@_FAULTS
@_MECHANISMS
def test_each_fault_is_a_failure(mechanism: int, fault: str) -> None:
    _leave_out_what_has_no_rule(mechanism, fault)
    with pytest.raises(pytest.fail.Exception):
        _run(_TESTS[fault], _Module(fault), mechanism)
    (record,) = classification.get_records()
    policy = fault == "any permission"
    assert record.reason == ("self_contradiction" if policy else "accepted_invalid")


@_FAULTS
@_MECHANISMS
def test_another_code_is_a_deviation(mechanism: int, fault: str) -> None:
    _leave_out_what_has_no_rule(mechanism, fault)
    with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_ERROR"):
        _run(_TESTS[fault], _Module("other code"), mechanism)
    (record,) = classification.get_records()
    assert (record.operation, record.mechanism) == ("C_DeriveKey", ckm_name(mechanism))


@_FAULTS
@_MECHANISMS
def test_a_module_that_refuses_every_request_gets_no_verdict(mechanism: int, fault: str) -> None:
    _leave_out_what_has_no_rule(mechanism, fault)
    with pytest.raises(pytest.skip.Exception, match="is refused too, with CKR_FUNCTION_FAILED"):
        _run(_TESTS[fault], _Module("refuses all"), mechanism)
    assert not classification.get_records()


@_FAULTS
def test_a_module_without_open_keys_gets_no_verdict(fault: str) -> None:
    """It neither imports nor generates a secret key that C_GetAttributeValue could read."""

    class Strict(_Module):
        def C_CreateObject(self, *_args: Any) -> int:
            return int(ck.CKR_TEMPLATE_INCONSISTENT)

        C_GenerateKey = C_CreateObject

    with pytest.raises(pytest.skip.Exception, match="was refused.*CKR_TEMPLATE_INCONSISTENT"):
        _run(_TESTS[fault], Strict(), int(ck.CKM_HKDF_DERIVE))
    assert not classification.get_records()


@pytest.mark.parametrize("mechanism", [ck.CKM_TLS_PRF, ck.CKM_WTLS_PRF])
def test_bytes_are_no_other_key(mechanism: int) -> None:
    with pytest.raises(pytest.skip.Exception, match="it makes no key"):
        _run(_TESTS["any permission"], _Module(), int(mechanism))


def test_a_mechanism_without_a_request_says_so() -> None:
    with pytest.raises(pytest.skip.Exception, match="no request here"):
        _run(_TESTS["any type"], _Module(), int(ck.CKM_PKCS5_PBKD2))


def test_the_size_of_a_key_may_be_what_a_module_looks_at_first() -> None:
    """An AES key has never the 48 bytes of a master secret, and no order is given for the two."""

    class SizeFirst(_Module):
        def _look(self, mechanism: Any, base: int) -> int:
            rv = super()._look(mechanism, base)
            return int(ck.CKR_KEY_SIZE_RANGE) if rv == _WRONG_TYPE else rv

    _run(_TESTS["any type"], SizeFirst(), int(ck.CKM_TLS12_KEY_AND_MAC_DERIVE))
    assert not classification.get_records()
    with pytest.raises(pytest.xfail.Exception, match="CKR_KEY_SIZE_RANGE"):
        _run(_TESTS["any type"], SizeFirst(), int(ck.CKM_IKE2_PRF_PLUS_DERIVE))
