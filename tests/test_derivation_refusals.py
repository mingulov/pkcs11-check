# ruff: noqa: N802 - the functions of a module
"""The tests for refused derivations, with every mechanism that they have a request for."""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Iterator
from ctypes import POINTER, c_ulong, cast
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_mech_negative
from pkcs11_check.testcases._derivation_refusals import DERIVATIONS
from pkcs11_check.testcases._well_formed import reset_well_formed_cache
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY, get_config
from tests._scripted_objects import Attributes, KeyMakingStore, parse, session, ulong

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
_SIZES = {"DES": {8}, "DES3": {24}, "SEED": {16}}


def _right_types(name: str) -> set[int] | None:
    """The types of a base key that the standard names, or None for every secret key.

    Read from the text of PKCS#11 v3.2 and not from `DERIVATIONS`, so that a wrong row shows.
    """
    if name.endswith("_ENCRYPT_DATA"):  # 6.17
        return {int(_TYPES[name.split("_")[1]])}
    if "_IKE1_" in name or "_IKE2_" in name:  # 6.64.4 to 6.64.6
        return {int(ck.CKK_SHA256_HMAC)}
    if "_HKDF_" in name:  # 6.62.3
        return {_GENERIC, int(ck.CKK_HKDF)}
    if "_IKE_PRF" in name:  # 6.64.3
        return {_GENERIC}
    # 6.39.4, 6.39.5, 6.40.4 and 6.40.5. WTLS takes a "variable length secret key", 6.41.4, and
    # the derivations of key material name no type: 6.39.6, 6.40.6 and 6.40.7.
    return {_GENERIC} if "MASTER_KEY_DERIVE" in name and "WTLS" not in name else None


def _right_sizes(name: str) -> set[int] | None:
    """The sizes of a base key that the standard names, or None for "arbitrary length"."""
    if name.endswith("_ENCRYPT_DATA"):
        return _SIZES.get(name.split("_")[1], {16, 24, 32})
    if "_HKDF_" in name:  # the size of SHA-256
        return {32}
    exact = "MASTER_KEY_DERIVE" in name and "WTLS" not in name and not name.endswith("_DH")
    return {48} if exact else None


class _Module(KeyMakingStore):
    """Right without a fault. A fault leaves out one check, or gives another code for it."""

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self.asked = 0
        #: A wrong type of key that it takes.
        self.takes = 0

    def wrong_type(self, name: str, key: Attributes) -> int:
        return _WRONG_TYPE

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
        if wrong and self.fault != "any type" and kind != self.takes:
            return self.wrong_type(name, key)
        # CKA_DERIVE is about "other keys", 4.8, and CKM_HKDF_DATA makes a data object, 6.62.4.
        denied = key.get(_DERIVE) == b"\0" and name != "CKM_HKDF_DATA"
        if denied and self.fault != "any permission":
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


def _records(mechanism: int, fault: str) -> Iterator[classification.Classification]:
    """One for each bad request. HKDF gets an AES key and a private key."""
    records = classification.get_records()
    both = fault == "any type" and "_HKDF_" in ckm_name(mechanism)
    assert len(records) == (2 if both else 1)
    yield from records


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
    # The bad request, and the right one. HKDF gets an AES key and a private key.
    both = fault == "any type" and "_HKDF_" in ckm_name(mechanism)
    assert module.asked == (3 if both else 2)
    assert not classification.get_records()


@_FAULTS
@_MECHANISMS
def test_each_fault_is_a_failure(mechanism: int, fault: str) -> None:
    _leave_out_what_has_no_rule(mechanism, fault)
    with pytest.raises(pytest.fail.Exception):
        _run(_TESTS[fault], _Module(fault), mechanism)
    policy = fault == "any permission"
    for record in _records(mechanism, fault):
        assert record.reason == ("self_contradiction" if policy else "accepted_invalid")


@_FAULTS
@_MECHANISMS
def test_another_code_is_a_deviation(mechanism: int, fault: str) -> None:
    _leave_out_what_has_no_rule(mechanism, fault)
    with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_ERROR"):
        _run(_TESTS[fault], _Module("other code"), mechanism)
    for record in _records(mechanism, fault):
        assert (record.operation, record.mechanism) == ("C_DeriveKey", ckm_name(mechanism))


@_FAULTS
@_MECHANISMS
def test_a_mechanism_that_refuses_every_request_is_a_deviation(mechanism: int, fault: str) -> None:
    """Its refusal of the bad request would say nothing, and the token does offer the mechanism."""
    _leave_out_what_has_no_rule(mechanism, fault)
    with pytest.raises(pytest.xfail.Exception, match="valid input was .* CKR_FUNCTION_FAILED"):
        _run(_TESTS[fault], _Module("refuses all"), mechanism)
    for record in _records(mechanism, fault):
        assert (record.reason, record.mechanism) == ("not_operational", ckm_name(mechanism))


@pytest.mark.parametrize(
    ("without", "says"),
    [
        ("the mechanism", "CKM_TLS_MASTER_KEY_DERIVE not supported"),
        ("its flag", "the token does not offer C_DeriveKey"),
        ("the function", "C_DeriveKey is not supported by the module"),
    ],
)
def test_what_a_token_does_not_offer_is_a_skip(without: str, says: str) -> None:
    class Without(_Module):
        def C_DeriveKey(self, *_args: Any) -> int:
            missing = ck.CKR_FUNCTION_NOT_SUPPORTED, ck.CKR_MECHANISM_INVALID
            return int(missing[without != "the function"])

    rs = session(Without())
    if without == "the mechanism":
        rs.has_mechanism = lambda *_: False
    if without == "its flag":
        rs.has_mechanism_flag = lambda *_: False
    with pytest.raises(pytest.skip.Exception, match=says):
        _KEY.test_registry_derive_wrong_key_type(rs, _entry(int(ck.CKM_TLS_MASTER_KEY_DERIVE)))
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


@pytest.mark.parametrize("mechanism", [ck.CKM_TLS_PRF, ck.CKM_WTLS_PRF, ck.CKM_HKDF_DATA])
def test_bytes_and_data_are_no_other_key(mechanism: int) -> None:
    with pytest.raises(pytest.skip.Exception, match="it makes no key"):
        _run(_TESTS["any permission"], _Module(), int(mechanism))


def test_a_mechanism_without_a_request_says_so() -> None:
    with pytest.raises(pytest.skip.Exception, match="no request here"):
        _run(_TESTS["any type"], _Module(), int(ck.CKM_PKCS5_PBKD2))


class _SizeFirst(_Module):
    """It looks at the size of a key before the type. No order is given for the two."""

    def wrong_type(self, name: str, key: Attributes) -> int:
        value, right = key.get(int(ck.CKA_VALUE)), _right_sizes(name)
        fits = value is None or right is None or len(value) in right
        return _WRONG_TYPE if fits else int(ck.CKR_KEY_SIZE_RANGE)


@_MECHANISMS
def test_a_module_may_look_at_the_size_first(mechanism: int) -> None:
    """Only the type of the key is wrong, or the size is an answer of its own."""
    _run(_TESTS["any type"], _SizeFirst(), mechanism)
    assert not classification.get_records()


_ANY_LENGTH = (
    ck.CKM_SSL3_MASTER_KEY_DERIVE_DH,
    ck.CKM_TLS_MASTER_KEY_DERIVE_DH,
    ck.CKM_TLS12_MASTER_KEY_DERIVE_DH,
    ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH,
    ck.CKM_IKE2_PRF_PLUS_DERIVE,
    ck.CKM_HKDF_DERIVE,
)


@pytest.mark.parametrize("mechanism", _ANY_LENGTH)
def test_the_size_is_no_answer_if_it_is_right(mechanism: int) -> None:
    """6.39.5 and 6.40.5 take a key of "arbitrary length"."""

    class Size(_Module):
        def wrong_type(self, name: str, key: Attributes) -> int:
            return int(ck.CKR_KEY_SIZE_RANGE)

    with pytest.raises(pytest.xfail.Exception, match="CKR_KEY_SIZE_RANGE"):
        _run(_TESTS["any type"], Size(), int(mechanism))


_KEY_MATERIAL = (
    ck.CKM_SSL3_KEY_AND_MAC_DERIVE,
    ck.CKM_TLS_KEY_AND_MAC_DERIVE,
    ck.CKM_TLS12_KEY_AND_MAC_DERIVE,
    ck.CKM_TLS12_KEY_SAFE_DERIVE,
)


@pytest.mark.parametrize("mechanism", _KEY_MATERIAL)
def test_key_material_comes_from_any_secret_key(mechanism: int) -> None:
    """6.39.6, 6.40.6 and 6.40.7 name no type, so a module may take an AES key."""
    module = _Module()
    module.takes = int(ck.CKK_AES)
    _run(_TESTS["any type"], module, int(mechanism))
    assert not classification.get_records()
    module.takes = _EC
    with pytest.raises(pytest.fail.Exception):
        _run(_TESTS["any type"], module, int(mechanism))


@pytest.mark.parametrize("mechanism", [ck.CKM_HKDF_DERIVE, ck.CKM_HKDF_DATA])
@pytest.mark.parametrize(("takes", "named"), [(ck.CKK_AES, "CKK_AES"), (ck.CKK_EC, "CKK_EC")])
@pytest.mark.parametrize("code", [_WRONG_TYPE, int(ck.CKR_KEY_HANDLE_INVALID)])
def test_hkdf_takes_neither_an_aes_key_nor_a_private_key(
    mechanism: int, takes: int, named: str, code: int
) -> None:
    """6.62.3. A key that is taken comes before a poor code for the other one."""

    class One(_Module):
        def wrong_type(self, name: str, key: Attributes) -> int:
            return code

    module = One()
    module.takes = int(takes)
    with pytest.raises(pytest.fail.Exception, match=f"wrong key type {named}"):
        _run(_TESTS["any type"], module, int(mechanism))


@pytest.mark.parametrize("takes", [0, _EC])
def test_hkdf_is_tested_with_a_private_key_if_there_are_no_aes_keys(takes: int) -> None:
    """The result says that the other key was not tried."""

    class NoAes(_Module):
        def C_CreateObject(self, session: int, template: Any, count: int, out: Any) -> int:
            if parse(template, count)[_KEY_TYPE] == ulong(int(ck.CKK_AES)):
                return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
            return super().C_CreateObject(session, template, count, out)

        def C_GenerateKey(self, sh: int, mechanism: Any, *rest: Any) -> int:
            return int(ck.CKR_MECHANISM_INVALID)

    module = NoAes()
    module.takes = takes
    compliance.clear_notes()
    verdict: Any = (
        pytest.raises(pytest.fail.Exception, match="wrong key type CKK_EC")
        if takes
        else contextlib.nullcontext()
    )
    with verdict:
        _run(_TESTS["any type"], module, int(ck.CKM_HKDF_DERIVE))
    (told,) = compliance.get_notes()
    assert "of the wrong keys, only CKK_EC was tried" in told.description
    assert "CKR_ATTRIBUTE_VALUE_INVALID" in told.description


_HKDF = pytest.mark.parametrize("mechanism", [ck.CKM_HKDF_DERIVE, ck.CKM_HKDF_DATA])
_UNDEFINED = 0x1FF


@_HKDF
@pytest.mark.parametrize(
    "code",
    [
        int(ck.CKR_ATTRIBUTE_VALUE_INVALID),
        int(ck.CKR_FUNCTION_FAILED),
        int(ck.CKR_MECHANISM_INVALID),
        _UNDEFINED,
    ],
)
def test_an_aes_key_that_was_taken_is_a_failure_if_no_pair_can_be_made(
    mechanism: int, code: int
) -> None:
    """Whatever ends the attempt with the private key, the answer for the AES key is judged."""

    class NoPair(_Module):
        def C_GenerateKeyPair(self, *_args: Any) -> int:
            return code

    module = NoPair()
    module.takes = int(ck.CKK_AES)
    with pytest.raises((pytest.fail.Exception, CkrAssertionError)):
        _run(_TESTS["any type"], module, int(mechanism))
    records = classification.get_records()
    assert [r.outcome for r in records if "wrong key type CKK_AES" in str(r.summary)] == ["fail"]


@_HKDF
def test_the_private_key_is_tried_after_an_error_with_the_aes_key(mechanism: int) -> None:
    class NoAes(_Module):
        def C_CreateObject(self, session: int, template: Any, count: int, out: Any) -> int:
            if parse(template, count)[_KEY_TYPE] == ulong(int(ck.CKK_AES)):
                return _UNDEFINED
            return super().C_CreateObject(session, template, count, out)

    module = NoAes()
    module.takes = _EC
    with pytest.raises((pytest.fail.Exception, CkrAssertionError)):
        _run(_TESTS["any type"], module, int(mechanism))
    records = classification.get_records()
    assert [r.outcome for r in records if "wrong key type CKK_EC" in str(r.summary)] == ["fail"]
