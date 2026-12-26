"""Handles in a mechanism parameter that do not count, and keys after a failed derivation.

Some structures have a handle that counts only if another field says so, and some have handles
for output. An application may leave any number there. Each derivation is made with 0 in the
field and with a number that is no object, and gives the same key.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.pack import (
    mech_hkdf,
    mech_ike1_extended_derive,
    mech_ike1_prf_derive,
    mech_ike2_prf_plus_derive,
    mech_ssl3_key_mat,
    mech_tls12_key_mat,
    mech_wtls_key_mat,
    template,
    template_ptr_count,
)
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    import_secret_key,
    pack_attrs,
    told_attribute,
)
from pkcs11_check.raw.rv import (
    NO_REASON_RVS,
    CkrAssertionError,
    expect_rv,
    is_undefined_ckr,
    refusal_name,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKF_DERIVE,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_SHA256_HMAC,
    CKM_HKDF_DERIVE,
    CKM_IKE1_EXTENDED_DERIVE,
    CKM_IKE1_PRF_DERIVE,
    CKM_IKE2_PRF_PLUS_DERIVE,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SSL3_KEY_AND_MAC_DERIVE,
    CKM_TLS12_KEY_AND_MAC_DERIVE,
    CKM_TLS_KEY_AND_MAC_DERIVE,
    CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE,
    CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._left_keys import handle_fields, judge_refused_key_material
from pkcs11_check.testcases.conftest import (
    destroy_returned_handles,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.keymgmt

#: No module has given this number to an object, as far as the tests know.
NO_OBJECT = 0x5A5A5A5A
_SECRET = bytes(range(48))
_CLIENT, _SERVER = b"\x11" * 32, b"\x22" * 32

_READABLE: dict[int, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_GENERIC_SECRET,
    CKA_TOKEN: False,
    CKA_SENSITIVE: False,
    CKA_EXTRACTABLE: True,
}


@dataclass(frozen=True)
class UnusedField:
    """A derivation whose parameter has the handle ``field``, which does not count."""

    mechanism: int
    field: str
    base_type: int
    #: The parameter, with the handle of a second key where the mechanism needs one.
    build: Callable[[int], Any]
    needs_second_key: bool = False


UNUSED_FIELDS = {
    "hkdf-salt-key": UnusedField(
        CKM_HKDF_DERIVE,
        "hSaltKey",
        CKK_GENERIC_SECRET,
        lambda _second: mech_hkdf(CKM_HKDF_DERIVE, hash_mech=CKM_SHA256, salt=b"salt", info=b"i"),
    ),
    "ike1-previous-key": UnusedField(
        CKM_IKE1_PRF_DERIVE,
        "hPrevKey",
        CKK_SHA256_HMAC,
        lambda second: mech_ike1_prf_derive(
            CKM_IKE1_PRF_DERIVE,
            prf_mechanism=CKM_SHA256_HMAC,
            keygxy_handle=second,
            initiator_cookie=b"\xaa" * 8,
            responder_cookie=b"\xbb" * 8,
            key_number=0,
        ),
        needs_second_key=True,
    ),
    "ike1-extended-key": UnusedField(
        CKM_IKE1_EXTENDED_DERIVE,
        "hKeygxy",
        CKK_SHA256_HMAC,
        lambda _second: mech_ike1_extended_derive(
            CKM_IKE1_EXTENDED_DERIVE, prf_mechanism=CKM_SHA256_HMAC, extra_data=b"extra data"
        ),
    ),
    "ike2-seed-key": UnusedField(
        CKM_IKE2_PRF_PLUS_DERIVE,
        "hSeedKey",
        CKK_SHA256_HMAC,
        lambda _second: mech_ike2_prf_plus_derive(
            CKM_IKE2_PRF_PLUS_DERIVE, prf_mechanism=CKM_SHA256_HMAC, seed_data=b"seed data"
        ),
    ),
}


def _wtls(mechanism: int, key_bits: int) -> Any:
    return mech_wtls_key_mat(mechanism, CKM_SHA256, _CLIENT, _SERVER, key_size_bits=key_bits)


#: Mechanisms that return several keys in their parameter, for a key of so many bits.
KEY_MATERIAL: dict[int, Callable[[int], Any]] = {
    CKM_SSL3_KEY_AND_MAC_DERIVE: lambda bits: mech_ssl3_key_mat(
        CKM_SSL3_KEY_AND_MAC_DERIVE, _CLIENT, _SERVER, mac_size_bits=160, key_size_bits=bits
    ),
    CKM_TLS_KEY_AND_MAC_DERIVE: lambda bits: mech_ssl3_key_mat(
        CKM_TLS_KEY_AND_MAC_DERIVE, _CLIENT, _SERVER, mac_size_bits=160, key_size_bits=bits
    ),
    CKM_TLS12_KEY_AND_MAC_DERIVE: lambda bits: mech_tls12_key_mat(
        CKM_TLS12_KEY_AND_MAC_DERIVE,
        _CLIENT,
        _SERVER,
        CKM_SHA256,
        mac_size_bits=256,
        key_size_bits=bits,
    ),
    CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE: lambda bits: _wtls(
        CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE, bits
    ),
    CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE: lambda bits: _wtls(
        CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE, bits
    ),
}
_KEY_MATERIAL_IDS = [ckm_name(mechanism) for mechanism in KEY_MATERIAL]


def _import(rs: Any, key_type: int, value: bytes, label: str) -> int:
    attrs = {CKA_TOKEN: False, CKA_DERIVE: True, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
    try:
        return import_secret_key(rs.raw, rs.sh, key_type, value, attrs=attrs)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(exc, (exc.rv,), f"{label}: import of the base key")
        raise


def judge_same_result(
    derive: Callable[[int], list[Any]], *, field: str, label: str, mechanism: str
) -> None:
    """``derive`` puts a number into ``field``, and gives the values of the derived keys."""
    fields: dict[str, Any] = {
        "label": f"{label}: {field} does not count",
        "operation": "C_DeriveKey",
        "mechanism": mechanism,
    }
    try:
        usual = derive(0)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(exc, (exc.rv,), f"{label}: derivation not operational")
        raise
    try:
        other = derive(NO_OBJECT)
    except CkrAssertionError as exc:
        summary = (
            f"{label}: C_DeriveKey returned {refusal_name(exc.rv)} with an unused number in "
            f"{field}, and CKR_OK with 0. The field does not count in this request"
        )
        if is_undefined_ckr(exc.rv):
            fail_as("self_contradiction", kind="metadata", actual=exc.rv, summary=summary, **fields)
        if exc.rv in NO_REASON_RVS:
            # Not the code of a strict module, and nothing but this field is new.
            fail_as(
                "self_contradiction", kind="lifecycle", actual=exc.rv, summary=summary, **fields
            )
        xfail_as("not_operational", kind="crypto", actual=exc.rv, summary=summary, **fields)
    if None in usual or None in other:
        note(
            f"{label}: the module does not show the values of the derived keys, so it is not "
            f"known whether {field} changes them",
            ComplianceLevel.STANDARD,
            test_id="C_DeriveKey",
        )
        return
    if usual != other:
        fail_as(
            "wrong_result",
            kind="crypto",
            summary=f"{label}: another key with an unused number in {field} than with 0",
            **fields,
        )


def derive_with(rs: Any, case: UnusedField, base: int, second: int, number: int) -> list[Any]:
    """The value of the key that comes with ``number`` in the field that does not count."""
    mechanism = case.build(second)
    setattr(mechanism.params, case.field, number)
    attrs = _READABLE | {CKA_VALUE_LEN: 32}
    key = derive_key(rs.raw, rs.sh, base, case.mechanism, attrs=attrs, mech_param=mechanism)
    try:
        return [told_attribute(rs.raw, rs.sh, key, CKA_VALUE)]
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _derive_material(rs: Any, base: int, mechanism: Any, attrs: Mapping[int, Any]) -> None:
    packed = template(*pack_attrs(attrs))
    rv = rs.raw.C_DeriveKey(rs.sh, mechanism.byref(), base, *template_ptr_count(packed), None)
    expect_rv(rv, CKR_OK, operation="C_DeriveKey", context="C_DeriveKey")


def material_with(rs: Any, base: int, mechanism: Any, number: int) -> list[Any]:
    """The values of the keys, if ``number`` stands in each output handle before the call."""
    out = mechanism.key_mat_out
    for name in handle_fields(out):
        setattr(out, name, number)
    _derive_material(rs, base, mechanism, _READABLE)
    handles = handle_fields(out)
    mine = {name: handle for name, handle in handles.items() if handle not in (0, NO_OBJECT)}
    try:
        values = [told_attribute(rs.raw, rs.sh, handle, CKA_VALUE) for handle in mine.values()]
    finally:
        destroy_returned_handles(rs, *mine.values())
    return [*mine, *values]


class TestUnusedHandleFields:
    @pytest.mark.parametrize("name", UNUSED_FIELDS)
    def test_input_handle(self, p11_raw_session: Any, name: str) -> None:
        """The flag or the type beside the handle says that there is none."""
        rs, case = p11_raw_session, UNUSED_FIELDS[name]
        skip_unless_mechanism_flag(rs, case.mechanism, int(CKF_DERIVE))
        label = ckm_name(case.mechanism)
        base = _import(rs, case.base_type, _SECRET[:32], label)
        second = 0
        try:
            if case.needs_second_key:
                second = _import(rs, CKK_GENERIC_SECRET, _SECRET[16:], label)
            judge_same_result(
                lambda number: derive_with(rs, case, base, second, number),
                field=case.field,
                label=label,
                mechanism=label,
            )
        finally:
            destroy_returned_handles(rs, base, second)

    @pytest.mark.parametrize("mechanism", KEY_MATERIAL, ids=_KEY_MATERIAL_IDS)
    def test_output_handles(self, p11_raw_session: Any, mechanism: int) -> None:
        """What stands in the output structure before the call is no input."""
        rs, label = p11_raw_session, ckm_name(mechanism)
        skip_unless_mechanism_flag(rs, mechanism, int(CKF_DERIVE))
        base = _import(rs, CKK_GENERIC_SECRET, _SECRET, label)
        try:
            judge_same_result(
                lambda number: material_with(rs, base, KEY_MATERIAL[mechanism](128), number),
                field="the output handles",
                label=label,
                mechanism=label,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, base)


class TestKeysAfterAFailedDerivation:
    @pytest.mark.parametrize("mechanism", KEY_MATERIAL, ids=_KEY_MATERIAL_IDS)
    def test_key_size_that_does_not_fit(self, p11_raw_session: Any, mechanism: int) -> None:
        """AES has no keys of 40 bits: it is refused, and the MAC keys are not there either."""
        rs, label = p11_raw_session, f"{ckm_name(mechanism)} with an AES key of 40 bits"
        skip_unless_mechanism_flag(rs, mechanism, int(CKF_DERIVE))
        base = _import(rs, CKK_GENERIC_SECRET, _SECRET, label)
        packed = KEY_MATERIAL[mechanism](40)
        attrs = _READABLE | {CKA_KEY_TYPE: CKK_AES}
        try:
            judge_refused_key_material(
                rs,
                lambda: _derive_material(rs, base, packed, attrs),
                packed.key_mat_out,
                (
                    CKR_TEMPLATE_INCONSISTENT,
                    CKR_ATTRIBUTE_VALUE_INVALID,
                    CKR_MECHANISM_PARAM_INVALID,
                    CKR_KEY_SIZE_RANGE,
                ),
                label=label,
                mechanism=ckm_name(mechanism),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, base)
