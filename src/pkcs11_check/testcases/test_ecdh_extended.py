"""Tests for extended ECDH/EC mechanisms.

Covers CKM_ECDH1_COFACTOR_DERIVE, CKM_ECMQV_DERIVE, CKM_XEDDSA,
and CKM_EC_MONTGOMERY_KEY_PAIR_GEN.
Uses the raw PKCS#11 API via pkcs11_check.raw.

Basic CKM_ECDH1_DERIVE is tested in test_kdf.py.

OASIS PKCS#11 v3.2 spec: elliptic curves.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from pkcs11_check.classification import Classification, classify, raise_for_record, record_as
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import (
    attr_bytes,
    mech_ecdh,
    mech_ulong,
)
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    gen_ec_keypair,
    gen_keypair,
    read_attributes,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKD_NULL,
    CKF_EC_COMPRESS,
    CKF_EC_UNCOMPRESS,
    CKK_AES,
    CKK_EC_MONTGOMERY,
    CKK_GENERIC_SECRET,
    CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
    CKM_ECDH1_COFACTOR_DERIVE,
    CKM_ECDH1_DERIVE,
    CKM_ECMQV_DERIVE,
    CKM_SHA512,
    CKM_XEDDSA,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._ec_export import (
    ConventionalECPoint,
    RawECPointFamily,
    read_conventional_ec_point_or_xfail,
    read_raw_ec_point_or_xfail,
    select_ecdh_point_form,
)
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases.conftest import assert_correct, xfail_if_known_ckr

pytestmark = pytest.mark.keymgmt

# OIDs for Montgomery curves (DER-encoded OID)
_X25519_OID = encode_named_curve_parameters("x25519")
_X448_OID = encode_named_curve_parameters("x448")

# Private key attrs for ECDH: enable derive usage
_PRIV_DERIVE: dict[int, Any] = {CKA_DERIVE: True}

# Shared ECDH derive template: raw shared secret, extractable, session-only
_DERIVE_ATTRS: dict[int, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_GENERIC_SECRET,
    CKA_VALUE_LEN: 32,
    CKA_SENSITIVE: False,
    CKA_EXTRACTABLE: True,
    CKA_TOKEN: False,
}

# AES derive template
_AES_DERIVE_ATTRS: dict[int, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_AES,
    CKA_VALUE_LEN: 32,
    CKA_ENCRYPT: True,
    CKA_DECRYPT: True,
    CKA_SENSITIVE: False,
    CKA_EXTRACTABLE: True,
    CKA_TOKEN: False,
}


_OPERATIONAL_ERROR_CKRS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)


def _p256_point(
    rs: Any,
    handle: int,
    *,
    mechanism: int,
    label: str = "ECDH extended P-256 public key",
) -> bytes:
    """Read a P-256 point and select its wire form for the target mechanism."""
    point = read_conventional_ec_point_or_xfail(
        rs,
        handle,
        ec.SECP256R1(),
        label=label,
    )
    return select_ecdh_point_form(
        point,
        supports_compressed=rs.has_mechanism_flag(mechanism, int(CKF_EC_COMPRESS)),
        supports_uncompressed=rs.has_mechanism_flag(mechanism, int(CKF_EC_UNCOMPRESS)),
    )


def _p256_conventional_point(
    rs: Any,
    handle: int,
    *,
    label: str = "ECDH extended P-256 public key",
) -> ConventionalECPoint:
    """Read one validated P-256 point before selecting per-mechanism wire forms."""
    return read_conventional_ec_point_or_xfail(
        rs,
        handle,
        ec.SECP256R1(),
        label=label,
    )


def _select_p256_point_for_mechanism(
    rs: Any,
    point: ConventionalECPoint,
    mechanism: int,
) -> bytes:
    """Select one validated P-256 point for an exact ECDH mechanism."""
    return select_ecdh_point_form(
        point,
        supports_compressed=rs.has_mechanism_flag(mechanism, int(CKF_EC_COMPRESS)),
        supports_uncompressed=rs.has_mechanism_flag(mechanism, int(CKF_EC_UNCOMPRESS)),
    )


def _read_value(rs: Any, handle: int, *, label: str = "derived CKA_VALUE") -> Any:
    """Read CKA_VALUE while preserving an unavailable-value observation."""
    return attr_or_record(
        read_attributes(rs.raw, rs.sh, handle, [CKA_VALUE]),
        CKA_VALUE,
        inherit_mechanism=False,
        label=label,
        reason="not_operational",
    )


def _read_montgomery_key_type(rs: Any, handle: int, *, label: str) -> Any:
    """Read CKA_KEY_TYPE without hiding an unavailable provider attribute."""
    return attr_or_record(
        read_attributes(rs.raw, rs.sh, handle, [CKA_KEY_TYPE]),
        CKA_KEY_TYPE,
        inherit_mechanism=False,
        label=label,
        reason="not_operational",
    )


def _read_montgomery_point(
    rs: Any,
    handle: int,
    family: RawECPointFamily,
    *,
    label: str,
) -> bytes:
    """Read and validate a raw Montgomery public point for its exact family."""
    return read_raw_ec_point_or_xfail(rs, handle, family, label=label)


def _validate_derived_value(
    value: Any,
    *,
    label: str,
    mechanism: str,
) -> Classification | None:
    """Validate a present derived CKA_VALUE without terminating its caller early."""
    if value is MISSING_ATTRIBUTE:
        return None
    detail: dict[str, Any] = {
        "attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)},
        "length": {"expected": 32, "actual": None},
    }
    if not isinstance(value, bytes):
        detail["type"] = {"expected": "bytes", "actual": type(value).__name__}
        return record_as(
            "wrong_result",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{label}: CKA_VALUE is not bytes",
            detail=detail,
        )

    actual_length = len(value)
    detail["length"] = {"expected": 32, "actual": actual_length}
    if actual_length != 32:
        return record_as(
            "wrong_result",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{label}: CKA_VALUE length is not the requested 32 bytes",
            detail=detail,
        )
    return None


def _raise_first_derived_error(errors: list[Classification | None]) -> None:
    """Raise the first recorded derived-value failure after all values are checked."""
    for error in errors:
        if error is not None:
            raise_for_record(error)


def _read_two_points(
    rs: Any,
    first_handle: int,
    second_handle: int,
    read_point: Callable[[Any, int, str], bytes],
    *,
    label: str,
) -> tuple[bytes, bytes]:
    """Read both independent points before raising either classified outcome."""
    first: bytes | None = None
    second: bytes | None = None
    first_error: BaseException | None = None
    second_error: BaseException | None = None
    try:
        first = read_point(rs, first_handle, f"{label}:first CKA_EC_POINT readback")
    except (pytest.xfail.Exception, pytest.fail.Exception) as exc:
        first_error = exc
    try:
        second = read_point(rs, second_handle, f"{label}:second CKA_EC_POINT readback")
    except (pytest.xfail.Exception, pytest.fail.Exception) as exc:
        second_error = exc

    if first_error is not None and isinstance(first_error, pytest.fail.Exception):
        raise first_error
    if second_error is not None and isinstance(second_error, pytest.fail.Exception):
        raise second_error
    if second_error is not None:
        raise second_error
    if first_error is not None:
        raise first_error
    assert first is not None and second is not None
    return first, second


def _read_montgomery_public_key(
    rs: Any,
    handle: int,
    family: RawECPointFamily,
    *,
    label: str,
) -> bytes:
    """Validate a Montgomery key's type and exact raw public-point family."""
    key_type = _read_montgomery_key_type(
        rs,
        handle,
        label=f"{label}:CKA_KEY_TYPE readback",
    )
    point_error: BaseException | None = None
    point = b""
    try:
        point = _read_montgomery_point(rs, handle, family, label=f"{label}:CKA_EC_POINT readback")
    except (pytest.xfail.Exception, pytest.fail.Exception) as exc:
        point_error = exc

    if key_type is MISSING_ATTRIBUTE:
        if point_error is not None:
            raise point_error
        return point
    assert_correct(
        actual=key_type,
        expected=CKK_EC_MONTGOMERY,
        label=f"{label}:CKA_KEY_TYPE readback",
        operation="C_GetAttributeValue",
        mechanism="CKM_EC_MONTGOMERY_KEY_PAIR_GEN",
        kind="metadata",
    )
    if point_error is not None:
        raise point_error
    return point


def _read_two_montgomery_points(
    rs: Any,
    first_handle: int,
    second_handle: int,
    family: RawECPointFamily,
    *,
    label: str,
) -> tuple[bytes, bytes]:
    """Read both independent raw points, retaining classified outcomes from either."""
    return _read_two_points(
        rs,
        first_handle,
        second_handle,
        lambda current_rs, handle, point_label: _read_montgomery_point(
            current_rs,
            handle,
            family,
            label=point_label,
        ),
        label=label,
    )


def _read_two_p256_points(
    rs: Any,
    first_handle: int,
    second_handle: int,
    *,
    mechanism: int,
    label: str,
) -> tuple[bytes, bytes]:
    """Read both P-256 points and select each for the exact target mechanism."""
    return _read_two_points(
        rs,
        first_handle,
        second_handle,
        lambda current_rs, handle, point_label: _p256_point(
            current_rs,
            handle,
            mechanism=mechanism,
            label=point_label,
        ),
        label=label,
    )


def _gen_ec(rs: Any) -> tuple[int, int]:
    """Generate EC P-256 keypair with derive permission."""
    curve_oid = encode_named_curve_parameters("secp256r1")
    return gen_ec_keypair(rs.raw, rs.sh, curve_oid, private_attrs=_PRIV_DERIVE)


def _gen_ec_pairs(rs: Any, count: int) -> list[tuple[int, int]]:
    """Generate several P-256 pairs and clean up completed pairs on later failure."""
    pairs: list[tuple[int, int]] = []
    try:
        for _ in range(count):
            pairs.append(_gen_ec(rs))
    except (Exception, pytest.xfail.Exception, pytest.fail.Exception):
        for public, private in pairs:
            destroy_quietly(rs.raw, rs.sh, private)
            destroy_quietly(rs.raw, rs.sh, public)
        raise
    return pairs


def _gen_montgomery(
    rs: Any,
    curve_oid: bytes,
    *,
    sign: bool = False,
    derive: bool = True,
) -> tuple[int, int]:
    """Generate a Montgomery curve keypair (X25519/X448) via raw C_GenerateKeyPair."""
    priv_attrs: dict[int, Any] = {
        CKA_SENSITIVE: True,
        CKA_TOKEN: False,
    }
    if derive:
        priv_attrs[CKA_DERIVE] = True
    if sign:
        priv_attrs[CKA_SIGN] = True
    return gen_keypair(
        rs.raw,
        rs.sh,
        CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
        pub_base=[attr_bytes(CKA_EC_PARAMS, curve_oid)],
        priv_base=[],
        public_attrs={CKA_TOKEN: False},
        private_attrs=priv_attrs,
        pub_skip={CKA_EC_PARAMS},
    )


def _gen_montgomery_pairs(
    rs: Any,
    curve_oid: bytes,
    count: int,
) -> list[tuple[int, int]]:
    """Generate several Montgomery pairs and clean up completed pairs on later failure."""
    pairs: list[tuple[int, int]] = []
    try:
        for _ in range(count):
            pairs.append(_gen_montgomery(rs, curve_oid))
    except (Exception, pytest.xfail.Exception, pytest.fail.Exception):
        for public, private in pairs:
            destroy_quietly(rs.raw, rs.sh, private)
            destroy_quietly(rs.raw, rs.sh, public)
        raise
    return pairs


def _ecdh_derive(
    rs: Any,
    priv_key: int,
    peer_point: bytes,
    mechanism: Any,
    attrs: dict[int, Any] | None = None,
) -> int:
    """Derive a key via ECDH using the given mechanism."""
    ecdh_param = mech_ecdh(mechanism, kdf=CKD_NULL, public_data=peer_point)
    return derive_key(
        rs.raw,
        rs.sh,
        priv_key,
        mechanism,
        attrs=attrs or _DERIVE_ATTRS,
        mech_param=ecdh_param,
    )


class TestECDH1CofactorDerive:
    """CKM_ECDH1_COFACTOR_DERIVE - ECDH with cofactor multiplication.

    For secp256r1 (cofactor=1), the result should match CKM_ECDH1_DERIVE.
    Uses the same CK_ECDH1_DERIVE_PARAMS structure as ECDH1_DERIVE.
    """

    def test_cofactor_derive_shared_secret(self, p11_raw_session: Any) -> None:
        """Two parties derive the same shared secret via cofactor ECDH."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDH1_COFACTOR_DERIVE"):
            pytest.skip("CKM_ECDH1_COFACTOR_DERIVE not supported")

        (pub_a, priv_a), (pub_b, priv_b) = _gen_ec_pairs(rs, 2)
        shared_ab = 0
        shared_ba = 0
        try:
            point_a, point_b = _read_two_p256_points(
                rs,
                pub_a,
                pub_b,
                mechanism=CKM_ECDH1_COFACTOR_DERIVE,
                label="CKM_ECDH1_COFACTOR_DERIVE:shared-secret peers",
            )

            shared_ab = _ecdh_derive(rs, priv_a, point_b, CKM_ECDH1_COFACTOR_DERIVE)
            shared_ba = _ecdh_derive(rs, priv_b, point_a, CKM_ECDH1_COFACTOR_DERIVE)
            value_ab = _read_value(
                rs,
                shared_ab,
                label="CKM_ECDH1_COFACTOR_DERIVE:A-to-B derived CKA_VALUE",
            )
            value_ba = _read_value(
                rs,
                shared_ba,
                label="CKM_ECDH1_COFACTOR_DERIVE:B-to-A derived CKA_VALUE",
            )
            _raise_first_derived_error(
                [
                    _validate_derived_value(
                        value_ab,
                        label="CKM_ECDH1_COFACTOR_DERIVE:A-to-B derived CKA_VALUE",
                        mechanism="CKM_ECDH1_COFACTOR_DERIVE",
                    ),
                    _validate_derived_value(
                        value_ba,
                        label="CKM_ECDH1_COFACTOR_DERIVE:B-to-A derived CKA_VALUE",
                        mechanism="CKM_ECDH1_COFACTOR_DERIVE",
                    ),
                ]
            )
            if value_ab is MISSING_ATTRIBUTE:
                return
            if value_ba is MISSING_ATTRIBUTE:
                return
            assert_correct(
                actual=value_ab,
                expected=value_ba,
                label="CKM_ECDH1_COFACTOR_DERIVE:shared-secret agreement (A<->B)",
                operation="C_DeriveKey",
                mechanism="CKM_ECDH1_COFACTOR_DERIVE",
            )
        finally:
            if shared_ab:
                destroy_quietly(rs.raw, rs.sh, shared_ab)
            if shared_ba:
                destroy_quietly(rs.raw, rs.sh, shared_ba)
            destroy_quietly(rs.raw, rs.sh, priv_a)
            destroy_quietly(rs.raw, rs.sh, pub_a)
            destroy_quietly(rs.raw, rs.sh, priv_b)
            destroy_quietly(rs.raw, rs.sh, pub_b)

    def test_cofactor_matches_standard_ecdh(self, p11_raw_session: Any) -> None:
        """For secp256r1 (cofactor=1), cofactor derive == standard derive."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDH1_COFACTOR_DERIVE"):
            pytest.skip("CKM_ECDH1_COFACTOR_DERIVE not supported")
        if not rs.has_mechanism("ECDH1_DERIVE"):
            pytest.skip("CKM_ECDH1_DERIVE not supported")

        (pub_a, priv_a), (pub_b, priv_b) = _gen_ec_pairs(rs, 2)
        shared_standard = 0
        shared_cofactor = 0
        try:
            point_b_conventional = _p256_conventional_point(rs, pub_b)
            point_b_standard = _select_p256_point_for_mechanism(
                rs,
                point_b_conventional,
                CKM_ECDH1_DERIVE,
            )
            point_b_cofactor = _select_p256_point_for_mechanism(
                rs,
                point_b_conventional,
                CKM_ECDH1_COFACTOR_DERIVE,
            )

            shared_standard = _ecdh_derive(
                rs,
                priv_a,
                point_b_standard,
                CKM_ECDH1_DERIVE,
            )
            shared_cofactor = _ecdh_derive(
                rs,
                priv_a,
                point_b_cofactor,
                CKM_ECDH1_COFACTOR_DERIVE,
            )
            # secp256r1 has cofactor=1 so results must match
            value_standard = _read_value(
                rs,
                shared_standard,
                label="CKM_ECDH1_COFACTOR_DERIVE:standard derived CKA_VALUE",
            )
            value_cofactor = _read_value(
                rs,
                shared_cofactor,
                label="CKM_ECDH1_COFACTOR_DERIVE:cofactor derived CKA_VALUE",
            )
            _raise_first_derived_error(
                [
                    _validate_derived_value(
                        value_standard,
                        label="CKM_ECDH1_COFACTOR_DERIVE:standard derived CKA_VALUE",
                        mechanism="CKM_ECDH1_DERIVE",
                    ),
                    _validate_derived_value(
                        value_cofactor,
                        label="CKM_ECDH1_COFACTOR_DERIVE:cofactor derived CKA_VALUE",
                        mechanism="CKM_ECDH1_COFACTOR_DERIVE",
                    ),
                ]
            )
            if value_standard is MISSING_ATTRIBUTE:
                return
            if value_cofactor is MISSING_ATTRIBUTE:
                return
            assert_correct(
                actual=value_standard,
                expected=value_cofactor,
                label="CKM_ECDH1_COFACTOR_DERIVE:matches standard derive (cofactor=1)",
                operation="C_DeriveKey",
                mechanism="CKM_ECDH1_COFACTOR_DERIVE",
            )
        finally:
            if shared_standard:
                destroy_quietly(rs.raw, rs.sh, shared_standard)
            if shared_cofactor:
                destroy_quietly(rs.raw, rs.sh, shared_cofactor)
            destroy_quietly(rs.raw, rs.sh, priv_a)
            destroy_quietly(rs.raw, rs.sh, pub_a)
            destroy_quietly(rs.raw, rs.sh, priv_b)
            destroy_quietly(rs.raw, rs.sh, pub_b)

    def test_cofactor_different_peers_different_secrets(self, p11_raw_session: Any) -> None:
        """Cofactor ECDH with different peers yields different secrets."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDH1_COFACTOR_DERIVE"):
            pytest.skip("CKM_ECDH1_COFACTOR_DERIVE not supported")

        (pub_a, priv_a), (pub_b, priv_b), (pub_c, priv_c) = _gen_ec_pairs(rs, 3)
        shared_ab = 0
        shared_ac = 0
        try:
            point_b, point_c = _read_two_p256_points(
                rs,
                pub_b,
                pub_c,
                mechanism=CKM_ECDH1_COFACTOR_DERIVE,
                label="CKM_ECDH1_COFACTOR_DERIVE:different peer keys",
            )

            shared_ab = _ecdh_derive(rs, priv_a, point_b, CKM_ECDH1_COFACTOR_DERIVE)
            shared_ac = _ecdh_derive(rs, priv_a, point_c, CKM_ECDH1_COFACTOR_DERIVE)
            value_ab = _read_value(
                rs,
                shared_ab,
                label="CKM_ECDH1_COFACTOR_DERIVE:A-to-B derived CKA_VALUE",
            )
            value_ac = _read_value(
                rs,
                shared_ac,
                label="CKM_ECDH1_COFACTOR_DERIVE:A-to-C derived CKA_VALUE",
            )
            _raise_first_derived_error(
                [
                    _validate_derived_value(
                        value_ab,
                        label="CKM_ECDH1_COFACTOR_DERIVE:A-to-B derived CKA_VALUE",
                        mechanism="CKM_ECDH1_COFACTOR_DERIVE",
                    ),
                    _validate_derived_value(
                        value_ac,
                        label="CKM_ECDH1_COFACTOR_DERIVE:A-to-C derived CKA_VALUE",
                        mechanism="CKM_ECDH1_COFACTOR_DERIVE",
                    ),
                ]
            )
            if value_ab is MISSING_ATTRIBUTE:
                return
            if value_ac is MISSING_ATTRIBUTE:
                return
            if value_ab == value_ac:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_ECDH1_COFACTOR_DERIVE:peer dependence",
                    operation="C_DeriveKey",
                    mechanism="CKM_ECDH1_COFACTOR_DERIVE",
                    summary="different peer public keys derived identical secret -- "
                    "secret does not depend on the peer",
                )
        finally:
            if shared_ab:
                destroy_quietly(rs.raw, rs.sh, shared_ab)
            if shared_ac:
                destroy_quietly(rs.raw, rs.sh, shared_ac)
            destroy_quietly(rs.raw, rs.sh, priv_a)
            destroy_quietly(rs.raw, rs.sh, pub_a)
            destroy_quietly(rs.raw, rs.sh, priv_b)
            destroy_quietly(rs.raw, rs.sh, pub_b)
            destroy_quietly(rs.raw, rs.sh, priv_c)
            destroy_quietly(rs.raw, rs.sh, pub_c)

    def test_cofactor_derive_as_aes_key(self, p11_raw_session: Any) -> None:
        """Cofactor ECDH can derive an AES key directly."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDH1_COFACTOR_DERIVE"):
            pytest.skip("CKM_ECDH1_COFACTOR_DERIVE not supported")

        (pub_a, priv_a), (pub_b, priv_b) = _gen_ec_pairs(rs, 2)
        derived = 0
        try:
            point_b = _p256_point(
                rs,
                pub_b,
                mechanism=CKM_ECDH1_COFACTOR_DERIVE,
            )

            try:
                derived = _ecdh_derive(
                    rs,
                    priv_a,
                    point_b,
                    CKM_ECDH1_COFACTOR_DERIVE,
                    attrs=_AES_DERIVE_ATTRS,
                )
            except CkrAssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _OPERATIONAL_ERROR_CKRS,
                    "CKM_ECDH1_COFACTOR_DERIVE advertised but cannot derive AES key",
                )
                raise  # unreachable

            attrs = read_attributes(rs.raw, rs.sh, derived, [CKA_KEY_TYPE, CKA_VALUE])
            key_type = attr_or_record(
                attrs,
                CKA_KEY_TYPE,
                inherit_mechanism=False,
                label="CKM_ECDH1_COFACTOR_DERIVE:derived CKA_KEY_TYPE readback",
                reason="not_operational",
                strict_delivery=True,
            )
            val = attr_or_record(
                attrs,
                CKA_VALUE,
                inherit_mechanism=False,
                label="CKM_ECDH1_COFACTOR_DERIVE:derived CKA_VALUE readback",
                reason="not_operational",
                strict_delivery=True,
            )
            _raise_first_derived_error(
                [
                    _validate_derived_value(
                        val,
                        label="CKM_ECDH1_COFACTOR_DERIVE:derived CKA_VALUE readback",
                        mechanism="CKM_ECDH1_COFACTOR_DERIVE",
                    )
                ]
            )
            if key_type is MISSING_ATTRIBUTE:
                if val is MISSING_ATTRIBUTE:
                    return
            else:
                assert_correct(
                    actual=key_type,
                    expected=CKK_AES,
                    label="CKM_ECDH1_COFACTOR_DERIVE:derived CKA_KEY_TYPE readback",
                    operation="C_GetAttributeValue",
                    mechanism="CKM_ECDH1_COFACTOR_DERIVE",
                    kind="metadata",
                )
            if val is MISSING_ATTRIBUTE:
                return
        finally:
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)
            destroy_quietly(rs.raw, rs.sh, priv_a)
            destroy_quietly(rs.raw, rs.sh, pub_a)
            destroy_quietly(rs.raw, rs.sh, priv_b)
            destroy_quietly(rs.raw, rs.sh, pub_b)


class TestECMQVDerive:
    """CKM_ECMQV_DERIVE - EC Menter-Qu-Vanstone key agreement.

    Requires two keypairs per party (static + ephemeral).
    Very rarely supported by PKCS#11 modules.
    """

    def test_ecmqv_mechanism_listed(self, p11_raw_session: Any) -> None:
        """Check if CKM_ECMQV_DERIVE is in the mechanism list."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECMQV_DERIVE"):
            pytest.skip("CKM_ECMQV_DERIVE not supported")
        # If we get here, mechanism is listed - that alone is noteworthy

    def test_ecmqv_derive(self, p11_raw_session: Any) -> None:
        """Attempt ECMQV key agreement with two keypairs per party.

        ECMQV requires CK_ECMQV_DERIVE_PARAMS which needs:
        - kdf, shared data, public data (from peer's ephemeral public key),
        - peer's static public key handle, and own ephemeral private key handle.

        This mechanism is extremely rare. The test verifies it at least
        accepts the call or returns a reasonable error.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("ECMQV_DERIVE"):
            pytest.skip("CKM_ECMQV_DERIVE not supported")

        # ECMQV requires complex params (CK_ECMQV_DERIVE_PARAMS) not easily
        # constructible. We verify the mechanism is listed but expect the derive
        # call to fail with a parameter error since we pass ECDH1 params.
        (pub_a_static, priv_a_static), (pub_b_static, priv_b_static) = _gen_ec_pairs(rs, 2)
        shared = 0
        try:
            # ECMQV deliberately receives an ECDH1 parameter structure below;
            # point preparation may honor ECMQV's own advertised form flags, but
            # this remains a malformed-parameter negative probe, never positive
            # ECMQV evidence.
            point_b = _p256_point(
                rs,
                pub_b_static,
                mechanism=CKM_ECMQV_DERIVE,
            )

            # Attempt derive - expect failure due to missing ECMQV param support
            try:
                shared = _ecdh_derive(
                    rs,
                    priv_a_static,
                    point_b,
                    CKM_ECMQV_DERIVE,
                )
            except CkrAssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _OPERATIONAL_ERROR_CKRS,
                    "CKM_ECMQV_DERIVE advertised but wrong parameter structure is not operational",
                )
                raise
            else:
                # Unlikely to succeed, but if it does, verify and clean up
                val = _read_value(
                    rs,
                    shared,
                    label="CKM_ECMQV_DERIVE:derived CKA_VALUE",
                )
                _raise_first_derived_error(
                    [
                        _validate_derived_value(
                            val,
                            label="CKM_ECMQV_DERIVE:derived CKA_VALUE",
                            mechanism="CKM_ECMQV_DERIVE",
                        )
                    ]
                )
                if val is MISSING_ATTRIBUTE:
                    return
        finally:
            if shared:
                destroy_quietly(rs.raw, rs.sh, shared)
            destroy_quietly(rs.raw, rs.sh, priv_a_static)
            destroy_quietly(rs.raw, rs.sh, pub_a_static)
            destroy_quietly(rs.raw, rs.sh, priv_b_static)
            destroy_quietly(rs.raw, rs.sh, pub_b_static)


class TestXEdDSA:
    """CKM_XEDDSA - XEdDSA sign/verify on Montgomery curve keys.

    Uses X25519 (Montgomery) keys for EdDSA-compatible signing.
    Very rarely supported.
    """

    def test_xeddsa_sign_verify(self, p11_raw_session: Any) -> None:
        """Sign and verify using XEdDSA on a Montgomery (X25519) key."""
        rs = p11_raw_session
        if not rs.has_mechanism("XEDDSA"):
            pytest.skip("CKM_XEDDSA not supported")
        if not rs.has_mechanism("EC_MONTGOMERY_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_MONTGOMERY_KEY_PAIR_GEN not supported for XEdDSA keygen")

        try:
            pub, priv = _gen_montgomery(rs, _X25519_OID, sign=True, derive=False)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _OPERATIONAL_ERROR_CKRS,
                "CKM_EC_MONTGOMERY_KEY_PAIR_GEN advertised but XEdDSA keygen is not operational",
            )
            raise  # unreachable

        try:
            data = b"XEdDSA test message for signing"
            # XEdDSA param is the hash identifier; Table 76 lists defined
            # hashes (0x270 = SHA-512) and zero is not one of them.
            xeddsa_param = mech_ulong(CKM_XEDDSA, CKM_SHA512)
            try:
                sig = sign_single(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_XEDDSA,
                    data,
                    mech_param=xeddsa_param,
                )
            except CkrAssertionError as exc:
                xfail_if_known_ckr(
                    exc, _OPERATIONAL_ERROR_CKRS, "XEdDSA sign advertised but not operational"
                )
                raise
            assert len(sig) > 0
            # Verify the just-produced signature with the same key.
            xeddsa_v = mech_ulong(CKM_XEDDSA, CKM_SHA512)
            try:
                result = verify_single(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKM_XEDDSA,
                    data,
                    sig,
                    mech_param=xeddsa_v,
                )
            except CkrAssertionError as exc:
                # A clean reject of the verify op is advertised-but-not-operational
                # -> xfail; a non-CKR error propagates.
                xfail_if_known_ckr(
                    exc, _OPERATIONAL_ERROR_CKRS, "XEdDSA verify advertised but not operational"
                )
                raise
            # Phase 6 P2: the module's own signature failing to verify with its
            # own key is a self-contradiction (crypto-correctness break) -> fail,
            # never swallowed as xfail.
            assert result is True, (
                "XEdDSA self-roundtrip: the module's own signature did not verify "
                "with its own public key"
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, pub)

    def test_xeddsa_bad_signature_rejected(self, p11_raw_session: Any) -> None:
        """XEdDSA verify rejects a corrupted signature."""
        rs = p11_raw_session
        if not rs.has_mechanism("XEDDSA"):
            pytest.skip("CKM_XEDDSA not supported")
        if not rs.has_mechanism("EC_MONTGOMERY_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_MONTGOMERY_KEY_PAIR_GEN not supported for XEdDSA keygen")

        try:
            pub, priv = _gen_montgomery(rs, _X25519_OID, sign=True, derive=False)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _OPERATIONAL_ERROR_CKRS,
                "CKM_EC_MONTGOMERY_KEY_PAIR_GEN advertised but XEdDSA keygen is not operational",
            )
            raise  # unreachable

        try:
            data = b"XEdDSA bad signature test"
            xeddsa_param = mech_ulong(CKM_XEDDSA, CKM_SHA512)
            try:
                sig = sign_single(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_XEDDSA,
                    data,
                    mech_param=xeddsa_param,
                )
            except CkrAssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _OPERATIONAL_ERROR_CKRS,
                    "CKM_XEDDSA advertised but sign is not operational",
                )
                raise
            else:
                # Corrupt the signature
                bad_sig_arr = bytearray(sig)
                bad_sig_arr[0] ^= 0xFF
                bad_sig = bytes(bad_sig_arr)

                xeddsa_v = mech_ulong(CKM_XEDDSA, CKM_SHA512)
                with vendor_code_xfails("a changed signature", mechanism="CKM_XEDDSA"):
                    result = verify_single(
                        rs.raw,
                        rs.sh,
                        pub,
                        CKM_XEDDSA,
                        data,
                        bad_sig,
                        mech_param=xeddsa_v,
                    )
                require_rejected(
                    result,
                    what="a changed signature",
                    mechanism="CKM_XEDDSA",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, pub)


class TestECMontgomeryKeyPairGen:
    """CKM_EC_MONTGOMERY_KEY_PAIR_GEN - Generate Montgomery curve keypairs.

    Tests X25519 and X448 key generation and ECDH derivation.
    """

    def test_x25519_keygen(self, p11_raw_session: Any) -> None:
        """Generate an X25519 keypair via EC_MONTGOMERY_KEY_PAIR_GEN."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_MONTGOMERY_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_MONTGOMERY_KEY_PAIR_GEN not supported")

        try:
            pub, priv = _gen_montgomery(rs, _X25519_OID)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _OPERATIONAL_ERROR_CKRS,
                "CKM_EC_MONTGOMERY_KEY_PAIR_GEN advertised but X25519 keygen is not operational",
            )
            raise  # unreachable

        try:
            _read_montgomery_public_key(
                rs,
                pub,
                RawECPointFamily.X25519,
                label="CKM_EC_MONTGOMERY_KEY_PAIR_GEN:X25519",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, pub)

    def test_x448_keygen(self, p11_raw_session: Any) -> None:
        """Generate an X448 keypair via EC_MONTGOMERY_KEY_PAIR_GEN."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_MONTGOMERY_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_MONTGOMERY_KEY_PAIR_GEN not supported")

        try:
            pub, priv = _gen_montgomery(rs, _X448_OID)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _OPERATIONAL_ERROR_CKRS,
                "CKM_EC_MONTGOMERY_KEY_PAIR_GEN advertised but X448 keygen is not operational",
            )
            raise

        try:
            _read_montgomery_public_key(
                rs,
                pub,
                RawECPointFamily.X448,
                label="CKM_EC_MONTGOMERY_KEY_PAIR_GEN:X448",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, pub)

    def test_x25519_two_keypairs_differ(self, p11_raw_session: Any) -> None:
        """Two independently generated X25519 keypairs have different public keys."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_MONTGOMERY_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_MONTGOMERY_KEY_PAIR_GEN not supported")

        try:
            (pub_a, priv_a), (pub_b, priv_b) = _gen_montgomery_pairs(rs, _X25519_OID, 2)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _OPERATIONAL_ERROR_CKRS,
                "CKM_EC_MONTGOMERY_KEY_PAIR_GEN advertised but X25519 keygen is not operational",
            )
            raise  # unreachable

        try:
            point_a, point_b = _read_two_montgomery_points(
                rs,
                pub_a,
                pub_b,
                RawECPointFamily.X25519,
                label="CKM_EC_MONTGOMERY_KEY_PAIR_GEN:X25519 keypair uniqueness",
            )
            if point_a == point_b:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_EC_MONTGOMERY_KEY_PAIR_GEN:X25519 keypair uniqueness",
                    operation="C_GenerateKeyPair",
                    mechanism="CKM_EC_MONTGOMERY_KEY_PAIR_GEN",
                    summary="two independent X25519 keygens produced identical public "
                    "points -- keygen entropy failure",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, priv_a)
            destroy_quietly(rs.raw, rs.sh, pub_a)
            destroy_quietly(rs.raw, rs.sh, priv_b)
            destroy_quietly(rs.raw, rs.sh, pub_b)

    def test_x25519_ecdh_derive(self, p11_raw_session: Any) -> None:
        """X25519 keys can perform ECDH key agreement."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_MONTGOMERY_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_MONTGOMERY_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("ECDH1_DERIVE"):
            pytest.skip("CKM_ECDH1_DERIVE not supported")

        try:
            (pub_a, priv_a), (pub_b, priv_b) = _gen_montgomery_pairs(rs, _X25519_OID, 2)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _OPERATIONAL_ERROR_CKRS,
                "CKM_EC_MONTGOMERY_KEY_PAIR_GEN advertised but X25519 keygen is not operational",
            )
            raise  # unreachable

        shared_ab = 0
        shared_ba = 0
        try:
            point_a, point_b = _read_two_montgomery_points(
                rs,
                pub_a,
                pub_b,
                RawECPointFamily.X25519,
                label="CKM_ECDH1_DERIVE:X25519 derive peers",
            )

            shared_ab = _ecdh_derive(rs, priv_a, point_b, CKM_ECDH1_DERIVE)
            shared_ba = _ecdh_derive(rs, priv_b, point_a, CKM_ECDH1_DERIVE)

            val_ab = _read_value(
                rs,
                shared_ab,
                label="CKM_ECDH1_DERIVE:X25519 A-to-B derived CKA_VALUE",
            )
            val_ba = _read_value(
                rs,
                shared_ba,
                label="CKM_ECDH1_DERIVE:X25519 B-to-A derived CKA_VALUE",
            )
            _raise_first_derived_error(
                [
                    _validate_derived_value(
                        val_ab,
                        label="CKM_ECDH1_DERIVE:X25519 A-to-B derived CKA_VALUE",
                        mechanism="CKM_ECDH1_DERIVE",
                    ),
                    _validate_derived_value(
                        val_ba,
                        label="CKM_ECDH1_DERIVE:X25519 B-to-A derived CKA_VALUE",
                        mechanism="CKM_ECDH1_DERIVE",
                    ),
                ]
            )
            if val_ab is MISSING_ATTRIBUTE:
                return
            if val_ba is MISSING_ATTRIBUTE:
                return
            assert_correct(
                actual=val_ab,
                expected=val_ba,
                label="CKM_ECDH1_DERIVE:X25519 shared-secret agreement (A<->B)",
                operation="C_DeriveKey",
                mechanism="CKM_ECDH1_DERIVE",
            )
        finally:
            if shared_ab:
                destroy_quietly(rs.raw, rs.sh, shared_ab)
            if shared_ba:
                destroy_quietly(rs.raw, rs.sh, shared_ba)
            destroy_quietly(rs.raw, rs.sh, priv_a)
            destroy_quietly(rs.raw, rs.sh, pub_a)
            destroy_quietly(rs.raw, rs.sh, priv_b)
            destroy_quietly(rs.raw, rs.sh, pub_b)
