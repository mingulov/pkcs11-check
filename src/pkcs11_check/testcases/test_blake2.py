"""BLAKE2B digest tests - BLAKE2B-160/256/384/512.

Tests PKCS#11 v3.0 BLAKE2B digest mechanisms (unkeyed variant).
Cross-verifies against Python hashlib.blake2b with matching digest_size.

PKCS#11 reference: v3.0 Sec.2.42 (BLAKE2b Message Digesting).
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from ctypes import byref, sizeof, string_at
from typing import Any, NamedTuple, NoReturn

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw.pack import attr_bool, mech_bytes, mech_simple, template
from pkcs11_check.raw.recipes import (
    cut_short,
    derive_key,
    destroy_quietly,
    digest_single,
    import_secret_key,
    read_attributes,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKK_AES,
    CKK_BLAKE2B_160_HMAC,
    CKK_BLAKE2B_256_HMAC,
    CKK_BLAKE2B_384_HMAC,
    CKK_BLAKE2B_512_HMAC,
    CKK_GENERIC_SECRET,
    CKM_BLAKE2B_160,
    CKM_BLAKE2B_160_HMAC,
    CKM_BLAKE2B_160_HMAC_GENERAL,
    CKM_BLAKE2B_160_KEY_DERIVE,
    CKM_BLAKE2B_160_KEY_GEN,
    CKM_BLAKE2B_256,
    CKM_BLAKE2B_256_HMAC,
    CKM_BLAKE2B_256_HMAC_GENERAL,
    CKM_BLAKE2B_256_KEY_DERIVE,
    CKM_BLAKE2B_256_KEY_GEN,
    CKM_BLAKE2B_384,
    CKM_BLAKE2B_384_HMAC,
    CKM_BLAKE2B_384_HMAC_GENERAL,
    CKM_BLAKE2B_384_KEY_DERIVE,
    CKM_BLAKE2B_384_KEY_GEN,
    CKM_BLAKE2B_512,
    CKM_BLAKE2B_512_HMAC,
    CKM_BLAKE2B_512_HMAC_GENERAL,
    CKM_BLAKE2B_512_KEY_DERIVE,
    CKM_BLAKE2B_512_KEY_GEN,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._error_tuples import ZERO_SIZE_RVS
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._host_digest import require_digest
from pkcs11_check.testcases._key_forms import gen_secret_key
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases._size_limit import large_request
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_negative_rv,
    reject_or_classify,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.full, pytest.mark.key_is_a_means]

_BLAKE2_MECHS = {
    "BLAKE2B_160": (CKM_BLAKE2B_160, 20),
    "BLAKE2B_256": (CKM_BLAKE2B_256, 32),
    "BLAKE2B_384": (CKM_BLAKE2B_384, 48),
    "BLAKE2B_512": (CKM_BLAKE2B_512, 64),
}

_EMPTY_DIGEST_REJECT_RVS = (CKR_ARGUMENTS_BAD,)

_BLAKE2B_TEST_KEY = b"pkcs11-check blake2b hmac key"
_BLAKE2B_TEST_DATA = b"pkcs11-check blake2b keyed data"

_BLAKE2B_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
_BLAKE2B_VALUE_INJECTION_REJECT_RVS = (
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_READ_ONLY,
)


class _Blake2bKeyedCase(NamedTuple):
    bits: int
    digest_len: int
    hmac_name: str
    hmac_mech: Any
    hmac_general_name: str
    hmac_general_mech: Any
    key_gen_name: str
    key_gen_mech: Any
    key_derive_name: str
    key_derive_mech: Any
    key_type: Any
    id: str


_BLAKE2B_KEYED_CASES: tuple[_Blake2bKeyedCase, ...] = (
    _Blake2bKeyedCase(
        bits=160,
        digest_len=20,
        hmac_name="BLAKE2B_160_HMAC",
        hmac_mech=CKM_BLAKE2B_160_HMAC,
        hmac_general_name="BLAKE2B_160_HMAC_GENERAL",
        hmac_general_mech=CKM_BLAKE2B_160_HMAC_GENERAL,
        key_gen_name="BLAKE2B_160_KEY_GEN",
        key_gen_mech=CKM_BLAKE2B_160_KEY_GEN,
        key_derive_name="BLAKE2B_160_KEY_DERIVE",
        key_derive_mech=CKM_BLAKE2B_160_KEY_DERIVE,
        key_type=CKK_BLAKE2B_160_HMAC,
        id="BLAKE2B-160",
    ),
    _Blake2bKeyedCase(
        bits=256,
        digest_len=32,
        hmac_name="BLAKE2B_256_HMAC",
        hmac_mech=CKM_BLAKE2B_256_HMAC,
        hmac_general_name="BLAKE2B_256_HMAC_GENERAL",
        hmac_general_mech=CKM_BLAKE2B_256_HMAC_GENERAL,
        key_gen_name="BLAKE2B_256_KEY_GEN",
        key_gen_mech=CKM_BLAKE2B_256_KEY_GEN,
        key_derive_name="BLAKE2B_256_KEY_DERIVE",
        key_derive_mech=CKM_BLAKE2B_256_KEY_DERIVE,
        key_type=CKK_BLAKE2B_256_HMAC,
        id="BLAKE2B-256",
    ),
    _Blake2bKeyedCase(
        bits=384,
        digest_len=48,
        hmac_name="BLAKE2B_384_HMAC",
        hmac_mech=CKM_BLAKE2B_384_HMAC,
        hmac_general_name="BLAKE2B_384_HMAC_GENERAL",
        hmac_general_mech=CKM_BLAKE2B_384_HMAC_GENERAL,
        key_gen_name="BLAKE2B_384_KEY_GEN",
        key_gen_mech=CKM_BLAKE2B_384_KEY_GEN,
        key_derive_name="BLAKE2B_384_KEY_DERIVE",
        key_derive_mech=CKM_BLAKE2B_384_KEY_DERIVE,
        key_type=CKK_BLAKE2B_384_HMAC,
        id="BLAKE2B-384",
    ),
    _Blake2bKeyedCase(
        bits=512,
        digest_len=64,
        hmac_name="BLAKE2B_512_HMAC",
        hmac_mech=CKM_BLAKE2B_512_HMAC,
        hmac_general_name="BLAKE2B_512_HMAC_GENERAL",
        hmac_general_mech=CKM_BLAKE2B_512_HMAC_GENERAL,
        key_gen_name="BLAKE2B_512_KEY_GEN",
        key_gen_mech=CKM_BLAKE2B_512_KEY_GEN,
        key_derive_name="BLAKE2B_512_KEY_DERIVE",
        key_derive_mech=CKM_BLAKE2B_512_KEY_DERIVE,
        key_type=CKK_BLAKE2B_512_HMAC,
        id="BLAKE2B-512",
    ),
)

_BLAKE2B_KEYED_CASE_BY_BITS = {case.bits: case for case in _BLAKE2B_KEYED_CASES}


def _digest_empty_or_xfail(raw: Any, sh: int, mechanism: Any, mech_name: str) -> bytes:
    try:
        return digest_single(raw, sh, mechanism, b"")
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _EMPTY_DIGEST_REJECT_RVS, f"CKM_{mech_name} empty digest")
        raise


def _blake2b_hmac_reference(key: bytes, data: bytes, digest_size: int) -> bytes:
    if key is MISSING_ATTRIBUTE:
        raise ValueError("BLAKE2B HMAC reference requires key bytes")

    def _digest(payload: bytes = b"") -> Any:
        return hashlib.blake2b(payload, digest_size=digest_size)

    return hmac.new(key, data, _digest).digest()


def _xfail_blake2b_reject(exc: AssertionError, label: str) -> NoReturn:
    xfail_if_known_ckr(exc, _BLAKE2B_RUNTIME_REJECT_RVS, label)
    raise


def _ck_ulong_param(value: int) -> bytes:
    storage = CK_ULONG(value)
    return string_at(byref(storage), sizeof(storage))


def _import_blake2b_setup_key(
    rs: Any,
    key_value: bytes = _BLAKE2B_TEST_KEY,
    *,
    sign: bool = False,
    verify: bool = False,
    derive: bool = False,
) -> int:
    attrs = {
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_SIGN: sign,
        CKA_VERIFY: verify,
        CKA_DERIVE: derive,
    }
    try:
        return import_secret_key(rs.raw, rs.sh, CKK_GENERIC_SECRET, key_value, attrs)
    except AssertionError as e:
        _xfail_blake2b_reject(e, "BLAKE2B setup generic-secret import rejected")


def _generate_blake2b_hmac_key(rs: Any, case: _Blake2bKeyedCase) -> int:
    attrs = {
        CKA_VALUE_LEN: case.digest_len,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_SIGN: True,
        CKA_VERIFY: True,
    }
    try:
        return gen_secret_key(rs.raw, rs.sh, case.key_gen_mech, attrs)
    except AssertionError as e:
        _xfail_blake2b_reject(e, f"{case.key_gen_name} advertised but keygen failed")


def _read_attribute(
    attrs: Mapping[Any, Any],
    attr: Any,
    *,
    label: str,
    mechanism: str,
    strict_delivery: bool = False,
) -> Any:
    """Read one provider attribute while retaining unavailable-value evidence.

    Multi-read callers pass ``strict_delivery=True`` so an unproved
    delivery surfaces verdict-visible; single reads stay lenient.
    """
    return attr_or_record(
        attrs,
        attr,
        label=f"{label} (producer_mechanism={mechanism})",
        reason="not_operational",
        kind="metadata",
        inherit_mechanism=False,
        strict_delivery=strict_delivery,
    )


def _record_attribute_mismatch(
    *,
    label: str,
    expected: Any,
    actual: Any,
    kind: str,
    mechanism: str,
    operation: str = "C_GetAttributeValue",
) -> C.Classification:
    """Record malformed or contradictory provider attribute evidence."""
    if actual is MISSING_ATTRIBUTE:
        return C.record_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{label}: provider did not return the requested attribute",
            detail={"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}},
        )
    return C.record_as(
        "wrong_result",
        kind=kind,
        label=label,
        operation=operation,
        mechanism=mechanism,
        summary=f"{label}: provider returned {actual!r}; expected {expected!r}",
        detail={
            "attribute": {
                "expected": repr(expected),
                "actual": repr(actual),
            }
        },
    )


def _record_output_mismatch(
    *,
    label: str,
    expected: Any,
    actual: Any,
    mechanism: str,
    operation: str,
) -> C.Classification:
    """Record a wrong cryptographic output without stopping cleanup/evidence."""
    if actual is MISSING_ATTRIBUTE:
        return C.record_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{label}: provider did not return the requested attribute",
            detail={"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}},
        )
    return C.record_as(
        "wrong_result",
        kind="crypto",
        label=label,
        operation=operation,
        mechanism=mechanism,
        summary=f"{label}: provider returned {actual!r}; expected {expected!r}",
        detail={
            "output": {
                "expected": repr(expected),
                "actual": repr(actual),
            }
        },
    )


def _check_attribute(
    value: Any,
    *,
    expected: Any,
    label: str,
    mechanism: str,
    kind: str = "metadata",
    producer_operation: str = "C_GetAttributeValue",
) -> C.Classification | None:
    """Return a structured finding for one present attribute mismatch."""
    if value is MISSING_ATTRIBUTE or value == expected:
        return None
    operation = producer_operation
    if isinstance(expected, int) and (not isinstance(value, int) or isinstance(value, bool)):
        operation = "C_GetAttributeValue"
    return _record_attribute_mismatch(
        label=label,
        expected=expected,
        actual=value,
        kind=kind,
        mechanism=mechanism,
        operation=operation,
    )


def _check_bytes_attribute(
    value: Any,
    *,
    expected_len: int,
    expected: bytes | None,
    label: str,
    mechanism: str,
    operation: str,
) -> C.Classification | None:
    """Return a structured finding for malformed or wrong key bytes."""
    if value is MISSING_ATTRIBUTE:
        return None
    if not isinstance(value, bytes) or len(value) != expected_len:
        return _record_attribute_mismatch(
            label=label,
            expected=f"{expected_len}-byte bytes",
            actual=value,
            kind="crypto",
            mechanism=mechanism,
        )
    if expected is not None and value != expected:
        return _record_attribute_mismatch(
            label=label,
            expected=expected,
            actual=value,
            kind="crypto",
            mechanism=mechanism,
            operation=operation,
        )
    return None


class TestBlake2bDigestLength:
    """Verify correct output lengths for all BLAKE2B digest mechanisms."""

    @pytest.mark.parametrize(
        "mech_name_str,mechanism,expected_len",
        [
            ("BLAKE2B_160", CKM_BLAKE2B_160, 20),
            ("BLAKE2B_256", CKM_BLAKE2B_256, 32),
            ("BLAKE2B_384", CKM_BLAKE2B_384, 48),
            ("BLAKE2B_512", CKM_BLAKE2B_512, 64),
        ],
        ids=["BLAKE2B-160", "BLAKE2B-256", "BLAKE2B-384", "BLAKE2B-512"],
    )
    def test_digest_length(
        self,
        p11_raw_session: Any,
        mech_name_str: str,
        mechanism: Any,
        expected_len: int,
    ) -> None:
        """Each BLAKE2B mechanism produces the correct output length."""
        rs = p11_raw_session
        if not rs.has_mechanism(mech_name_str):
            pytest.skip(f"CKM_{mech_name_str} not supported")
        digest = digest_single(rs.raw, rs.sh, mechanism, b"test data")
        assert len(digest) == expected_len
        require_digest(digest, b"test data", mechanism)


class TestBlake2bCrossVerify:
    """Cross-verify PKCS#11 BLAKE2B digests against Python hashlib.

    PKCS#11 BLAKE2B mechanisms use the unkeyed variant - no key material.
    hashlib.blake2b(data, digest_size=N) with no key matches this exactly.
    """

    @pytest.mark.parametrize(
        "mech_name_str,mechanism,digest_size",
        [
            ("BLAKE2B_160", CKM_BLAKE2B_160, 20),
            ("BLAKE2B_256", CKM_BLAKE2B_256, 32),
            ("BLAKE2B_384", CKM_BLAKE2B_384, 48),
            ("BLAKE2B_512", CKM_BLAKE2B_512, 64),
        ],
        ids=["BLAKE2B-160", "BLAKE2B-256", "BLAKE2B-384", "BLAKE2B-512"],
    )
    def test_cross_verify(
        self,
        p11_raw_session: Any,
        mech_name_str: str,
        mechanism: Any,
        digest_size: int,
    ) -> None:
        """PKCS#11 BLAKE2B digest matches hashlib for each output size."""
        rs = p11_raw_session
        if not rs.has_mechanism(mech_name_str):
            pytest.skip(f"CKM_{mech_name_str} not supported")
        data = b"BLAKE2B cross-verification test data"
        p11_digest = digest_single(rs.raw, rs.sh, mechanism, data)
        py_digest = hashlib.blake2b(data, digest_size=digest_size).digest()
        assert_correct(
            actual=p11_digest,
            expected=py_digest,
            label=f"CKM_{mech_name_str}:C_Digest KAT",
            operation="C_Digest",
            mechanism=f"CKM_{mech_name_str}",
        )

    @pytest.mark.parametrize(
        "mech_name_str,mechanism,digest_size",
        [
            ("BLAKE2B_256", CKM_BLAKE2B_256, 32),
            ("BLAKE2B_512", CKM_BLAKE2B_512, 64),
        ],
        ids=["BLAKE2B-256", "BLAKE2B-512"],
    )
    def test_cross_verify_binary_data(
        self,
        p11_raw_session: Any,
        mech_name_str: str,
        mechanism: Any,
        digest_size: int,
    ) -> None:
        """Digest of all 256 byte values matches hashlib."""
        rs = p11_raw_session
        if not rs.has_mechanism(mech_name_str):
            pytest.skip(f"CKM_{mech_name_str} not supported")
        data = bytes(range(256))
        p11_digest = digest_single(rs.raw, rs.sh, mechanism, data)
        py_digest = hashlib.blake2b(data, digest_size=digest_size).digest()
        assert_correct(
            actual=p11_digest,
            expected=py_digest,
            label=f"CKM_{mech_name_str}:C_Digest KAT (binary)",
            operation="C_Digest",
            mechanism=f"CKM_{mech_name_str}",
        )


class TestBlake2bProperties:
    """Test fundamental hash function properties using BLAKE2B-256 as representative."""

    def test_deterministic(self, p11_raw_session: Any) -> None:
        """Same input produces the same BLAKE2B-256 digest."""
        rs = p11_raw_session
        if not rs.has_mechanism("BLAKE2B_256"):
            pytest.skip("CKM_BLAKE2B_256 not supported")
        data = b"deterministic test"
        d1 = digest_single(rs.raw, rs.sh, CKM_BLAKE2B_256, data)
        d2 = digest_single(rs.raw, rs.sh, CKM_BLAKE2B_256, data)
        assert_correct(
            actual=d1,
            expected=d2,
            label="CKM_BLAKE2B_256:C_Digest determinism",
            operation="C_Digest",
            mechanism="CKM_BLAKE2B_256",
        )

    def test_different_input_different_digest(self, p11_raw_session: Any) -> None:
        """Different inputs produce different BLAKE2B-256 digests."""
        rs = p11_raw_session
        if not rs.has_mechanism("BLAKE2B_256"):
            pytest.skip("CKM_BLAKE2B_256 not supported")
        d1 = digest_single(rs.raw, rs.sh, CKM_BLAKE2B_256, b"input one")
        d2 = digest_single(rs.raw, rs.sh, CKM_BLAKE2B_256, b"input two")
        assert d1 != d2

    def test_empty_data(self, p11_raw_session: Any) -> None:
        """BLAKE2B-256 digest of empty data matches hashlib."""
        rs = p11_raw_session
        if not rs.has_mechanism("BLAKE2B_256"):
            pytest.skip("CKM_BLAKE2B_256 not supported")
        digest = _digest_empty_or_xfail(rs.raw, rs.sh, CKM_BLAKE2B_256, "BLAKE2B_256")
        expected = hashlib.blake2b(b"", digest_size=32).digest()
        assert_correct(
            actual=digest,
            expected=expected,
            label="CKM_BLAKE2B_256:C_Digest KAT (empty)",
            operation="C_Digest",
            mechanism="CKM_BLAKE2B_256",
        )

    def test_empty_data_blake2b_512(self, p11_raw_session: Any) -> None:
        """BLAKE2B-512 digest of empty data matches hashlib."""
        rs = p11_raw_session
        if not rs.has_mechanism("BLAKE2B_512"):
            pytest.skip("CKM_BLAKE2B_512 not supported")
        digest = _digest_empty_or_xfail(rs.raw, rs.sh, CKM_BLAKE2B_512, "BLAKE2B_512")
        expected = hashlib.blake2b(b"", digest_size=64).digest()
        assert_correct(
            actual=digest,
            expected=expected,
            label="CKM_BLAKE2B_512:C_Digest KAT (empty)",
            operation="C_Digest",
            mechanism="CKM_BLAKE2B_512",
        )

    def test_large_data(self, p11_raw_session: Any) -> None:
        """BLAKE2B-256 digest of 1 MiB data matches hashlib."""
        rs = p11_raw_session
        if not rs.has_mechanism("BLAKE2B_256"):
            pytest.skip("CKM_BLAKE2B_256 not supported")
        data = b"\xab" * (1024 * 1024)
        large_request(
            lambda size: digest_single(rs.raw, rs.sh, CKM_BLAKE2B_256, data[:size]),
            len(data),
            "C_Digest",
            mechanism=CKM_BLAKE2B_256,
            check=lambda digest, size: assert_correct(
                actual=digest,
                expected=hashlib.blake2b(data[:size], digest_size=32).digest(),
                label=f"CKM_BLAKE2B_256:C_Digest KAT ({size} bytes)",
                operation="C_Digest",
                mechanism="CKM_BLAKE2B_256",
            ),
        )


class TestBlake2bKeyed:
    """Keyed BLAKE2b HMAC, key generation, and key derivation tests."""

    def _hmac_matches_reference(self, p11_raw_session: Any, case: _Blake2bKeyedCase) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.hmac_name):
            pytest.skip(f"CKM_{case.hmac_name} not supported")

        key = _import_blake2b_setup_key(rs, sign=True, verify=True)
        try:
            try:
                mac = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    case.hmac_mech,
                    _BLAKE2B_TEST_DATA,
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.hmac_name} advertised but sign failed",
                )

            expected = _blake2b_hmac_reference(
                _BLAKE2B_TEST_KEY,
                _BLAKE2B_TEST_DATA,
                case.digest_len,
            )
            assert_correct(
                actual=mac,
                expected=expected,
                label=f"CKM_{case.hmac_name}:C_Sign KAT",
                operation="C_Sign",
                mechanism=f"CKM_{case.hmac_name}",
            )

            try:
                require_verified(
                    verify_single(
                        rs.raw,
                        rs.sh,
                        key,
                        case.hmac_mech,
                        _BLAKE2B_TEST_DATA,
                        mac,
                    ),
                    mechanism=case.hmac_mech,
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.hmac_name} advertised but verify failed",
                )

            tampered = bytes([mac[0] ^ 0x01]) + mac[1:]
            try:
                with vendor_code_xfails("a changed MAC", mechanism=f"CKM_{case.hmac_name}"):
                    require_rejected(
                        verify_single(
                            rs.raw,
                            rs.sh,
                            key,
                            case.hmac_mech,
                            _BLAKE2B_TEST_DATA,
                            tampered,
                        ),
                        what="a changed MAC",
                        mechanism=f"CKM_{case.hmac_name}",
                    )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.hmac_name} tampered verify rejected with unexpected CKR",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def _hmac_rejects_wrong_length_mac(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.hmac_name):
            pytest.skip(f"CKM_{case.hmac_name} not supported")

        key = _import_blake2b_setup_key(rs, sign=True, verify=True)
        try:
            try:
                mac = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    case.hmac_mech,
                    _BLAKE2B_TEST_DATA,
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.hmac_name} advertised but sign failed",
                )
            assert len(mac) == case.digest_len

            for bad_mac in (mac + b"\x00", cut_short(mac, len(mac) - 1)):
                try:
                    with vendor_code_xfails(
                        "a MAC of the wrong length", mechanism=f"CKM_{case.hmac_name}"
                    ):
                        accepted = verify_single(
                            rs.raw,
                            rs.sh,
                            key,
                            case.hmac_mech,
                            _BLAKE2B_TEST_DATA,
                            bad_mac,
                        )
                except AssertionError as e:
                    _xfail_blake2b_reject(
                        e,
                        f"{case.hmac_name} wrong-length BLAKE2B HMAC verify "
                        "rejected with unexpected CKR",
                    )
                require_rejected(
                    accepted,
                    what="a MAC of the wrong length",
                    mechanism=f"CKM_{case.hmac_name}",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_hmac_matches_reference(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        self._hmac_matches_reference(p11_raw_session, case)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_hmac_rejects_wrong_length_mac(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        self._hmac_rejects_wrong_length_mac(p11_raw_session, case)

    def _hmac_general_matches_reference(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
        *,
        mac_len: int,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.hmac_general_name):
            pytest.skip(f"CKM_{case.hmac_general_name} not supported")

        key = _import_blake2b_setup_key(rs, sign=True, verify=True)
        mech_param = mech_bytes(
            case.hmac_general_mech,
            _ck_ulong_param(mac_len),
        )
        try:
            try:
                mac = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    case.hmac_general_mech,
                    _BLAKE2B_TEST_DATA,
                    mech_param=mech_param,
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.hmac_general_name} advertised but sign failed",
                )

            expected_full = _blake2b_hmac_reference(
                _BLAKE2B_TEST_KEY,
                _BLAKE2B_TEST_DATA,
                case.digest_len,
            )
            assert_correct(
                actual=mac,
                expected=expected_full[:mac_len],
                label=f"CKM_{case.hmac_general_name}:C_Sign KAT (truncated)",
                operation="C_Sign",
                mechanism=f"CKM_{case.hmac_general_name}",
            )

            try:
                require_verified(
                    verify_single(
                        rs.raw,
                        rs.sh,
                        key,
                        case.hmac_general_mech,
                        _BLAKE2B_TEST_DATA,
                        mac,
                        mech_param=mech_param,
                    ),
                    mechanism=case.hmac_general_mech,
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.hmac_general_name} advertised but verify failed",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def _hmac_general_truncates(self, p11_raw_session: Any, case: _Blake2bKeyedCase) -> None:
        self._hmac_general_matches_reference(p11_raw_session, case, mac_len=12)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_hmac_general_truncates(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        self._hmac_general_truncates(p11_raw_session, case)

    def _hmac_general_rejects_tampered_mac(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
        *,
        mac_len: int,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.hmac_general_name):
            pytest.skip(f"CKM_{case.hmac_general_name} not supported")

        key = _import_blake2b_setup_key(rs, sign=True, verify=True)
        mech_param = mech_bytes(case.hmac_general_mech, _ck_ulong_param(mac_len))
        try:
            try:
                mac = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    case.hmac_general_mech,
                    _BLAKE2B_TEST_DATA,
                    mech_param=mech_param,
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.hmac_general_name} advertised but sign failed",
                )

            tampered = bytes([mac[0] ^ 0x01]) + mac[1:]
            try:
                with vendor_code_xfails("a changed MAC", mechanism=f"CKM_{case.hmac_general_name}"):
                    require_rejected(
                        verify_single(
                            rs.raw,
                            rs.sh,
                            key,
                            case.hmac_general_mech,
                            _BLAKE2B_TEST_DATA,
                            tampered,
                            mech_param=mech_param,
                        ),
                        what="a changed MAC",
                        mechanism=f"CKM_{case.hmac_general_name}",
                    )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.hmac_general_name} tampered BLAKE2B HMAC_GENERAL verify "
                    "rejected with unexpected CKR",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_hmac_general_rejects_tampered_mac(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        self._hmac_general_rejects_tampered_mac(p11_raw_session, case, mac_len=12)

    def _hmac_general_rejects_wrong_length_mac(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
        *,
        mac_len: int,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.hmac_general_name):
            pytest.skip(f"CKM_{case.hmac_general_name} not supported")

        key = _import_blake2b_setup_key(rs, sign=True, verify=True)
        mech_param = mech_bytes(case.hmac_general_mech, _ck_ulong_param(mac_len))
        try:
            try:
                mac = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    case.hmac_general_mech,
                    _BLAKE2B_TEST_DATA,
                    mech_param=mech_param,
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.hmac_general_name} advertised but sign failed",
                )

            wrong_macs = (
                ("extended", mac + b"\x00"),
                ("truncated", cut_short(mac, len(mac) - 1)),
            )
            for variant, wrong_mac in wrong_macs:
                try:
                    with vendor_code_xfails(
                        f"a {variant} MAC of {len(wrong_mac)} bytes where {len(mac)} are expected",
                        mechanism=f"CKM_{case.hmac_general_name}",
                    ):
                        accepted = verify_single(
                            rs.raw,
                            rs.sh,
                            key,
                            case.hmac_general_mech,
                            _BLAKE2B_TEST_DATA,
                            wrong_mac,
                            mech_param=mech_param,
                        )
                except AssertionError as e:
                    _xfail_blake2b_reject(
                        e,
                        f"{case.hmac_general_name} {variant} wrong-length verify "
                        "rejected with unexpected CKR",
                    )
                require_rejected(
                    accepted,
                    what=f"a {variant} MAC of {len(wrong_mac)} bytes where {len(mac)} are expected",
                    mechanism=f"CKM_{case.hmac_general_name}",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_hmac_general_rejects_wrong_length_mac(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        self._hmac_general_rejects_wrong_length_mac(p11_raw_session, case, mac_len=12)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    @pytest.mark.parametrize("mac_len_kind", ("minimum", "maximum"))
    def test_blake2b_hmac_general_boundary_lengths(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
        mac_len_kind: str,
    ) -> None:
        mac_len = 1 if mac_len_kind == "minimum" else case.digest_len
        self._hmac_general_matches_reference(p11_raw_session, case, mac_len=mac_len)

    def _hmac_general_invalid_length_rejected(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
        *,
        bad_len: int,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.hmac_general_name):
            pytest.skip(f"CKM_{case.hmac_general_name} not supported")

        key = _import_blake2b_setup_key(rs, sign=True, verify=True)
        mech_param = mech_bytes(case.hmac_general_mech, _ck_ulong_param(bad_len))
        try:
            try:
                mac = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    case.hmac_general_mech,
                    _BLAKE2B_TEST_DATA,
                    mech_param=mech_param,
                )
            except AssertionError as e:
                reject_or_classify(
                    e,
                    (CKR_MECHANISM_PARAM_INVALID,),
                    label=f"{case.hmac_general_name} invalid output length {bad_len}",
                )
                return

            raise AssertionError(
                f"accepted invalid {case.hmac_general_name} output length {bad_len}; "
                f"returned {len(mac)} bytes"
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    @pytest.mark.parametrize("bad_kind", ("zero", "too-long"))
    def test_blake2b_hmac_general_rejects_invalid_lengths(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
        bad_kind: str,
    ) -> None:
        bad_len = 0 if bad_kind == "zero" else case.digest_len + 1
        self._hmac_general_invalid_length_rejected(
            p11_raw_session,
            case,
            bad_len=bad_len,
        )

    def _key_gen_signs_reference(self, p11_raw_session: Any, case: _Blake2bKeyedCase) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_gen_name):
            pytest.skip(f"CKM_{case.key_gen_name} not supported")
        if not rs.has_mechanism(case.hmac_name):
            pytest.skip(f"CKM_{case.hmac_name} not supported")

        key = _generate_blake2b_hmac_key(rs, case)
        hard_results: list[C.Classification] = []
        try:
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_KEY_TYPE, CKA_VALUE])
            mechanism_name = f"CKM_{case.key_gen_name}"
            key_type = _read_attribute(
                attrs,
                CKA_KEY_TYPE,
                label=f"{mechanism_name}:CKA_KEY_TYPE readback",
                mechanism=mechanism_name,
                strict_delivery=True,
            )
            mismatch = _check_attribute(
                key_type,
                expected=case.key_type,
                label=f"{mechanism_name}:CKA_KEY_TYPE readback",
                mechanism=mechanism_name,
                producer_operation="C_GenerateKey",
            )
            if mismatch is not None:
                hard_results.append(mismatch)

            key_value = _read_attribute(
                attrs,
                CKA_VALUE,
                label=f"{mechanism_name}:CKA_VALUE readback",
                mechanism=mechanism_name,
                strict_delivery=True,
            )
            value_mismatch = _check_bytes_attribute(
                key_value,
                expected_len=case.digest_len,
                expected=None,
                label=f"{mechanism_name}:CKA_VALUE readback",
                mechanism=mechanism_name,
                operation="C_GenerateKey",
            )
            if value_mismatch is not None:
                hard_results.append(value_mismatch)

            try:
                mac = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    case.hmac_mech,
                    _BLAKE2B_TEST_DATA,
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.key_gen_name} produced key but {case.hmac_name} sign failed",
                )

            if (
                key_value is not MISSING_ATTRIBUTE
                and isinstance(key_value, bytes)
                and len(key_value) == case.digest_len
            ):
                expected = _blake2b_hmac_reference(
                    key_value,
                    _BLAKE2B_TEST_DATA,
                    case.digest_len,
                )
                output_mismatch = (
                    _record_output_mismatch(
                        label=f"CKM_{case.hmac_name}:C_Sign KAT (generated key)",
                        expected=expected,
                        actual=mac,
                        operation="C_Sign",
                        mechanism=f"CKM_{case.hmac_name}",
                    )
                    if mac != expected
                    else None
                )
                if output_mismatch is not None:
                    hard_results.append(output_mismatch)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        C.raise_strongest(hard_results)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_key_gen_signs_reference(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        self._key_gen_signs_reference(p11_raw_session, case)

    def _key_gen_rejects_missing_value_len(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_gen_name):
            pytest.skip(f"CKM_{case.key_gen_name} not supported")

        tmpl = template(
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_SENSITIVE, False),
            attr_bool(CKA_EXTRACTABLE, True),
            attr_bool(CKA_SIGN, True),
            attr_bool(CKA_VERIFY, True),
        )
        handle = CK_OBJECT_HANDLE(0)
        mech = mech_simple(case.key_gen_mech)
        rv = rs.raw.C_GenerateKey(rs.sh, mech.byref(), tmpl.ptr, tmpl.count, byref(handle))
        try:
            classify_negative_rv(
                rv,
                (CKR_TEMPLATE_INCOMPLETE,),
                label=f"{case.key_gen_name} missing CKA_VALUE_LEN",
            )
        finally:
            if rv == CKR_OK and handle.value:
                destroy_quietly(rs.raw, rs.sh, handle.value)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_key_gen_rejects_missing_value_len(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        """BLAKE2B_*_KEY_GEN missing CKA_VALUE_LEN is rejected."""
        self._key_gen_rejects_missing_value_len(p11_raw_session, case)

    def _key_derive_value(self, p11_raw_session: Any, case: _Blake2bKeyedCase) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_derive_name):
            pytest.skip(f"CKM_{case.key_derive_name} not supported")

        base = _import_blake2b_setup_key(rs, derive=True)
        derived = 0
        hard_results: list[C.Classification] = []
        try:
            try:
                derived = derive_key(
                    rs.raw,
                    rs.sh,
                    base,
                    case.key_derive_mech,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                        CKA_VALUE_LEN: case.digest_len,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.key_derive_name} advertised but derive failed",
                )

            mechanism_name = f"CKM_{case.key_derive_name}"
            value = _read_attribute(
                read_attributes(rs.raw, rs.sh, derived, [CKA_VALUE]),
                CKA_VALUE,
                label=f"{mechanism_name}:CKA_VALUE readback",
                mechanism=mechanism_name,
            )
            expected = hashlib.blake2b(_BLAKE2B_TEST_KEY, digest_size=case.digest_len).digest()
            mismatch = _check_bytes_attribute(
                value,
                expected_len=case.digest_len,
                expected=expected,
                label=f"{mechanism_name}:C_DeriveKey KAT",
                mechanism=mechanism_name,
                operation="C_DeriveKey",
            )
            hard_results = [mismatch] if mismatch is not None else []
        finally:
            destroy_quietly(rs.raw, rs.sh, base)
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)
        C.raise_strongest(hard_results)

    def _key_derive_default_template_value(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_derive_name):
            pytest.skip(f"CKM_{case.key_derive_name} not supported")

        base = _import_blake2b_setup_key(rs, derive=True)
        derived = 0
        hard_results: list[C.Classification] = []
        try:
            try:
                derived = derive_key(
                    rs.raw,
                    rs.sh,
                    base,
                    case.key_derive_mech,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.key_derive_name} advertised but default-template derive failed",
                )

            mechanism_name = f"CKM_{case.key_derive_name}"
            attrs = read_attributes(rs.raw, rs.sh, derived, [CKA_KEY_TYPE, CKA_VALUE])
            key_type = _read_attribute(
                attrs,
                CKA_KEY_TYPE,
                label=f"{mechanism_name}:CKA_KEY_TYPE readback (default template)",
                mechanism=mechanism_name,
                strict_delivery=True,
            )
            mismatch = _check_attribute(
                key_type,
                expected=CKK_GENERIC_SECRET,
                label=f"{mechanism_name}:CKA_KEY_TYPE readback (default template)",
                mechanism=mechanism_name,
                producer_operation="C_DeriveKey",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            value = _read_attribute(
                attrs,
                CKA_VALUE,
                label=f"{mechanism_name}:CKA_VALUE readback (default template)",
                mechanism=mechanism_name,
                strict_delivery=True,
            )
            expected = hashlib.blake2b(_BLAKE2B_TEST_KEY, digest_size=case.digest_len).digest()
            mismatch = _check_bytes_attribute(
                value,
                expected_len=case.digest_len,
                expected=expected,
                label=f"{mechanism_name}:C_DeriveKey KAT (default template)",
                mechanism=mechanism_name,
                operation="C_DeriveKey",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
        finally:
            destroy_quietly(rs.raw, rs.sh, base)
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)
        C.raise_strongest(hard_results)

    def _key_derive_length_only_template_value(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_derive_name):
            pytest.skip(f"CKM_{case.key_derive_name} not supported")

        requested_len = 12
        base = _import_blake2b_setup_key(rs, derive=True)
        derived = 0
        hard_results: list[C.Classification] = []
        try:
            try:
                derived = derive_key(
                    rs.raw,
                    rs.sh,
                    base,
                    case.key_derive_mech,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_VALUE_LEN: requested_len,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )
            except AssertionError as e:
                _xfail_blake2b_reject(
                    e,
                    f"{case.key_derive_name} advertised but length-only derive failed",
                )

            mechanism_name = f"CKM_{case.key_derive_name}"
            attrs = read_attributes(rs.raw, rs.sh, derived, [CKA_KEY_TYPE, CKA_VALUE])
            key_type = _read_attribute(
                attrs,
                CKA_KEY_TYPE,
                label=f"{mechanism_name}:CKA_KEY_TYPE readback (length-only template)",
                mechanism=mechanism_name,
                strict_delivery=True,
            )
            mismatch = _check_attribute(
                key_type,
                expected=CKK_GENERIC_SECRET,
                label=f"{mechanism_name}:CKA_KEY_TYPE readback (length-only template)",
                mechanism=mechanism_name,
                producer_operation="C_DeriveKey",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            value = _read_attribute(
                attrs,
                CKA_VALUE,
                label=f"{mechanism_name}:CKA_VALUE readback (length-only template)",
                mechanism=mechanism_name,
                strict_delivery=True,
            )
            mismatch = _check_bytes_attribute(
                value,
                expected_len=requested_len,
                expected=None,
                label=f"{mechanism_name}:CKA_VALUE readback (length-only template)",
                mechanism=mechanism_name,
                operation="C_DeriveKey",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
        finally:
            destroy_quietly(rs.raw, rs.sh, base)
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)
        C.raise_strongest(hard_results)

    def _key_derive_rejects_overlong_requested_key(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_derive_name):
            pytest.skip(f"CKM_{case.key_derive_name} not supported")

        base = _import_blake2b_setup_key(rs, derive=True)
        derived = 0
        try:
            try:
                derived = derive_key(
                    rs.raw,
                    rs.sh,
                    base,
                    case.key_derive_mech,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_AES,
                        CKA_VALUE_LEN: 32,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )
            except AssertionError as e:
                reject_or_classify(
                    e,
                    (CKR_KEY_SIZE_RANGE,),
                    label=f"{case.key_derive_name} overlong AES-256 output",
                )
                return

            raise AssertionError(
                f"accepted {case.key_derive_name} overlong AES-256 output; "
                f"digest length is {case.digest_len} bytes"
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, base)
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)

    def _key_derive_rejects_variable_key_type_without_len(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_derive_name):
            pytest.skip(f"CKM_{case.key_derive_name} not supported")

        base = _import_blake2b_setup_key(rs, derive=True)
        derived = 0
        try:
            try:
                derived = derive_key(
                    rs.raw,
                    rs.sh,
                    base,
                    case.key_derive_mech,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_AES,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )
            except AssertionError as e:
                reject_or_classify(
                    e,
                    (CKR_TEMPLATE_INCOMPLETE, CKR_TEMPLATE_INCONSISTENT, CKR_KEY_SIZE_RANGE),
                    label=f"{case.key_derive_name} AES without CKA_VALUE_LEN",
                )
                return

            raise AssertionError(
                f"accepted {case.key_derive_name} AES without CKA_VALUE_LEN; "
                "AES is a variable-length key type"
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, base)
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)

    def _key_derive_rejects_length_only_overlong(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_derive_name):
            pytest.skip(f"CKM_{case.key_derive_name} not supported")

        requested_len = case.digest_len + 1
        base = _import_blake2b_setup_key(rs, derive=True)
        derived = 0
        try:
            try:
                derived = derive_key(
                    rs.raw,
                    rs.sh,
                    base,
                    case.key_derive_mech,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_VALUE_LEN: requested_len,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )
            except AssertionError as e:
                reject_or_classify(
                    e,
                    (CKR_KEY_SIZE_RANGE,),
                    label=f"{case.key_derive_name} length-only overlong output",
                )
                return

            raise AssertionError(
                f"accepted {case.key_derive_name} length-only overlong output; "
                f"requested {requested_len} bytes exceeds digest length {case.digest_len}"
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, base)
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)

    def _key_derive_rejects_length_only_zero(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_derive_name):
            pytest.skip(f"CKM_{case.key_derive_name} not supported")

        base = _import_blake2b_setup_key(rs, derive=True)
        derived = 0
        try:
            try:
                derived = derive_key(
                    rs.raw,
                    rs.sh,
                    base,
                    case.key_derive_mech,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_VALUE_LEN: 0,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )
            except AssertionError as e:
                reject_or_classify(
                    e,
                    (CKR_KEY_SIZE_RANGE, *ZERO_SIZE_RVS),
                    label=f"{case.key_derive_name} length-only zero-length output",
                )
                return

            raise AssertionError(f"accepted {case.key_derive_name} length-only zero-length output")
        finally:
            destroy_quietly(rs.raw, rs.sh, base)
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)

    def _key_derive_rejects_value_injection(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.key_derive_name):
            pytest.skip(f"CKM_{case.key_derive_name} not supported")

        injected = b"\xa5" * case.digest_len
        base = _import_blake2b_setup_key(rs, derive=True)
        derived = 0
        hard_results: list[C.Classification] = []
        soft_results: list[C.Classification] = []
        try:
            try:
                derived = derive_key(
                    rs.raw,
                    rs.sh,
                    base,
                    case.key_derive_mech,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                        CKA_VALUE_LEN: case.digest_len,
                        CKA_VALUE: injected,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )
            except AssertionError as e:
                reject_or_classify(
                    e,
                    _BLAKE2B_VALUE_INJECTION_REJECT_RVS,
                    label=f"{case.key_derive_name} CKA_VALUE injection",
                )
                return

            mechanism_name = f"CKM_{case.key_derive_name}"
            value = _read_attribute(
                read_attributes(rs.raw, rs.sh, derived, [CKA_VALUE]),
                CKA_VALUE,
                label=f"{mechanism_name}:CKA_VALUE readback (injection)",
                mechanism=mechanism_name,
            )
            expected = hashlib.blake2b(_BLAKE2B_TEST_KEY, digest_size=case.digest_len).digest()
            mismatch = _check_bytes_attribute(
                value,
                expected_len=case.digest_len,
                expected=None,
                label=f"{mechanism_name}:CKA_VALUE readback (injection)",
                mechanism=mechanism_name,
                operation="C_DeriveKey",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            elif value is not MISSING_ATTRIBUTE and isinstance(value, bytes) and value == injected:
                hard_results.append(
                    _record_output_mismatch(
                        label=f"{mechanism_name} CKA_VALUE injection",
                        expected="derived secret bytes",
                        actual=value,
                        operation="C_DeriveKey",
                        mechanism=mechanism_name,
                    )
                )
            elif value is not MISSING_ATTRIBUTE and isinstance(value, bytes) and value == expected:
                soft_results.append(
                    C.record_as(
                        "honest_deviation",
                        kind="metadata",
                        label=f"{case.key_derive_name} CKA_VALUE injection (derive template)",
                        operation="C_DeriveKey",
                        mechanism=mechanism_name,
                        summary=(
                            f"{case.key_derive_name} accepted and ignored caller-supplied "
                            "CKA_VALUE in a derive template"
                        ),
                    )
                )
            elif value is not MISSING_ATTRIBUTE and isinstance(value, bytes):
                hard_results.append(
                    _record_output_mismatch(
                        label=f"{mechanism_name} CKA_VALUE injection",
                        expected=expected,
                        actual=value,
                        operation="C_DeriveKey",
                        mechanism=mechanism_name,
                    )
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, base)
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)
        if hard_results:
            C.raise_strongest(hard_results)
        C.raise_strongest(soft_results)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_key_derive_value(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        self._key_derive_value(p11_raw_session, case)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_key_derive_default_template_value(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        self._key_derive_default_template_value(p11_raw_session, case)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_key_derive_length_only_template_value(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        self._key_derive_length_only_template_value(p11_raw_session, case)

    def test_blake2b_key_derive_rejects_overlong_requested_key(
        self,
        p11_raw_session: Any,
    ) -> None:
        """BLAKE2B_160_KEY_DERIVE overlong AES-256 output is rejected."""
        self._key_derive_rejects_overlong_requested_key(
            p11_raw_session,
            _BLAKE2B_KEYED_CASE_BY_BITS[160],
        )

    def test_blake2b_key_derive_rejects_aes_without_value_len(
        self,
        p11_raw_session: Any,
    ) -> None:
        """BLAKE2B_256_KEY_DERIVE AES without CKA_VALUE_LEN is rejected."""
        self._key_derive_rejects_variable_key_type_without_len(
            p11_raw_session,
            _BLAKE2B_KEYED_CASE_BY_BITS[256],
        )

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_key_derive_rejects_length_only_overlong(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        """BLAKE2B_*_KEY_DERIVE length-only overlong outputs are rejected."""
        self._key_derive_rejects_length_only_overlong(
            p11_raw_session,
            case,
        )

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_key_derive_rejects_length_only_zero(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        """BLAKE2B_*_KEY_DERIVE length-only zero-length outputs are rejected."""
        self._key_derive_rejects_length_only_zero(p11_raw_session, case)

    @pytest.mark.parametrize(
        "case",
        _BLAKE2B_KEYED_CASES,
        ids=[case.id for case in _BLAKE2B_KEYED_CASES],
    )
    def test_blake2b_key_derive_rejects_value_injection(
        self,
        p11_raw_session: Any,
        case: _Blake2bKeyedCase,
    ) -> None:
        """BLAKE2B_*_KEY_DERIVE rejects caller-supplied derived-key bytes."""
        self._key_derive_rejects_value_injection(
            p11_raw_session,
            case,
        )
