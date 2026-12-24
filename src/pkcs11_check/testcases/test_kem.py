"""Key Encapsulation Mechanism (KEM) tests - ML-KEM (CRYSTALS-Kyber / FIPS 203).

All tests require PKCS#11 v3.2 interface (C_EncapsulateKey / C_DecapsulateKey).
Auto-skips on v3.1 and earlier.
Uses the raw PKCS#11 API via pkcs11_check.raw.
"""

from __future__ import annotations

import ctypes
from collections.abc import Mapping
from ctypes import byref
from typing import Any, NoReturn

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.classification import classify
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import (
    attr_bytes,
    attr_ulong,
    mech_simple,
    template,
    template_ptr_count,
)
from pkcs11_check.raw.recipes import (
    decapsulate_key,
    destroy_quietly,
    encapsulate_key,
    gen_keypair,
    read_attributes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_ALWAYS_SENSITIVE,
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_DERIVE,
    CKA_ENCAPSULATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LOCAL,
    CKA_NEVER_EXTRACTABLE,
    CKA_PARAMETER_SET,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKF_DECAPSULATE,
    CKF_ENCAPSULATE,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_ML_KEM,
    CKM_ML_KEM,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKP_ML_KEM_512,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._error_tuples import DECAPSULATE_BAD_CIPHERTEXT_RVS
from pkcs11_check.testcases.conftest import (
    KEYPAIR_RUNTIME_REJECT_RVS,
    classify_negative_rv,
    has_function,
    reject_or_classify,
    skip_without_function,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.pqc, pytest.mark.keymgmt]

# ML-KEM parameter set sizes (ciphertext, shared-secret bytes)
_ML_KEM_CIPHERTEXT_SIZES = {
    "ML_KEM_512": 768,
    "ML_KEM_768": 1088,
    "ML_KEM_1024": 1568,
}

_PARAM_MAP = {
    "ML_KEM_512": CKP_ML_KEM_512,
    "ML_KEM_768": CKP_ML_KEM_768,
    "ML_KEM_1024": CKP_ML_KEM_1024,
}

# FIPS 203: the ML-KEM shared secret is always 32 bytes for every parameter set.
# PKCS#11 v3.2 says the KEM contributes CKA_VALUE but "other attributes required by the
# key type must be specified in the template" — so the output template must declare
# CKA_VALUE_LEN. Strict-but-conformant modules reject a template without it
# (CKR_TEMPLATE_INCONSISTENT); lenient ones infer it. Always supply it.
_ML_KEM_SHARED_SECRET_BYTES = 32

_KEM_OPERATION_REJECT_RVS = (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_ML_KEM_PUBLIC_VALUE_UNAVAILABLE_RVS = (CKR_ATTRIBUTE_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID)


def _read_attr_or_record(
    raw: Any,
    sh: int,
    handle: int,
    attr: Any,
    *,
    label: str,
    mechanism: str,
    attrs: Mapping[Any, Any] | None = None,
    strict_delivery: bool = False,
) -> Any:
    """Read one provider attribute while preserving unavailable-value evidence.

    Callers passing a pre-read multi ``attrs`` mapping pass
    ``strict_delivery=True`` so an unproved delivery surfaces
    verdict-visible; the internal single read stays lenient.
    """
    values = attrs if attrs is not None else read_attributes(raw, sh, handle, [attr])
    return attr_or_record(
        values,
        attr,
        label=f"{label} (producer_mechanism={mechanism})",
        reason="not_operational",
        inherit_mechanism=False,
        strict_delivery=strict_delivery,
    )


def _record_attribute_mismatch(
    *,
    label: str,
    expected: str,
    actual: str,
    kind: str,
    mechanism: str,
    operation: str = "C_GetAttributeValue",
) -> C.Classification:
    """Record a provider readback mismatch without raising before cleanup."""
    return C.record_as(
        "wrong_result",
        kind=kind,
        label=label,
        operation=operation,
        mechanism=mechanism,
        summary=f"{label}: provider returned {actual}; expected {expected}",
        detail={"attribute": {"expected": expected, "actual": actual}},
    )


def _record_output_mismatch(
    *,
    label: str,
    expected: str,
    actual: str,
    operation: str,
    mechanism: str,
    kind: str = "crypto",
) -> C.Classification:
    """Record malformed non-attribute provider output for deferred reporting."""
    return C.record_as(
        "wrong_result",
        kind=kind,
        label=label,
        operation=operation,
        mechanism=mechanism,
        summary=f"{label}: provider returned {actual}; expected {expected}",
        detail={"output": {"expected": expected, "actual": actual}},
    )


def _record_policy_enforcement(
    *,
    claimed: bool,
    label: str,
    operation: str,
    mechanism: str,
    hard_results: list[C.Classification],
) -> None:
    """Record a policy result with operation identity, deferring behind hard findings."""
    if claimed:
        record = C.record_as(
            "accepted_invalid",
            kind="policy",
            label=label,
            operation=operation,
            mechanism=mechanism,
            expected=(CKR_KEY_FUNCTION_NOT_PERMITTED,),
            actual=CKR_OK,
            summary=f"{label}: claimed the protection then returned CKR_OK",
        )
    else:
        record = C.record_as(
            "honest_deviation",
            kind="policy",
            label=label,
            operation=operation,
            mechanism=mechanism,
            summary=f"{label}: module does not claim the requested protection",
        )
    if record.outcome == "pass":
        return
    if hard_results:
        hard_results.append(record)
    else:
        C.raise_for_record(record)


def _check_equal_attribute(
    value: Any,
    *,
    expected: Any,
    label: str,
    mechanism: str,
    kind: str = "metadata",
) -> C.Classification | None:
    """Return a structured mismatch for a present provider attribute.

    Compares by *value* (``==``), not by ``repr()``: a conformant readback is a
    plain ``int``/``bool``, while ``expected`` is often a ``CK_CONSTANT`` whose
    ``repr`` embeds its symbolic name -- ``repr(2) != repr(CKO_PUBLIC_KEY)`` even
    though ``2 == CKO_PUBLIC_KEY``. ``CK_CONSTANT`` is a plain ``int`` subclass
    with no custom ``__eq__``, so numeric equality is exact. The symbolic name
    is still surfaced in the diagnostic via ``repr(expected)``.
    """
    if value is MISSING_ATTRIBUTE:
        return None
    if value == expected:
        return None
    return _record_attribute_mismatch(
        label=label,
        expected=repr(expected),
        actual=repr(value),
        kind=kind,
        mechanism=mechanism,
    )


def _check_bytes_attribute(
    value: Any,
    *,
    expected_len: int,
    label: str,
    mechanism: str,
    kind: str = "crypto",
    allowed_lengths: tuple[int, ...] = (),
) -> C.Classification | None:
    """Return one structured mismatch for a present byte-valued output."""
    if value is MISSING_ATTRIBUTE:
        return None
    if not isinstance(value, bytes):
        return _record_attribute_mismatch(
            label=label,
            expected=repr(f"{expected_len}-byte bytes"),
            actual=repr(value),
            kind=kind,
            mechanism=mechanism,
        )
    if len(value) == expected_len:
        return None
    if len(value) in allowed_lengths:
        return C.record_as(
            "honest_deviation",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=(
                f"{label}: requested {expected_len} bytes, got {len(value)} bytes; "
                f"permitted lengths are {expected_len} and {allowed_lengths}"
            ),
            detail={"attribute": {"expected": repr(expected_len), "actual": repr(len(value))}},
        )
        return None
    return _record_attribute_mismatch(
        label=label,
        expected=repr(f"{expected_len}-byte bytes"),
        actual=repr(value),
        kind=kind,
        mechanism=mechanism,
    )


def _skip_if_no_ml_kem(rs: Any) -> None:
    """Skip the test if ML_KEM mechanism is not available."""
    if not rs.has_mechanism("ML_KEM"):
        pytest.skip("ML_KEM mechanism not supported by module")


def _generate_ml_kem_keypair(
    rs: Any,
    param_set: int | None = None,
    CKA_ENCAPSULATE_OVERRIDE: bool | None = True,  # noqa: N803
    CKA_DECAPSULATE_OVERRIDE: bool | None = True,  # noqa: N803
) -> tuple[int, int]:
    """Generate an ML-KEM key pair with encapsulate/decapsulate capabilities.

    :param param_set: Optional parameter set int value.
        If None, defaults to CKP_ML_KEM_768.
    """
    effective_param = param_set if param_set is not None else CKP_ML_KEM_768

    public_attrs = {
        CKA_TOKEN: False,
    }
    if CKA_ENCAPSULATE_OVERRIDE is not None:
        public_attrs[CKA_ENCAPSULATE] = CKA_ENCAPSULATE_OVERRIDE

    # NOTE (#72): no CKA_SENSITIVE request -- KEM tests never read the
    # private value, so the token chooses sensitivity. Asking FALSE fails
    # on modules whose private keys are always sensitive.
    private_attrs = {
        CKA_EXTRACTABLE: False,
        CKA_TOKEN: False,
    }
    if CKA_DECAPSULATE_OVERRIDE is not None:
        private_attrs[CKA_DECAPSULATE] = CKA_DECAPSULATE_OVERRIDE

    return gen_keypair(
        rs.raw,
        rs.sh,
        CKM_ML_KEM_KEY_PAIR_GEN,
        pub_base=[attr_ulong(CKA_PARAMETER_SET, effective_param)],
        priv_base=[],
        public_attrs=public_attrs,
        private_attrs=private_attrs,
        pub_skip={CKA_PARAMETER_SET},
    )


def _encap_attrs(
    key_type: int = CKK_AES, value_len: int | None = _ML_KEM_SHARED_SECRET_BYTES
) -> dict[int, Any]:
    """Standard template for an encapsulated/decapsulated key.

    Declares CKA_CLASS/CKA_KEY_TYPE and, by default, CKA_VALUE_LEN=32 (the ML-KEM shared
    secret size). The length is required by strict-but-conformant modules
    per PKCS#11 v3.2; pass ``value_len`` to request a different size (AES-128/192) or
    ``None`` to omit it deliberately.
    """
    attrs: dict[int, Any] = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
    }
    if value_len is not None:
        attrs[CKA_VALUE_LEN] = value_len
    return attrs


def _xfail_kem_operation_reject(exc: CkrAssertionError, operation: str) -> NoReturn:
    xfail_if_known_ckr(exc, _KEM_OPERATION_REJECT_RVS, f"ML-KEM {operation} not operational")
    raise exc


def _encapsulate_ml_kem_or_xfail(
    rs: Any,
    public_key: int,
    attrs: dict[int, Any],
    operation: str,
) -> tuple[int, bytes]:
    if not has_function(rs, "C_EncapsulateKey"):
        skip_without_function(rs, "C_EncapsulateKey", CKM_ML_KEM, CKF_ENCAPSULATE)
    try:
        return encapsulate_key(rs.raw, rs.sh, public_key, CKM_ML_KEM, attrs=attrs)
    except CkrAssertionError as exc:
        _xfail_kem_operation_reject(exc, operation)


def _decapsulate_ml_kem_or_xfail(
    rs: Any,
    private_key: int,
    ciphertext: bytes,
    attrs: dict[int, Any],
    operation: str,
) -> int:
    if not has_function(rs, "C_DecapsulateKey"):
        skip_without_function(rs, "C_DecapsulateKey", CKM_ML_KEM, CKF_DECAPSULATE)
    try:
        return decapsulate_key(rs.raw, rs.sh, private_key, CKM_ML_KEM, ciphertext, attrs=attrs)
    except CkrAssertionError as exc:
        _xfail_kem_operation_reject(exc, operation)


class TestMLKEMKeyGeneration:
    """ML-KEM key pair generation tests."""

    def test_ml_kem_available(self, p11_module_session: Any) -> None:
        """Check that ML_KEM mechanism is available."""
        _skip_if_no_ml_kem(p11_module_session)

    def test_ml_kem_keypair_gen(self, p11_module_session: Any) -> None:
        """Generate an ML-KEM key pair."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        hard_results: list[C.Classification] = []
        try:
            if not pub:
                hard_results.append(
                    _record_output_mismatch(
                        label="CKM_ML_KEM_KEY_PAIR_GEN:public-key handle",
                        expected="non-zero object handle",
                        actual=repr(pub),
                        operation="C_GenerateKeyPair",
                        mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
                        kind="lifecycle",
                    )
                )
            if not priv:
                hard_results.append(
                    _record_output_mismatch(
                        label="CKM_ML_KEM_KEY_PAIR_GEN:private-key handle",
                        expected="non-zero object handle",
                        actual=repr(priv),
                        operation="C_GenerateKeyPair",
                        mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
                        kind="lifecycle",
                    )
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        C.raise_strongest(hard_results)

    def test_ml_kem_keypair_classes(self, p11_module_session: Any) -> None:
        """ML-KEM public key is PublicKey, private is PrivateKey."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        hard_results: list[C.Classification] = []
        try:
            pub_cls = _read_attr_or_record(
                rs.raw,
                rs.sh,
                pub,
                CKA_CLASS,
                label="CKM_ML_KEM_KEY_PAIR_GEN:public-key CKA_CLASS readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            priv_cls = _read_attr_or_record(
                rs.raw,
                rs.sh,
                priv,
                CKA_CLASS,
                label="CKM_ML_KEM_KEY_PAIR_GEN:private-key CKA_CLASS readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            mismatch = _check_equal_attribute(
                pub_cls,
                expected=CKO_PUBLIC_KEY,
                label="CKM_ML_KEM_KEY_PAIR_GEN:public-key CKA_CLASS readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            mismatch = _check_equal_attribute(
                priv_cls,
                expected=CKO_PRIVATE_KEY,
                label="CKM_ML_KEM_KEY_PAIR_GEN:private-key CKA_CLASS readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        C.raise_strongest(hard_results)

    def test_ml_kem_keypair_key_type(self, p11_module_session: Any) -> None:
        """ML-KEM keys report correct key type."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        hard_results: list[C.Classification] = []
        try:
            pub_kt = _read_attr_or_record(
                rs.raw,
                rs.sh,
                pub,
                CKA_KEY_TYPE,
                label="CKM_ML_KEM_KEY_PAIR_GEN:public-key CKA_KEY_TYPE readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            priv_kt = _read_attr_or_record(
                rs.raw,
                rs.sh,
                priv,
                CKA_KEY_TYPE,
                label="CKM_ML_KEM_KEY_PAIR_GEN:private-key CKA_KEY_TYPE readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            mismatch = _check_equal_attribute(
                pub_kt,
                expected=CKK_ML_KEM,
                label="CKM_ML_KEM_KEY_PAIR_GEN:public-key CKA_KEY_TYPE readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            mismatch = _check_equal_attribute(
                priv_kt,
                expected=CKK_ML_KEM,
                label="CKM_ML_KEM_KEY_PAIR_GEN:private-key CKA_KEY_TYPE readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        C.raise_strongest(hard_results)

    def test_ml_kem_private_key_derive_false(self, p11_module_session: Any) -> None:
        """Generated ML-KEM private keys must not claim CKA_DERIVE=True."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        hard_results: list[C.Classification] = []
        try:
            derive = _read_attr_or_record(
                rs.raw,
                rs.sh,
                priv,
                CKA_DERIVE,
                label="ML-KEM private key CKA_DERIVE",
                mechanism="CKM_ML_KEM",
            )
            if derive is not MISSING_ATTRIBUTE and derive is not False:
                hard_results.append(
                    _record_attribute_mismatch(
                        label="ML-KEM private key CKA_DERIVE",
                        expected=repr(False),
                        actual=repr(derive),
                        kind="metadata",
                        mechanism="CKM_ML_KEM",
                    )
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        C.raise_strongest(hard_results)

    def test_ml_kem_two_keypairs_distinct(self, p11_module_session: Any) -> None:
        """Two ML-KEM key pair generations produce distinct keys."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub_a = priv_a = pub_b = priv_b = 0
        hard_results: list[C.Classification] = []
        try:
            pub_a, priv_a = _generate_ml_kem_keypair(rs)
            pub_b, priv_b = _generate_ml_kem_keypair(rs)
            # Public keys must differ (overwhelming probability)
            val_a = _read_attr_or_record(
                rs.raw,
                rs.sh,
                pub_a,
                CKA_VALUE,
                label="CKM_ML_KEM_KEY_PAIR_GEN:first public-key CKA_VALUE readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            val_b = _read_attr_or_record(
                rs.raw,
                rs.sh,
                pub_b,
                CKA_VALUE,
                label="CKM_ML_KEM_KEY_PAIR_GEN:second public-key CKA_VALUE readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            if val_a is not MISSING_ATTRIBUTE and val_b is not MISSING_ATTRIBUTE and val_a == val_b:
                hard_results.append(
                    _record_attribute_mismatch(
                        label="CKM_ML_KEM_KEY_PAIR_GEN:independent public-key values",
                        expected="different values",
                        actual=repr(val_a),
                        kind="crypto",
                        mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
                    )
                )
        finally:
            if pub_a:
                destroy_quietly(rs.raw, rs.sh, pub_a)
            if priv_a:
                destroy_quietly(rs.raw, rs.sh, priv_a)
            if pub_b:
                destroy_quietly(rs.raw, rs.sh, pub_b)
            if priv_b:
                destroy_quietly(rs.raw, rs.sh, priv_b)
        C.raise_strongest(hard_results)


@pytest.mark.v32
@pytest.mark.needs_function("C_EncapsulateKey")
class TestMLKEMEncapsulateDecapsulate:
    """ML-KEM encapsulate/decapsulate round-trip tests."""

    def test_encapsulate_returns_ciphertext_and_key(self, p11_module_session: Any) -> None:
        """C_EncapsulateKey returns a ciphertext and a secret key."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        shared = 0
        hard_results: list[C.Classification] = []
        try:
            shared, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "encapsulate",
            )
            if not isinstance(ct, bytes):
                hard_results.append(
                    _record_output_mismatch(
                        label="CKM_ML_KEM:C_EncapsulateKey ciphertext",
                        expected="non-empty bytes",
                        actual=repr(ct),
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                    )
                )
            elif not ct:
                hard_results.append(
                    _record_output_mismatch(
                        label="CKM_ML_KEM:C_EncapsulateKey ciphertext",
                        expected="non-empty bytes",
                        actual=repr(ct),
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                    )
                )
            if not shared:
                hard_results.append(
                    _record_output_mismatch(
                        label="CKM_ML_KEM:C_EncapsulateKey shared-secret handle",
                        expected="non-zero object handle",
                        actual=repr(shared),
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                        kind="lifecycle",
                    )
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if shared:
                destroy_quietly(rs.raw, rs.sh, shared)
        C.raise_strongest(hard_results)

    def test_encapsulate_ciphertext_nonzero(self, p11_module_session: Any) -> None:
        """Ciphertext from encapsulate_key is non-trivially non-zero."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        shared = 0
        hard_results: list[C.Classification] = []
        try:
            shared, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "encapsulate",
            )
            if not isinstance(ct, bytes) or not ct or ct == bytes(len(ct)):
                hard_results.append(
                    _record_output_mismatch(
                        label="CKM_ML_KEM:C_EncapsulateKey ciphertext",
                        expected="non-empty, non-zero ciphertext bytes",
                        actual=repr(ct),
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                    )
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if shared:
                destroy_quietly(rs.raw, rs.sh, shared)
        C.raise_strongest(hard_results)

    def test_encapsulate_decapsulate_shared_secret_matches(self, p11_module_session: Any) -> None:
        """Encapsulated and decapsulated shared secrets match."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        encap_handle = 0
        decap_handle = 0
        hard_results: list[C.Classification] = []
        try:
            encap_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "encapsulate",
            )
            decap_handle = _decapsulate_ml_kem_or_xfail(
                rs,
                priv,
                ct,
                _encap_attrs(),
                "decapsulate",
            )
            # Both sides must produce the same shared secret
            encap_value = _read_attr_or_record(
                rs.raw,
                rs.sh,
                encap_handle,
                CKA_VALUE,
                label="CKM_ML_KEM:encapsulated shared-secret CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            decap_value = _read_attr_or_record(
                rs.raw,
                rs.sh,
                decap_handle,
                CKA_VALUE,
                label="CKM_ML_KEM:decapsulated shared-secret CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            mismatch = _check_bytes_attribute(
                encap_value,
                expected_len=_ML_KEM_SHARED_SECRET_BYTES,
                label="CKM_ML_KEM:encapsulated shared-secret CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            mismatch = _check_bytes_attribute(
                decap_value,
                expected_len=_ML_KEM_SHARED_SECRET_BYTES,
                label="CKM_ML_KEM:decapsulated shared-secret CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            if (
                encap_value is not MISSING_ATTRIBUTE
                and decap_value is not MISSING_ATTRIBUTE
                and encap_value != decap_value
            ):
                hard_results.append(
                    _record_attribute_mismatch(
                        label="CKM_ML_KEM:encapsulate/decapsulate shared-secret match",
                        expected=repr(encap_value),
                        actual=repr(decap_value),
                        kind="crypto",
                        mechanism="CKM_ML_KEM",
                        operation="C_DecapsulateKey",
                    )
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if encap_handle:
                destroy_quietly(rs.raw, rs.sh, encap_handle)
            if decap_handle:
                destroy_quietly(rs.raw, rs.sh, decap_handle)
        C.raise_strongest(hard_results)

    def test_two_encapsulations_produce_different_ciphertexts(
        self, p11_module_session: Any
    ) -> None:
        """Separate encapsulation calls produce different ciphertexts (fresh randomness)."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        s1 = s2 = 0
        try:
            s1, ct1 = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "encapsulate",
            )
            s2, ct2 = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "encapsulate",
            )
            if ct1 == ct2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_ML_KEM:encapsulation must use fresh randomness",
                    operation="C_EncapsulateKey",
                    mechanism="CKM_ML_KEM",
                    summary=(
                        "Two ML-KEM encapsulations against the same public key produced "
                        "identical ciphertexts -- encapsulation randomness was reused"
                    ),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if s1:
                destroy_quietly(rs.raw, rs.sh, s1)
            if s2:
                destroy_quietly(rs.raw, rs.sh, s2)

    def test_decapsulate_with_wrong_key_fails_or_differs(self, p11_module_session: Any) -> None:
        """Decapsulating with a different private key produces a different (or no) secret."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub_a = priv_a = pub_b = priv_b = 0
        encap_handle = 0
        wrong_handle = 0
        hard_results: list[C.Classification] = []
        try:
            pub_a, priv_a = _generate_ml_kem_keypair(rs)
            pub_b, priv_b = _generate_ml_kem_keypair(rs)
            encap_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub_a,
                _encap_attrs(),
                "encapsulate",
            )

            try:
                wrong_handle = decapsulate_key(
                    rs.raw,
                    rs.sh,
                    priv_b,
                    CKM_ML_KEM,
                    ct,
                    attrs=_encap_attrs(),
                )
                # If it succeeds, the secrets must differ (ML-KEM implicit rejection)
                encap_val = _read_attr_or_record(
                    rs.raw,
                    rs.sh,
                    encap_handle,
                    CKA_VALUE,
                    label="CKM_ML_KEM:correct shared-secret CKA_VALUE readback",
                    mechanism="CKM_ML_KEM",
                )
                wrong_val = _read_attr_or_record(
                    rs.raw,
                    rs.sh,
                    wrong_handle,
                    CKA_VALUE,
                    label="CKM_ML_KEM:wrong-key shared-secret CKA_VALUE readback",
                    mechanism="CKM_ML_KEM",
                )
                mismatch = _check_bytes_attribute(
                    encap_val,
                    expected_len=_ML_KEM_SHARED_SECRET_BYTES,
                    label="CKM_ML_KEM:correct shared-secret CKA_VALUE readback",
                    mechanism="CKM_ML_KEM",
                )
                if mismatch is not None:
                    hard_results.append(mismatch)
                mismatch = _check_bytes_attribute(
                    wrong_val,
                    expected_len=_ML_KEM_SHARED_SECRET_BYTES,
                    label="CKM_ML_KEM:wrong-key shared-secret CKA_VALUE readback",
                    mechanism="CKM_ML_KEM",
                )
                if mismatch is not None:
                    hard_results.append(mismatch)
                if (
                    encap_val is not MISSING_ATTRIBUTE
                    and wrong_val is not MISSING_ATTRIBUTE
                    and isinstance(encap_val, bytes)
                    and len(encap_val) == _ML_KEM_SHARED_SECRET_BYTES
                    and isinstance(wrong_val, bytes)
                    and len(wrong_val) == _ML_KEM_SHARED_SECRET_BYTES
                    and encap_val == wrong_val
                ):
                    hard_results.append(
                        _record_attribute_mismatch(
                            label="CKM_ML_KEM:wrong-key decapsulation must differ",
                            expected="different shared secret",
                            actual=repr(wrong_val),
                            kind="crypto",
                            mechanism="CKM_ML_KEM",
                            operation="C_DecapsulateKey",
                        )
                    )
            except CkrAssertionError as exc:
                # An explicit rejection is also acceptable for this behavioral check.
                reject_or_classify(
                    exc,
                    DECAPSULATE_BAD_CIPHERTEXT_RVS,
                    label="ML-KEM wrong-key decapsulate",
                    kind="crypto",
                    operation="C_DecapsulateKey",
                    mechanism="CKM_ML_KEM",
                )
        finally:
            if pub_a:
                destroy_quietly(rs.raw, rs.sh, pub_a)
            if priv_a:
                destroy_quietly(rs.raw, rs.sh, priv_a)
            if pub_b:
                destroy_quietly(rs.raw, rs.sh, pub_b)
            if priv_b:
                destroy_quietly(rs.raw, rs.sh, priv_b)
            if encap_handle:
                destroy_quietly(rs.raw, rs.sh, encap_handle)
            if wrong_handle:
                destroy_quietly(rs.raw, rs.sh, wrong_handle)
        C.raise_strongest(hard_results)


@pytest.mark.v32
@pytest.mark.kat
@pytest.mark.needs_function("C_EncapsulateKey")
class TestMLKEMCiphertextSize:
    """Verify ciphertext sizes match FIPS 203 spec for each ML-KEM parameter set."""

    @pytest.mark.parametrize(
        "param_set,expected_ct_len",
        [
            ("ML_KEM_512", 768),
            ("ML_KEM_768", 1088),
            ("ML_KEM_1024", 1568),
        ],
    )
    def test_ciphertext_size(
        self,
        p11_module_session: Any,
        param_set: str,
        expected_ct_len: int,
    ) -> None:
        """Ciphertext size matches FIPS 203 for this ML-KEM parameter set."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        shared = 0
        hard_results: list[C.Classification] = []
        try:
            shared, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "encapsulate",
            )

            if not isinstance(ct, bytes) or not ct:
                hard_results.append(
                    _record_output_mismatch(
                        label="ML-KEM ciphertext size",
                        expected="non-empty bytes",
                        actual=repr(ct),
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                    )
                )
            elif len(ct) not in _ML_KEM_CIPHERTEXT_SIZES.values():
                hard_results.append(
                    C.record_as(
                        "honest_deviation",
                        kind="crypto",
                        label="ML-KEM ciphertext size",
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                        summary=f"Unexpected ciphertext size {len(ct)} - may be non-standard",
                        detail={"output": {"expected": "FIPS 203 size", "actual": repr(len(ct))}},
                    )
                )
            elif len(ct) != expected_ct_len:
                pytest.skip(f"Module uses different ML-KEM parameter set (ct_len={len(ct)})")
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if shared:
                destroy_quietly(rs.raw, rs.sh, shared)
        C.raise_strongest(hard_results)


@pytest.mark.v32
@pytest.mark.needs_function("C_EncapsulateKey")
class TestMLKEMKeyDerivation:
    """ML-KEM encapsulation producing specific key types (AES-128, AES-256)."""

    def test_encapsulate_produces_aes128_key(self, p11_module_session: Any) -> None:
        """encapsulate_key with key_type=AES and VALUE_LEN=16 produces AES-128."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        aes_handle = 0
        hard_results: list[C.Classification] = []
        try:
            aes_attrs: dict[int, Any] = {
                CKA_KEY_TYPE: CKK_AES,
                CKA_VALUE_LEN: 16,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
                CKA_TOKEN: False,
            }
            aes_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                aes_attrs,
                "AES-128 encapsulate",
            )
            if not isinstance(ct, bytes) or not ct:
                hard_results.append(
                    _record_output_mismatch(
                        label="CKM_ML_KEM:C_EncapsulateKey AES-128 ciphertext",
                        expected="non-empty bytes",
                        actual=repr(ct),
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                    )
                )
            kt = _read_attr_or_record(
                rs.raw,
                rs.sh,
                aes_handle,
                CKA_KEY_TYPE,
                label="CKM_ML_KEM:encapsulated AES-128 key CKA_KEY_TYPE readback",
                mechanism="CKM_ML_KEM",
            )
            mismatch = _check_equal_attribute(
                kt,
                expected=CKK_AES,
                label="CKM_ML_KEM:encapsulated AES-128 key CKA_KEY_TYPE readback",
                mechanism="CKM_ML_KEM",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            value = _read_attr_or_record(
                rs.raw,
                rs.sh,
                aes_handle,
                CKA_VALUE,
                label="CKM_ML_KEM:encapsulated AES-128 key CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            mismatch = _check_bytes_attribute(
                value,
                expected_len=16,
                label="CKM_ML_KEM:encapsulated AES-128 key CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
                allowed_lengths=(32,),
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            if value is not MISSING_ATTRIBUTE and isinstance(value, bytes) and len(value) != 16:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    f"ML-KEM encapsulate with CKA_VALUE_LEN=16 produced {len(value)}-byte key "
                    "instead of 16-byte AES-128. Module ignores CKA_VALUE_LEN for "
                    "KEM-derived keys "
                    "-- the ML-KEM shared secret is always 32 bytes per FIPS 203.",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="PKCS#11 v3.2 Sec.5.18.9; FIPS 203",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if aes_handle:
                destroy_quietly(rs.raw, rs.sh, aes_handle)
        C.raise_strongest(hard_results)

    def test_encapsulate_produces_aes256_key(self, p11_module_session: Any) -> None:
        """encapsulate_key with key_type=AES and VALUE_LEN=32 produces AES-256."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        aes_handle = 0
        hard_results: list[C.Classification] = []
        try:
            aes_attrs: dict[int, Any] = {
                CKA_KEY_TYPE: CKK_AES,
                CKA_VALUE_LEN: 32,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
                CKA_TOKEN: False,
            }
            aes_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                aes_attrs,
                "AES-256 encapsulate",
            )
            if not isinstance(ct, bytes) or not ct:
                hard_results.append(
                    _record_output_mismatch(
                        label="CKM_ML_KEM:C_EncapsulateKey AES-256 ciphertext",
                        expected="non-empty bytes",
                        actual=repr(ct),
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                    )
                )
            kt = _read_attr_or_record(
                rs.raw,
                rs.sh,
                aes_handle,
                CKA_KEY_TYPE,
                label="CKM_ML_KEM:encapsulated AES-256 key CKA_KEY_TYPE readback",
                mechanism="CKM_ML_KEM",
            )
            mismatch = _check_equal_attribute(
                kt,
                expected=CKK_AES,
                label="CKM_ML_KEM:encapsulated AES-256 key CKA_KEY_TYPE readback",
                mechanism="CKM_ML_KEM",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            value = _read_attr_or_record(
                rs.raw,
                rs.sh,
                aes_handle,
                CKA_VALUE,
                label="CKM_ML_KEM:encapsulated AES-256 key CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            mismatch = _check_bytes_attribute(
                value,
                expected_len=32,
                label="CKM_ML_KEM:encapsulated AES-256 key CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if aes_handle:
                destroy_quietly(rs.raw, rs.sh, aes_handle)
        C.raise_strongest(hard_results)

    @pytest.mark.parametrize(
        "param_set_name,expected_ct_len",
        [
            ("ML_KEM_512", 768),
            ("ML_KEM_768", 1088),
            ("ML_KEM_1024", 1568),
        ],
    )
    def test_parameter_set_produces_correct_ciphertext_size(
        self,
        p11_module_session: Any,
        param_set_name: str,
        expected_ct_len: int,
    ) -> None:
        """Requesting a specific ML-KEM parameter set produces the expected ciphertext size."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        param_set = _PARAM_MAP[param_set_name]
        try:
            pub, priv = _generate_ml_kem_keypair(rs, param_set=param_set)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                KEYPAIR_RUNTIME_REJECT_RVS,
                f"ML-KEM keypair (CKA_PARAMETER_SET={param_set_name}) not operational",
            )
            raise
        shared = 0
        hard_results: list[C.Classification] = []
        try:
            shared, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "encapsulate",
            )
            if not isinstance(ct, bytes) or len(ct) != expected_ct_len:
                hard_results.append(
                    _record_output_mismatch(
                        label=f"CKM_ML_KEM:{param_set_name} ciphertext",
                        expected=repr(f"{expected_ct_len}-byte bytes"),
                        actual=repr(ct),
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                    )
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if shared:
                destroy_quietly(rs.raw, rs.sh, shared)
        C.raise_strongest(hard_results)


@pytest.mark.v32
@pytest.mark.needs_function("C_EncapsulateKey")
class TestMLKEMDecapsulation:
    """ML-KEM decapsulation tests with various target templates."""

    @pytest.mark.parametrize("aes_len", [16, 24, 32])
    def test_decapsulate_aes_key_sizes(self, p11_module_session: Any, aes_len: int) -> None:
        """Decapsulate to AES keys of different sizes (128, 192, 256 bits)."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        encap_handle = 0
        decap_handle = 0
        try:
            # Encapsulate
            attrs = _encap_attrs(CKK_AES, value_len=aes_len)
            encap_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                attrs,
                "AES encapsulate",
            )
            # Decapsulate specifying minimal template
            decap_handle = _decapsulate_ml_kem_or_xfail(
                rs,
                priv,
                ct,
                attrs,
                "AES decapsulate",
            )

            # Verification
            hard_results: list[C.Classification] = []
            enc_val = _read_attr_or_record(
                rs.raw,
                rs.sh,
                encap_handle,
                CKA_VALUE,
                label="CKM_ML_KEM:encapsulated AES CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            dec_val = _read_attr_or_record(
                rs.raw,
                rs.sh,
                decap_handle,
                CKA_VALUE,
                label="CKM_ML_KEM:decapsulated AES CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            allowed_lengths = (32,) if aes_len != 32 else ()
            mismatch = _check_bytes_attribute(
                enc_val,
                expected_len=aes_len,
                label="CKM_ML_KEM:encapsulated AES CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
                allowed_lengths=allowed_lengths,
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            mismatch = _check_bytes_attribute(
                dec_val,
                expected_len=aes_len,
                label="CKM_ML_KEM:decapsulated AES CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
                allowed_lengths=allowed_lengths,
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            if (
                enc_val is not MISSING_ATTRIBUTE
                and dec_val is not MISSING_ATTRIBUTE
                and enc_val != dec_val
            ):
                hard_results.append(
                    _record_attribute_mismatch(
                        label="CKM_ML_KEM:encapsulate/decapsulate AES-key match",
                        expected=repr(enc_val),
                        actual=repr(dec_val),
                        kind="crypto",
                        mechanism="CKM_ML_KEM",
                        operation="C_DecapsulateKey",
                    )
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if encap_handle:
                destroy_quietly(rs.raw, rs.sh, encap_handle)
            if decap_handle:
                destroy_quietly(rs.raw, rs.sh, decap_handle)
        C.raise_strongest(hard_results)

    def test_decapsulate_generic_secret(self, p11_module_session: Any) -> None:
        """Decapsulate to CKK_GENERIC_SECRET (default 32 bytes for ML-KEM)."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        encap_handle = 0
        decap_handle = 0
        try:
            encap_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(CKK_GENERIC_SECRET),
                "generic-secret encapsulate",
            )
            decap_handle = _decapsulate_ml_kem_or_xfail(
                rs,
                priv,
                ct,
                _encap_attrs(CKK_GENERIC_SECRET),
                "generic-secret decapsulate",
            )

            hard_results: list[C.Classification] = []
            dec_val = _read_attr_or_record(
                rs.raw,
                rs.sh,
                decap_handle,
                CKA_VALUE,
                label="CKM_ML_KEM:decapsulated generic-secret CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            mismatch = _check_bytes_attribute(
                dec_val,
                expected_len=32,
                label="CKM_ML_KEM:decapsulated generic-secret CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if encap_handle:
                destroy_quietly(rs.raw, rs.sh, encap_handle)
            if decap_handle:
                destroy_quietly(rs.raw, rs.sh, decap_handle)
        C.raise_strongest(hard_results)

    def test_decapsulate_extractability_flags(self, p11_module_session: Any) -> None:
        """Decapsulate with specific security flags (if supported by provider)."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        encap_handle = 0
        decap_handle = 0
        try:
            encap_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "encapsulate",
            )
            decap_handle = _decapsulate_ml_kem_or_xfail(
                rs,
                priv,
                ct,
                {
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_EXTRACTABLE: False,
                    CKA_SENSITIVE: True,
                },
                "security-flag decapsulate",
            )
            attrs = read_attributes(rs.raw, rs.sh, decap_handle, [CKA_EXTRACTABLE, CKA_SENSITIVE])
            hard_results: list[C.Classification] = []
            extractable = _read_attr_or_record(
                rs.raw,
                rs.sh,
                decap_handle,
                CKA_EXTRACTABLE,
                label="CKM_ML_KEM:decapsulated CKA_EXTRACTABLE readback",
                mechanism="CKM_ML_KEM",
                attrs=attrs,
                strict_delivery=True,
            )
            sensitive = _read_attr_or_record(
                rs.raw,
                rs.sh,
                decap_handle,
                CKA_SENSITIVE,
                label="CKM_ML_KEM:decapsulated CKA_SENSITIVE readback",
                mechanism="CKM_ML_KEM",
                attrs=attrs,
                strict_delivery=True,
            )
            mismatch = _check_equal_attribute(
                extractable,
                expected=False,
                label="CKM_ML_KEM:decapsulated CKA_EXTRACTABLE readback",
                mechanism="CKM_ML_KEM",
                kind="policy",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            mismatch = _check_equal_attribute(
                sensitive,
                expected=True,
                label="CKM_ML_KEM:decapsulated CKA_SENSITIVE readback",
                mechanism="CKM_ML_KEM",
                kind="policy",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if encap_handle:
                destroy_quietly(rs.raw, rs.sh, encap_handle)
            if decap_handle:
                destroy_quietly(rs.raw, rs.sh, decap_handle)
        C.raise_strongest(hard_results)

    @pytest.mark.parametrize("function", ["C_EncapsulateKey", "C_DecapsulateKey"])
    @pytest.mark.parametrize("sealed", [True, False], ids=["sealed", "default"])
    def test_output_key_attributes(
        self, p11_module_session: Any, function: str, sealed: bool
    ) -> None:
        """The key of either side has the attributes that the standard and the template give it.

        PKCS#11 v3.2 sections 5.18.8 and 5.18.9: the new key has CKA_ALWAYS_SENSITIVE,
        CKA_NEVER_EXTRACTABLE and CKA_LOCAL set to CK_FALSE, and CKA_EXTRACTABLE as in the
        template "with a default of CK_TRUE if not provided". The value of a key that is
        sensitive and not extractable must stay unreadable.
        """
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        attrs = _encap_attrs()
        del attrs[CKA_SENSITIVE], attrs[CKA_EXTRACTABLE]
        if sealed:
            attrs |= {CKA_SENSITIVE: True, CKA_EXTRACTABLE: False}
        expected: dict[int, bool] = {
            CKA_ALWAYS_SENSITIVE: False,
            CKA_NEVER_EXTRACTABLE: False,
            CKA_LOCAL: False,
            CKA_EXTRACTABLE: not sealed,
        }
        # A wrong value that contradicts nothing and that nobody asked for is a deviation. A
        # false history or an ignored template value promises a protection that is not there.
        deviations = {CKA_LOCAL} if sealed else {CKA_LOCAL, CKA_EXTRACTABLE}
        if sealed and function == "C_DecapsulateKey":
            # test_decapsulate_extractability_flags reports the two flags of this key.
            del expected[CKA_EXTRACTABLE]
        elif sealed:
            expected[CKA_SENSITIVE] = True
        pub, priv = _generate_ml_kem_keypair(rs)
        handles = [pub, priv]
        label = f"CKM_ML_KEM:{function} key ({'sealed' if sealed else 'default'} template)"
        hard_results: list[C.Classification] = []
        try:
            # The control for the decapsulation is an encapsulation with the usual template.
            encapsulated = function == "C_EncapsulateKey"
            key, ciphertext = _encapsulate_ml_kem_or_xfail(
                rs, pub, attrs if encapsulated else _encap_attrs(), "encapsulate"
            )
            handles.append(key)
            if not encapsulated:
                key = _decapsulate_ml_kem_or_xfail(rs, priv, ciphertext, attrs, "decapsulate")
                handles.append(key)
            wanted = [*expected, CKA_VALUE] if sealed else [*expected]
            values = read_attributes(rs.raw, rs.sh, key, wanted)
            for attribute, flag in expected.items():
                name = f"{label}: {ATTR_NAMES[attribute]}"
                actual = attr_or_record(
                    values,
                    attribute,
                    label=name,
                    reason="not_operational",
                    inherit_mechanism=False,
                    strict_delivery=True,
                )
                if actual is MISSING_ATTRIBUTE:
                    continue
                if attribute in deviations and actual is not flag and type(actual) is bool:
                    hard_results.append(
                        C.record_as(
                            "honest_deviation",
                            kind="metadata",
                            label=name,
                            operation=function,
                            mechanism="CKM_ML_KEM",
                            summary=f"{name} is {actual}; the standard sets it to {flag}",
                        )
                    )
                    continue
                requested = attribute in (CKA_SENSITIVE, CKA_EXTRACTABLE)
                mismatch = _check_equal_attribute(
                    actual,
                    expected=flag,
                    label=name,
                    mechanism="CKM_ML_KEM",
                    kind="policy" if requested else "metadata",
                )
                if mismatch is not None:
                    hard_results.append(mismatch)
            if sealed:
                value = attr_or_record(
                    values,
                    CKA_VALUE,
                    label=f"{label}: CKA_VALUE",
                    inherit_mechanism=False,
                    strict_delivery=True,
                    sensitive_is_conformant=True,
                )
                if value is not MISSING_ATTRIBUTE and len(value) > 0:
                    hard_results.append(
                        C.record_as(
                            "self_contradiction",
                            kind="policy",
                            label=f"{label}: CKA_VALUE",
                            operation="C_GetAttributeValue",
                            mechanism="CKM_ML_KEM",
                            summary=f"{label}: the value of a sensitive key was delivered",
                            detail={"delivered_bytes": len(value)},
                        )
                    )
        finally:
            for handle in handles:
                destroy_quietly(rs.raw, rs.sh, handle)
        C.raise_strongest(hard_results)


@pytest.mark.v32
@pytest.mark.needs_function("C_EncapsulateKey")
class TestMLKEMNegative:
    """Negative tests for ML-KEM KEM operations."""

    def test_decapsulate_with_invalid_attributes_in_template(self, p11_module_session: Any) -> None:
        """Injecting prohibited attributes (like CKA_VALUE) should fail."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub = priv = encap_handle = 0
        try:
            pub, priv = _generate_ml_kem_keypair(rs)
            encap_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "negative-test setup encapsulate",
            )
            handle = CK_OBJECT_HANDLE(0)
            mech = mech_simple(CKM_ML_KEM)
            tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_bytes(CKA_VALUE, b"injected"),
            )
            ct_buf = to_ubyte_buf(ct)
            rv = rs.raw.C_DecapsulateKey(
                rs.sh,
                mech.byref(),
                priv,
                *template_ptr_count(tmpl),
                ct_buf,
                len(ct),
                byref(handle),
            )
            if rv == CKR_OK and handle.value:
                destroy_quietly(rs.raw, rs.sh, handle.value)
            # crypto-correctness: accepting CKA_VALUE in the decapsulation
            # template lets the caller dictate the derived key's secret bytes
            # instead of deriving them -- a break for any provider -> fail; an
            # expected template reject -> pass; another clean reject -> xfail.
            classify_negative_rv(
                rv,
                (
                    CKR_TEMPLATE_INCONSISTENT,
                    CKR_ATTRIBUTE_TYPE_INVALID,
                    CKR_ATTRIBUTE_READ_ONLY,
                ),
                label="inject CKA_VALUE into ML-KEM decapsulation template",
            )
        finally:
            if pub:
                destroy_quietly(rs.raw, rs.sh, pub)
            if priv:
                destroy_quietly(rs.raw, rs.sh, priv)
            if encap_handle:
                destroy_quietly(rs.raw, rs.sh, encap_handle)

    def test_decapsulate_invalid_ciphertext_length(self, p11_module_session: Any) -> None:
        """Off-by-one ciphertext length should fail."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub = priv = encap_handle = 0
        try:
            pub, priv = _generate_ml_kem_keypair(rs)
            encap_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "negative-test setup encapsulate",
            )
            short_ct = ct[:-1]
            handle = CK_OBJECT_HANDLE(0)
            mech = mech_simple(CKM_ML_KEM)
            tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY), attr_ulong(CKA_KEY_TYPE, CKK_AES)
            )
            short_ct_buf = to_ubyte_buf(short_ct)
            rv = rs.raw.C_DecapsulateKey(
                rs.sh,
                mech.byref(),
                priv,
                *template_ptr_count(tmpl),
                short_ct_buf,
                len(short_ct),
                byref(handle),
            )
            if rv == CKR_OK and handle.value:
                destroy_quietly(rs.raw, rs.sh, handle.value)
            classify_negative_rv(
                rv,
                DECAPSULATE_BAD_CIPHERTEXT_RVS,
                label="ML-KEM invalid ciphertext length",
            )
        finally:
            if pub:
                destroy_quietly(rs.raw, rs.sh, pub)
            if priv:
                destroy_quietly(rs.raw, rs.sh, priv)
            if encap_handle:
                destroy_quietly(rs.raw, rs.sh, encap_handle)

    def test_decapsulate_missing_permission_flag(self, p11_module_session: Any) -> None:
        """Decapsulate fails if CKA_DECAPSULATE is False on private key.

        Spec (PKCS#11 v3.2 Sec.5.18.9): CKR_KEY_FUNCTION_NOT_PERMITTED when
        CKA_DECAPSULATE is False.  Some modules return CKR_BUFFER_TOO_SMALL if
        they validate output buffer availability before checking key permissions.
        """
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs, CKA_DECAPSULATE_OVERRIDE=False)
        encap_handle = 0
        hard_results: list[C.Classification] = []
        try:
            encap_handle, ct = _encapsulate_ml_kem_or_xfail(
                rs,
                pub,
                _encap_attrs(),
                "negative-test setup encapsulate",
            )
            # Use raw call to assert specific CKR
            handle = ctypes.c_ulong(0)
            mech = mech_simple(CKM_ML_KEM)
            tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
            )
            ct_buf = to_ubyte_buf(ct)
            rv = rs.raw.C_DecapsulateKey(
                rs.sh,
                mech.byref(),
                priv,
                *template_ptr_count(tmpl),
                ct_buf,
                len(ct),
                ctypes.byref(handle),
            )
            if rv == CKR_OK and handle.value:
                destroy_quietly(rs.raw, rs.sh, handle.value)

            if rv != CKR_OK:
                # A rejection: the spec code passes, another clean code xfails.
                classify_negative_rv(
                    rv,
                    (CKR_KEY_FUNCTION_NOT_PERMITTED, CKR_BUFFER_TOO_SMALL),
                    label="decapsulate with CKA_DECAPSULATE=False on private key",
                )
                return

            # rv == CKR_OK -- policy claim/effect-check. Creation-time template
            # acceptance is independent claim evidence: _generate_ml_kem_keypair
            # above raises unless C_GenerateKeyPair returns CKR_OK, so reaching
            # this point already proves the module accepted CKA_DECAPSULATE=False
            # at create. The readback below corroborates the claim where
            # available, but a missing readback must not downgrade it -- that
            # would let one unreadable attribute mask a proven
            # decapsulate-permission violation. If the protection was claimed
            # and decapsulation still succeeded, the module contradicted itself.
            decap_flag = _read_attr_or_record(
                rs.raw,
                rs.sh,
                priv,
                CKA_DECAPSULATE,
                label="decapsulate with CKA_DECAPSULATE=False on private key",
                mechanism="CKM_ML_KEM",
            )
            if decap_flag is not MISSING_ATTRIBUTE and not isinstance(decap_flag, bool):
                hard_results.append(
                    _record_attribute_mismatch(
                        label="decapsulate with CKA_DECAPSULATE=False on private key",
                        expected=repr(False),
                        actual=repr(decap_flag),
                        kind="metadata",
                        mechanism="CKM_ML_KEM",
                    )
                )
            else:
                # decap_flag is either a bool or MISSING_ATTRIBUTE here.  A
                # missing readback does not erase the creation-time claim
                # (see comment above) -- it stays claimed=True and the missing
                # readback itself is already recorded by _read_attr_or_record.
                if decap_flag is MISSING_ATTRIBUTE:
                    claimed = True
                else:
                    claimed = decap_flag is False
                _record_policy_enforcement(
                    claimed=claimed,
                    label="decapsulate with CKA_DECAPSULATE=False on private key "
                    "(PKCS#11 v3.2 Sec.5.18.9 requires CKR_KEY_FUNCTION_NOT_PERMITTED)",
                    operation="C_DecapsulateKey",
                    mechanism="CKM_ML_KEM",
                    hard_results=hard_results,
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if encap_handle:
                destroy_quietly(rs.raw, rs.sh, encap_handle)
        C.raise_strongest(hard_results)

    def test_encapsulate_missing_permission_flag(self, p11_module_session: Any) -> None:
        """Encapsulate fails if CKA_ENCAPSULATE is False on public key.

        Spec (PKCS#11 v3.2 Sec.5.18.8): CKR_KEY_FUNCTION_NOT_PERMITTED when
        CKA_ENCAPSULATE is False.  Some modules validate output buffer
        availability before checking key permissions and return
        CKR_BUFFER_TOO_SMALL on the size-query call.

        Mirrors ``test_decapsulate_missing_permission_flag``: a clean rejection
        classifies 3-way, while a *full* successful encapsulation against a key
        that reads back CKA_ENCAPSULATE=False is a policy self-contradiction and
        must fail (not silently pass on CKR_OK).
        """
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs, CKA_ENCAPSULATE_OVERRIDE=False)
        handle = CK_OBJECT_HANDLE(0)
        size_query_handle = 0
        full_call_handle = 0
        hard_results: list[C.Classification] = []
        try:
            mech = mech_simple(CKM_ML_KEM)
            tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
            )
            # Drive the FULL operation, not just the size query: a non-conformant
            # size query (some modules answer CKR_BUFFER_TOO_SMALL to a NULL
            # pCiphertext query instead of reporting the required length) must
            # not mask whether the permission flag is actually enforced.  Use the
            # queried length when the module reports one, else a buffer
            # comfortably larger than the largest standard ML-KEM ciphertext so
            # the permission check is reached on every module.
            ct_len = CK_ULONG(0)
            size_rv = rs.raw.C_EncapsulateKey(
                rs.sh,
                mech.byref(),
                pub,
                *template_ptr_count(tmpl),
                None,  # pCiphertext (size query)
                byref(ct_len),
                byref(handle),
            )
            size_query_handle = int(handle.value)
            if size_rv == CKR_KEY_FUNCTION_NOT_PERMITTED:
                # Permission enforced already at the size query: spec-correct.
                classify_negative_rv(
                    size_rv,
                    (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                    label="encapsulate with CKA_ENCAPSULATE=False on public key "
                    "(PKCS#11 v3.2 Sec.5.18.8 requires CKR_KEY_FUNCTION_NOT_PERMITTED)",
                )
                return
            size_query_succeeded = size_rv == CKR_OK
            buf_len = ct_len.value if (size_query_succeeded and ct_len.value) else 4096
            ct_buf = (ctypes.c_ubyte * buf_len)()
            ct_len = CK_ULONG(buf_len)
            try:
                rv = rs.raw.C_EncapsulateKey(
                    rs.sh,
                    mech.byref(),
                    pub,
                    *template_ptr_count(tmpl),
                    ct_buf,
                    byref(ct_len),
                    byref(handle),
                )
            finally:
                full_call_handle = int(handle.value)

            expected_rvs = (CKR_KEY_FUNCTION_NOT_PERMITTED, CKR_BUFFER_TOO_SMALL)
            actual_success = bool(
                (size_rv == CKR_OK and size_query_handle) or (rv == CKR_OK and full_call_handle)
            )
            if rv != CKR_OK:
                if not actual_success:
                    # A rejection without any successful-effect handle: the spec
                    # code passes, another clean code xfails.
                    classify_negative_rv(
                        rv,
                        expected_rvs,
                        label="encapsulate with CKA_ENCAPSULATE=False on public key "
                        "(PKCS#11 v3.2 Sec.5.18.8 requires CKR_KEY_FUNCTION_NOT_PERMITTED)",
                    )
                    return

                if rv not in expected_rvs:
                    hard_results.append(
                        C.record_as(
                            "not_operational",
                            kind="policy",
                            label=(
                                "encapsulate with CKA_ENCAPSULATE=False on public key (full call)"
                            ),
                            operation="C_EncapsulateKey",
                            mechanism="CKM_ML_KEM",
                            expected=expected_rvs,
                            actual=rv,
                            summary=(
                                "encapsulate with CKA_ENCAPSULATE=False on public key "
                                f"rejected with {rv!r} after a successful-effect call"
                            ),
                        )
                    )

            if actual_success:
                # Only an operation that returned CKR_OK and a non-zero object
                # handle establishes a successful effect.  A size-query CKR_OK
                # with no handle is not evidence of accepted encapsulation.
                encap_flag = _read_attr_or_record(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKA_ENCAPSULATE,
                    label="encapsulate with CKA_ENCAPSULATE=False on public key",
                    mechanism="CKM_ML_KEM",
                )
                if encap_flag is not MISSING_ATTRIBUTE and not isinstance(encap_flag, bool):
                    hard_results.append(
                        _record_attribute_mismatch(
                            label="encapsulate with CKA_ENCAPSULATE=False on public key",
                            expected=repr(False),
                            actual=repr(encap_flag),
                            kind="metadata",
                            mechanism="CKM_ML_KEM",
                        )
                    )
                else:
                    # encap_flag is either a bool or MISSING_ATTRIBUTE here.
                    # _generate_ml_kem_keypair raises unless C_GenerateKeyPair
                    # returns CKR_OK, so reaching this point already proves the
                    # module accepted CKA_ENCAPSULATE=False at create; a missing
                    # readback must not downgrade that creation-time claim (the
                    # missing readback itself is already recorded by
                    # _read_attr_or_record above).
                    if encap_flag is MISSING_ATTRIBUTE:
                        claimed = True
                    else:
                        claimed = encap_flag is False
                    _record_policy_enforcement(
                        claimed=claimed,
                        label="encapsulate with CKA_ENCAPSULATE=False on public key "
                        "(PKCS#11 v3.2 Sec.5.18.8 requires CKR_KEY_FUNCTION_NOT_PERMITTED)",
                        operation="C_EncapsulateKey",
                        mechanism="CKM_ML_KEM",
                        hard_results=hard_results,
                    )
        finally:
            cleaned_handles: set[int] = set()
            for returned_handle in (size_query_handle, full_call_handle):
                if returned_handle and returned_handle not in cleaned_handles:
                    destroy_quietly(rs.raw, rs.sh, returned_handle)
                    cleaned_handles.add(returned_handle)
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        C.raise_strongest(hard_results)

    def test_kem_mechanisms_with_wrong_key_type(self, p11_module_session: Any) -> None:
        """ML-KEM mechanisms should reject RSA/other keys."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        from pkcs11_check.raw.recipes import gen_aes_key

        key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            # Try to encapsulate with AES key
            handle = CK_OBJECT_HANDLE(0)
            ct_len = CK_ULONG(0)
            mech = mech_simple(CKM_ML_KEM)
            tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
            )
            rv = rs.raw.C_EncapsulateKey(
                rs.sh,
                mech.byref(),
                key,
                *template_ptr_count(tmpl),
                None,  # pCiphertext (query for size)
                byref(ct_len),
                byref(handle),
            )
            # Providers may validate the key's permitted operations before
            # reporting that the key type is wrong for ML-KEM; any other clean
            # reject code is a noted deviation (xfail), not a hard failure.
            classify_negative_rv(
                rv,
                (
                    CKR_KEY_TYPE_INCONSISTENT,
                    CKR_KEY_FUNCTION_NOT_PERMITTED,
                    CKR_MECHANISM_INVALID,
                    CKR_TEMPLATE_INCOMPLETE,
                ),
                label="ML-KEM wrong-key-type reject",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
