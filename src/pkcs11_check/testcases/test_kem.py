"""Key Encapsulation Mechanism (KEM) tests - ML-KEM (CRYSTALS-Kyber / FIPS 203).

PKCS#11 v3.2 also allows ECDH and RSA with these functions; those are at the end of the file.
All tests require PKCS#11 v3.2 interface (C_EncapsulateKey / C_DecapsulateKey).
Auto-skips on v3.1 and earlier.
Uses the raw PKCS#11 API via pkcs11_check.raw.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Mapping
from ctypes import byref
from typing import Any, NoReturn

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, padding, rsa

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.classification import classify, fail_as
from pkcs11_check.raw.der import decode_ec_point
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import (
    PackedMechanism,
    attr_bytes,
    attr_ulong,
    mech_bytes,
    mech_simple,
    template,
    template_ptr_count,
)
from pkcs11_check.raw.pack_mechanisms import mech_ecdh, mech_oaep
from pkcs11_check.raw.recipes import (
    RSAUsage,
    cut_short,
    decapsulate_key,
    describe_request,
    destroy_quietly,
    encapsulate_key,
    import_pqc_public_key,
    pack_attrs,
    read_attributes,
    to_ubyte_buf,
    told_attribute,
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
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKD_NULL,
    CKF_DECAPSULATE,
    CKF_ENCAPSULATE,
    CKG_MGF1_SHA1,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_ML_KEM,
    CKM,
    CKM_ECDH1_DERIVE,
    CKM_ML_KEM,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA_1,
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
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._ec_export import read_conventional_ec_point_or_xfail
from pkcs11_check.testcases._error_tuples import DECAPSULATE_BAD_CIPHERTEXT_RVS
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._hidden_secret import HiddenSecret, hides_values, look_at, new_secret
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._key_pairs import discard_with
from pkcs11_check.testcases._local_verify import read_value_if_given
from pkcs11_check.testcases._negotiation import negotiate_request
from pkcs11_check.testcases._oaep import with_usable_oaep
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases._usable_sizes import ML_KEM, key_size, with_usable_size
from pkcs11_check.testcases.conftest import (
    KEYPAIR_RUNTIME_REJECT_RVS,
    assert_correct,
    classify_negative_rv,
    classify_refusal,
    fail_for_a_vendor_code,
    gen_ec_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
    has_function,
    import_ec_public_key_negotiated,
    import_rsa_public_key_negotiated,
    reject_or_classify,
    skip_without_function,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.pqc, pytest.mark.keymgmt, pytest.mark.key_is_a_means]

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
) -> C.Classification | None:
    """Return one structured mismatch for a present byte-valued output, or a hidden one."""
    if value is MISSING_ATTRIBUTE:
        return None
    if isinstance(value, HiddenSecret):
        return _check_equal_attribute(
            MISSING_ATTRIBUTE if value.length is None else value.length,
            expected=expected_len,
            label=f"{label}: CKA_VALUE_LEN of a hidden value",
            mechanism=mechanism,
            kind=kind,
        )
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
    return _record_attribute_mismatch(
        label=label,
        expected=f"{expected_len} bytes",
        actual=f"{len(value)} bytes",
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
        If None, ML-KEM-768, or another set if the token does not have that one.
    """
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

    def generate(each: int) -> tuple[int, int]:
        return gen_keypair(
            rs.raw,
            rs.sh,
            CKM_ML_KEM_KEY_PAIR_GEN,
            pub_base=[attr_ulong(CKA_PARAMETER_SET, each)],
            priv_base=[],
            public_attrs=public_attrs,
            private_attrs=private_attrs,
            pub_skip={CKA_PARAMETER_SET},
        )

    if param_set is not None:
        return generate(param_set)
    return with_usable_size(
        ML_KEM,
        CKP_ML_KEM_768,
        generate,
        asked=describe_request(public_attrs, private_attrs),
        discard=discard_with(rs.raw, rs.sh),
    )[1]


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


def _read_secret(rs: Any, handle: int, what: str, *, compared: bool = True) -> Any:
    """The value of a shared secret, or what `look_at` finds if the token hides such values.

    A secret that is not ``compared`` shows its length only.
    """
    if hides_values():
        if compared:
            return look_at(rs, handle)
        length = told_attribute(rs.raw, rs.sh, handle, CKA_VALUE_LEN)
        return HiddenSecret(length, b"", lambda value: value)
    return _read_attr_or_record(
        rs.raw,
        rs.sh,
        handle,
        CKA_VALUE,
        label=f"CKM_ML_KEM:{what} CKA_VALUE readback",
        mechanism="CKM_ML_KEM",
    )


def _can_be_compared(secret: Any) -> bool:
    """Whether ``secret`` is hidden, or a value of the right length."""
    if isinstance(secret, HiddenSecret):
        return True
    return isinstance(secret, bytes) and len(secret) == _ML_KEM_SHARED_SECRET_BYTES


def _with_host(found: bytes | HiddenSecret, secret: bytes) -> tuple[bytes, bytes]:
    """What the token showed of a secret, and what it shows if that is ``secret``."""
    if isinstance(found, HiddenSecret):
        return found.output, found.expected(secret)
    return found, secret


def _encapsulate(
    rs: Any, public_key: int, mechanism: int, attrs: Mapping[int, Any], params: Any = None
) -> tuple[int, bytes]:
    """`encapsulate_key`, with a template that the token takes."""

    def make(template: Mapping[int, Any]) -> tuple[int, bytes]:
        return encapsulate_key(
            rs.raw, rs.sh, public_key, mechanism, attrs=dict(template), mech_param=params
        )

    return new_secret(attrs, make)[0]


def _decapsulate(
    rs: Any,
    private_key: int,
    mechanism: int,
    ciphertext: bytes,
    attrs: Mapping[int, Any],
    params: Any = None,
) -> int:
    """`decapsulate_key`, with a template that the token takes."""

    def make(template: Mapping[int, Any]) -> int:
        return decapsulate_key(
            rs.raw,
            rs.sh,
            private_key,
            mechanism,
            ciphertext,
            attrs=dict(template),
            mech_param=params,
        )

    return new_secret(attrs, make)[0]


def _xfail_kem_operation_reject(exc: CkrAssertionError, operation: str) -> NoReturn:
    xfail_if_known_ckr(
        exc,
        _KEM_OPERATION_REJECT_RVS,
        f"ML-KEM {operation} not operational",
        holds_valid_key=True,
    )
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
        return _encapsulate(rs, public_key, CKM_ML_KEM, attrs)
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
        return _decapsulate(rs, private_key, CKM_ML_KEM, ciphertext, attrs)
    except CkrAssertionError as exc:
        _xfail_kem_operation_reject(exc, operation)


def _encapsulate_aes_key(rs: Any, public_key: int, attrs: dict[int, Any]) -> tuple[int, bytes]:
    """Encapsulate to an AES key; a key handle of 0 means that a shorter key was refused.

    PKCS#11 v3.2 section 6.68.5 makes the result of ML-KEM, 32 bytes, the CKA_VALUE of the new
    key. Unlike the ECDH sections it says nothing about shortening it, and by section 5.18.8 a
    template that cannot be supported fails. So only a 32-byte key has to work.
    """
    length = attrs[CKA_VALUE_LEN]
    if length == _ML_KEM_SHARED_SECRET_BYTES:
        return _encapsulate_ml_kem_or_xfail(rs, public_key, attrs, "AES encapsulate")
    if not has_function(rs, "C_EncapsulateKey"):
        skip_without_function(rs, "C_EncapsulateKey", CKM_ML_KEM, CKF_ENCAPSULATE)
    try:
        return _encapsulate(rs, public_key, CKM_ML_KEM, attrs)
    except CkrAssertionError as exc:
        classify_refusal(
            exc.rv,
            label=f"CKM_ML_KEM:C_EncapsulateKey to a {length}-byte AES key",
            operation="C_EncapsulateKey",
            mechanism="CKM_ML_KEM",
        )
        return 0, b""


class TestMLKEMKeyGeneration:
    """ML-KEM key pair generation tests."""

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
            encap_value = _read_secret(rs, encap_handle, "encapsulated shared-secret")
            decap_value = _read_secret(rs, decap_handle, "decapsulated shared-secret")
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
                wrong_handle = _decapsulate(rs, priv_b, CKM_ML_KEM, ct, _encap_attrs())
                # If it succeeds, the secrets must differ (ML-KEM implicit rejection)
                encap_val = _read_secret(rs, encap_handle, "correct shared-secret")
                wrong_val = _read_secret(rs, wrong_handle, "wrong-key shared-secret")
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
                    and _can_be_compared(encap_val)
                    and _can_be_compared(wrong_val)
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


# The parameter sets that the host library has, too. It has no ML-KEM-512.
_HOST_PRIVATE_KEYS: dict[str, Any] = {
    "ML_KEM_768": mlkem.MLKEM768PrivateKey,
    "ML_KEM_1024": mlkem.MLKEM1024PrivateKey,
}


# The sets of them that a key of the module can have, with the name of the class of the host.
_HOST_PUBLIC_KEYS: dict[int, tuple[str, str]] = {
    int(CKP_ML_KEM_768): ("ML-KEM-768", "MLKEM768PublicKey"),
    int(CKP_ML_KEM_1024): ("ML-KEM-1024", "MLKEM1024PublicKey"),
}


def _skip_without_ml_kem_on_the_host() -> NoReturn:
    pytest.skip("the Python package cryptography has no ML-KEM on this host")


@pytest.mark.v32
@pytest.mark.kat
class TestMLKEMWithAnotherImplementation:
    """The module and the host library open the ciphertexts of each other.

    A round trip of the module with itself cannot show a mistake that both sides make, such as
    the rules of a draft of ML-KEM. No private key is imported: many tokens refuse that.
    """

    @pytest.mark.needs_function("C_DecapsulateKey")
    def test_module_opens_a_ciphertext_of_the_host(self, p11_module_session: Any) -> None:
        """The module finds the secret of the host, and another one for a changed ciphertext."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        opened = changed = 0
        try:
            made = int(key_size(ML_KEM, pub))
            if made not in _HOST_PUBLIC_KEYS:
                pytest.skip("the token has only ML-KEM-512, and the host library has no such set")
            name, host_class = _HOST_PUBLIC_KEYS[made]
            public = _read_attr_or_record(
                rs.raw,
                rs.sh,
                pub,
                CKA_VALUE,
                label="CKM_ML_KEM_KEY_PAIR_GEN:public-key CKA_VALUE readback",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
            )
            if public is MISSING_ATTRIBUTE:
                return
            try:
                secret, ciphertext = (
                    getattr(mlkem, host_class).from_public_bytes(public).encapsulate()
                )
            except UnsupportedAlgorithm:
                _skip_without_ml_kem_on_the_host()
            except ValueError as exc:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_ML_KEM_KEY_PAIR_GEN:public key",
                    operation="C_GenerateKeyPair",
                    mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
                    summary=(
                        f"the generated public key of {len(public)} bytes is no {name} key "
                        f"for another implementation: {exc}"
                    ),
                )
                return
            opened = _decapsulate_ml_kem_or_xfail(
                rs, priv, ciphertext, _encap_attrs(), "decapsulate"
            )
            found = _read_secret(rs, opened, "secret from a ciphertext of the host")
            if found is not MISSING_ATTRIBUTE:
                actual, expected = _with_host(found, secret)
                assert_correct(
                    actual=actual,
                    expected=expected,
                    label=f"{name} secret from a ciphertext of another implementation",
                    operation="C_DecapsulateKey",
                    mechanism="CKM_ML_KEM",
                )

            # FIPS 203: the module encapsulates once more and compares the ciphertexts. Without
            # that check an attacker who can send ciphertexts learns the private key. The change
            # moves one coefficient by q/16, and the message inside stays readable up to q/4.
            wrong = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
            try:
                changed = _decapsulate(rs, priv, CKM_ML_KEM, wrong, _encap_attrs())
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    DECAPSULATE_BAD_CIPHERTEXT_RVS,
                    label="ML-KEM changed ciphertext",
                    kind="crypto",
                    operation="C_DecapsulateKey",
                    mechanism="CKM_ML_KEM",
                )
                return
            other = _read_secret(rs, changed, "secret from a changed ciphertext")
            if other is not MISSING_ATTRIBUTE and len(set(_with_host(other, secret))) == 1:
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    label="ML-KEM changed ciphertext",
                    operation="C_DecapsulateKey",
                    mechanism="CKM_ML_KEM",
                    summary=(
                        "a changed ciphertext gives the secret of the right one: the module "
                        "does not check the ciphertext as FIPS 203 requires"
                    ),
                )
        finally:
            for handle in (pub, priv, opened, changed):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)

    @pytest.mark.needs_function("C_EncapsulateKey")
    @pytest.mark.parametrize("param_set", list(_HOST_PRIVATE_KEYS))
    def test_host_opens_a_ciphertext_of_the_module(
        self, p11_module_session: Any, param_set: str
    ) -> None:
        """The host finds the secret that the module made for a public key of the host."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        try:
            host_key = _HOST_PRIVATE_KEYS[param_set].generate()
        except UnsupportedAlgorithm:
            _skip_without_ml_kem_on_the_host()
        pub = shared = 0
        try:
            pub = import_pqc_public_key(
                rs.raw,
                rs.sh,
                key_type=int(CKK_ML_KEM),
                value=host_key.public_key().public_bytes_raw(),
                parameter_set=int(_PARAM_MAP[param_set]),
                attrs={CKA_ENCAPSULATE: True},
            )
            shared, ciphertext = _encapsulate_ml_kem_or_xfail(
                rs, pub, _encap_attrs(), "encapsulate"
            )
            label = f"{param_set} ciphertext for a public key of another implementation"
            assert_correct(
                actual=len(ciphertext),
                expected=_ML_KEM_CIPHERTEXT_SIZES[param_set],
                label=f"{label}: length",
                operation="C_EncapsulateKey",
                mechanism="CKM_ML_KEM",
                final_comparison=False,
            )
            sent = _read_secret(rs, shared, "encapsulated secret")
            if sent is not MISSING_ATTRIBUTE:
                actual, expected = _with_host(sent, host_key.decapsulate(ciphertext))
                assert_correct(
                    actual=actual,
                    expected=expected,
                    label=label,
                    operation="C_EncapsulateKey",
                    mechanism="CKM_ML_KEM",
                )
        finally:
            for handle in (pub, shared):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)


def _check_ciphertext_size(rs: Any, param_set_name: str, expected_ct_len: int) -> None:
    """A key pair of the named parameter set gives ciphertexts of its size."""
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
        _check_ciphertext_size(p11_module_session, param_set, expected_ct_len)


@pytest.mark.v32
@pytest.mark.needs_function("C_EncapsulateKey")
class TestMLKEMKeyDerivation:
    """ML-KEM encapsulation producing specific key types (AES-128, AES-256)."""

    def test_encapsulate_produces_aes128_key(self, p11_module_session: Any) -> None:
        """C_EncapsulateKey to AES with CKA_VALUE_LEN 16 gives AES-128 or is refused."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        aes_handle = 0
        hard_results: list[C.Classification] = []
        try:
            # With CKA_CLASS: without it a refusal could be about the incomplete template.
            aes_attrs = _encap_attrs(value_len=16) | {CKA_TOKEN: False}
            aes_handle, ct = _encapsulate_aes_key(rs, pub, aes_attrs)
            if not aes_handle:
                return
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
            value = _read_secret(rs, aes_handle, "encapsulated AES-128 key", compared=False)
            mismatch = _check_bytes_attribute(
                value,
                expected_len=16,
                label="CKM_ML_KEM:encapsulated AES-128 key CKA_VALUE readback",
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

    def test_encapsulate_produces_aes256_key(self, p11_module_session: Any) -> None:
        """encapsulate_key with key_type=AES and VALUE_LEN=32 produces AES-256."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        aes_handle = 0
        hard_results: list[C.Classification] = []
        try:
            # With CKA_CLASS: without it a refusal could be about the incomplete template.
            aes_attrs = _encap_attrs(value_len=32) | {CKA_TOKEN: False}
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
            value = _read_secret(rs, aes_handle, "encapsulated AES-256 key", compared=False)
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
        _check_ciphertext_size(p11_module_session, param_set_name, expected_ct_len)


@pytest.mark.v32
@pytest.mark.needs_function("C_EncapsulateKey")
class TestMLKEMDecapsulation:
    """ML-KEM decapsulation tests with various target templates."""

    @pytest.mark.parametrize("aes_len", [16, 24, 32])
    def test_decapsulate_aes_key_sizes(self, p11_module_session: Any, aes_len: int) -> None:
        """Both sides give the same AES key of the asked size; 128 and 192 bits may be refused."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        encap_handle = 0
        decap_handle = 0
        try:
            # Encapsulate
            attrs = _encap_attrs(CKK_AES, value_len=aes_len)
            encap_handle, ct = _encapsulate_aes_key(rs, pub, attrs)
            if not encap_handle:
                return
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
            enc_val = _read_secret(rs, encap_handle, "encapsulated AES")
            dec_val = _read_secret(rs, decap_handle, "decapsulated AES")
            mismatch = _check_bytes_attribute(
                enc_val,
                expected_len=aes_len,
                label="CKM_ML_KEM:encapsulated AES CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
            )
            if mismatch is not None:
                hard_results.append(mismatch)
            mismatch = _check_bytes_attribute(
                dec_val,
                expected_len=aes_len,
                label="CKM_ML_KEM:decapsulated AES CKA_VALUE readback",
                mechanism="CKM_ML_KEM",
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
            dec_val = _read_secret(rs, decap_handle, "decapsulated generic-secret", compared=False)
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
            short_ct = cut_short(ct, len(ct) - 1)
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

    def test_mechanism_with_a_parameter(self, p11_module_session: Any) -> None:
        """v3.2, 6.68.5: CKM_ML_KEM "has no parameters". One that is given belongs to no key.

        No sentence demands the refusal, so a module that ignores the parameter only deviates.
        """
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        pub, priv = _generate_ml_kem_keypair(rs)
        made = [pub, priv]
        try:
            made.append(_encapsulate_ml_kem_or_xfail(rs, pub, _encap_attrs(), "no parameter")[0])
            refusal = None
            try:
                key, _ = encapsulate_key(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKM_ML_KEM,
                    _encap_attrs(),
                    mech_param=mech_bytes(CKM_ML_KEM, bytes(16)),
                )
                made.append(key)
            except CkrAssertionError as exc:
                refusal = exc
            label = "CKM_ML_KEM with a parameter of 16 bytes"
            if refusal is None:
                C.classify(
                    "honest_deviation",
                    kind="policy",
                    label=label,
                    operation="C_EncapsulateKey",
                    mechanism="CKM_ML_KEM",
                    summary=f"{label} was accepted: the mechanism has no parameters",
                )
            reject_or_classify(
                refusal,
                (CKR_MECHANISM_PARAM_INVALID,),
                label=label,
                kind="policy",
                operation="C_EncapsulateKey",
                mechanism="CKM_ML_KEM",
            )
        finally:
            for handle in made:
                destroy_quietly(rs.raw, rs.sh, handle)

    def test_kem_mechanisms_with_wrong_key_type(self, p11_module_session: Any) -> None:
        """ML-KEM mechanisms should reject RSA/other keys."""
        rs = p11_module_session
        _skip_if_no_ml_kem(rs)
        from pkcs11_check.testcases._usable_sizes import gen_aes_key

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
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class _EcdhKem:
    """CKM_ECDH1_DERIVE (section 6.3.17): the ciphertext is the public key of a new key pair."""

    name = "ECDH1_DERIVE"
    mechanism: CKM = CKM_ECDH1_DERIVE
    #: Values of CKA_VALUE_LEN for the opened key, in the order to try.
    opened_lengths: tuple[int | None, ...] = (32,)
    _curve = ec.SECP256R1()
    _curve_name = encode_named_curve_parameters("secp256r1")

    def with_hash(self, use: Callable[[Any], Any]) -> Any:
        return use(self)

    def params(self) -> PackedMechanism:
        packed = mech_ecdh(self.mechanism, kdf=CKD_NULL, public_data=b"")
        packed.params.pPublicData = None  # "must be set to NULL and 0"
        return packed

    def host_key(self) -> ec.EllipticCurvePrivateKey:
        return ec.generate_private_key(self._curve)

    @staticmethod
    def _raw(key: ec.EllipticCurvePrivateKey) -> bytes:
        return key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )

    def import_public(self, rs: Any, key: ec.EllipticCurvePrivateKey) -> int:
        point = self._raw(key)
        return import_ec_public_key_negotiated(
            rs,
            ec_params=self._curve_name,
            ec_point=bytes([0x04, len(point)]) + point,
            attrs={CKA_ENCAPSULATE: True},
            purpose="public key to encapsulate for",
        )

    def generate(self, rs: Any) -> tuple[int, int]:
        return gen_ec_keypair_or_xfail(
            rs,
            self._curve_name,
            public_attrs={CKA_TOKEN: False, CKA_VERIFY: False, CKA_ENCAPSULATE: True},
            private_attrs={CKA_TOKEN: False, CKA_SIGN: False, CKA_DECAPSULATE: True},
        )

    def read_public(self, rs: Any, public: int) -> ec.EllipticCurvePublicKey:
        point = read_conventional_ec_point_or_xfail(rs, public, self._curve, label="ECDH KEM key")
        return point.public_key

    def seal(self, public: ec.EllipticCurvePublicKey) -> tuple[bytes, bytes]:
        """The secret and the ciphertext, a raw point: every token must take that form."""
        key = self.host_key()
        return key.exchange(ec.ECDH(), public), self._raw(key)

    def open(self, key: ec.EllipticCurvePrivateKey, ciphertext: bytes) -> bytes:
        # A raw point or a DER octet string with one, as for C_DeriveKey. Both may begin with 4,
        # and only the length tells which one it is.
        coordinate = (self._curve.key_size + 7) // 8
        if len(ciphertext) not in (1 + coordinate, 1 + 2 * coordinate):
            ciphertext = decode_ec_point(ciphertext)
        point = ec.EllipticCurvePublicKey.from_encoded_point(self._curve, ciphertext)
        return key.exchange(ec.ECDH(), point)


class _RsaKem:
    """RSA (sections 6.1.6 and 6.1.8): the module makes a secret and encrypts it."""

    #: As for C_UnwrapKey, the ciphertext gives the length, and a strict module refuses another.
    opened_lengths: tuple[int | None, ...] = (None, 32)

    def __init__(
        self, mechanism: CKM, name: str, scheme: Any, packed: PackedMechanism | None = None
    ) -> None:
        self.mechanism, self.name, self._scheme = mechanism, name, scheme
        self._packed = packed

    def params(self) -> PackedMechanism:
        if self.mechanism == CKM_RSA_PKCS:
            return mech_simple(self.mechanism)
        return self._packed or mech_oaep(self.mechanism, hash_mech=CKM_SHA_1, mgf=CKG_MGF1_SHA1)

    def with_hash(self, use: Callable[[Any], Any]) -> Any:
        """``use`` with this KEM, or for OAEP with the hash that the token takes."""
        if self.mechanism == CKM_RSA_PKCS:
            return use(self)
        return with_usable_oaep(
            lambda oaep: use(_RsaKem(self.mechanism, self.name, oaep.padding, oaep.packed)),
            asked="a KEM",
        )[1]

    def host_key(self) -> rsa.RSAPrivateKey:
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def import_public(self, rs: Any, key: rsa.RSAPrivateKey) -> int:
        numbers = key.public_key().public_numbers()
        return import_rsa_public_key_negotiated(
            rs,
            n=numbers.n.to_bytes(256, "big"),
            e=numbers.e.to_bytes(3, "big"),
            attrs={CKA_ENCAPSULATE: True},
            purpose="public key to encapsulate for",
        )

    def generate(self, rs: Any) -> tuple[int, int]:
        return gen_rsa_keypair_or_xfail(
            rs,
            usage=RSAUsage(0),
            public_attrs={CKA_TOKEN: False, CKA_ENCAPSULATE: True},
            private_attrs={CKA_TOKEN: False, CKA_DECAPSULATE: True},
        )

    def read_public(self, rs: Any, public: int) -> rsa.RSAPublicKey:
        return read_rsa_public_key_or_xfail(rs, public, label="RSA KEM key")

    def seal(self, public: rsa.RSAPublicKey) -> tuple[bytes, bytes]:
        secret = bytes(range(0x40, 0x60))
        return secret, public.encrypt(secret, self._scheme)

    def open(self, key: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
        return key.decrypt(ciphertext, self._scheme)


# The usual hash of OAEP, and safe there. A token that refuses it gets another (`with_hash`).
_OAEP = padding.OAEP(padding.MGF1(hashes.SHA1()), hashes.SHA1(), None)  # nosec B303
_CLASSICAL_KEMS: tuple[Any, ...] = (
    _EcdhKem(),
    _RsaKem(CKM_RSA_PKCS, "RSA_PKCS", padding.PKCS1v15()),
    _RsaKem(CKM_RSA_PKCS_OAEP, "RSA_PKCS_OAEP", _OAEP),
)


def _offers(rs: Any, kem: Any, flag: int) -> bool:
    """These mechanisms are older than the two functions, so only the flag promises them."""
    return bool(rs.has_mechanism_flag(kem.name, int(flag)))


def _compare_secret(rs: Any, key: int, expected: bytes, kem: Any, operation: str) -> None:
    value: bytes | HiddenSecret | None = None
    if not hides_values():
        value = read_value_if_given(rs, key, label=f"CKM_{kem.name} secret", secret=True)
    actual, wanted = _with_host(look_at(rs, key) if value is None else value, expected)
    assert_correct(
        actual=actual,
        expected=wanted,
        label=f"CKM_{kem.name}: secret of {operation} and of another implementation",
        operation=operation,
        mechanism=f"CKM_{kem.name}",
    )


@pytest.mark.v32
@pytest.mark.kat
@pytest.mark.parametrize("kem", _CLASSICAL_KEMS, ids=lambda kem: kem.name)
class TestClassicalKEMWithAnotherImplementation:
    """ECDH and RSA with the KEM functions, if C_GetMechanismInfo offers them."""

    @pytest.mark.needs_function("C_EncapsulateKey")
    def test_host_opens_a_ciphertext_of_the_module(self, p11_module_session: Any, kem: Any) -> None:
        rs = p11_module_session
        if not _offers(rs, kem, CKF_ENCAPSULATE):
            pytest.skip(f"CKM_{kem.name} is not offered with CKF_ENCAPSULATE")
        host_key = kem.host_key()
        public = shared = 0
        try:
            public = kem.import_public(rs, host_key)
            kem, (shared, ciphertext) = kem.with_hash(
                lambda each: (
                    each,
                    _encapsulate(
                        rs, public, each.mechanism, _encap_attrs(CKK_GENERIC_SECRET), each.params()
                    ),
                )
            )
            try:
                expected = kem.open(host_key, ciphertext)
            except ValueError as exc:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=f"CKM_{kem.name}: ciphertext for another implementation",
                    operation="C_EncapsulateKey",
                    mechanism=f"CKM_{kem.name}",
                    summary=f"another implementation cannot open the {len(ciphertext)} bytes that "
                    f"C_EncapsulateKey made with CKM_{kem.name}: {exc}",
                )
            _compare_secret(rs, shared, expected, kem, "C_EncapsulateKey")
        finally:
            for handle in (public, shared):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)

    @pytest.mark.needs_function("C_DecapsulateKey")
    def test_module_opens_a_ciphertext_of_the_host(self, p11_module_session: Any, kem: Any) -> None:
        rs = p11_module_session
        if not _offers(rs, kem, CKF_DECAPSULATE):
            pytest.skip(f"CKM_{kem.name} is not offered with CKF_DECAPSULATE")
        public, private = kem.generate(rs)
        opened = 0
        try:
            host_public = kem.read_public(rs, public)

            def open_in_module(each: Any) -> tuple[bytes, int]:
                secret, ciphertext = each.seal(host_public)
                handle, _ = negotiate_request(
                    lambda attrs: _decapsulate(
                        rs, private, each.mechanism, ciphertext, attrs, each.params()
                    ),
                    [_encap_attrs(CKK_GENERIC_SECRET, length) for length in each.opened_lengths],
                    label=f"CKM_{each.name} decapsulate",
                )
                return secret, handle

            try:
                secret, opened = kem.with_hash(open_in_module)
            except CkrAssertionError as exc:
                fail_if_called_invalid(
                    exc,
                    label=f"CKM_{kem.name}: ciphertext of another implementation",
                    holds_valid_key=True,
                    mechanism=f"CKM_{kem.name}",
                )
                raise
            _compare_secret(rs, opened, secret, kem, "C_DecapsulateKey")
        finally:
            for handle in (public, private, opened):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)


#: More than any ciphertext here, so a module that ignores the length does no harm.
_ROOM = 4096
_UNTOUCHED = 0xA5


def _any_kem(rs: Any) -> tuple[str, CKM, Any, tuple[int, int]]:
    """The name, mechanism, maker of parameters and a new key pair of a KEM of this token."""
    if rs.has_mechanism("ML_KEM"):
        return "CKM_ML_KEM", CKM_ML_KEM, lambda: None, _generate_ml_kem_keypair(rs)
    for kem in _CLASSICAL_KEMS:
        if _offers(rs, kem, CKF_ENCAPSULATE):
            return f"CKM_{kem.name}", kem.mechanism, kem.params, kem.generate(rs)
    pytest.skip("no mechanism is offered with CKF_ENCAPSULATE")


@pytest.mark.v32
@pytest.mark.needs_function("C_EncapsulateKey")
def test_encapsulate_into_a_buffer_that_is_too_small(p11_module_session: Any) -> None:
    """Section 5.18.8: CKR_BUFFER_TOO_SMALL, and the length that is needed.

    A ciphertext that was cut off opens to another secret, or to none. The full size works first.
    """
    rs = p11_module_session
    name, mechanism, params, (public, private) = _any_kem(rs)
    handles = [public, private]
    try:
        (key, ciphertext), attrs = new_secret(
            _encap_attrs(CKK_GENERIC_SECRET),
            lambda taken: encapsulate_key(
                rs.raw, rs.sh, public, mechanism, attrs=dict(taken), mech_param=params()
            ),
        )
        handles.append(key)
        size = len(ciphertext)
        packed = template(*pack_attrs(dict(attrs)))
        out = (ctypes.c_ubyte * _ROOM)(*[_UNTOUCHED] * _ROOM)
        length, handle = CK_ULONG(size - 1), CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_EncapsulateKey(
            rs.sh,
            (params() or mech_simple(mechanism)).byref(),
            public,
            *template_ptr_count(packed),
            out,
            byref(length),
            byref(handle),
        )
        if handle.value:
            handles.append(handle.value)
    finally:
        for each in handles:
            destroy_quietly(rs.raw, rs.sh, each)
    _judge_short_buffer(int(rv), size, length.value, bytes(out), name)


def _judge_short_buffer(rv: int, size: int, told: int, out: bytes, name: str) -> None:
    """``size`` bytes were needed, and one less was offered."""
    label = f"C_EncapsulateKey with a buffer of {size - 1} bytes for {size}"
    fields: dict[str, Any] = {
        "label": label,
        "operation": "C_EncapsulateKey",
        "mechanism": name,
        "expected": CKR_BUFFER_TOO_SMALL,
        "actual": rv,
    }
    if any(byte != _UNTOUCHED for byte in out[size - 1 :]):
        fail_as("self_contradiction", kind="policy", summary=f"{label}: wrote past it", **fields)
    if rv == CKR_OK:
        summary = f"{label}: answered CKR_OK, so the caller sends a ciphertext that was cut off"
        fail_as("accepted_invalid", summary=summary, **fields)
    if rv == CKR_BUFFER_TOO_SMALL:
        if told < size:
            summary = f"{label}: answered CKR_BUFFER_TOO_SMALL, but asks for {told} bytes"
            fail_as("self_contradiction", kind="metadata", summary=summary, **fields)
        return
    fail_for_a_vendor_code(rv, CKR_BUFFER_TOO_SMALL, label=label, operation="C_EncapsulateKey")
    classify_negative_rv(
        rv, (CKR_BUFFER_TOO_SMALL,), label=label, operation="C_EncapsulateKey", mechanism=name
    )
