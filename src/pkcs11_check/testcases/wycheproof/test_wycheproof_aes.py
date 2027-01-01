"""Wycheproof AES-CMAC, AES Key Wrap, AES-KWP, AES-CCM, AES-GMAC, and AES-XTS vectors."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import classify, fail_as, set_mechanism, set_params
from pkcs11_check.raw.pack import mech_bytes, mech_ccm
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    get_session_info,
    read_attributes,
    unwrap_key,
    verify_single,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKA_WRAP,
    CKF_DECRYPT,
    CKF_UNWRAP,
    CKK_AES,
    CKK_AES_XTS,
    CKK_GENERIC_SECRET,
    CKM_AES_CCM,
    CKM_AES_CMAC,
    CKM_AES_GMAC,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
    CKM_AES_XTS,
    CKO_SECRET_KEY,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases._aes_gmac import gmac_mechanism
from pkcs11_check.testcases._aes_operability import xts_encrypt_operability
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._negotiation import (
    TEMPLATE_SHAPE_REJECTS,
    negotiate_request,
    value_len_variant_allowed,
)
from pkcs11_check.testcases._operability import (
    classify_kat_clean_error,
    not_operational_reason,
    xfail_vacuous_reject,
)
from pkcs11_check.testcases._signature_policy import (
    judge_refused_genuine,
    signature_rejected_or_xfail,
)
from pkcs11_check.testcases._unverified_plaintext import note_unverified_plaintext
from pkcs11_check.testcases.acvp.aes.base_runner_aead import _aead_operability as _ccm_operability
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_negative_rv,
    import_secret_key_negotiated,
    reject_or_classify,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = pytest.mark.wycheproof

_AES_RUNTIME_REJECT_CKRS = (
    CKR_ARGUMENTS_BAD,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    # Imported-with-CKR_OK key not honored at use time (some modules return
    # KEY_HANDLE_INVALID for CMAC keys they claimed to import) -- the deviation
    # is recorded here; the self-contradiction itself belongs to the dedicated
    # object-coherence conformance coverage. Same precedent as wycheproof ECDSA.
    CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

# Negative-vector integrity failures use only the operation's PKCS#11 result
# codes.  Provider/runtime failures stay visible as nonspec_reject xfails via
# reject_or_classify; they must not be treated as valid rejection evidence.
_AES_CMAC_INVALID_KEY_SETUP_CKRS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCONSISTENT,
)
# Authentication failures are reported by C_Decrypt as ENCRYPTED_DATA_INVALID;
# malformed nonce/tag-size vectors are rejected while initializing the
# mechanism with MECHANISM_PARAM_INVALID.
_AES_CCM_NEGATIVE_REJECT_CKRS = (
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
_AES_KW_NEGATIVE_REJECT_CKRS = (CKR_WRAPPED_KEY_INVALID, CKR_WRAPPED_KEY_LEN_RANGE)
_AES_KWP_NEGATIVE_REJECT_CKRS = (CKR_ENCRYPTED_DATA_INVALID, CKR_ENCRYPTED_DATA_LEN_RANGE)


def _xfail_if_aes_runtime_reject(exc: AssertionError, label: str) -> NoReturn:
    """Classify advertised AES operation rejects as non-clean findings."""
    if not isinstance(exc, CkrAssertionError):
        raise exc
    fail_if_called_invalid(exc, label=label)
    if exc.rv in _AES_RUNTIME_REJECT_CKRS:
        xfail_if_known_ckr(
            exc,
            _AES_RUNTIME_REJECT_CKRS,
            f"{label}: advertised AES operation is not operational",
        )
    if not is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
        reject_or_classify(exc, (), label=label)
    classify(
        "not_operational",
        label=label,
        actual=exc.rv,
        summary=f"{label}: advertised AES operation is not operational ({ckr_name(exc.rv)})",
    )
    raise exc  # pragma: no cover - classify() raises for this reason


# Clean reject codes that, on a VALID AES-KW vector after negotiation is exhausted,
# indicate an operational deviation (module cannot create the generic-secret object) ->
# xfail, not fail. Broader than the negotiation retry-trigger set on purpose.
_AES_KW_VALID_VECTOR_CLEAN_REJECTS = TEMPLATE_SHAPE_REJECTS + (CKR_ATTRIBUTE_VALUE_INVALID,)


def _fail_accepted_wrapped_key(
    label: str, what: str, vec: dict[str, Any], *, shortest: int
) -> NoReturn:
    """Fail after the module took the wrapped key of an invalid vector.

    One with less than ``shortest`` bytes has no room for a key and its check value. To take
    it is wrong, but it does not show that the module leaves out the check of a real one.
    """
    size = len(bytes.fromhex(vec["ct"]))
    too_short = size < shortest
    fail_as(
        "accepted_invalid",
        kind="metadata" if too_short else "crypto",
        label=f"{label}: length of the wrapped key" if too_short else label,
        summary=f"{what}: accepted a wrapped key of {size} bytes, too short for any key"
        if too_short
        else f"{what}: accepted a forged wrapped key",
        source=vec.get("_source"),
        vector_id=vec.get("_vector_id"),
    )


def _unwrap_aes_kw_adaptive(
    rs: Any, unwrapping_key: int, wrapped: bytes, base_attrs: dict[int, Any], value_len: int | None
) -> int:
    """Unwrap an AES-KW blob, retrying with CKA_VALUE_LEN on a template-shape reject.

    The first variant uses the minimal template (no CKA_VALUE_LEN), which lenient
    modules accept unchanged. Only when the module rejects that template with a
    "shape" code does :func:`negotiate_request` move on to a variant that restates
    the recovered length explicitly. Any other rejection (e.g. an integrity failure
    on a forged blob) propagates to the caller for normal classification, so forgery
    detection is preserved.

    ``value_len`` is ``None`` for *invalid* vectors: a forged blob must never be
    coerced through a restated length (that would let the module recover a wrongly
    sized object and accept material it should reject), so no length variant is added
    and the module's own rejection stands.
    """
    variants = [dict(base_attrs)]
    if value_len is not None and value_len_variant_allowed(
        base_attrs[CKA_KEY_TYPE], CKM_AES_KEY_WRAP
    ):
        variants.append({**base_attrs, CKA_VALUE_LEN: value_len})

    def attempt(delta: Mapping[int, Any]) -> int:
        return unwrap_key(rs.raw, rs.sh, unwrapping_key, wrapped, CKM_AES_KEY_WRAP, attrs=delta)

    result, _idx = negotiate_request(attempt, variants, label="AES-KW unwrap")
    return result


def _load_flat(filename: str) -> list[tuple[str, dict[str, Any]]]:
    """Load vectors from a Wycheproof JSON, flattening groups."""
    path = WYCHEPROOF_DIR / filename
    if not path.exists():
        return []
    data = load_json_cached(path)
    vectors = []
    for group in data["testGroups"]:
        for test in identified_rows(path, group["tests"]):
            test["_group"] = {k: v for k, v in group.items() if k != "tests"}
            vec_id = f"tc{test['tcId']}-{test['result']}"
            vectors.append((vec_id, test))
    return vectors


# --- AES-CMAC ---

_AES_CMAC_VECTORS = _load_flat("aes_cmac_test.json")


@pytest.mark.parametrize("vec_id,vec", _AES_CMAC_VECTORS, ids=[v[0] for v in _AES_CMAC_VECTORS])
def test_aes_cmac(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """AES-CMAC tag verification from Wycheproof vectors.

    Verifies the *supplied* tag with C_Verify so that invalid vectors actually
    exercise rejection. A module that verifies an invalid tag as valid is a
    crypto-correctness break (-> fail). The previous produce-direction
    (C_Sign + compare) could never reject an invalid vector because a fresh
    correct tag never matched the modified expected tag.
    """
    rs = p11_module_session
    if not rs.has_mechanism("AES_CMAC"):
        pytest.skip("AES_CMAC not supported")

    key_bytes = bytes.fromhex(vec["key"])
    set_params({"aes_bits": str(len(key_bytes) * 8)})
    msg = bytes.fromhex(vec["msg"])
    tag_expected = bytes.fromhex(vec["tag"])
    result = vec["result"]
    set_mechanism("AES_CMAC", operation="C_Verify", expect_success=(result == "valid"))

    try:
        key = import_secret_key_negotiated(
            rs,
            CKK_AES,
            key_bytes,
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
            },
        )
    except AssertionError as exc:
        if not isinstance(exc, CkrAssertionError):
            raise
        # The five InvalidKeySize vectors intentionally target an unimportable
        # CMAC key.  They are the one negative-vector setup case where a
        # subject-key refusal is the expected disposition, not an operational
        # finding.  Every other result must exercise the advertised operation.
        if result == "invalid" and "InvalidKeySize" in vec.get("flags", []):
            if exc.rv in _AES_CMAC_INVALID_KEY_SETUP_CKRS:
                return
        if not is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
            reject_or_classify(exc, (), label="AES_CMAC:key-import")
        classify(
            "not_operational",
            label="AES_CMAC:key-import",
            summary=not_operational_reason("AES_CMAC:key-import", ckr_name(exc.rv)),
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )

    try:
        verified = verify_single(rs.raw, rs.sh, key, CKM_AES_CMAC, msg, tag_expected)
    except CkrAssertionError as exc:
        if result == "valid":
            judge_refused_genuine(
                exc,
                f"AES-CMAC {vec_id}",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        if "InvalidKeySize" in vec.get("flags", []):
            reject_or_classify(exc, (CKR_KEY_SIZE_RANGE,), label=f"AES-CMAC:{vec_id}")
        else:
            signature_rejected_or_xfail(exc, f"AES-CMAC:{vec_id}")
        return
    finally:
        destroy_quietly(rs.raw, rs.sh, key)

    if result == "valid" and not verified:
        classify(
            "wrong_result",
            kind="crypto",
            label="AES-CMAC",
            summary=f"AES-CMAC rejected a valid CMAC vector {vec_id}",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
    if result == "invalid" and verified:
        classify(
            "accepted_invalid",
            kind="crypto",
            label="AES-CMAC",
            summary=f"AES-CMAC {vec_id}: accepted invalid tag (forged tag verified)",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )

    get_session_info(rs.raw, rs.sh)


# --- AES Key Wrap (RFC 3394) ---

_AES_WRAP_VECTORS = _load_flat("aes_wrap_test.json")


@pytest.mark.parametrize("vec_id,vec", _AES_WRAP_VECTORS, ids=[v[0] for v in _AES_WRAP_VECTORS])
def test_aes_key_wrap(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """AES Key Wrap (RFC 3394) unwrap from Wycheproof vectors.

    Unwraps the supplied wrapped blob (``ct``) so invalid vectors actually
    exercise rejection. A module that unwraps an invalid (malformed/forged)
    wrapped blob is a crypto-correctness break (-> fail). The previous
    produce-direction (wrap + compare) could never reject an invalid vector
    because a fresh correct wrap never matched the modified expected blob.
    """
    rs = p11_module_session
    skip_unless_mechanism_flag(rs, CKM_AES_KEY_WRAP, CKF_UNWRAP)

    key_bytes = bytes.fromhex(vec["key"])
    set_params({"aes_bits": str(len(key_bytes) * 8)})
    msg_expected = bytes.fromhex(vec["msg"])
    ct = bytes.fromhex(vec["ct"])
    result = vec["result"]
    set_mechanism("AES_KEY_WRAP", operation="C_UnwrapKey", expect_success=(result == "valid"))

    # Import unwrapping key
    try:
        wrap_key_h = import_secret_key_negotiated(
            rs,
            CKK_AES,
            key_bytes,
            attrs={
                CKA_WRAP: True,
                CKA_UNWRAP: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
            },
        )
    except AssertionError as exc:
        if not isinstance(exc, CkrAssertionError):
            raise
        if not is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
            reject_or_classify(exc, (), label="AES_KEY_WRAP:key-import")
        # Mechanism was advertised (has_mechanism gate passed above); a
        # negotiation-exhausted import refusal is "advertised but not
        # operational" -> xfail per the classification model.
        classify(
            "not_operational",
            label="AES_KEY_WRAP:key-import",
            summary=not_operational_reason(
                "AES_KEY_WRAP:key-import",
                ckr_name(exc.rv),
            ),
        )

    # Unwrap the supplied blob and verify the recovered key material
    unwrapped = None
    try:
        unwrapped = _unwrap_aes_kw_adaptive(
            rs,
            wrap_key_h,
            ct,
            {
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                CKA_EXTRACTABLE: True,
                CKA_SENSITIVE: False,
                CKA_TOKEN: False,
            },
            # Restate the recovered length for vectors whose recovered value is
            # checked. Invalid (forged) blobs pass None so they are never
            # coerced through an explicit length.
            len(msg_expected) if result in ("valid", "acceptable") else None,
        )
    except CkrAssertionError as exc:
        if result == "valid":
            # The adaptive unwrap already tried both the minimal template and one with an
            # explicit CKA_VALUE_LEN, so a remaining clean template/attribute reject is an
            # operational deviation, not a crypto break: the module cannot create the
            # generic-secret object either way. Some modules refuse the oversized
            # 384-byte CounterOverflow vectors (TEMPLATE_INCONSISTENT) and others
            # reject CKA_VALUE_LEN itself (ATTRIBUTE_READ_ONLY).
            # Several modules successfully unwrap these vectors, so the inputs are valid.
            # A generic secret may have any length, so the wrapped data is a valid key.
            fail_if_called_invalid(exc, label=f"AES-KW {vec_id}", holds_valid_key=True)
            known_rejects = _AES_RUNTIME_REJECT_CKRS + _AES_KW_VALID_VECTOR_CLEAN_REJECTS
            if exc.rv in known_rejects:
                xfail_if_known_ckr(
                    exc,
                    known_rejects,
                    f"AES-KW {vec_id}: unwrap into a generic secret not operational",
                )
            if not is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
                reject_or_classify(exc, (), label=f"AES-KW:{vec_id}")
            classify(
                "not_operational",
                label="AES-KW",
                summary=f"AES-KW unwrap failed for valid vector {vec_id}: {exc}",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        reject_or_classify(exc, _AES_KW_NEGATIVE_REJECT_CKRS, label=f"AES-KW:{vec_id}")
        return
    except AssertionError:
        raise
    finally:
        destroy_quietly(rs.raw, rs.sh, wrap_key_h)

    if result == "invalid":
        destroy_quietly(rs.raw, rs.sh, unwrapped)
        _fail_accepted_wrapped_key("AES-KW", f"AES-KW unwrap {vec_id}", vec, shortest=24)

    # Valid and acceptable vectors must recover exactly the supplied message.
    try:
        attrs = read_attributes(rs.raw, rs.sh, unwrapped, [CKA_VALUE])
    finally:
        destroy_quietly(rs.raw, rs.sh, unwrapped)
    recovered = attr_or_record(
        attrs,
        CKA_VALUE,
        label=f"AES-KW:{vec_id}",
        reason="honest_deviation",
        kind="metadata",
        inherit_mechanism=False,
    )
    if recovered is MISSING_ATTRIBUTE:
        return
    assert_correct(
        actual=recovered,
        expected=msg_expected,
        label=f"AES-KW:C_UnwrapKey KAT {vec_id}",
        operation="C_UnwrapKey",
        mechanism="CKM_AES_KEY_WRAP",
        source=vec.get("_source"),
        vector_id=vec.get("_vector_id"),
    )


# --- AES Key Wrap with Padding (RFC 5649) ---

_AES_KWP_VECTORS = _load_flat("aes_kwp_test.json")


@pytest.mark.parametrize("vec_id,vec", _AES_KWP_VECTORS, ids=[v[0] for v in _AES_KWP_VECTORS])
def test_aes_kwp(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """AES Key Wrap with Padding (RFC 5649) from Wycheproof vectors.

    KWP allows wrapping data that is not a multiple of 8 bytes,
    unlike basic AES-KW which requires 8-byte aligned data.

    These are the AES-KWP wrap vectors, exercised in the decrypt direction
    because the corpus supplies the wrapped ciphertext.
    The corpus contains wrapped ciphertext, so this runner decrypts the
    supplied ``ct`` through C_Decrypt and compares the recovered message.
    """
    rs = p11_module_session
    skip_unless_mechanism_flag(rs, CKM_AES_KEY_WRAP_KWP, CKF_DECRYPT)

    key_bytes = bytes.fromhex(vec["key"])
    set_params({"aes_bits": str(len(key_bytes) * 8)})
    msg_expected = bytes.fromhex(vec["msg"])
    ct = bytes.fromhex(vec["ct"])
    result = vec["result"]
    set_mechanism(
        "AES_KEY_WRAP_KWP",
        operation="C_Decrypt",
        expect_success=(result == "valid"),
    )

    # Import the decryption key.  A refusal is an advertised-but-not-
    # operational mechanism, independent of the vector result.
    try:
        decrypt_key = import_secret_key_negotiated(
            rs,
            CKK_AES,
            key_bytes,
            attrs={
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
            },
        )
    except AssertionError as exc:
        if not isinstance(exc, CkrAssertionError):
            raise
        if not is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
            reject_or_classify(exc, (), label="AES_KEY_WRAP_KWP:key-import")
        # Mechanism was advertised (has_mechanism gate passed above); a
        # negotiation-exhausted import refusal is "advertised but not
        # operational" -> xfail per the classification model.
        classify(
            "not_operational",
            label="AES_KEY_WRAP_KWP:key-import",
            summary=not_operational_reason(
                "AES_KEY_WRAP_KWP:key-import",
                ckr_name(exc.rv),
            ),
        )

    plaintext = None
    try:
        plaintext = decrypt_single(
            rs.raw,
            rs.sh,
            decrypt_key,
            CKM_AES_KEY_WRAP_KWP,
            ct,
        )
    except CkrAssertionError as exc:
        if result == "valid":
            _xfail_if_aes_runtime_reject(exc, f"AES-KWP {vec_id}")
        reject_or_classify(exc, _AES_KWP_NEGATIVE_REJECT_CKRS, label=f"AES-KWP:{vec_id}")
        return
    except AssertionError:
        raise
    finally:
        destroy_quietly(rs.raw, rs.sh, decrypt_key)

    if result == "invalid":
        _fail_accepted_wrapped_key("AES-KWP", f"AES-KWP decrypt {vec_id}", vec, shortest=16)
    if result in ("valid", "acceptable") and plaintext is not None:
        assert_correct(
            actual=plaintext,
            expected=msg_expected,
            label=f"AES-KWP:C_Decrypt KAT {vec_id}",
            operation="C_Decrypt",
            mechanism="CKM_AES_KEY_WRAP_KWP",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )


# --- AES-CCM ---

_AES_CCM_VECTORS = _load_flat("aes_ccm_test.json")


@pytest.mark.parametrize("vec_id,vec", _AES_CCM_VECTORS, ids=[v[0] for v in _AES_CCM_VECTORS])
def test_aes_ccm(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """AES-CCM AEAD decryption from Wycheproof vectors.

    Decrypts the supplied ct||tag so invalid vectors actually exercise tag
    rejection. A module that decrypts an invalid (forged/modified) ciphertext
    or tag is a crypto-correctness break (-> fail). The previous
    produce-direction (encrypt + compare) could never reject an invalid vector
    because a fresh correct ciphertext never matched the modified expected one.
    """
    rs = p11_module_session
    if not rs.has_mechanism("AES_CCM"):
        pytest.skip("AES_CCM not supported")

    key_bytes = bytes.fromhex(vec["key"])
    set_params({"aes_bits": str(len(key_bytes) * 8)})
    iv = bytes.fromhex(vec["iv"])
    aad = bytes.fromhex(vec["aad"])
    msg_expected = bytes.fromhex(vec["msg"])
    ct = bytes.fromhex(vec["ct"])
    tag = bytes.fromhex(vec["tag"])
    result = vec["result"]
    set_mechanism("AES_CCM", operation="C_Decrypt", expect_success=(result == "valid"))

    try:
        key = import_secret_key_negotiated(
            rs,
            CKK_AES,
            key_bytes,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
            },
        )
    except AssertionError as exc:
        if not isinstance(exc, CkrAssertionError):
            raise
        if not is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
            reject_or_classify(exc, (), label="AES_CCM:key-import")
        classify(
            "not_operational",
            label="AES_CCM:key-import",
            summary=not_operational_reason("AES_CCM:key-import", ckr_name(exc.rv)),
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )

    # Decrypt ct||tag and verify
    plaintext = None
    try:
        ccm_param = mech_ccm(
            CKM_AES_CCM,
            iv,
            data_len=len(ct),
            aad=aad if aad else None,
            mac_len=len(tag),
        )
        plaintext = decrypt_single(
            rs.raw,
            rs.sh,
            key,
            CKM_AES_CCM,
            ct + tag,
            mech_param=ccm_param,
        )
    except CkrAssertionError as exc:
        if result == "valid":
            # A clean decrypt error on a valid vector remains an advertised
            # operation deviation, classified against the canonical probe.
            if not is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
                reject_or_classify(exc, (), label=f"AES-CCM:{vec_id}")
            classify_kat_clean_error(
                exc,
                result=_ccm_operability(rs, "AES_CCM", "decrypt"),
                label=f"AES-CCM {vec_id}",
            )
        note_unverified_plaintext(exc, msg_expected, mechanism="CKM_AES_CCM", function="C_Decrypt")
        reject_or_classify(exc, _AES_CCM_NEGATIVE_REJECT_CKRS, label=f"AES-CCM:{vec_id}")
        xfail_vacuous_reject(
            _ccm_operability(rs, "AES_CCM", "decrypt"),
            label=f"AES-CCM {vec_id} invalid reject",
        )
        return
    except AssertionError:
        raise
    finally:
        destroy_quietly(rs.raw, rs.sh, key)

    if result in ("valid", "acceptable") and plaintext is not None:
        assert_correct(
            actual=plaintext,
            expected=msg_expected,
            label=f"AES-CCM:C_Decrypt KAT {vec_id}",
            operation="C_Decrypt",
            mechanism="CKM_AES_CCM",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
    if result == "invalid" and plaintext is not None:
        classify(
            "accepted_invalid",
            kind="crypto",
            label="AES-CCM",
            summary=f"AES-CCM decrypt {vec_id}: accepted invalid ciphertext/tag",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )


# --- AES-GMAC ---

_AES_GMAC_VECTORS = _load_flat("aes_gmac_test.json")


@pytest.mark.parametrize("vec_id,vec", _AES_GMAC_VECTORS, ids=[v[0] for v in _AES_GMAC_VECTORS])
def test_aes_gmac(
    p11_module_session: Any, p11_interface_version: str, vec_id: str, vec: dict[str, Any]
) -> None:
    """AES-GMAC (authentication-only GCM) tag verification from Wycheproof vectors.

    GMAC is GCM with empty plaintext - authenticates AAD only. Verifies the
    *supplied* tag with C_Verify so invalid vectors actually exercise
    rejection; an accepted invalid tag is a crypto-correctness break
    (-> fail). The previous produce-direction (C_Sign + compare) could never
    reject an invalid vector.
    """
    rs = p11_module_session
    if not rs.has_mechanism("AES_GMAC"):
        pytest.skip("AES_GMAC not supported")

    key_bytes = bytes.fromhex(vec["key"])
    set_params({"aes_bits": str(len(key_bytes) * 8)})
    iv = bytes.fromhex(vec["iv"])
    msg = bytes.fromhex(vec["msg"])  # AAD in GMAC context
    tag_expected = bytes.fromhex(vec["tag"])
    result = vec["result"]
    gmac_param = gmac_mechanism(p11_interface_version, iv, tag_bits=len(tag_expected) * 8)
    set_mechanism("AES_GMAC", operation="C_Verify", expect_success=(result == "valid"))

    try:
        key = import_secret_key_negotiated(
            rs,
            CKK_AES,
            key_bytes,
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
            },
        )
    except AssertionError as exc:
        if not isinstance(exc, CkrAssertionError):
            raise
        if not is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
            reject_or_classify(exc, (), label="AES_GMAC:key-import")
        classify(
            "not_operational",
            label="AES_GMAC:key-import",
            summary=not_operational_reason("AES_GMAC:key-import", ckr_name(exc.rv)),
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )

    try:
        verified = verify_single(
            rs.raw,
            rs.sh,
            key,
            CKM_AES_GMAC,
            msg,
            tag_expected,
            mech_param=gmac_param,
        )
    except CkrAssertionError as exc:
        if result == "valid":
            judge_refused_genuine(
                exc,
                f"AES-GMAC {vec_id}",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        signature_rejected_or_xfail(exc, f"AES-GMAC:{vec_id}")
        return
    except AssertionError:
        raise
    finally:
        destroy_quietly(rs.raw, rs.sh, key)

    if result == "valid" and not verified:
        classify(
            "wrong_result",
            kind="crypto",
            label="AES-GMAC",
            summary=f"AES-GMAC rejected a valid GMAC vector {vec_id}",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
    if result == "invalid" and verified:
        classify(
            "accepted_invalid",
            kind="crypto",
            label="AES-GMAC",
            summary=f"AES-GMAC {vec_id}: accepted invalid tag (forged tag verified)",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )


# --- AES-XTS ---

_AES_XTS_VECTORS = _load_flat("aes_xts_test.json")


@pytest.mark.parametrize("vec_id,vec", _AES_XTS_VECTORS, ids=[v[0] for v in _AES_XTS_VECTORS])
def test_aes_xts(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """AES-XTS disk encryption mode from Wycheproof vectors.

    XTS uses a double-size key (e.g. 512 bits = two 256-bit keys)
    and a tweak (IV) for sector-based encryption.
    """
    rs = p11_module_session
    if not rs.has_mechanism("AES_XTS"):
        pytest.skip("AES_XTS not supported")

    key_bytes = bytes.fromhex(vec["key"])
    set_params({"aes_bits": str(len(key_bytes) * 8)})
    iv = bytes.fromhex(vec["iv"])
    msg = bytes.fromhex(vec["msg"])
    ct_expected = bytes.fromhex(vec["ct"])
    result = vec["result"]
    if result == "valid" and len(iv) != 16:
        # PKCS#11 fixes the CKM_AES_XTS tweak at 16 bytes: a corpus-positive
        # vector with any other tweak length is inapplicable. Skipping (not
        # xfailing) keeps it from misreporting as provider non-operability.
        pytest.skip(
            f"AES-XTS {vec_id}: {len(iv)}-byte tweak inexpressible in PKCS#11 "
            "(CKM_AES_XTS tweak is fixed 16 bytes)"
        )
    if result == "valid" and len(key_bytes) not in (32, 64):
        # PKCS#11 v3.2, table 124: a CKK_AES_XTS key has 32 or 64 bytes.
        pytest.skip(f"AES-XTS {vec_id}: PKCS#11 has no {len(key_bytes)}-byte key for CKM_AES_XTS")
    set_mechanism("AES_XTS", operation="C_Encrypt", expect_success=(result == "valid"))

    # XTS uses AES_XTS key type with double-size key
    try:
        key = import_secret_key_negotiated(
            rs,
            CKK_AES_XTS,
            key_bytes,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
            },
        )
    except (AssertionError, AttributeError) as exc:
        if result == "invalid":
            # Invalid vector: import failure means the operation was never
            # attempted -> vacuous (the invalid input was not evaluated).
            return
        if isinstance(exc, CkrAssertionError):
            # Mechanism was advertised (has_mechanism gate passed above); a
            # negotiation-exhausted import refusal is "advertised but not
            # operational" -> xfail per the classification model.
            classify(
                "not_operational",
                label="AES_XTS:key-import",
                summary=not_operational_reason(
                    "AES_XTS:key-import",
                    ckr_name(exc.rv),
                ),
            )
        raise

    ct = None
    try:
        ct = encrypt_single(
            rs.raw,
            rs.sh,
            key,
            CKM_AES_XTS,
            msg,
            mech_param=mech_bytes(CKM_AES_XTS, iv),
        )
    except (AssertionError, TypeError) as exc:
        if result == "valid":
            if isinstance(exc, AssertionError):
                _xfail_if_aes_runtime_reject(exc, f"AES-XTS {vec_id}")
            classify(
                "not_operational",
                label="AES-XTS",
                summary=f"AES-XTS encrypt failed for valid vector {vec_id}: {exc}",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        # invalid vector: gate on operability (vacuous-reject fix).
        if isinstance(exc, AssertionError):
            xfail_vacuous_reject(
                xts_encrypt_operability(rs), label=f"AES-XTS {vec_id} invalid reject"
            )
        return
    finally:
        destroy_quietly(rs.raw, rs.sh, key)

    if result == "valid" and ct is not None:
        assert_correct(
            actual=ct,
            expected=ct_expected,
            label=f"AES-XTS:C_Encrypt KAT {vec_id}",
            operation="C_Encrypt",
            mechanism="CKM_AES_XTS",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )


@pytest.mark.parametrize("tweak_len", [8, 15])
def test_aes_xts_short_tweak_rejected(p11_module_session: Any, tweak_len: int) -> None:
    """A non-16-byte AES-XTS tweak must be cleanly rejected.

    Dedicated malformed-parameter coverage for the tweak lengths the corpus
    KAT skips as inapplicable: PKCS#11 fixes the tweak at 16 bytes. The
    1-byte extreme stays covered by the registry malformed-required-param
    negative; the setup key uses distinct halves so a degenerate-key
    refusal cannot xfail setup and hide the tweak verdict.
    """
    rs = p11_module_session
    if not rs.has_mechanism("AES_XTS"):
        pytest.skip("AES_XTS not supported")

    try:
        key = import_secret_key_negotiated(
            rs,
            CKK_AES_XTS,
            b"\x2b" * 32 + b"\x1f" * 32,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
            },
        )
    except CkrAssertionError as exc:
        _xfail_if_aes_runtime_reject(exc, "AES-XTS:short-tweak key-import")

    label = f"AES-XTS C_Encrypt with {tweak_len}-byte tweak"
    try:
        try:
            encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_XTS,
                b"\x11" * 16,
                mech_param=mech_bytes(CKM_AES_XTS, b"\x05" * 16),
            )
        except CkrAssertionError as exc:
            _xfail_if_aes_runtime_reject(exc, "AES-XTS:short-tweak valid-tweak control")
        try:
            encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_XTS,
                b"\x11" * 16,
                mech_param=mech_bytes(CKM_AES_XTS, b"\x05" * tweak_len),
            )
        except CkrAssertionError as exc:
            classify_negative_rv(
                exc.rv,
                (CKR_MECHANISM_PARAM_INVALID,),
                label=label,
            )
        else:
            classify_negative_rv(
                CKR_OK,
                (CKR_MECHANISM_PARAM_INVALID,),
                label=label,
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
