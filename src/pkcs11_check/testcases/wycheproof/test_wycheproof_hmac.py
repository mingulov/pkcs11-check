"""Wycheproof HMAC vectors - all SHA variants."""

from __future__ import annotations

from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import (
    Classification,
    classify,
    raise_strongest,
    set_mechanism,
    set_params,
    xfail_as,
)
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    import_secret_key,
    verify_single,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKK_GENERIC_SECRET,
    CKK_SHA3_224_HMAC,
    CKK_SHA3_256_HMAC,
    CKK_SHA3_384_HMAC,
    CKK_SHA3_512_HMAC,
    CKK_SHA224_HMAC,
    CKK_SHA384_HMAC,
    CKK_SHA512_224_HMAC,
    CKK_SHA512_256_HMAC,
    CKK_SHA512_HMAC,
    CKK_SHA_1_HMAC,
    CKM_SHA3_224_HMAC,
    CKM_SHA3_224_HMAC_GENERAL,
    CKM_SHA3_256_HMAC,
    CKM_SHA3_256_HMAC_GENERAL,
    CKM_SHA3_384_HMAC,
    CKM_SHA3_384_HMAC_GENERAL,
    CKM_SHA3_512_HMAC,
    CKM_SHA3_512_HMAC_GENERAL,
    CKM_SHA224_HMAC,
    CKM_SHA224_HMAC_GENERAL,
    CKM_SHA384_HMAC,
    CKM_SHA384_HMAC_GENERAL,
    CKM_SHA512_224_HMAC,
    CKM_SHA512_224_HMAC_GENERAL,
    CKM_SHA512_256_HMAC,
    CKM_SHA512_256_HMAC_GENERAL,
    CKM_SHA512_HMAC,
    CKM_SHA512_HMAC_GENERAL,
    CKM_SHA_1_HMAC,
    CKM_SHA_1_HMAC_GENERAL,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._typed_key import typed_key_fault
from pkcs11_check.testcases.conftest import (
    is_known_error,
    reject_or_classify,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.wycheproof._hmac_routing import (
    hmac_tag_size_bytes,
    route_hmac_mechanism,
)
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = pytest.mark.wycheproof

# Cache of (mechanism, key_size_bytes) pairs for which the module rejected all
# key import attempts (both typed and GENERIC_SECRET fallback), with the codes it
# gave. Populated on first total failure; subsequent tests with the same pair skip
# immediately without attempting C_CreateObject probes.
_UNSUPPORTED_HMAC_KEYS: dict[tuple[int, int], str] = {}

_HMAC_KEY_IMPORT_UNSUPPORTED_CKRS = (
    CKR_KEY_SIZE_RANGE,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
)

_HMAC_RUNTIME_REJECT_CKRS = (
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
)

# Map mechanisms to their name for availability checking
_MECH_NAMES: dict[int, str] = {
    CKM_SHA_1_HMAC: "SHA_1_HMAC",
    CKM_SHA224_HMAC: "SHA224_HMAC",
    CKM_SHA384_HMAC: "SHA384_HMAC",
    CKM_SHA512_HMAC: "SHA512_HMAC",
    CKM_SHA512_224_HMAC: "SHA512_224_HMAC",
    CKM_SHA512_256_HMAC: "SHA512_256_HMAC",
    CKM_SHA3_224_HMAC: "SHA3_224_HMAC",
    CKM_SHA3_256_HMAC: "SHA3_256_HMAC",
    CKM_SHA3_384_HMAC: "SHA3_384_HMAC",
    CKM_SHA3_512_HMAC: "SHA3_512_HMAC",
    CKM_SHA_1_HMAC_GENERAL: "SHA_1_HMAC_GENERAL",
    CKM_SHA224_HMAC_GENERAL: "SHA224_HMAC_GENERAL",
    CKM_SHA384_HMAC_GENERAL: "SHA384_HMAC_GENERAL",
    CKM_SHA512_HMAC_GENERAL: "SHA512_HMAC_GENERAL",
    CKM_SHA512_224_HMAC_GENERAL: "SHA512_224_HMAC_GENERAL",
    CKM_SHA512_256_HMAC_GENERAL: "SHA512_256_HMAC_GENERAL",
    CKM_SHA3_224_HMAC_GENERAL: "SHA3_224_HMAC_GENERAL",
    CKM_SHA3_256_HMAC_GENERAL: "SHA3_256_HMAC_GENERAL",
    CKM_SHA3_384_HMAC_GENERAL: "SHA3_384_HMAC_GENERAL",
    CKM_SHA3_512_HMAC_GENERAL: "SHA3_512_HMAC_GENERAL",
}

_HMAC_GENERAL_MECHANISMS: dict[int, int] = {
    CKM_SHA_1_HMAC: CKM_SHA_1_HMAC_GENERAL,
    CKM_SHA224_HMAC: CKM_SHA224_HMAC_GENERAL,
    CKM_SHA384_HMAC: CKM_SHA384_HMAC_GENERAL,
    CKM_SHA512_HMAC: CKM_SHA512_HMAC_GENERAL,
    CKM_SHA512_224_HMAC: CKM_SHA512_224_HMAC_GENERAL,
    CKM_SHA512_256_HMAC: CKM_SHA512_256_HMAC_GENERAL,
    CKM_SHA3_224_HMAC: CKM_SHA3_224_HMAC_GENERAL,
    CKM_SHA3_256_HMAC: CKM_SHA3_256_HMAC_GENERAL,
    CKM_SHA3_384_HMAC: CKM_SHA3_384_HMAC_GENERAL,
    CKM_SHA3_512_HMAC: CKM_SHA3_512_HMAC_GENERAL,
}

_HMAC_DIGEST_SIZES: dict[int, int] = {
    CKM_SHA_1_HMAC: 20,
    CKM_SHA224_HMAC: 28,
    CKM_SHA384_HMAC: 48,
    CKM_SHA512_HMAC: 64,
    CKM_SHA512_224_HMAC: 28,
    CKM_SHA512_256_HMAC: 32,
    CKM_SHA3_224_HMAC: 28,
    CKM_SHA3_256_HMAC: 32,
    CKM_SHA3_384_HMAC: 48,
    CKM_SHA3_512_HMAC: 64,
}

from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached  # noqa: E402

_HMAC_FILES: dict[str, tuple[int | None, int | None, int | None]] = {
    "hmac_sha1_test.json": (CKK_SHA_1_HMAC, CKM_SHA_1_HMAC, CKK_GENERIC_SECRET),
    "hmac_sha224_test.json": (
        CKK_SHA224_HMAC,
        CKM_SHA224_HMAC,
        CKK_GENERIC_SECRET,
    ),
    "hmac_sha256_test.json": (None, None, None),  # already in test_wycheproof.py
    "hmac_sha384_test.json": (
        CKK_SHA384_HMAC,
        CKM_SHA384_HMAC,
        CKK_GENERIC_SECRET,
    ),
    "hmac_sha512_test.json": (
        CKK_SHA512_HMAC,
        CKM_SHA512_HMAC,
        CKK_GENERIC_SECRET,
    ),
    # SHA-512 truncated variants (PKCS#11 v3.0)
    "hmac_sha512_224_test.json": (
        CKK_SHA512_224_HMAC,
        CKM_SHA512_224_HMAC,
        CKK_GENERIC_SECRET,
    ),
    "hmac_sha512_256_test.json": (
        CKK_SHA512_256_HMAC,
        CKM_SHA512_256_HMAC,
        CKK_GENERIC_SECRET,
    ),
    # SHA-3 HMAC (PKCS#11 v3.0)
    "hmac_sha3_224_test.json": (
        CKK_SHA3_224_HMAC,
        CKM_SHA3_224_HMAC,
        CKK_GENERIC_SECRET,
    ),
    "hmac_sha3_256_test.json": (
        CKK_SHA3_256_HMAC,
        CKM_SHA3_256_HMAC,
        CKK_GENERIC_SECRET,
    ),
    "hmac_sha3_384_test.json": (
        CKK_SHA3_384_HMAC,
        CKM_SHA3_384_HMAC,
        CKK_GENERIC_SECRET,
    ),
    "hmac_sha3_512_test.json": (
        CKK_SHA3_512_HMAC,
        CKM_SHA3_512_HMAC,
        CKK_GENERIC_SECRET,
    ),
}


def _load_hmac_vectors() -> list[tuple[str, dict[str, Any]]]:
    vectors = []
    for filename, (key_type, mechanism, fallback_type) in _HMAC_FILES.items():
        if key_type is None or mechanism is None:
            continue  # skip sha256 - already covered
        path = WYCHEPROOF_DIR / filename
        if not path.exists():
            continue
        data = load_json_cached(path)
        for group in data["testGroups"]:
            tag_size = hmac_tag_size_bytes(
                group.get("tagSize", _HMAC_DIGEST_SIZES[mechanism] * 8),
                digest_size=_HMAC_DIGEST_SIZES[mechanism],
            )
            for test in identified_rows(path, group["tests"]):
                test["_key_type"] = key_type
                test["_mechanism"] = mechanism
                test["_fallback_type"] = fallback_type
                test["_tag_size"] = tag_size
                test["_general_mechanism"] = _HMAC_GENERAL_MECHANISMS[mechanism]
                test["_digest_size"] = _HMAC_DIGEST_SIZES[mechanism]
                test["_file"] = filename
                vectors.append((f"{filename}:tc{test['tcId']}-{test['result']}", test))
    return vectors


_ALL_HMAC_VECTORS = _load_hmac_vectors()


def _xfail_if_hmac_runtime_reject(exc: AssertionError, label: str) -> NoReturn:
    """Classify advertised HMAC operation rejects as non-clean findings."""
    xfail_if_known_ckr(
        exc,
        _HMAC_RUNTIME_REJECT_CKRS,
        f"{label}: advertised HMAC operation is not operational",
    )
    raise exc


@pytest.mark.parametrize("vec_id,vec", _ALL_HMAC_VECTORS, ids=[v[0] for v in _ALL_HMAC_VECTORS])
def test_hmac_wycheproof(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """HMAC tag verification from Wycheproof vectors.

    Verifies the *supplied* tag with C_Verify so invalid vectors actually
    exercise rejection. A module that verifies an invalid (forged) tag as valid
    is a crypto-correctness break (-> fail). The previous
    produce-direction (C_Sign + compare) could never reject an invalid vector
    because a fresh correct tag never matched the modified expected tag. A
    module that calls a genuine tag invalid gives a wrong result, too.
    """
    rs = p11_module_session
    key_bytes = bytes.fromhex(vec["key"])
    msg = bytes.fromhex(vec["msg"])
    tag_expected = bytes.fromhex(vec["tag"])
    result = vec["result"]
    fixed_mechanism = vec["_mechanism"]
    digest_size = int(vec.get("_digest_size", _HMAC_DIGEST_SIZES[fixed_mechanism]))
    group_tag_size = (vec.get("_group") or {}).get("tagSize")
    if "_tag_size" in vec:
        expected_tag_size = int(vec["_tag_size"])
    elif group_tag_size is not None:
        expected_tag_size = hmac_tag_size_bytes(
            group_tag_size,
            digest_size=digest_size,
        )
    else:
        expected_tag_size = len(tag_expected)
    general_mechanism = vec.get("_general_mechanism", _HMAC_GENERAL_MECHANISMS[fixed_mechanism])
    fixed_display = _MECH_NAMES[fixed_mechanism]
    general_display = _MECH_NAMES[general_mechanism]
    route = route_hmac_mechanism(
        expected_tag_size=expected_tag_size,
        digest_size=digest_size,
        fixed_mechanism=fixed_mechanism,
        fixed_name=fixed_display,
        general_mechanism=general_mechanism,
        general_name=general_display,
    )

    # Check mechanism availability from the module's mechanism list
    mech_display = route.display_name
    if not rs.has_mechanism(mech_display):
        pytest.skip(f"{mech_display} not supported by module")
    set_params({"hash": fixed_display})
    set_mechanism(mech_display, operation="C_Verify", expect_success=(result == "valid"))

    cache_key = (fixed_mechanism, len(key_bytes))
    if cache_key in _UNSUPPORTED_HMAC_KEYS:
        pytest.skip(
            f"{mech_display}: the module refused an earlier key of {len(key_bytes)} bytes "
            f"with {_UNSUPPORTED_HMAC_KEYS[cache_key]}"
        )

    # Try typed key, fall back to GENERIC_SECRET
    key = None
    saw_permanent_rejection = False
    last_exc_msg = ""
    last_exc: CkrAssertionError | None = None
    refused_with: list[str] = []
    faults: list[Classification] = []
    for kt in (vec["_key_type"], vec["_fallback_type"]):
        try:
            key = import_secret_key(
                rs.raw,
                rs.sh,
                kt,
                key_bytes,
                attrs={
                    CKA_SIGN: True,
                    CKA_VERIFY: True,
                    CKA_TOKEN: False,
                    CKA_SENSITIVE: False,
                },
            )
            break
        except AssertionError as exc:
            if not isinstance(exc, CkrAssertionError):
                raise
            if not (is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)):
                raise
            last_exc = exc
            last_exc_msg = str(exc)
            if (code := ckr_name(exc.rv)) not in refused_with:
                refused_with.append(code)
            fault = typed_key_fault(exc, kt)
            if fault is not None:
                faults.append(fault)
            elif exc.accepted_before:
                raise  # it took this very key before
            if is_known_error(exc, _HMAC_KEY_IMPORT_UNSUPPORTED_CKRS):
                saw_permanent_rejection = True
            continue

    if key is None:
        # Only cache permanent key rejections, not transient errors.
        if saw_permanent_rejection:
            _UNSUPPORTED_HMAC_KEYS[cache_key] = " and ".join(refused_with)
        xfail_as(
            "not_operational",
            label="HMAC:key-import",
            summary=f"Cannot import {len(key_bytes)}-byte HMAC key: {last_exc_msg}",
            actual=last_exc.rv if last_exc is not None else None,
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )

    try:
        if route.mech_param is None:
            verified = verify_single(rs.raw, rs.sh, key, route.mechanism, msg, tag_expected)
        else:
            verified = verify_single(
                rs.raw,
                rs.sh,
                key,
                route.mechanism,
                msg,
                tag_expected,
                mech_param=route.mech_param,
            )
    except AssertionError as exc:
        if result == "valid":
            _xfail_if_hmac_runtime_reject(exc, vec_id)
        if not isinstance(exc, CkrAssertionError):
            raise
        reject_or_classify(
            exc,
            (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE),
            label=f"HMAC:{vec_id}",
            kind="crypto",
        )
        raise_strongest(faults)
        return
    finally:
        destroy_quietly(rs.raw, rs.sh, key)

    if result == "valid" and not verified:
        # The length is no excuse: a truncated tag goes through HMAC_GENERAL with its length.
        classify(
            "wrong_result",
            kind="crypto",
            summary=f"HMAC {vec_id}: called a genuine HMAC tag invalid",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
    if result == "invalid" and verified:
        classify(
            "accepted_invalid",
            kind="crypto",
            summary=f"HMAC {vec_id}: accepted invalid tag (forged tag verified)",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
    raise_strongest(faults)
