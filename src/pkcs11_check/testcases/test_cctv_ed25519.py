"""C2SP/CCTV Ed25519 edge-case test vectors.

914 vectors testing Ed25519 verification with edge cases:
- Low-order points (R and public key)
- Non-canonical encodings
- Cofactored vs uncofactored verification
- Mixed-order points

These supplement the Wycheproof Ed25519 vectors with additional
attack-focused edge cases from the CCTV project.

The flags of a vector name its edge cases. The vector without flags is an ordinary valid
signature, so it has to verify. For the others the CCTV description gives no single answer:
RFC 8032 and FIPS 186-5 refuse non-canonical points and allow both answers where the low-order
parts do not cancel out, ZIP215 accepts both, and other rules lie between. What the module does
with them is its policy: it is counted and reported once, and it is no verdict.

Some of the vectors with a non-canonical R are different: they were signed as if R had its
canonical encoding. The hash covers the bytes of R as they are, so these signatures fit neither
the equation without the cofactor nor the one with it. No rule accepts them, ZIP215 included, and
a module that does verifies a signature that is wrong. (The same trick with a non-canonical key
does not show: such a key has a low order, and the equation with the cofactor holds anyway.)

Source: https://github.com/C2SP/CCTV/tree/main/ed25519
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_VERIFY,
    CKK_EC_EDWARDS,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_PUBLIC_KEY_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._eddsa_public_key import (
    der_wrap_eddsa_public_key,
    select_eddsa_public_key_profile,
    verify_eddsa_signature_with_supported_params,
)
from pkcs11_check.testcases._provisioning import profile_for, provision_public_key
from pkcs11_check.testcases._signature_policy import (
    REFUSED_PUBLIC_KEY_RVS,
    judge_refused_genuine,
    signature_rejected_or_xfail,
)
from pkcs11_check.testcases._well_formed import is_device_or_general_error, remembered_request
from pkcs11_check.testcases.conftest import is_known_error, xfail_if_known_ckr
from pkcs11_check.testcases.data import CCTV_DIR, load_json_cached

pytestmark = [
    pytest.mark.interop,
    pytest.mark.security,
    pytest.mark.cctv,
    pytest.mark.module_session_fast,
]

REQUIRED_MECHANISMS = ["EDDSA"]

_VECTORS_FILE = CCTV_DIR / "ed25519" / "ed25519vectors.json"


def _load_cctv_ed25519() -> list[dict[str, Any]]:
    """Load CCTV Ed25519 vectors."""
    if not _VECTORS_FILE.exists():
        return []
    result: list[dict[str, Any]] = load_json_cached(_VECTORS_FILE)
    return result


def _vec_id(v: dict[str, Any]) -> str:
    flags = ",".join(v.get("flags") or [])
    return f"vec{v['number']}-{flags[:30]}"


_vectors = _load_cctv_ed25519()

_INVALID_PUBLIC_KEY_FLAGS = {"low_order_A", "non_canonical_A"}
#: A full validation of the public key multiplies the point by the order of the group. That
#: also finds a point with a component of low order, so such a key may be refused as well.
_REFUSABLE_PUBLIC_KEY_FLAGS = _INVALID_PUBLIC_KEY_FLAGS | {"low_order_component_A"}

_ED25519_PUBLIC_IMPORT_CLEAN_REJECT_RVS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_ED25519_PUBLIC_IMPORT_NON_CLEAN_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
)


#: The answer to each vector with flags in this process, by number: its flags, and whether the
#: module accepted the signature. A refused key counts as a refused signature.
_answers: dict[int, tuple[frozenset[str], bool]] = {}

#: What the vectors with flags can show, in this order: a vector counts for the first group
#: that has one of its flags. The last group takes the rest.
_GROUPS: tuple[tuple[str, frozenset[str]], ...] = (
    (
        "with a non-canonical key or R (to be refused by RFC 8032 and FIPS 186-5)",
        frozenset({"non_canonical_A", "non_canonical_R"}),
    ),
    (
        "that fit only the equation with the cofactor (both answers allowed)",
        frozenset({"low_order_residue"}),
    ),
    ("with other low-order parts (not covered by RFC 8032)", frozenset()),
)


def _fits_no_equation(flags: frozenset[str]) -> bool:
    """Whether the signature is wrong by every rule, see the start of this file."""
    return {"non_canonical_R", "reencoded_k"} <= flags and "low_order_A" not in flags


def observed_policy(answers: dict[int, tuple[frozenset[str], bool]]) -> str:
    """The answers to the vectors with flags in one sentence. It names no known policy."""
    left = list(answers.values())
    parts = []
    for text, flags in _GROUPS:
        group = [taken for has, taken in left if not flags or has & flags]
        left = [each for each in left if flags and not each[0] & flags]
        if group:
            parts.append(f"{sum(group)} of {len(group)} {text}")
    return (
        f"Ed25519 verification policy, from {len(answers)} CCTV edge cases: accepted "
        + ", ".join(parts)
    )


@pytest.fixture(scope="module", autouse=True)
def _report_policy() -> Iterator[None]:
    """Report the policy once, after the last vector of this process."""
    _answers.clear()
    _der_point.clear()
    yield
    if not _answers:
        return
    non_canonical = _GROUPS[0][1]
    deviates = any(taken and has & non_canonical for has, taken in _answers.values())
    note(
        observed_policy(_answers),
        ComplianceLevel.NOT_RECOMMENDED if deviates else ComplianceLevel.STANDARD,
        reference="C2SP/CCTV ed25519 (description of the flags); RFC 8032 5.1.3 and 5.1.7",
        test_id="test_ed25519_cctv",
    )


def _judge_answer(vec: dict[str, Any], accepted: bool) -> None:
    """Judge the vectors that have one right answer; the answer to any other one is counted."""
    flags = frozenset(vec.get("flags") or [])
    if _fits_no_equation(flags):
        if accepted:
            fail_as(
                "accepted_invalid",
                kind="crypto",
                label=f"CCTV Ed25519 vector {vec['number']}",
                operation="C_Verify",
                mechanism="CKM_EDDSA",
                expected=CKR_SIGNATURE_INVALID,
                actual=CKR_OK,
                summary=f"CCTV Ed25519 vector {vec['number']}: C_Verify accepted a signature "
                "that fits the equation of RFC 8032 neither with nor without the cofactor; it "
                "was made for another encoding of R",
            )
    elif flags:
        _answers[vec["number"]] = (flags, accepted)
    elif not accepted:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"CCTV Ed25519 vector {vec['number']}",
            operation="C_Verify",
            mechanism="CKM_EDDSA",
            expected=CKR_OK,
            actual=CKR_SIGNATURE_INVALID,
            summary=f"CCTV Ed25519 vector {vec['number']}: C_Verify says that a valid signature "
            "without any edge case is invalid",
        )


_ED25519_OID = bytes.fromhex("06032b6570")

#: Whether the module needs the public key in a DER OCTET STRING, once it was tried.
_der_point: dict[str, bool] = {}


def _may_import(rs: Any) -> bool:
    """Whether to look for the form of the point. One Ed25519 key shows if imports exist.

    A module that refuses this key, with its bare point, may still want the other form.
    """
    return profile_for(rs).create_verdict("public", CKK_EC_EDWARDS) != "create_absent"


def _point(rs: Any, public_key: bytes) -> bytes:
    """``public_key`` in the form with which this module verifies.

    The standard wants the bare bytes. A module that takes them for a DER value refuses every
    signature, and its answers say nothing about the edge cases (the encoding has a test of its
    own, test_eddsa_public_key_encoding.py). The vector without flags shows which form works.
    """
    if "ed25519" not in _der_point:
        _der_point["ed25519"] = False  # also if no form works: the vectors judge that
        plain = next((v for v in _vectors if not v.get("flags")), None)
        try:
            if plain is not None and _may_import(rs):
                profile = select_eddsa_public_key_profile(
                    rs.raw,
                    rs.sh,
                    ec_params=_ED25519_OID,
                    public_key=bytes.fromhex(plain["key"]),
                    message=plain["msg"].encode(),
                    signature=bytes.fromhex(plain["sig"]),
                )
                _der_point["ed25519"] = profile.point_encoding == "der"
        except CkrAssertionError:
            pass  # audit-ok: setup probe; each vector meets the same refusal and judges it
    return der_wrap_eddsa_public_key(public_key) if _der_point["ed25519"] else public_key


def _has_invalid_public_key_flags(flags: list[str]) -> bool:
    return bool(_INVALID_PUBLIC_KEY_FLAGS.intersection(flags))


def _invalid_public_key_rejected_cleanly(exc: AssertionError, flags: list[str]) -> bool:
    """Return true for expected CCTV invalid-key import rejects."""
    refusable = not _REFUSABLE_PUBLIC_KEY_FLAGS.isdisjoint(flags)
    if refusable and is_known_error(exc, REFUSED_PUBLIC_KEY_RVS):
        return True
    if is_known_error(exc, (CKR_PUBLIC_KEY_INVALID,)):
        raise exc  # the key is good
    if not _has_invalid_public_key_flags(flags):
        # Valid vector: the import should succeed. A clean reject means the module
        # advertises Ed25519 but cannot import an external public key (e.g. a KMS
        # bridge) -> advertised-but-not-operational xfail, not a raw failure.
        xfail_if_known_ckr(
            exc,
            _ED25519_PUBLIC_IMPORT_CLEAN_REJECT_RVS + _ED25519_PUBLIC_IMPORT_NON_CLEAN_REJECT_RVS,
            "CCTV Ed25519 public-key import not operational",
        )
        raise exc
    if is_known_error(exc, _ED25519_PUBLIC_IMPORT_CLEAN_REJECT_RVS):
        return True
    xfail_if_known_ckr(
        exc,
        _ED25519_PUBLIC_IMPORT_NON_CLEAN_REJECT_RVS,
        "CCTV Ed25519 invalid public key rejected with non-clean CKR",
        genuine=False,
    )
    raise exc


@pytest.mark.parametrize("vec", _vectors, ids=_vec_id)
def test_ed25519_cctv(vec: dict[str, Any], p11_module_session: Any, p11_config: Any) -> None:
    """Ed25519 verification with CCTV edge-case vector."""
    rs = p11_module_session
    if not rs.has_mechanism("EDDSA"):
        pytest.skip("EdDSA not supported")

    pub_key_bytes = bytes.fromhex(vec["key"])
    sig_bytes = bytes.fromhex(vec["sig"])
    msg = vec["msg"].encode() if isinstance(vec["msg"], str) else bytes.fromhex(vec["msg"])
    flags = vec.get("flags") or []

    point = _point(rs, pub_key_bytes)

    # Import the public key
    pub = 0
    try:
        try:
            with remembered_request(
                rs.sh, "import", vec["key"], is_error=is_device_or_general_error
            ):
                pub = provision_public_key(
                    rs,
                    p11_config,
                    ec_params=_ED25519_OID,
                    ec_point=point,
                    key_type=CKK_EC_EDWARDS,
                    attrs={CKA_VERIFY: True},
                    label="cctv ed25519 verify KAT",
                )
        except AssertionError as exc:
            if _invalid_public_key_rejected_cleanly(exc, flags):
                _judge_answer(vec, accepted=False)
                return

        # Attempt verification
        try:
            accepted = verify_eddsa_signature_with_supported_params(
                rs.raw,
                rs.sh,
                public_key_handle=pub,
                ec_params=_ED25519_OID,
                message=msg,
                signature=sig_bytes,
            )
        except AssertionError as exc:
            label = f"CCTV Ed25519 vector {vec['number']}"
            if not flags:
                judge_refused_genuine(exc, label)
            accepted = signature_rejected_or_xfail(
                exc, label, key_is_good=_REFUSABLE_PUBLIC_KEY_FLAGS.isdisjoint(flags)
            )
        _judge_answer(vec, accepted)
    finally:
        if pub:
            destroy_quietly(rs.raw, rs.sh, pub)
