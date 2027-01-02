"""EC public key import with a short/ambiguous ``CKA_EC_PARAMS`` OID must be rejected.

A conformant module MUST reject an EC public key template whose ``CKA_EC_PARAMS``
value is a truncated or otherwise malformed DER OID.  Silently binding the key to a
*different* well-known curve is a curve-confusion self-contradiction (SEC1 §2.5,
RFC 5480 §2) that enables invalid-curve attacks: an attacker who can cause a module
to import a key on an unexpected curve can recover private-key material via DH with
a low-order point.

Test shape
----------
1. Generate a reference P-256 keypair to obtain a valid ``CKA_EC_POINT`` value.
   (The public point is orthogonal to the probe; it must be a valid DER-encoded
   uncompressed point so the module cannot reject on point grounds alone.)
2. Construct two malformed ``CKA_EC_PARAMS`` variants:
   - *Truncated OID*: the secp384r1 OID with its last byte removed (short read).
   - *Bad DER length*: a full secp384r1 OID with the DER length byte inflated by one
     (claims more octets than are present).
3. For each variant, attempt C_CreateObject(EC public key).  A conformant module
   rejects (pass); a module that accepts must be probed further:
   - If the created object round-trips the malformed ``CKA_EC_PARAMS`` faithfully,
     the module is lenient but not curve-confused (xfail honest_deviation). The key is then
     used once: a module that did not look at the curve may crash only there.
   - If the object's stored ``CKA_EC_PARAMS`` differs from what was supplied, the
     module silently rebound the key to a different curve (fail self_contradiction).

Refer: SEC1:2009 §2.5 ("Elliptic Curve Domain Parameters"), RFC 5480 §2,
       invalid-curve attack class (Bernstein & Lange 2017; NIST SP 800-186 §6.2.1).
"""

from __future__ import annotations

import contextlib
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check import compliance
from pkcs11_check.classification import fail_as, set_params, xfail_as
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.recipes import destroy_quietly, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_EC_POINT,
    CKA_VERIFY,
    CKF_VERIFY,
    CKM_EDDSA,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_OK,
    CKR_PUBLIC_KEY_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._eddsa_public_key import (
    import_eddsa_public_key_with_supported_encoding,
    select_eddsa_public_key_profile,
    verify_eddsa_signature_with_supported_params,
)
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._key_on_no_curve import (
    ECDSA_DIGEST,
    use_key_on_no_curve,
    verify_ecdsa,
)
from pkcs11_check.testcases._key_use import fail_if_key_is_unknown
from pkcs11_check.testcases._well_formed import EC_PUBLIC_KEY, judge_valid_start, require_import
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    ec_public_key_binding_defect,
    gen_ec_keypair_or_xfail,
    import_ec_public_key_negotiated,
    skip_unless_create_object_supported,
    skip_unless_mechanism_flag,
)

pytestmark = [pytest.mark.security, pytest.mark.key_is_a_means]

# CKRs that constitute a correct rejection of a malformed EC_PARAMS OID.
_OID_REJECT_RVS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_ARGUMENTS_BAD,
)


def _make_malformed_params() -> list[tuple[str, bytes]]:
    """Return labelled malformed CKA_EC_PARAMS variants derived from secp384r1.

    secp384r1 DER OID: 06 05 2B 81 04 00 22
    - truncated: final byte removed -> 06 05 2B 81 04 00 (OID payload one byte short)
    - bad_length: DER length inflated by 1 -> 06 06 2B 81 04 00 22 (claims 6 bytes but
      only 5 are present, plus the trailing 0x22 becomes an extra phantom byte for the
      length claim -- structurally ambiguous)
    """
    # Full secp384r1 OID TLV: tag=0x06, length=0x05, content=2B 81 04 00 22
    full = encode_named_curve_parameters("secp384r1")
    assert full == bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22])

    # Variant 1: drop the last content byte -> OID payload is one byte shorter than
    # the DER length field declares.
    truncated = full[:-1]  # 06 05 2B 81 04 00

    # Variant 2: inflate the DER length byte by one (still the same payload bytes
    # present; the declared length now exceeds the actual payload).
    bad_length = bytes([full[0], full[1] + 1]) + full[2:]  # 06 06 2B 81 04 00 22

    return [
        ("truncated_secp384r1_oid", truncated),
        ("bad_der_length_secp384r1_oid", bad_length),
    ]


def _probe_malformed_ec_params(
    rs: Any,
    malformed_params: bytes,
    valid_point: bytes,
    label: str,
) -> None:
    """Import an EC public key with *malformed_params* and classify the outcome.

    See module docstring for the full three-way classification logic.
    """
    refused = int(CKR_OK)
    try:
        handle = import_ec_public_key_negotiated(
            rs,
            ec_params=malformed_params,
            ec_point=valid_point,
            attrs={CKA_VERIFY: True},
            purpose=f"EC OID confusion probe: {label}",
        )
    except CkrAssertionError as exc:
        # Clean rejection of the malformed OID — the expected conformant outcome.
        classify_negative_rv(
            exc.rv,
            _OID_REJECT_RVS,
            label=f"EC public-key import rejects a short/ambiguous EC_PARAMS OID ({label})",
            kind="crypto",
        )
        refused = exc.rv
        handle = 0
    if refused != CKR_OK:
        well_formed = {**EC_PUBLIC_KEY, CKA_EC_POINT: valid_point, CKA_VERIFY: True}
        require_import(rs, refused, well_formed, "EC public key", negotiated=True)
        return

    # The module accepted. Inspect the stored object.
    try:
        defect = ec_public_key_binding_defect(rs, handle, malformed_params)
        if defect is not None:
            # Module accepted AND silently rebound to a different curve.
            fail_as(
                "self_contradiction",
                kind="crypto",
                label=(f"module accepted a short/ambiguous EC_PARAMS OID and {defect} ({label})"),
                operation="C_CreateObject",
            )
        else:
            # Module accepted AND stored the malformed OID faithfully — lenient,
            # but not curve-confused.  Record as honest deviation, not a hard fail,
            # unless its first use shows more.
            used = use_key_on_no_curve(rs, handle, label=f"malformed EC_PARAMS OID ({label})")
            xfail_as(
                "honest_deviation",
                kind="crypto",
                label=(
                    "module accepted a malformed/short EC_PARAMS OID but stored it "
                    f"faithfully (no curve confusion) ({label})"
                ),
                summary=f"malformed EC_PARAMS OID accepted and stored ({label}); {used}",
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, handle)


class TestCurveOidConfusion:
    """EC public key import with a short/ambiguous CKA_EC_PARAMS OID must be rejected."""

    @pytest.mark.parametrize("label,malformed_params", _make_malformed_params())
    def test_short_ec_params_oid_rejected(
        self,
        p11_raw_session: Any,
        label: str,
        malformed_params: bytes,
    ) -> None:
        """Importing an EC public key with a malformed CKA_EC_PARAMS OID must not
        silently bind the key to a different curve (SEC1 §2.5, RFC 5480 §2).

        A conformant module rejects the malformed template.  A lenient module that
        stores the exact malformed bytes is classified as an honest deviation.
        A module that silently rebinds to a well-known curve is a self-contradiction.
        """
        rs = p11_raw_session

        # Gate: skip if C_CreateObject is not implemented.
        skip_unless_create_object_supported(rs)

        # Gate: skip if EC is not supported.
        if not (rs.has_mechanism("EC_KEY_PAIR_GEN") or rs.has_mechanism("ECDSA_KEY_PAIR_GEN")):
            pytest.skip("EC not supported by module")

        # Obtain a valid P-256 public point to pair with the malformed params.
        # The point is orthogonal — it is valid on P-256; the probe targets
        # EC_PARAMS handling, not point validation.
        ref_curve = encode_named_curve_parameters("secp256r1")
        pub_handle, priv_handle = gen_ec_keypair_or_xfail(rs, ref_curve)
        try:
            attrs = read_attributes(rs.raw, rs.sh, pub_handle, [int(CKA_EC_POINT)])
            point_or_missing = attr_or_record(
                attrs,
                int(CKA_EC_POINT),
                label=f"reference EC keypair for EC_PARAMS OID confusion probe ({label})",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub_handle)
            destroy_quietly(rs.raw, rs.sh, priv_handle)

        if point_or_missing is MISSING_ATTRIBUTE:
            return
        valid_point: bytes = bytes(point_or_missing)

        _probe_malformed_ec_params(rs, malformed_params, valid_point, label)


# ---------------------------------------------------------------------------
# Malformed CKA_EC_POINT on a valid curve
# ---------------------------------------------------------------------------

_POINT_CURVES: dict[str, tuple[ec.EllipticCurve, int]] = {
    # name -> (curve, group order n)
    "secp256r1": (
        ec.SECP256R1(),
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    ),
    "secp521r1": (
        ec.SECP521R1(),
        int(
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            16,
        ),
    ),
}
_BAD_POINTS = ("off_curve", "truncated", "bad_der_length", "infinity")
_BAD_POINT_RVS = (CKR_ATTRIBUTE_VALUE_INVALID, CKR_PUBLIC_KEY_INVALID)


def _der_octets(data: bytes, declared: int | None = None) -> bytes:
    """DER OCTET STRING of *data*; *declared* overrides the length written."""
    length = len(data) if declared is None else declared
    return bytes([0x04, length] if length < 128 else [0x04, 0x81, length]) + data


def _encode_point(point: bytes, der: bool) -> bytes:
    return _der_octets(point) if der else point


def _malformed_point(kind: str, point: bytes, der: bool) -> bytes:
    if kind == "off_curve":
        return _encode_point(point[:-1] + bytes([point[-1] ^ 1]), der)
    if kind == "truncated":
        return _encode_point(point[:-1], der)
    if kind == "bad_der_length":
        return _der_octets(point, len(point) + 1)
    return _encode_point(b"\x00", der)  # the point at infinity


def _point_of(curve: ec.EllipticCurve, value: bytes) -> bytes | None:
    """The uncompressed point of *curve* that *value* holds, raw or DER-wrapped."""
    candidates = [value]
    for head in (2, 3):
        if value[:1] == b"\x04" and value == _der_octets(value[head:]):
            candidates.append(value[head:])
    for candidate in candidates:
        try:
            key = ec.EllipticCurvePublicKey.from_encoded_point(curve, candidate)
        except ValueError:
            continue
        return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return None


def _raw_signature(r: int, s: int, order: int) -> bytes:
    size = (order.bit_length() + 7) // 8
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


class TestMalformedECPoint:
    """A malformed CKA_EC_POINT on a supported curve must not become a usable key."""

    @pytest.mark.parametrize("kind", _BAD_POINTS)
    @pytest.mark.parametrize("curve_name", sorted(_POINT_CURVES))
    def test_malformed_ec_point_import(
        self, p11_raw_session: Any, curve_name: str, kind: str
    ) -> None:
        """Import a broken public point after importing and using the valid one.

        PKCS#11 v3.2 defines CKA_EC_POINT as the DER encoding of an ANSI X9.62 point, and
        CKR_PUBLIC_KEY_INVALID "may be returned by C_CreateObject ... or by C_VerifyInit"
        for a key that fails public key validation. So an import that is accepted is only a
        deviation, unless the object then verifies a signature (the genuine one, or for the
        point at infinity a forged one) or reads back as a different, valid key. With only
        the outer DER length wrong, verifying the genuine signature shows the key is right.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("CKM_ECDSA not supported")
        curve, order = _POINT_CURVES[curve_name]
        label = f"{curve_name} public key import with a {kind} CKA_EC_POINT"
        set_params({"curve": curve_name})

        private = ec.generate_private_key(curve)
        point = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        genuine = _raw_signature(
            *decode_dss_signature(private.sign(ECDSA_DIGEST, ec.ECDSA(Prehashed(hashes.SHA256())))),
            order,
        )

        def import_point(value: bytes) -> int:
            return import_ec_public_key_negotiated(
                rs,
                ec_params=encode_named_curve_parameters(curve_name),
                ec_point=value,
                attrs={CKA_VERIFY: True},
                purpose=label,
            )

        # Control: the valid point imports (DER first, then raw) and verifies.
        refusal: CkrAssertionError | None = None
        for der in (True, False):
            try:
                control = import_point(_encode_point(point, der))
                break
            except CkrAssertionError as exc:
                if exc.accepted_before:
                    raise  # it took this very key before
                refusal = refusal or exc
        else:
            assert refusal is not None
            if refusal.rv in (CKR_CURVE_NOT_SUPPORTED, CKR_DOMAIN_PARAMS_INVALID):
                pytest.skip(f"{curve_name} not supported: {ckr_name(refusal.rv)}")
            xfail_as(
                "not_operational",
                label=f"{label}: valid point refused",
                operation="C_CreateObject",
                actual=refusal.rv,
            )
        try:
            init, verified = verify_ecdsa(rs, control, genuine)
        finally:
            destroy_quietly(rs.raw, rs.sh, control)
        if verified != CKR_OK:
            if init != CKR_OK:
                fail_if_key_is_unknown(init, "EC public key", "C_VerifyInit", mechanism="CKM_ECDSA")
            else:
                fail_if_code_calls_invalid(
                    verified,
                    "C_Verify",
                    label=f"{label}: valid point does not verify its signature",
                    mechanism="CKM_ECDSA",
                )
            xfail_as(
                "not_operational",
                label=f"{label}: valid point does not verify its signature",
                operation="C_VerifyInit" if init != CKR_OK else "C_Verify",
                mechanism="CKM_ECDSA",
                actual=verified,
            )
        if kind == "bad_der_length" and not der:
            pytest.skip("module takes raw EC points, so there is no DER length to break")

        try:
            handle = import_point(_malformed_point(kind, point, der))
        except CkrAssertionError as exc:
            classify_negative_rv(
                exc.rv,
                _BAD_POINT_RVS,
                label=label,
                kind="crypto",
                operation="C_CreateObject",
            )
            return

        try:
            signature, what = genuine, "the genuine signature"
            if kind == "infinity":
                # With Q = infinity anyone can sign: r = x(kG), s = e / k.
                nonce = 0x1234567
                r = ec.derive_private_key(nonce, curve).public_key().public_numbers().x % order
                s = int.from_bytes(ECDSA_DIGEST, "big") * pow(nonce, -1, order) % order
                signature, what = _raw_signature(r, s, order), "a forged signature"
            init, verified = verify_ecdsa(rs, handle, signature)
            # A wrong DER length over the right point leaves the right key.
            if verified == CKR_OK and kind != "bad_der_length":
                fail_as(
                    "accepted_invalid",
                    kind="crypto",
                    label=f"{label}: the imported object verified {what}",
                    operation="C_Verify",
                    mechanism="CKM_ECDSA",
                    actual=verified,
                )
            held = None
            with contextlib.suppress(CkrAssertionError):  # an unreadable point proves nothing
                attrs = read_attributes(rs.raw, rs.sh, handle, [int(CKA_EC_POINT)])
                stored = attr_or_record(
                    attrs,
                    int(CKA_EC_POINT),
                    label=f"{label}: CKA_EC_POINT readback",
                    reason="not_operational",
                    inherit_mechanism=False,
                )
                if stored is not MISSING_ATTRIBUTE:
                    held = _point_of(curve, stored)
            if held is not None and held != point:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=f"{label}: the object reads back as a different, valid point",
                    operation="C_GetAttributeValue",
                    mechanism=None,
                    inherit_mechanism=False,
                )
            if init == CKR_PUBLIC_KEY_INVALID and kind != "bad_der_length":
                compliance.note(
                    f"{label}: accepted, then refused at C_VerifyInit with CKR_PUBLIC_KEY_INVALID",
                    compliance.ComplianceLevel.STANDARD,
                )
                return
            classify_rv_validity_or_none(verified, label=f"{label}: verify", operation="C_Verify")
            xfail_as(
                "honest_deviation",
                kind="crypto",
                label=f"{label}: accepted at import",
                operation="C_CreateObject",
                actual=CKR_OK,
                summary=f"{label}: accepted at import; verify then gave {ckr_name(verified)}",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, handle)

    def test_ed25519_point_that_does_not_exist(self, p11_raw_session: Any) -> None:
        """An Ed25519 public key with y = 2: no x fits, so it does not decode (RFC 8032, 5.1.3).

        As above, taking it at import is only a deviation, unless it verifies a signature. The
        genuine key is used first, and its signature is what the bad key gets.
        """
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_EDDSA, int(CKF_VERIFY))
        skip_unless_create_object_supported(rs)
        private = ed25519.Ed25519PrivateKey.generate()
        genuine = private.public_key().public_bytes_raw()
        curve = encode_named_curve_parameters("ed25519")
        signed = {"message": b"message", "signature": private.sign(b"message")}
        label = "Ed25519 public key with a y that has no x"

        def verify(public_key: bytes) -> bool:
            handle = import_eddsa_public_key_with_supported_encoding(
                rs.raw, rs.sh, ec_params=curve, public_key=public_key, attrs={CKA_VERIFY: True}
            )
            try:
                return verify_eddsa_signature_with_supported_params(
                    rs.raw, rs.sh, public_key_handle=handle, ec_params=curve, **signed
                )
            finally:
                destroy_quietly(rs.raw, rs.sh, handle)

        try:
            select_eddsa_public_key_profile(
                rs.raw, rs.sh, ec_params=curve, public_key=genuine, **signed
            )
            works = verify(genuine)
        except CkrAssertionError as exc:
            if exc.rv in (CKR_CURVE_NOT_SUPPORTED, CKR_DOMAIN_PARAMS_INVALID):
                pytest.skip(f"Ed25519 not supported: {ckr_name(exc.rv)}")
            if exc.operation == "C_VerifyInit":
                judge_valid_start(rs, exc.rv, "C_VerifyInit", CKM_EDDSA)
            classify_rv_validity_or_none(
                exc.rv, label=f"{label}: genuine key", operation=str(exc.operation)
            )
            works = False
        if not works:
            xfail_as(
                "not_operational",
                label=f"{label}: the genuine key does not verify its signature",
                operation="C_Verify",
                mechanism="CKM_EDDSA",
            )

        answer = "CKR_SIGNATURE_INVALID"
        try:
            verified = verify((2).to_bytes(32, "little"))
        except CkrAssertionError as exc:
            if exc.operation == "C_CreateObject":
                classify_negative_rv(
                    exc.rv, _BAD_POINT_RVS, label=label, kind="crypto", operation="C_CreateObject"
                )
                return
            if exc.rv == CKR_PUBLIC_KEY_INVALID:
                compliance.note(
                    f"{label}: accepted, then refused at {exc.operation} with "
                    "CKR_PUBLIC_KEY_INVALID",
                    compliance.ComplianceLevel.STANDARD,
                )
                return
            classify_rv_validity_or_none(
                exc.rv, label=f"{label}: verify", operation=str(exc.operation)
            )
            verified, answer = False, ckr_name(exc.rv)
        if verified:
            fail_as(
                "accepted_invalid",
                kind="crypto",
                label=f"{label}: the imported object verified a signature",
                operation="C_Verify",
                mechanism="CKM_EDDSA",
                actual=CKR_OK,
            )
        xfail_as(
            "honest_deviation",
            kind="crypto",
            label=f"{label}: accepted at import",
            operation="C_CreateObject",
            actual=CKR_OK,
            summary=f"{label}: accepted at import; verify then gave {answer}",
        )
