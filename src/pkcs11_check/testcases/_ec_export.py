"""EC public-key export and curve-aware raw-ECDSA split helpers."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, NamedTuple, NoReturn

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, x448, x25519

from pkcs11_check.classification import fail_as, get_records, raise_for_record, xfail_as
from pkcs11_check.raw.der import decode_ec_point, ecdsa_sig_from_der
from pkcs11_check.raw.recipes import read_attributes
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_EC_POINT,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    refusal_for,
)
from pkcs11_check.testcases._usable_sizes import EC, key_size


class MalformedSignature(ValueError):  # noqa: N818
    """Raw ECDSA signature whose length does not equal 2 * coord_len."""


class ProviderECPointEncodingError(ValueError):
    """Provider CKA_EC_POINT is not a supported conventional encoding."""


class InvalidProviderECPointError(ValueError):
    """Provider CKA_EC_POINT does not identify a point on the expected curve."""


@dataclass(frozen=True)
class ConventionalECPoint:
    """A validated conventional provider point with both representation views."""

    provider_bytes: bytes
    sec1_bytes: bytes
    public_key: ec.EllipticCurvePublicKey


class RawECPointFamily(StrEnum):
    """Raw public-key family carried by CKA_EC_POINT."""

    X25519 = "x25519"
    X448 = "x448"
    ED25519 = "ed25519"
    ED448 = "ed448"


_RAW_EC_POINT_LENGTHS: dict[RawECPointFamily, int] = {
    RawECPointFamily.X25519: 32,
    RawECPointFamily.X448: 56,
    RawECPointFamily.ED25519: 32,
    RawECPointFamily.ED448: 57,
}

_RAW_EC_POINT_CONSTRUCTORS: dict[RawECPointFamily, Callable[[bytes], Any]] = {
    RawECPointFamily.X25519: x25519.X25519PublicKey.from_public_bytes,
    RawECPointFamily.X448: x448.X448PublicKey.from_public_bytes,
    RawECPointFamily.ED25519: ed25519.Ed25519PublicKey.from_public_bytes,
    RawECPointFamily.ED448: ed448.Ed448PublicKey.from_public_bytes,
}


_VALIDATABLE_CONVENTIONAL_CURVES: tuple[ec.EllipticCurve, ...] = (
    ec.SECP192R1(),
    ec.SECP224R1(),
    ec.SECP256K1(),
    ec.SECP256R1(),
    ec.SECP384R1(),
    ec.SECP521R1(),
    ec.BrainpoolP256R1(),
    ec.BrainpoolP384R1(),
    ec.BrainpoolP512R1(),
)


def coord_len_for_curve(curve: ec.EllipticCurve) -> int:
    """Return the byte length of one coordinate for *curve*."""
    return (curve.key_size + 7) // 8


def _has_sec1_shape_for_curve(point: bytes, curve: ec.EllipticCurve) -> bool:
    coord_len = coord_len_for_curve(curve)
    return (len(point) == 1 + 2 * coord_len and point.startswith(b"\x04")) or (
        len(point) == 1 + coord_len and point.startswith((b"\x02", b"\x03"))
    )


def _alternate_curve_for_point(
    point: bytes,
    expected_curve: ec.EllipticCurve,
) -> ec.EllipticCurve | None:
    """Return an alternate curve only when *point* actually validates on it."""
    for candidate in _VALIDATABLE_CONVENTIONAL_CURVES:
        if candidate.name == expected_curve.name or not _has_sec1_shape_for_curve(point, candidate):
            continue
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(candidate, point)
        except (ValueError, UnsupportedAlgorithm):
            continue
        return candidate
    return None


def parse_provider_ec_point(
    data: bytes,
    curve: ec.EllipticCurve,
    *,
    label: str,
) -> ConventionalECPoint:
    """Parse and validate a provider-returned conventional EC point.

    Exact-length uncompressed SEC1 is recognized before DER because a valid raw
    coordinate may also look like a DER length. Other inputs must be a strict DER
    OCTET STRING containing compressed or uncompressed SEC1. This pure helper does
    not classify the provider's representation; its caller owns that policy decision.
    """
    expected_raw_len = 1 + 2 * coord_len_for_curve(curve)
    if len(data) == expected_raw_len and data.startswith(b"\x04"):
        try:
            public_key = ec.EllipticCurvePublicKey.from_encoded_point(curve, data)
        except ValueError as exc:
            raise InvalidProviderECPointError(
                f"{label}: raw CKA_EC_POINT is not on {curve.name}: {exc}"
            ) from exc
        return ConventionalECPoint(data, data, public_key)

    try:
        sec1_bytes = decode_ec_point(data)
    except ValueError as exc:
        raise ProviderECPointEncodingError(
            f"{label}: CKA_EC_POINT is neither exact raw uncompressed SEC1 nor canonical DER: {exc}"
        ) from exc

    if not _has_sec1_shape_for_curve(sec1_bytes, curve):
        alternate_curve = _alternate_curve_for_point(sec1_bytes, curve)
        if alternate_curve is not None:
            raise InvalidProviderECPointError(
                f"{label}: wrapped CKA_EC_POINT validates on {alternate_curve.name}, "
                f"not expected {curve.name}"
            )
        raise ProviderECPointEncodingError(
            f"{label}: canonical DER contains an invalid SEC1 point shape for {curve.name}"
        )

    try:
        public_key = ec.EllipticCurvePublicKey.from_encoded_point(curve, sec1_bytes)
    except ValueError as exc:
        raise InvalidProviderECPointError(
            f"{label}: wrapped CKA_EC_POINT is not on {curve.name}: {exc}"
        ) from exc
    return ConventionalECPoint(data, sec1_bytes, public_key)


def decode_provider_ec_point(
    data: bytes,
    curve: ec.EllipticCurve,
    *,
    label: str,
) -> bytes:
    """Decode a provider point, preserving the historical SEC1-only result."""
    return parse_provider_ec_point(data, curve, label=label).sec1_bytes


def select_ecdh_point_form(
    point: ConventionalECPoint,
    *,
    supports_compressed: bool,
    supports_uncompressed: bool,
) -> bytes:
    """Choose raw SEC1 bytes for ECDH from the provider's validated point.

    If the provider's form is advertised, or capability is unavailable or
    ambiguous, retain the validated provider form. Only an advertised alternate
    form is serialized from the validated public key.
    """
    compressed = point.sec1_bytes.startswith((b"\x02", b"\x03"))
    current_supported = supports_compressed if compressed else supports_uncompressed
    if supports_compressed == supports_uncompressed or current_supported:
        return point.sec1_bytes

    form = (
        serialization.PublicFormat.CompressedPoint
        if supports_compressed
        else serialization.PublicFormat.UncompressedPoint
    )
    return point.public_key.public_bytes(serialization.Encoding.X962, form)


def split_raw_ecdsa(sig: bytes, coord_len: int) -> tuple[int, int]:
    """Split a raw (r || s) ECDSA signature into (r, s) as big-endian integers.

    Raises MalformedSignature if len(sig) != 2 * coord_len.
    """
    if len(sig) != 2 * coord_len:
        raise MalformedSignature(
            f"Expected {2 * coord_len} bytes for raw ECDSA (coord_len={coord_len}), got {len(sig)}"
        )
    r = int.from_bytes(sig[:coord_len], "big")
    s = int.from_bytes(sig[coord_len:], "big")
    return r, s


def judge_wrong_width(
    exc: MalformedSignature, sig: bytes, *, label: str, operation: str, mechanism: str | None = None
) -> NoReturn:
    """Judge a signature that the token made and that has no ``2 * nLen`` bytes.

    "For signatures created by a token, the resulting signature is always of length 2 nLen"
    (PKCS#11 v3.2, 6.3.1), so its output is wrong. As in :func:`parse_raw_dss_or_classify`, the
    DER form of a signature is a deviation. The width tests alone also call that a failure.
    """
    try:
        ecdsa_sig_from_der(sig)
    except ValueError:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=operation,
            mechanism=mechanism,
            summary=f"{label}: {operation} gave a signature of a wrong size: {exc}",
        )
    xfail_as(
        "honest_deviation",
        kind="metadata",
        label=label,
        operation=operation,
        mechanism=mechanism,
        summary=f"{label}: {operation} gave a signature in DER, and not r and s alone: {exc}",
    )


def split_made_ecdsa(sig: bytes, coord_len: int, *, label: str, mechanism: str) -> tuple[int, int]:
    """Split a signature that ``C_Sign`` made, and judge another length than the standard has."""
    try:
        return split_raw_ecdsa(sig, coord_len)
    except MalformedSignature as exc:
        judge_wrong_width(exc, sig, label=label, operation="C_Sign", mechanism=mechanism)


# secp256r1 (P-256) group order n -- public curve constant (NIST FIPS 186-5, SEC 2).
SECP256R1_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


class NistCurve(NamedTuple):
    """What the host needs to know about a curve of `_usable_sizes`."""

    host: ec.EllipticCurve
    #: Bytes of a coordinate, and of each half of a signature.
    size: int
    #: The mechanism whose hash is as strong as the curve.
    fits: int
    order: int


_NIST_CURVES = {
    "secp256r1": NistCurve(ec.SECP256R1(), 32, int(CKM_ECDSA_SHA256), SECP256R1_ORDER),
    "secp384r1": NistCurve(
        ec.SECP384R1(),
        48,
        int(CKM_ECDSA_SHA384),
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    ),
    "secp521r1": NistCurve(
        ec.SECP521R1(),
        66,
        int(CKM_ECDSA_SHA512),
        (1 << 521) - 0x5AE79787C40D069948033FEB708F65A2FC44A36477663B851449048E16EC79BF7,
    ),
}


def nist_curve(of: int | str) -> NistCurve:
    """The curve of this name, or of this key from ``gen_nist_keypair``."""
    return _NIST_CURVES[of if isinstance(of, str) else key_size(EC, of)]


def assert_exact_dss_width_or_classify(
    sig: bytes,
    *,
    half_len: int,
    label: str,
    operation: str,
    mechanism: str,
) -> None:
    """Fail unless a token-produced DSS signature is exactly ``2 * half_len`` bytes.

    Width legs (Sign-must-return-2*nLen, PKCS#11 v3.2 section 6.3.1) call this
    BEFORE :func:`parse_raw_dss_or_classify`: the parser leniently xfails a
    well-formed DER signature where raw encoding is required, but a
    token-created signature of any other width -- DER-shaped or not --
    violates the width rule and must fail.
    """
    expected_len = 2 * half_len
    if len(sig) == expected_len:
        return
    fail_as(
        "wrong_result",
        kind="crypto",
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=f"{expected_len}-byte raw r||s",
        actual=f"{len(sig)}-byte output",
        summary=(
            f"{label}: token-created DSS signature has wrong length "
            f"(got {len(sig)} bytes, expected exactly {expected_len} raw r||s); "
            "Sign output must be exactly 2*nLen (PKCS#11 v3.2 section 6.3.1)"
        ),
        detail={
            "expected_length": expected_len,
            "actual_length": len(sig),
            "half_length": half_len,
        },
    )


def parse_raw_dss_or_classify(
    sig: bytes,
    *,
    half_len: int,
    order: int,
    label: str,
    operation: str,
    mechanism: str,
) -> tuple[int, int]:
    """Strictly parse a token-produced raw DSS (ECDSA/DSA) signature.

    PKCS#11 requires raw ``r || s`` with exactly ``half_len`` bytes per scalar
    (32 for P-256; DSA widths come from the read-back subprime) and both
    scalars satisfying ``0 < scalar < order``. Returns ``(r, s)`` on success.

    A well-formed DER signature where raw encoding is required is an
    encoding/interoperability deviation (``honest_deviation`` XFAIL) -- no
    scalar statistics are run on it. Wrong length, malformed encoding, or
    out-of-range scalars are ``wrong_result`` FAIL carrying the actual
    shape/length. Neither record claims nonce reuse or key recovery.
    """
    expected_len = 2 * half_len
    if len(sig) == expected_len:
        r, s = split_raw_ecdsa(sig, half_len)
        r_in_range = 0 < r < order
        s_in_range = 0 < s < order
        if r_in_range and s_in_range:
            return r, s
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=operation,
            mechanism=mechanism,
            expected=f"{expected_len}-byte raw r||s with 0 < r,s < order",
            actual=f"{len(sig)}-byte output with out-of-range scalar(s)",
            summary=(
                f"{label}: raw DSS signature has the expected length ({len(sig)} bytes) "
                f"but an out-of-range scalar (r in range: {r_in_range}, "
                f"s in range: {s_in_range}); no scalar analysis performed"
            ),
            detail={
                "encoding": "raw",
                "expected_length": expected_len,
                "actual_length": len(sig),
                "half_length": half_len,
                "r_in_range": r_in_range,
                "s_in_range": s_in_range,
                "r_bit_length": r.bit_length(),
                "s_bit_length": s.bit_length(),
            },
        )
    try:
        r, s = ecdsa_sig_from_der(sig)
    except ValueError:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=operation,
            mechanism=mechanism,
            expected=f"{expected_len}-byte raw r||s",
            actual=f"{len(sig)}-byte output",
            summary=(
                f"{label}: DSS signature has wrong length or malformed encoding "
                f"(got {len(sig)} bytes, expected exactly {expected_len} raw r||s); "
                "no scalar analysis performed"
            ),
            detail={
                "expected_length": expected_len,
                "actual_length": len(sig),
                "half_length": half_len,
            },
        )
    if not (0 < r < order and 0 < s < order):
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=operation,
            mechanism=mechanism,
            expected=f"{expected_len}-byte raw r||s with 0 < r,s < order",
            actual=f"{len(sig)}-byte DER signature with out-of-range scalar(s)",
            summary=(
                f"{label}: DER-shaped DSS signature carries an out-of-range scalar "
                f"(r in range: {0 < r < order}, s in range: {0 < s < order}); "
                "no scalar analysis performed"
            ),
            detail={
                "encoding": "der",
                "expected_length": expected_len,
                "actual_length": len(sig),
                "r_in_range": 0 < r < order,
                "s_in_range": 0 < s < order,
                "r_bit_length": r.bit_length(),
                "s_bit_length": s.bit_length(),
            },
        )
    xfail_as(
        "honest_deviation",
        kind="metadata",
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=f"{expected_len}-byte raw r||s",
        actual=f"{len(sig)}-byte DER signature",
        summary=(
            f"{label}: token returned a well-formed DER signature where PKCS#11 "
            f"requires raw r||s encoding ({len(sig)} bytes); "
            "encoding/interoperability deviation, no scalar statistics performed"
        ),
        detail={
            "encoding": "der",
            "expected_length": expected_len,
            "actual_length": len(sig),
            "r_bit_length": r.bit_length(),
            "s_bit_length": s.bit_length(),
        },
    )


def read_conventional_ec_point_or_xfail(
    rs: Any,
    handle: int,
    curve: ec.EllipticCurve,
    *,
    label: str = "EC public key",
) -> ConventionalECPoint:
    """Read and validate a conventional CKA_EC_POINT for an operation.

    Unavailable or malformed representations xfail. A structurally valid point
    that is not on the expected curve is a hard cryptographic failure.
    """
    try:
        attrs = read_attributes(rs.raw, rs.sh, handle, [CKA_EC_POINT])
    except CkrAssertionError as exc:
        if exc.rv in (int(CKR_ATTRIBUTE_SENSITIVE), int(CKR_ATTRIBUTE_TYPE_INVALID)):
            xfail_as(
                "not_operational",
                kind="metadata",
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                actual=exc.rv,
                summary=f"{label}: cannot read CKA_EC_POINT: {exc}",
                detail={
                    "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
                    "curve": curve.name,
                },
            )
        raise

    # R4-F10: the refusals channel carries the observed CKR (and any
    # refusal-with-data evidence) -- a refusal that still wrote bytes
    # fails loud instead of voiding as merely unavailable.
    refusal = refusal_for(attrs, CKA_EC_POINT)
    if refusal is not None and getattr(refusal, "leaked_len", None) is not None:
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            actual=refusal.ckr,
            summary=(
                f"{label}: CKA_EC_POINT readback answered {ckr_name(refusal.ckr)} "
                f"but still wrote {refusal.leaked_len} bytes into the template"
            ),
            detail={
                "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
                "curve": curve.name,
                "leaked_len": refusal.leaked_len,
            },
        )
    before = len(get_records())
    ec_point = attr_or_record(
        attrs,
        CKA_EC_POINT,
        label=label,
        reason="not_operational",
        kind="metadata",
        inherit_mechanism=False,
    )
    if ec_point is MISSING_ATTRIBUTE:
        # The accessor above journaled the absence with its observed CKR
        # (never invented); enrich that record with the curve and raise it
        # instead of a fresh CKR-less one (mechanism stays unset).
        records = get_records()
        if len(records) > before:
            journaled = records[-1]
            detail = dict(journaled.detail or {})
            detail["curve"] = curve.name
            journaled.detail = detail
            raise_for_record(journaled)
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: CKA_EC_POINT attribute unavailable",
            detail={
                "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
                "curve": curve.name,
            },
        )

    if not isinstance(ec_point, bytes) or not ec_point:
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: CKA_EC_POINT is missing or not bytes: {ec_point!r}",
            detail={
                "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
                "curve": curve.name,
            },
        )

    try:
        return parse_provider_ec_point(ec_point, curve, label=label)
    except ProviderECPointEncodingError as exc:
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: cannot decode CKA_EC_POINT: {exc}",
            detail={
                "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
                "curve": curve.name,
            },
        )
    except InvalidProviderECPointError as exc:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: provider returned an off-curve CKA_EC_POINT: {exc}",
            detail={
                "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
                "curve": curve.name,
            },
        )


def read_ec_public_key_or_xfail(
    rs: Any,
    handle: int,
    curve: ec.EllipticCurve,
    *,
    label: str = "EC public key",
) -> ec.EllipticCurvePublicKey:
    """Read a conventional point and project it to its validated public key."""
    return read_conventional_ec_point_or_xfail(rs, handle, curve, label=label).public_key


def read_raw_ec_point_or_xfail(
    rs: Any,
    handle: int,
    family: RawECPointFamily,
    *,
    label: str,
) -> bytes:
    """Read and validate a raw Montgomery or Edwards public key.

    Raw-family public keys are not SEC1 points and must not be passed through the
    conventional SEC1-shape validation (``parse_provider_ec_point``). A provider may
    still return them DER-wrapped in an OCTET STRING (PKCS#11 v3.0; the tool's own
    importer emits this form) -- that generic unwrap is reused via ``decode_ec_point``
    before a length mismatch is treated as a deviation. The returned bytes are always
    the unwrapped raw point (never re-wrapped) so representation-sensitive callers can
    inspect them separately.
    """
    expected_length = _RAW_EC_POINT_LENGTHS[family]
    detail: dict[str, Any] = {
        "attribute": {"name": "CKA_EC_POINT", "id": int(CKA_EC_POINT)},
        "family": family.value,
        "length": {"expected": expected_length, "actual": None},
    }

    try:
        attrs = read_attributes(rs.raw, rs.sh, handle, [CKA_EC_POINT])
    except CkrAssertionError as exc:
        if exc.rv in (int(CKR_ATTRIBUTE_SENSITIVE), int(CKR_ATTRIBUTE_TYPE_INVALID)):
            xfail_as(
                "not_operational",
                kind="metadata",
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                actual=exc.rv,
                summary=f"{label}: cannot read CKA_EC_POINT: {exc}",
                detail=detail,
            )
        raise

    if CKA_EC_POINT in attrs:
        ec_point = attrs[CKA_EC_POINT]
    else:
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: CKA_EC_POINT attribute unavailable",
            detail=detail,
        )

    if not isinstance(ec_point, bytes):
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: CKA_EC_POINT is not bytes: {ec_point!r}",
            detail=detail,
        )

    actual_length = len(ec_point)
    detail["length"] = {"expected": expected_length, "actual": actual_length}
    if not ec_point:
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: CKA_EC_POINT is empty",
            detail=detail,
        )

    representation = "raw"
    if actual_length != expected_length:
        # PKCS#11 v3.0 defines the Edwards/Montgomery CKA_EC_POINT as a DER-encoded
        # OCTET STRING wrapping the RFC 8032/7748 point (later text also sanctions the
        # bare raw form); the tool's own importer emits the DER-wrapped form. Try
        # unwrapping a well-formed OCTET STRING before treating a length mismatch as
        # a deviation -- reusing the same strict decoder as the conventional SEC1 path.
        try:
            unwrapped = decode_ec_point(ec_point)
        except ValueError:
            unwrapped = None
        if unwrapped is not None and len(unwrapped) == expected_length:
            ec_point = unwrapped
            actual_length = expected_length
            representation = "der"
            detail["length"] = {"expected": expected_length, "actual": actual_length}
        else:
            xfail_as(
                "not_operational",
                kind="metadata",
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                summary=(
                    f"{label}: CKA_EC_POINT length {actual_length} does not match "
                    f"{family.value} length {expected_length}"
                ),
                detail=detail,
            )
    detail["representation"] = representation

    try:
        _RAW_EC_POINT_CONSTRUCTORS[family](ec_point)
    except ValueError as exc:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: invalid raw {family.value} public key: {exc}",
            detail=detail,
        )

    return ec_point
