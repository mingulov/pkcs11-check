"""EC curve DER OID encoding for PKCS#11 CKA_EC_PARAMS."""

from __future__ import annotations

import re

# DER-encoded OIDs for named curves used in PKCS#11 CKA_EC_PARAMS.
# Each value is a complete ASN.1 OID TLV (tag 0x06 + length + OID bytes).
_CURVE_OIDS: dict[str, bytes] = {
    # NIST/SEC P-curves (ANSI X9.62, RFC 5480)
    "secp160r1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x08]),
    "secp160r2": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x1E]),
    "secp160k1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x09]),
    "secp192k1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x1F]),
    "secp192r1": bytes([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01]),
    "secp224r1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x21]),
    "secp224k1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x20]),
    "secp256r1": bytes([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    "secp384r1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22]),
    "secp521r1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23]),
    # Edwards and Montgomery curves (RFC 8410)
    "ed25519": bytes([0x06, 0x03, 0x2B, 0x65, 0x70]),
    "ed448": bytes([0x06, 0x03, 0x2B, 0x65, 0x71]),
    "x25519": bytes([0x06, 0x03, 0x2B, 0x65, 0x6E]),
    "x448": bytes([0x06, 0x03, 0x2B, 0x65, 0x6F]),
    # Brainpool (RFC 5639)
    "brainpoolp224r1": bytes([0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x05]),
    "brainpoolp256r1": bytes([0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07]),
    "brainpoolp320r1": bytes([0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x09]),
    "brainpoolp384r1": bytes([0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B]),
    "brainpoolp512r1": bytes([0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D]),
    # secp256k1 (Bitcoin)
    "secp256k1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A]),
    # NIST/SEC K-curves (binary, SEC 2)
    "sect163k1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x01]),
    "sect163r2": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0F]),
    "sect283k1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x10]),
    "sect283r1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x11]),
    "sect409k1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x24]),
    "sect409r1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x25]),
    "sect571k1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x26]),
    "sect571r1": bytes([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x27]),
}

# Common aliases
_ALIASES: dict[str, str] = {
    "p-224": "secp224r1",
    "p-256": "secp256r1",
    "p-384": "secp384r1",
    "p-521": "secp521r1",
    "prime192v1": "secp192r1",
    "prime256v1": "secp256r1",
    "ansix962prime192v1": "secp192r1",
    "nistp256": "secp256r1",
    "nistp384": "secp384r1",
    "nistp521": "secp521r1",
}


def encode_named_curve_parameters(name: str) -> bytes:
    """Return the DER-encoded OID for a named EC curve.

    Accepts standard names (secp256r1, ed25519) and common aliases
    (P-256, prime256v1). Case-insensitive.
    """
    key = name.lower().strip()
    canonical = _ALIASES.get(key, key)
    oid = _CURVE_OIDS.get(canonical)
    if oid is None:
        raise ValueError(f"Unknown curve: {name!r}")
    return oid


_EDWARDS_CURVE_NAMES: tuple[str, ...] = ("edwards25519", "edwards448")


def encode_edwards_curve_name_parameters(name: str) -> bytes:
    """Return DER PrintableString CKA_EC_PARAMS for an RFC 8032 Edwards curveName.

    PKCS#11 v3.x permits Edwards CKA_EC_PARAMS as either an RFC 8410 OID
    (``encode_named_curve_parameters("ed25519")``) or a curveName string such
    as ``edwards25519``; the latter selects the parameterized EdDSA schemes.
    Case-insensitive.
    """
    key = name.lower().strip()
    if key not in _EDWARDS_CURVE_NAMES:
        raise ValueError(f"Unknown Edwards curveName: {name!r}")
    raw = key.encode("ascii")
    return bytes([0x13, len(raw)]) + raw


#: The curveName strings, and the names that the OIDs of the same curves have here
#: (RFC 8032 and RFC 7748, and RFC 8410; v3.2 sections 6.3.5 to 6.3.8).
_CURVE_NAME_STRINGS: dict[str, str] = {
    "edwards25519": "ed25519",
    "edwards448": "ed448",
    "curve25519": "x25519",
    "curve448": "x448",
}

_NAMES: dict[bytes, str] = {
    **{oid: name for name, oid in _CURVE_OIDS.items()},
    **{bytes([0x13, len(name)]) + name.encode(): name for name in _CURVE_NAME_STRINGS},
}


def named_curve(ec_params: object) -> str | None:
    """The name of the curve in a CKA_EC_PARAMS, or None if it is not one of the known ones."""
    return _NAMES.get(ec_params) if isinstance(ec_params, bytes) else None


def curve_bits(ec_params: object) -> int | None:
    """The size of the field of a known curve, which is how a token counts them (v3.2, 6.3)."""
    name = named_curve(ec_params) or ""
    if name.endswith("25519"):
        return 255
    found = re.fullmatch(r"(?:secp|sect|brainpoolp)(\d{3})[kr]\d|\D+(448)", name)
    return int(found[1] or found[2]) if found else None


#: The names of the curves that CKM_EC_KEY_PAIR_GEN can make keys on, as far as they are known.
WEIERSTRASS_CURVES = tuple(
    name for name in _CURVE_OIDS if name.startswith(("secp", "sect", "brainpool"))
)


def same_curve(one: bytes, other: bytes) -> bool:
    """Whether two CKA_EC_PARAMS name the same curve.

    An Edwards or Montgomery curve may be given by its OID or by its name. The standard calls
    the keys of the two kinds incompatible, though the curve is the same.
    """
    names = [named_curve(params) for params in (one, other)]
    first, second = (_CURVE_NAME_STRINGS.get(name or "", name) for name in names)
    return first is not None and first == second


__all__ = [
    "WEIERSTRASS_CURVES",
    "curve_bits",
    "encode_edwards_curve_name_parameters",
    "encode_named_curve_parameters",
    "named_curve",
    "same_curve",
]
