"""CKM_AES_KEY_WRAP and keys whose length is not a multiple of 8 bytes.

PKCS#11 v3.2, "AES Key Wrap": the mechanism wraps a key of any length. A secret key and
the PKCS#8 encoding of a private key are zero padded to the semiblock size, and the
unwrapping of a private key ignores the trailing zero bytes. (C_Encrypt with the same
mechanism takes whole semiblocks only; that is not the subject here.)
"""

from __future__ import annotations

import base64
from typing import Any, NoReturn

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_unwrap_with_padding,
    aes_key_wrap,
    aes_key_wrap_with_padding,
)

from pkcs11_check.classification import classify, xfail_as
from pkcs11_check.raw.der import _der_decode_length, _der_encode_length
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.pack import attr_bytes, mech_ecdh, mech_simple
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    gen_aes_key,
    gen_keypair,
    read_attributes,
    sign_single,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_MODULUS,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKD_NULL,
    CKF_DERIVE,
    CKF_GENERATE_KEY_PAIR,
    CKF_SIGN,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_EC,
    CKK_EC_EDWARDS,
    CKK_EC_MONTGOMERY,
    CKK_GENERIC_SECRET,
    CKK_RSA,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
    CKM_EC_EDWARDS_KEY_PAIR_GEN,
    CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
    CKM_ECDH1_DERIVE,
    CKM_ECDSA,
    CKM_EDDSA,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA256_RSA_PKCS,
    CKO_PRIVATE_KEY,
    CKO_SECRET_KEY,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._ec_export import (
    nist_curve,
    read_ec_public_key_or_xfail,
    split_made_ecdsa,
)
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._known_keys import given_key, known_wrapping_key, readable_value
from pkcs11_check.testcases._provisioning import (
    provision_rsa_private_key,
)
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_refusal,
    gen_nist_keypair_or_xfail,
    is_refusal_without_a_reason,
    skip_refused,
    skip_unless_mechanism_flag,
    unwrap_key_for_mechanism_roundtrip,
)

pytestmark = [pytest.mark.keymgmt, pytest.mark.wrap]

SECRET_VALUE = bytes(range(0x40, 0x54))  # 20 bytes
# A throwaway RSA-2048 key; its PKCS#8 encoding is one byte longer than a multiple of 8.
RSA_PKCS8 = base64.b64decode(
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCwkyxgFawnnGm3y1ZRl1cK2hs6ghlprlp2eDdI"
    "RPbHhnIQzo6/UW8eGdbmAksRraBe3dKeDLoBSmn4O9GV4mTr+/GU6MeFQZRTSfLoNoXrDUR4jmQgBRP1P1AG62DR"
    "6rOgTB+3eleTopY4hM01neHldQl31gZNsRPmW4OBg6WeIXzWL217cDaiNf86Xqz6SzM4euimJCxPBzgIDF0m8UsE"
    "qa/Qf+Mvfb7zT3c/bn/rpnKpnO1znTPfZn1pPuBaNnR+wtB68rsIfsAJu0G+bmaTLiQ97GgoGZYdi4qWGdUAtkRP"
    "8EExTlG9YxNiFl8B1UWJlvm1uIsP+cykq1lSwwkpAgMBAAECggEAKU2j2a34ISPjTszPmjJOeAlgySTZkPDp1EB2"
    "nf8TwsReNjQ7C+Genmno7NCogrAcjVRSCgpsEBU6CIjlk6vrc4/xiKWS1kbqzTjFCzCFzt/BnnmgTiUh8AIpVBUH"
    "BtNhxSNJX//MMIqdnQbjgaE20Be6aT+1JcNAJmhNsKP8v6ot4K6K1kY6e6Iia9RvOosJyLC+R6g4vf/M9/mU5JSo"
    "qZxBKzxvoj69RGom++bCTOyx350RbYtjQ1Fbs+N6cD92if5P9llh08IgJNt0vh5/3tmWdiTzrquIWAOLjNcIdT+k"
    "FH4kKqe92rqZpWfrApMUAe4Daiv9qlnO5z6BgWzhKQKBgQDmhEssAVJRIGD8hHlj/NiJVjSNQfg1W0zKNmi1K/uy"
    "tM2Oy+G1sZex2BK19r/P4SDUtvKfo9NnLBqx9S2eL9lt6DIlQQ2xkpCAeiOURTr6sjelcvZfB/tm5KrBrIoK1kaK"
    "tTZNkHl8APAn0z86VB6XTPqVRQR/npn/xmFypN0rDwKBgQDEGE40PNAIJM6HxWDXlehr5pMOqwj9XGPpGMTfjYUN"
    "7+yDwLEZpERxlVon4icvshls+v/JcWPrpij59O7JIjc9IxeQ/0qIQYdy+nDxJWIUUY74oqAaofOEfwzg0b0fj6pz"
    "bolP9kQ16ogFk0opNmmWRe3DH0EOYFD716+FOTJoRwKBgQCz/z1LgUSrwGK7Cx5WqwrSQpQKcSbFUyNlCpM8VLnX"
    "U0Lna+A1JhVTc2s41xHz2tDuCGTvrtbWSyQVLWOPj8FyBsuRN3jf3ZgkGjtJ/b0OILc+48PpdKwkLg3/6SBpUeQH"
    "T3S1oEicQYdFMbi/bQvuDNfmUtwuYsPRazCQepeQlQKBgG18IJXb6k7RthpqIpLb2QP9ndfPuNo07nej46/phQNu"
    "FMDPIlJtu+Uq/UZNZ5Giv71wOsZPL/nPMQu2LGhSWUMiR7MmRofjBmw01kBdnfA4RTofGoMkLyGoChmwIQbxILsI"
    "WVQy7Iyp4L40KXDvN262pnSOC7WqIy0plI8uiy1bAoGAdjgW1NbnXBepBD4HySLfK76vcoEVrkZPX9a0Tzl/96E3"
    "zSvkuPO337cSLnEX8AwI6V5zRU08Jy4qAbwuyc1QxB3Pg5PNkUUSloDyd1XVLjKImSUrHcexKg07iAYDdmtkOyPT"
    "gjPcidj0zGsXYrEziTB2Z14zIZBUlK8+Quk9McM="
)


def _load_rsa(der: bytes) -> rsa.RSAPrivateKey:
    key = serialization.load_der_private_key(der, password=None)
    assert isinstance(key, rsa.RSAPrivateKey)
    return key


_RSA_KEY = _load_rsa(RSA_PKCS8)
RSA_NUMBERS = _RSA_KEY.private_numbers()
_RSA_OID = bytes.fromhex("06092a864886f70d010101")


def _int_bytes(value: int) -> bytes:
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _rsa_parts() -> dict[str, bytes]:
    numbers = RSA_NUMBERS
    values = {
        "n": numbers.public_numbers.n,
        "e": numbers.public_numbers.e,
        "d": numbers.d,
        "p": numbers.p,
        "q": numbers.q,
        "dmp1": numbers.dmp1,
        "dmq1": numbers.dmq1,
        "iqmp": numbers.iqmp,
    }
    return {name: _int_bytes(value) for name, value in values.items()}


def _padded(data: bytes) -> bytes:
    return data + bytes(-len(data) % 8)


def _outer_length(data: bytes) -> int | None:
    """Length of the first BER value in *data*, header included; None if it has no length."""
    if len(data) < 2 or data[0] != 0x30 or data[1] == 0x80:
        return None
    if data[1] < 0x80:
        return 2 + data[1]
    size = data[1] & 0x7F
    return 2 + size + int.from_bytes(data[2 : 2 + size], "big")


def _refused(exc: CkrAssertionError, rs: Any, probe: str, operation: str) -> None:
    """A clean refusal of this valid request is an expected failure.

    An undefined code or an error of the module itself is none.
    """
    if is_refusal_without_a_reason(exc.rv):
        classify(
            "self_contradiction",
            kind="metadata",
            label=probe,
            operation=operation,
            mechanism="CKM_AES_KEY_WRAP",
            actual=exc.rv,
            summary=f"{probe}: {operation} returned {ckr_name(exc.rv)}, which is no refusal",
        )
    claim_refusal_passes(exc, rs, probe_key=probe, operation=operation)


def gen_secret_or_xfail(rs: Any, attrs: dict[Any, Any]) -> int:
    """A generated generic secret key of 20 bytes."""
    if not rs.has_mechanism("GENERIC_SECRET_KEY_GEN"):
        pytest.skip("no way to get a 20-byte secret key: no import and no generic keygen")
    try:
        return gen_aes_key(
            rs.raw,
            rs.sh,
            len(SECRET_VALUE) * 8,
            attrs={**attrs, CKA_KEY_TYPE: CKK_GENERIC_SECRET},
            mechanism=CKM_GENERIC_SECRET_KEY_GEN,
        )
    except CkrAssertionError as exc:
        xfail_as(
            "not_operational",
            label="20-byte generic secret keygen",
            operation="C_GenerateKey",
            mechanism="CKM_GENERIC_SECRET_KEY_GEN",
            actual=exc.rv,
            summary=f"20-byte generic secret keygen: {ckr_name(exc.rv)}",
        )


def _unaligned_secret(rs: Any, p11_config: Any) -> tuple[int, bytes | None]:
    """A 20-byte secret key and, if we can know it, its value."""
    attrs: dict[Any, Any] = {CKA_TOKEN: False, CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}
    label = "20-byte secret key"
    given = given_key(rs, p11_config, CKK_GENERIC_SECRET, SECRET_VALUE, attrs, label)
    if given is not None:
        return given
    handle = gen_secret_or_xfail(rs, attrs)
    return handle, readable_value(rs, handle, f"{label} CKA_VALUE")


def _wrong(label: str, summary: str, operation: str = "C_WrapKey") -> None:
    classify(
        "wrong_result",
        kind="crypto",
        label=label,
        operation=operation,
        mechanism="CKM_AES_KEY_WRAP",
        summary=f"{label}: {summary}",
    )


def _check_private_blob(blob: bytes, kek: bytes, label: str) -> None:
    """The blob is our AES-KW of the key's PKCS#8 encoding, zero padded and no longer.

    The encoding itself is the module's: BER, with optional fields of its choice. So the
    key numbers are looked for, not one byte string.
    """
    try:
        plain = aes_key_unwrap(kek, blob)
    except (InvalidUnwrap, ValueError):
        _wrong(label, f"{len(blob)} bytes that are not an AES-KW wrap under the wrapping key")
        return
    length = _outer_length(plain)
    if length is not None:
        if len(plain) != (length + 7) // 8 * 8 or any(plain[length:]):
            _wrong(
                label,
                f"a {length}-byte encoding wrapped as {len(plain)} bytes ending in "
                f"{plain[length:].hex() or 'nothing'}; zero padding to 8 bytes is required",
            )
        plain = plain[:length]
    parts = _rsa_parts()
    missing = [name for name, value in parts.items() if value not in plain]
    if _RSA_OID not in plain or missing:
        _wrong(label, f"not the PKCS#8 encoding of the wrapped key (missing: {missing})")


class TestAesKeyWrapPadding:
    """AES-KW pads keys of unaligned length with zeros."""

    def test_wrap_secret_key_of_unaligned_length(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_KEY_WRAP, CKF_WRAP)
        label = "AES_KEY_WRAP:wrap 20-byte secret key"
        kek = key = 0
        try:
            kek, kek_value = known_wrapping_key(rs, p11_config)
            key, value = _unaligned_secret(rs, p11_config)
            try:
                blob = wrap_key(rs.raw, rs.sh, kek, key, CKM_AES_KEY_WRAP)
            except CkrAssertionError as exc:
                _refused(exc, rs, label, "C_WrapKey")
                return
            assert_correct(
                actual=len(blob),
                expected=len(_padded(SECRET_VALUE)) + 8,
                label=f"{label}: wrapped length",
                operation="C_WrapKey",
                mechanism="CKM_AES_KEY_WRAP",
            )
            if kek_value is not None and value is not None:
                assert_correct(
                    actual=blob,
                    expected=aes_key_wrap(kek_value, _padded(value)),
                    label=f"{label}: wrapped bytes",
                    operation="C_WrapKey",
                    mechanism="CKM_AES_KEY_WRAP",
                )
        finally:
            for handle in (key, kek):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)

    def test_wrap_private_key_of_unaligned_length(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_KEY_WRAP, CKF_WRAP)
        label = "AES_KEY_WRAP:wrap private key of unaligned length"
        kek = key = 0
        try:
            kek, kek_value = known_wrapping_key(rs, p11_config)
            key = provision_rsa_private_key(
                rs,
                p11_config,
                **_rsa_parts(),
                attrs={
                    CKA_TOKEN: False,
                    CKA_SIGN: True,
                    CKA_EXTRACTABLE: True,
                    CKA_SENSITIVE: False,
                },
                label=label,
            )
            try:
                blob = wrap_key(rs.raw, rs.sh, kek, key, CKM_AES_KEY_WRAP)
            except CkrAssertionError as exc:
                _refused(exc, rs, label, "C_WrapKey")
                return
            if kek_value is not None:
                _check_private_blob(blob, kek_value, label)
            elif len(blob) % 8 or len(blob) < len(_padded(_int_bytes(RSA_NUMBERS.d))) + 8:
                _wrong(label, f"a wrapped private key of {len(blob)} bytes")
        finally:
            for handle in (key, kek):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)

    def test_unwrap_padded_private_key(self, p11_raw_session: Any, p11_config: Any) -> None:
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_KEY_WRAP, CKF_UNWRAP)
        label = "AES_KEY_WRAP:unwrap zero padded private key"
        kek = key = 0
        try:
            kek, kek_value = known_wrapping_key(rs, p11_config)
            if kek_value is None:
                pytest.skip("the value of no wrapping key is known: cannot build the input")
            try:
                key = unwrap_key_for_mechanism_roundtrip(
                    rs,
                    p11_config,
                    unwrapping_key=kek,
                    wrapped_key=aes_key_wrap(kek_value, _padded(RSA_PKCS8)),
                    mechanism=CKM_AES_KEY_WRAP,
                    attrs={
                        CKA_CLASS: CKO_PRIVATE_KEY,
                        CKA_KEY_TYPE: CKK_RSA,
                        CKA_TOKEN: False,
                        CKA_SIGN: True,
                    },
                    purpose=label,
                )
            except CkrAssertionError as exc:
                _refused(exc, rs, label, "C_UnwrapKey")
                return
            self._check_unwrapped(rs, key, label)
        finally:
            for handle in (key, kek):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)

    @staticmethod
    def _check_unwrapped(rs: Any, key: int, label: str) -> None:
        """The unwrapped key is ours: its signature is, or else its modulus."""
        if rs.has_mechanism("SHA256_RSA_PKCS"):
            message = b"zero padded PKCS#8"
            try:
                signature = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_SHA256_RSA_PKCS,
                    message,
                    mech_param=mech_simple(CKM_SHA256_RSA_PKCS),
                )
            except CkrAssertionError as exc:
                _refused(exc, rs, f"{label}: sign with the key", "C_Sign")
                return
            expected = _RSA_KEY.sign(message, padding.PKCS1v15(), hashes.SHA256())
            assert_correct(
                actual=signature,
                expected=expected,
                label=f"{label}: signature of the unwrapped key",
                operation="C_Sign",
                mechanism="CKM_SHA256_RSA_PKCS",
            )
            return
        modulus = attr_or_record(
            read_attributes(rs.raw, rs.sh, key, [CKA_MODULUS]),
            CKA_MODULUS,
            label=f"{label}: CKA_MODULUS",
            reason="not_operational",
            inherit_mechanism=False,
        )
        if modulus is not MISSING_ATTRIBUTE:
            assert_correct(
                actual=modulus,
                expected=_int_bytes(RSA_NUMBERS.public_numbers.n),
                label=f"{label}: modulus of the unwrapped key",
                operation="C_UnwrapKey",
                mechanism="CKM_AES_KEY_WRAP",
            )


#: A throwaway P-256 key. Its encoding has the public key, which an application may leave out.
_EC_KEY = ec.derive_private_key(int.from_bytes(bytes(range(1, 33)), "big"), ec.SECP256R1())
_EC_PKCS8 = _EC_KEY.private_bytes(
    serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
)


def _sequence(content: bytes) -> bytes:
    return b"\x30" + _der_encode_length(len(content)) + content


def _with_attributes(pkcs8: bytes) -> bytes:
    """The same key with the optional attributes of PrivateKeyInfo: one friendlyName."""
    name = bytes.fromhex("06092a864886f70d010914") + b"\x31\x08\x1e\x06\0k\0e\0y"
    content = pkcs8[len(pkcs8) - _der_decode_length(pkcs8, 1)[0] :]
    attributes = _sequence(name)
    return _sequence(content + b"\xa0" + _der_encode_length(len(attributes)) + attributes)


def _without_public_key() -> bytes:
    """The same key as an ECPrivateKey of version and private value only (RFC 5915)."""
    parameters = _sequence(
        bytes.fromhex("06072a8648ce3d0201") + encode_named_curve_parameters("secp256r1")
    )
    value = _EC_KEY.private_numbers().private_value.to_bytes(32, "big")
    key = _sequence(b"\x02\x01\x01\x04\x20" + value)
    return _sequence(b"\x02\x01\0" + parameters + b"\x04" + _der_encode_length(len(key)) + key)


_EC_ENCODINGS = {
    "plain": _EC_PKCS8,
    "with-attributes": _with_attributes(_EC_PKCS8),
    "without-public-key": _without_public_key(),
}
_CURVE_USE = {"ed25519": CKA_SIGN, "x25519": CKA_DERIVE}
_CURVE_KEY = {
    "ed25519": ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))),
    "x25519": x25519.X25519PrivateKey.from_private_bytes(bytes(range(1, 33))),
}
_CURVE_TYPE = {"ed25519": CKK_EC_EDWARDS, "x25519": CKK_EC_MONTGOMERY}
_CURVE_GENERATOR = {
    "ed25519": CKM_EC_EDWARDS_KEY_PAIR_GEN,
    "x25519": CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
}


class TestWrappedEcPrivateKey:
    """PKCS#11 v3.2, section 6.7: private EC keys wrapped as PKCS #8 with ECPrivateKey in it."""

    @staticmethod
    def _mechanism(rs: Any, flag: int) -> int:
        """AES-KWP, which takes every length, or else AES-KW with its zero padding."""
        if rs.has_mechanism("AES_KEY_WRAP_KWP"):
            skip_unless_mechanism_flag(rs, CKM_AES_KEY_WRAP_KWP, flag)
            return int(CKM_AES_KEY_WRAP_KWP)
        skip_unless_mechanism_flag(rs, CKM_AES_KEY_WRAP, flag)
        return int(CKM_AES_KEY_WRAP)

    @staticmethod
    def _wrapped(mechanism: int, kek: bytes, data: bytes) -> bytes:
        if mechanism == CKM_AES_KEY_WRAP_KWP:
            return aes_key_wrap_with_padding(kek, data)
        return aes_key_wrap(kek, _padded(data))

    def test_wrapped_key_is_the_right_one(self, p11_raw_session: Any, p11_config: Any) -> None:
        """The host opens what the module wrapped, and finds the key of this pair."""
        rs = p11_raw_session
        mechanism = self._mechanism(rs, CKF_WRAP)
        label = "wrapped EC private key"
        handles = []
        try:
            kek, kek_value = known_wrapping_key(rs, p11_config)
            handles.append(kek)
            if kek_value is None:
                pytest.skip("the value of no wrapping key is known: cannot open the output")
            pair = gen_nist_keypair_or_xfail(
                rs, None, {CKA_EXTRACTABLE: True, CKA_TOKEN: False}, needs=KeyUse.SIGN
            )
            handles.extend(pair)
            public = read_ec_public_key_or_xfail(rs, pair[0], nist_curve(pair[0]).host)
            rv, blob = _wrap(rs, kek, pair[1], mechanism)
            judge_valid_start(rs, rv, "C_WrapKey", mechanism)
            found: Any = None
            try:
                if mechanism == CKM_AES_KEY_WRAP_KWP:
                    plain = aes_key_unwrap_with_padding(kek_value, blob)
                else:
                    plain = aes_key_unwrap(kek_value, blob)
                    plain = plain[: _outer_length(plain)]
                key = serialization.load_der_private_key(plain, password=None)
                if isinstance(key, ec.EllipticCurvePrivateKey):
                    found = key.public_key().public_numbers()
            except (InvalidUnwrap, ValueError, UnsupportedAlgorithm):
                pass  # `found` stays None, and that is the finding.
            assert_correct(
                actual=found,
                expected=public.public_numbers(),
                label=f"{label}: the public key that belongs to it",
                operation="C_WrapKey",
                mechanism=MECHANISM_NAMES[mechanism],
            )
        finally:
            for handle in handles:
                destroy_quietly(rs.raw, rs.sh, handle)

    @pytest.mark.parametrize("encoding", list(_EC_ENCODINGS))
    def test_unwrapped_key_signs(
        self, p11_raw_session: Any, p11_config: Any, encoding: str
    ) -> None:
        """ "A Cryptoki application must be able to unwrap an ECPrivateKey" with the public key.

        The public key and the attributes of PrivateKeyInfo are optional.
        """
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_ECDSA, CKF_SIGN)
        rv, key = self._unwrap(rs, p11_config, _EC_ENCODINGS[encoding], CKK_EC)
        try:
            judge_valid_start(rs, rv, "C_UnwrapKey", self._mechanism(rs, CKF_UNWRAP))
            digest = bytes(range(32))
            signature = sign_single(
                rs.raw, rs.sh, key, CKM_ECDSA, digest, mech_param=mech_simple(CKM_ECDSA)
            )
            label = "signature with the unwrapped EC key"
            r, s = split_made_ecdsa(signature, 32, label=label, mechanism="CKM_ECDSA")
            try:
                _EC_KEY.public_key().verify(
                    encode_dss_signature(r, s), digest, ec.ECDSA(Prehashed(hashes.SHA256()))
                )
                valid = True
            except InvalidSignature:
                valid = False
            assert_correct(
                actual=valid,
                expected=True,
                label="signature with the unwrapped EC key is valid",
                operation="C_UnwrapKey",
                mechanism=MECHANISM_NAMES[self._mechanism(rs, CKF_UNWRAP)],
            )
        finally:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize(
        ("data", "key_type", "right"),
        [
            pytest.param(_EC_PKCS8, CKK_RSA, CKK_EC, id="ec-key-as-rsa"),
            pytest.param(RSA_PKCS8, CKK_EC, CKK_RSA, id="rsa-key-as-ec"),
        ],
    )
    def test_other_type_in_the_template_is_refused(
        self, p11_raw_session: Any, p11_config: Any, data: bytes, key_type: int, right: int
    ) -> None:
        """ "An error will result" if the type does not match the key type of the template."""
        rs = p11_raw_session
        mechanism = self._mechanism(rs, CKF_UNWRAP)
        rv, key = self._unwrap(rs, p11_config, data, key_type)
        if key:
            destroy_quietly(rs.raw, rs.sh, key)
        classify_refusal(
            rv,
            (CKR_TEMPLATE_INCONSISTENT, CKR_WRAPPED_KEY_INVALID),
            label="C_UnwrapKey of a private key with the wrong CKA_KEY_TYPE",
            operation="C_UnwrapKey",
            mechanism=MECHANISM_NAMES[mechanism],
        )
        control, key = self._unwrap(rs, p11_config, data, right)
        if key:
            destroy_quietly(rs.raw, rs.sh, key)
        judge_valid_start(rs, control, "C_UnwrapKey", mechanism)

    def _unwrap(
        self, rs: Any, p11_config: Any, data: bytes, key_type: int, use: int = CKA_SIGN
    ) -> tuple[int, int]:
        """The answer to C_UnwrapKey of this encoding, wrapped by the host, and the key."""
        mechanism = self._mechanism(rs, CKF_UNWRAP)
        kek, value = known_wrapping_key(rs, p11_config)
        try:
            if value is None:
                pytest.skip("the value of no wrapping key is known: cannot build the input")
            attrs = {
                CKA_CLASS: CKO_PRIVATE_KEY,
                CKA_KEY_TYPE: key_type,
                CKA_TOKEN: False,
                use: True,
            }
            blob = self._wrapped(mechanism, value, data)
            try:
                return int(CKR_OK), unwrap_key(rs.raw, rs.sh, kek, blob, mechanism, attrs)
            except CkrAssertionError as exc:
                return int(exc.rv), 0
        finally:
            destroy_quietly(rs.raw, rs.sh, kek)

    @pytest.mark.parametrize("curve", list(_CURVE_USE))
    def test_round_trip_of_the_other_curves(
        self, p11_raw_session: Any, p11_config: Any, curve: str
    ) -> None:
        """Section 6.7 names no encoding for these keys, so a refusal is right.

        But a module that wraps and unwraps one has to give back the same key.
        """
        rs = p11_raw_session
        mechanism = self._mechanism(rs, CKF_WRAP | CKF_UNWRAP)
        generator = _CURVE_GENERATOR[curve]
        skip_unless_mechanism_flag(rs, generator, CKF_GENERATE_KEY_PAIR)
        use = _CURVE_USE[curve]
        skip_unless_mechanism_flag(
            rs,
            CKM_EDDSA if use == CKA_SIGN else CKM_ECDH1_DERIVE,
            CKF_SIGN if use == CKA_SIGN else CKF_DERIVE,
        )
        handles = [known_wrapping_key(rs, p11_config)[0]]
        try:
            private = {CKA_TOKEN: False, CKA_EXTRACTABLE: True, use: True}
            params = [attr_bytes(CKA_EC_PARAMS, encode_named_curve_parameters(curve))]
            try:
                pair = gen_keypair(
                    rs.raw, rs.sh, generator, params, [], {CKA_TOKEN: False}, private
                )
            except CkrAssertionError as exc:
                self._not_offered(exc.rv, curve, "C_GenerateKeyPair", generator)
            handles.extend(pair)
            rv, blob = _wrap(rs, handles[0], pair[1], mechanism)
            if rv == CKR_BUFFER_TOO_SMALL:  # The buffer has the size that the module asked for.
                judge_valid_start(rs, rv, "C_WrapKey", mechanism)
            if rv != CKR_OK:
                self._not_offered(rv, curve, "C_WrapKey", mechanism)
            attrs = {
                CKA_CLASS: CKO_PRIVATE_KEY,
                CKA_KEY_TYPE: _CURVE_TYPE[curve],
                CKA_TOKEN: False,
                use: True,
            }
            try:
                handles.append(unwrap_key(rs.raw, rs.sh, handles[0], blob, mechanism, attrs))
            except CkrAssertionError as exc:
                self._not_offered(exc.rv, curve, "C_UnwrapKey", mechanism)
            results = [_use(rs, key, curve) for key in (pair[1], handles[-1])]
            assert_correct(
                actual=results[1],
                expected=results[0],
                label=f"what the unwrapped {curve} key gives",
                operation="C_UnwrapKey",
                mechanism=MECHANISM_NAMES[mechanism],
            )
        finally:
            for handle in handles:
                destroy_quietly(rs.raw, rs.sh, handle)

    @pytest.mark.parametrize("curve", list(_CURVE_USE))
    def test_key_in_the_encoding_of_rfc_8410(
        self, p11_raw_session: Any, p11_config: Any, curve: str
    ) -> None:
        """What other software writes for these curves. A module may refuse it, but not mistake it.

        Section 6.7 names no encoding for them, as said above.
        """
        rs = p11_raw_session
        mechanism = self._mechanism(rs, CKF_UNWRAP)
        use = _CURVE_USE[curve]
        skip_unless_mechanism_flag(
            rs,
            CKM_EDDSA if use == CKA_SIGN else CKM_ECDH1_DERIVE,
            CKF_SIGN if use == CKA_SIGN else CKF_DERIVE,
        )
        private: Any = _CURVE_KEY[curve]
        encoded = private.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        rv, key = self._unwrap(rs, p11_config, encoded, _CURVE_TYPE[curve], use)
        try:
            if rv != CKR_OK:
                self._not_offered(rv, curve, "C_UnwrapKey", mechanism)
            if curve == "ed25519":
                expected = private.sign(_MESSAGE)
            else:
                expected = private.exchange(x25519.X25519PublicKey.from_public_bytes(_BASE_POINT))
            assert_correct(
                actual=_use(rs, key, curve),
                expected=expected,
                label=f"what the unwrapped {curve} key gives",
                operation="C_UnwrapKey",
                mechanism=MECHANISM_NAMES[mechanism],
            )
        finally:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)

    @staticmethod
    def _not_offered(rv: int, curve: str, operation: str, mechanism: int) -> NoReturn:
        skip_refused(
            rv,
            f"{operation} takes no {curve} key: {ckr_name(rv)}",
            label=f"{operation} with a {curve} key",
            operation=operation,
            mechanism=MECHANISM_NAMES[mechanism],
        )


def _wrap(rs: Any, kek: int, key: int, mechanism: int) -> tuple[int, bytes]:
    try:
        return int(CKR_OK), wrap_key(rs.raw, rs.sh, kek, key, mechanism)
    except CkrAssertionError as exc:
        return int(exc.rv), b""


_MESSAGE = b"same key"
#: The base point of X25519 is a public key as good as any other.
_BASE_POINT = bytes([9]) + bytes(31)


def _use(rs: Any, key: int, curve: str) -> bytes:
    """A result that only this private key gives, and gives every time."""
    if curve == "ed25519":
        return sign_single(
            rs.raw, rs.sh, key, CKM_EDDSA, _MESSAGE, mech_param=mech_simple(CKM_EDDSA)
        )
    attrs = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
        CKA_VALUE_LEN: 32,
        CKA_TOKEN: False,
        CKA_EXTRACTABLE: True,
        CKA_SENSITIVE: False,
    }
    mech = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=_BASE_POINT)
    secret = derive_key(rs.raw, rs.sh, key, CKM_ECDH1_DERIVE, attrs, mech_param=mech)
    try:
        value = readable_value(rs, secret, "CKA_VALUE of the shared secret")
    finally:
        destroy_quietly(rs.raw, rs.sh, secret)
    if value is None:
        pytest.skip("the shared secret cannot be read, so the two keys cannot be compared")
    return value
