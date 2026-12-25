"""CKM_AES_KEY_WRAP and keys whose length is not a multiple of 8 bytes.

PKCS#11 v3.2, "AES Key Wrap": the mechanism wraps a key of any length. A secret key and
the PKCS#8 encoding of a private key are zero padded to the semiblock size, and the
unwrapping of a private key ignores the trailing zero bytes. (C_Encrypt with the same
mechanism takes whole semiblocks only; that is not the subject here.)
"""

from __future__ import annotations

import base64
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from pkcs11_check.classification import classify, xfail_as
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    gen_aes_key,
    read_attributes,
    sign_single,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_MODULUS,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_WRAP,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_RSA,
    CKM_AES_KEY_WRAP,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA256_RSA_PKCS,
    CKO_PRIVATE_KEY,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._generated_key import generated_instead
from pkcs11_check.testcases._provisioning import (
    provision_rsa_private_key,
    provision_secret_key,
)
from pkcs11_check.testcases.conftest import (
    assert_correct,
    gen_aes_key_or_xfail,
    is_refusal_without_a_reason,
    skip_unless_mechanism_flag,
    unwrap_key_for_mechanism_roundtrip,
)

pytestmark = [pytest.mark.keymgmt, pytest.mark.wrap]

KEK_VALUE = bytes(range(32))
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


def _readable_value(rs: Any, handle: int, label: str) -> bytes | None:
    value: bytes | None = attr_or_record(
        read_attributes(rs.raw, rs.sh, handle, [CKA_VALUE]),
        CKA_VALUE,
        label=label,
        reason="not_operational",
        inherit_mechanism=False,
    )
    if value is MISSING_ATTRIBUTE:
        return None
    return value


def _given_key(
    rs: Any, p11_config: Any, key_type: int, value: bytes, attrs: dict[Any, Any], label: str
) -> tuple[int, bytes | None] | None:
    """The key with this value, or a generated one if the module refuses to import this type.

    Returns the handle and, if we can know it, the value. None if there is no way to give the
    module a key at all.
    """
    try:
        return provision_secret_key(rs, p11_config, key_type, value, attrs, label=label), value
    except pytest.skip.Exception:
        return None
    except CkrAssertionError as exc:
        readable = {**attrs, CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}
        handle = generated_instead(rs, exc, key_type=key_type, size=len(value), attrs=readable)
        if handle is None:
            raise
    return handle, _readable_value(rs, handle, f"{label} CKA_VALUE")


def _wrapping_key(rs: Any, p11_config: Any) -> tuple[int, bytes | None]:
    """An AES-256 wrapping key and, if we can know it, its value.

    Imported where the module allows that; otherwise generated and read back.
    """
    attrs: dict[Any, Any] = {CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: True}
    label = "AES-KW wrapping key"
    if (given := _given_key(rs, p11_config, CKK_AES, KEK_VALUE, attrs, label)) is not None:
        return given
    handle = gen_aes_key_or_xfail(
        rs,
        256,
        attrs={**attrs, CKA_EXTRACTABLE: True, CKA_SENSITIVE: False},
        purpose=label,
    )
    return handle, _readable_value(rs, handle, f"{label} CKA_VALUE")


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
    given = _given_key(rs, p11_config, CKK_GENERIC_SECRET, SECRET_VALUE, attrs, label)
    if given is not None:
        return given
    handle = gen_secret_or_xfail(rs, attrs)
    return handle, _readable_value(rs, handle, f"{label} CKA_VALUE")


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
            kek, kek_value = _wrapping_key(rs, p11_config)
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
            kek, kek_value = _wrapping_key(rs, p11_config)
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
            kek, kek_value = _wrapping_key(rs, p11_config)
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
