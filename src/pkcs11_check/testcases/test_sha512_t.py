"""SHA-512/t with the t of the caller: the digest, the HMAC and the key derivation.

"CKM_SHA512_T has a parameter, a CK_MAC_GENERAL_PARAMS, which holds the value of t in bits",
with 0 < t < 512 and not 384 (PKCS #11 v3.2, "Truncated digest"). For the HMAC and the
derivation the standard has the same t in its tables, but does not say how the caller gives it.
These tests give it in the same way. There a refusal is only on record; a wrong value fails.

test_mech_negative.py asks for the digest and the HMAC without a parameter.
"""

from __future__ import annotations

from collections.abc import Callable
from ctypes import byref, c_ubyte
from typing import Any

import pytest

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.pack import PackedMechanism, mech_ulong
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    digest_single,
    sign_single,
    to_ubyte_buf,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKF_VERIFY,
    CKK_GENERIC_SECRET,
    CKM_SHA512_T,
    CKM_SHA512_T_HMAC,
    CKM_SHA512_T_KEY_DERIVATION,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._sha512_t import hmac_sha512_t, sha512_t
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_negative_rv,
    import_secret_key_negotiated,
    skip_unless_mechanism,
)
from pkcs11_check.testcases.test_aes_kdf import _read_derived_value

pytestmark = [pytest.mark.full, pytest.mark.digest]

_KEY = bytes(range(0x40, 0x60))
#: More than one block of SHA-512.
_MESSAGE = bytes(range(200))
_NOT_ALLOWED = [0, 384, 512]
_PARAMETER_REFUSED = (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD)


def _give(t: int, mechanism: int) -> PackedMechanism:
    return mech_ulong(mechanism, t)


def _import_key(rs: Any, usage: dict[Any, Any]) -> int:
    attrs = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True, **usage}
    return import_secret_key_negotiated(
        rs, CKK_GENERIC_SECRET, _KEY, attrs=attrs, purpose="SHA-512/t key"
    )


def _unspecified_parameter[T](name: str, operation: str, call: Callable[[], T]) -> T:
    """Run ``call``. To refuse the parameter is no fault: the standard does not define it here."""
    try:
        return call()
    except CkrAssertionError as exc:
        if exc.rv not in _PARAMETER_REFUSED:
            raise
        xfail_as(
            "not_operational",
            kind="metadata",
            label=f"{name}: t as CK_MAC_GENERAL_PARAMS",
            operation=exc.operation or operation,
            mechanism=name,
            actual=exc.rv,
            summary=f"{name} is listed, but {exc.operation or operation} answers "
            f"{ckr_name(exc.rv)} to t as a CK_MAC_GENERAL_PARAMS. The standard does not say how "
            "to give t to this mechanism, so no test can show that it works",
        )


class TestDigest:
    @pytest.mark.parametrize(
        ("t", "message"),
        [(224, b"abc"), (256, b"abc"), (160, b"abc"), (160, _MESSAGE)],
        ids=["224-abc", "256-abc", "160-abc", "160-two-blocks"],
    )
    def test_value(self, p11_raw_session: Any, t: int, message: bytes) -> None:
        """224 and 256 are the same as CKM_SHA512_224 and CKM_SHA512_256; 160 has no other name."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA512_T")
        assert_correct(
            actual=digest_single(
                rs.raw, rs.sh, CKM_SHA512_T, message, mech_param=_give(t, CKM_SHA512_T)
            ),
            expected=sha512_t(t, message),
            label=f"CKM_SHA512_T with t = {t}",
            operation="C_Digest",
            mechanism="CKM_SHA512_T",
        )

    @pytest.mark.parametrize("t", _NOT_ALLOWED)
    def test_t_that_is_not_allowed(self, p11_raw_session: Any, t: int) -> None:
        """0 < t < 512 and t <> 384, in the standard and in FIPS 180-4, section 5.3.6."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA512_T")
        operation, mech = "C_DigestInit", _give(t, CKM_SHA512_T)
        rv = rs.raw.C_DigestInit(rs.sh, mech.byref())
        if rv == CKR_OK:  # The refusal may come with the digest.
            operation, out, length = "C_Digest", (c_ubyte * 64)(), CK_ULONG(64)
            rv = rs.raw.C_Digest(rs.sh, to_ubyte_buf(b"abc"), 3, out, byref(length))
        classify_negative_rv(
            rv,
            _PARAMETER_REFUSED,
            label=f"CKM_SHA512_T with t = {t}",
            kind="metadata",
            operation=operation,
            mechanism="CKM_SHA512_T",
        )


class TestHmac:
    @pytest.mark.parametrize("t", [256, 160])
    def test_value(self, p11_raw_session: Any, t: int) -> None:
        """C_Sign gives the HMAC with SHA-512/t; C_Verify takes it, and no changed one."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA512_T_HMAC")
        name, expected = "CKM_SHA512_T_HMAC", hmac_sha512_t(t, _KEY, _MESSAGE)
        mech = _give(t, CKM_SHA512_T_HMAC)
        verifies = rs.has_mechanism_flag(CKM_SHA512_T_HMAC, int(CKF_VERIFY))
        key = _import_key(rs, {CKA_SIGN: True, **({CKA_VERIFY: True} if verifies else {})})
        try:
            mac = _unspecified_parameter(
                name,
                "C_Sign",
                lambda: sign_single(
                    rs.raw, rs.sh, key, CKM_SHA512_T_HMAC, _MESSAGE, mech_param=mech
                ),
            )
            assert_correct(
                actual=mac,
                expected=expected,
                label=f"{name} with t = {t}",
                operation="C_Sign",
                mechanism=name,
            )
            if not verifies:
                return
            accepted = verify_single(
                rs.raw, rs.sh, key, CKM_SHA512_T_HMAC, _MESSAGE, expected, mech_param=mech
            )
            require_verified(accepted, mechanism=CKM_SHA512_T_HMAC)
            changed, what = expected[:-1] + bytes([expected[-1] ^ 1]), "a MAC with another last bit"
            with vendor_code_xfails(what, mechanism=name):
                accepted = verify_single(
                    rs.raw, rs.sh, key, CKM_SHA512_T_HMAC, _MESSAGE, changed, mech_param=mech
                )
            require_rejected(accepted, what=what, mechanism=name)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestKeyDerivation:
    @pytest.mark.parametrize("t", [256, 160])
    def test_value(self, p11_raw_session: Any, t: int) -> None:
        """The derived key is the digest of the base key."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA512_T_KEY_DERIVATION")
        name = "CKM_SHA512_T_KEY_DERIVATION"
        attrs = {
            CKA_CLASS: CKO_SECRET_KEY,
            CKA_KEY_TYPE: CKK_GENERIC_SECRET,
            CKA_VALUE_LEN: t // 8,
            CKA_TOKEN: False,
            CKA_SENSITIVE: False,
            CKA_EXTRACTABLE: True,
        }
        mech = _give(t, CKM_SHA512_T_KEY_DERIVATION)
        derived = 0
        base = _import_key(rs, {CKA_DERIVE: True})
        try:
            derived = _unspecified_parameter(
                name,
                "C_DeriveKey",
                lambda: derive_key(
                    rs.raw, rs.sh, base, CKM_SHA512_T_KEY_DERIVATION, attrs=attrs, mech_param=mech
                ),
            )
            value = _read_derived_value(rs, derived, label=f"{name}: derived CKA_VALUE")
            if value is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=value,
                    expected=sha512_t(t, _KEY),
                    label=f"{name} with t = {t}",
                    operation="C_DeriveKey",
                    mechanism=name,
                )
        finally:
            for key in (derived, base):
                if key:
                    destroy_quietly(rs.raw, rs.sh, key)
