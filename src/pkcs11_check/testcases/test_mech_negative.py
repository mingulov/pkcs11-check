"""Negative tests for mechanism error handling.

Includes both explicit smoke examples and registry-driven operation-family cases.

Tests verify that the module correctly rejects operations with:
- Wrong key type (AES mechanism with RSA key, etc.)
- Missing CKA_* permission flags (CKA_ENCRYPT=False, etc.)

Each test is self-contained: it generates its own key, attempts the forbidden
operation, asserts CKR != CKR_OK, then destroys the key.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import byref
from typing import Any, NamedTuple

import pytest

from pkcs11_check.classification import classify, xfail_as
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.ec import (
    encode_edwards_curve_name_parameters,
    encode_named_curve_parameters,
)
from pkcs11_check.raw.pack import (
    PackedMechanism,
    attr_bytes,
    attr_ulong,
    mech_bytes,
    mech_simple,
    mech_ulong,
    template,
)
from pkcs11_check.raw.pack_mechanisms import mech_ecdh, mech_hkdf, mech_string_data
from pkcs11_check.raw.recipes import (
    create_object,
    cut_short,
    derive_key,
    destroy_quietly,
    encrypt_single,
    pack_attrs,
    read_attributes,
    sign_single,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_EC_PARAMS,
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
    CKD_NULL,
    CKF_DECRYPT,
    CKF_DERIVE,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_UNWRAP,
    CKF_VERIFY,
    CKF_WRAP,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM,
    CKM_AES_CMAC,
    CKM_AES_ECB,
    CKM_AES_ECB_ENCRYPT_DATA,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
    CKM_EC_EDWARDS_KEY_PAIR_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
    CKM_ECDH1_DERIVE,
    CKM_ECDSA,
    CKM_EDDSA,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_HKDF_DERIVE,
    CKM_RSA_PKCS,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA256_HMAC_GENERAL,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_KEY_UNEXTRACTABLE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_WRAPPING_KEY_SIZE_RANGE,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases._asked_attributes import fail_if_made_differently
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._generated_key import secret_key_or_generate
from pkcs11_check.testcases._import_negotiation import refusal_codes
from pkcs11_check.testcases._key_forms import gen_keypair, gen_secret_key
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._key_type_contracts import (
    DERIVES_FROM_ANY_SECRET_KEY,
    wrong_secret_key_type,
)
from pkcs11_check.testcases._usable_sizes import aes_len, gen_aes_key
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases._wrap_call import wrap_key_rv
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    EC_CURVE_UNSUPPORTED_RVS,
    IMPORT_STORAGE_SHAPE_REJECTS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    classify_negative_rv,
    classify_policy_enforcement,
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_nist_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
    import_secret_key_negotiated,
    is_known_error,
    reject_or_classify,
    skip_refused,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    gen_symmetric_key,
    generate_key_for_encrypt,
    generate_key_for_sign,
    generate_key_from_recipe,
    make_mech_param_or_skip,
)

pytestmark = [pytest.mark.mechanism_coverage, pytest.mark.negative, pytest.mark.key_is_a_means]

_P256_OID: bytes = encode_named_curve_parameters("secp256r1")
_SECRET_KEY_RECIPE_STYLES = frozenset({"symmetric", "fixed_length", "generic"})
_WRONG_KEY_SETUP_REJECTS = refusal_codes(
    *IMPORT_STORAGE_SHAPE_REJECTS,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
)
_MUST_STAY_RVS = (CKR_KEY_UNEXTRACTABLE, CKR_KEY_NOT_WRAPPABLE, CKR_ACTION_PROHIBITED)
_MISSING_REQUIRED_PARAM_RVS = (CKR_MECHANISM_PARAM_INVALID,)
_MALFORMED_REQUIRED_PARAM_RVS = (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD)
# EdDSA-only malformed policy: exact canonical PASS is CKR_MECHANISM_PARAM_INVALID;
# any other defined clean refusal (including CKR_ARGUMENTS_BAD) is adverse XFAIL.
_EDDSA_MALFORMED_PARAM_RVS = (CKR_MECHANISM_PARAM_INVALID,)
_MALFORMED_WRAPPED_BLOB_RVS = (
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_WRAPPED_KEY_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ARGUMENTS_BAD,
)
_WRAP_SETUP_REJECT_RVS = (
    *CIPHER_OP_RUNTIME_REJECT_RVS,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPING_KEY_SIZE_RANGE,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)


def _wrap_output_size_hint(entry: MechEntry) -> int:
    if int(entry.mech_id) == int(CKM_AES_KEY_WRAP_KWP):
        return 64
    return 0


_DERIVE_SHA_KEY_DERIV_MECHS: set[int] = set()
try:
    from pkcs11_check.raw.types_std import (
        CKM_SHA1_KEY_DERIVATION,
        CKM_SHA3_224_KEY_DERIVATION,
        CKM_SHA3_256_KEY_DERIVATION,
        CKM_SHA3_384_KEY_DERIVATION,
        CKM_SHA3_512_KEY_DERIVATION,
        CKM_SHA224_KEY_DERIVATION,
        CKM_SHA256_KEY_DERIVATION,
        CKM_SHA384_KEY_DERIVATION,
        CKM_SHA512_224_KEY_DERIVATION,
        CKM_SHA512_256_KEY_DERIVATION,
        CKM_SHA512_KEY_DERIVATION,
        CKM_SHAKE_128_KEY_DERIVATION,
        CKM_SHAKE_256_KEY_DERIVATION,
    )

    _DERIVE_SHA_KEY_DERIV_MECHS = {
        int(CKM_SHA1_KEY_DERIVATION),
        int(CKM_SHA224_KEY_DERIVATION),
        int(CKM_SHA256_KEY_DERIVATION),
        int(CKM_SHA384_KEY_DERIVATION),
        int(CKM_SHA512_KEY_DERIVATION),
        int(CKM_SHA512_224_KEY_DERIVATION),
        int(CKM_SHA512_256_KEY_DERIVATION),
        int(CKM_SHA3_224_KEY_DERIVATION),
        int(CKM_SHA3_256_KEY_DERIVATION),
        int(CKM_SHA3_384_KEY_DERIVATION),
        int(CKM_SHA3_512_KEY_DERIVATION),
        int(CKM_SHAKE_128_KEY_DERIVATION),
        int(CKM_SHAKE_256_KEY_DERIVATION),
    }
except ImportError:
    pass

# The one hash derivation with a parameter: the length of its result, t.
_DERIVE_SHA512_T_MECH_ID: int = 0
try:
    from pkcs11_check.raw.types_std import CKM_SHA512_T_KEY_DERIVATION

    _DERIVE_SHA512_T_MECH_ID = int(CKM_SHA512_T_KEY_DERIVATION)
except ImportError:
    pass

_DERIVE_STRING_DATA_MECHS: set[int] = set()
_DERIVE_CONCAT_KEY_MECH_ID: int = 0
_DERIVE_EXTRACT_MECH_ID: int = 0
try:
    from pkcs11_check.raw.types_std import (
        CKM_CONCATENATE_BASE_AND_DATA,
        CKM_CONCATENATE_BASE_AND_KEY,
        CKM_CONCATENATE_DATA_AND_BASE,
        CKM_EXTRACT_KEY_FROM_KEY,
        CKM_XOR_BASE_AND_DATA,
    )

    _DERIVE_STRING_DATA_MECHS = {
        int(CKM_CONCATENATE_BASE_AND_DATA),
        int(CKM_CONCATENATE_DATA_AND_BASE),
        int(CKM_XOR_BASE_AND_DATA),
    }
    _DERIVE_CONCAT_KEY_MECH_ID = int(CKM_CONCATENATE_BASE_AND_KEY)
    _DERIVE_EXTRACT_MECH_ID = int(CKM_EXTRACT_KEY_FROM_KEY)
except ImportError:
    pass

_DERIVED_GENERIC_SECRET_ATTRS: dict[int, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_GENERIC_SECRET,
    CKA_VALUE_LEN: 16,
    CKA_DERIVE: True,
    CKA_TOKEN: False,
    CKA_EXTRACTABLE: True,
    CKA_SENSITIVE: False,
}


def _derive_negative_param_or_skip(
    rs: RawSession,
    entry: MechEntry,
) -> tuple[Any | None, list[int]]:
    mech_id = int(entry.mech_id)
    if mech_id in _DERIVE_SHA_KEY_DERIV_MECHS:
        return None, []
    if _DERIVE_SHA512_T_MECH_ID and mech_id == _DERIVE_SHA512_T_MECH_ID:
        return mech_ulong(CKM(mech_id), 256), []
    if mech_id in _DERIVE_STRING_DATA_MECHS:
        return mech_string_data(CKM(mech_id), b"pkcs11-check-derive"), []
    if _DERIVE_EXTRACT_MECH_ID and mech_id == _DERIVE_EXTRACT_MECH_ID:
        bit_index = ctypes.c_ulong(0)
        param_bytes = bytes(ctypes.string_at(ctypes.addressof(bit_index), ctypes.sizeof(bit_index)))
        return mech_bytes(CKM(mech_id), param_bytes), []
    if _DERIVE_CONCAT_KEY_MECH_ID and mech_id == _DERIVE_CONCAT_KEY_MECH_ID:
        config = entry.config
        assert config is not None
        addon_key = gen_symmetric_key(
            rs,
            entry,
            config,
            extra_attrs={CKA_DERIVE: True, CKA_TOKEN: False},
        )
        handle_ctype = CK_OBJECT_HANDLE(addon_key)
        param_bytes = bytes(
            ctypes.string_at(ctypes.addressof(handle_ctype), ctypes.sizeof(handle_ctype))
        )
        return mech_bytes(CKM(mech_id), param_bytes), [addon_key]
    if entry.mech_name.endswith("_ECB_ENCRYPT_DATA"):
        # One block of the largest block size, a multiple of the 8-byte DES block too.
        return mech_string_data(CKM(mech_id), b"derive__test__01"), []
    if mech_id == CKM_HKDF_DERIVE:
        return mech_hkdf(CKM_HKDF_DERIVE, hash_mech=CKM_SHA256, salt=b"salt", info=b"info"), []
    pytest.skip(f"{entry.mech_name}: registry derive negative needs dedicated params")


def _skip_if_not_secret_key_registry_case(entry: MechEntry) -> None:
    config = entry.config
    if config is None:
        pytest.skip(f"{entry.mech_name}: no registry config")
    if config.keygen_recipe.style not in _SECRET_KEY_RECIPE_STYLES:
        pytest.skip(f"{entry.mech_name}: registry negative permission test needs secret-key keygen")


def _skip_if_not_required_param_registry_case(entry: MechEntry) -> None:
    config = entry.config
    if config is None:
        pytest.skip(f"{entry.mech_name}: no registry config")
    if not config.param_required:
        pytest.skip(f"{entry.mech_name}: mechanism params are not required")


def _skip_if_null_param_is_not_refusable(entry: MechEntry) -> None:
    """An OTP parameter may hold no entries, so a refusal of NULL is not specified."""
    config = entry.config
    if config is not None and config.param_recipe.style == "otp":
        pytest.skip(f"{entry.mech_name}: refusal of a NULL OTP parameter is not specified")


def _finish_digest_after_unexpected_ok(rs: RawSession) -> None:
    out_len = CK_ULONG(0)
    rv = rs.raw.C_DigestFinal(rs.sh, None, byref(out_len))
    if rv == CKR_OK and out_len.value > 0:
        out_buf = (ctypes.c_ubyte * out_len.value)()
        rs.raw.C_DigestFinal(rs.sh, out_buf, byref(out_len))


def _gen_claimed_false_secret_key(
    rs: RawSession,
    entry: MechEntry,
    flag: int,
    *,
    companion_attrs: dict[int, Any] | None = None,
) -> int:
    config = entry.config
    assert config is not None
    attrs: dict[int, Any] = {flag: False, CKA_TOKEN: False}
    if companion_attrs:
        attrs.update(companion_attrs)
    # Resolve the registry keygen mechanism (e.g. CKM_AES_XTS_KEY_GEN), not the
    # operation mechanism: generating with the op mech fails setup before the
    # permission check is ever reached.
    handle, priv = generate_key_from_recipe(rs, entry, config, extra_attrs=attrs)
    assert priv is None, f"{entry.mech_name}: permission setup needs a secret key"
    return handle


def _claim_false_or_xfail(rs: RawSession, key: int, flag: int, label: str) -> None:
    attrs = read_attributes(rs.raw, rs.sh, key, [flag])
    value = attr_or_record(
        attrs,
        flag,
        inherit_mechanism=False,
        label=label,
        reason="honest_deviation",
        kind="metadata",
    )
    if value is MISSING_ATTRIBUTE:
        return
    if value is not False:
        classify_policy_enforcement(
            claimed=False,
            violated=False,
            label=label,
        )


def _wrong_secret_key_type(entry: MechEntry) -> int:
    config = entry.config
    assert config is not None
    assert config.key_type is not None
    expected_key_type = int(config.key_type)
    if (
        expected_key_type != int(CKK_GENERIC_SECRET)
        and config.keygen_mech == CKM_GENERIC_SECRET_KEY_GEN
    ):
        pytest.skip(f"{entry.mech_name}: generic-secret key type may be valid")
    return wrong_secret_key_type(entry)


def _import_wrong_secret_key_or_xfail(
    rs: RawSession,
    entry: MechEntry,
    *,
    attrs: dict[int, Any],
) -> int:
    wrong_key_type = _wrong_secret_key_type(entry)
    try:
        return secret_key_or_generate(
            rs,
            lambda: import_secret_key_negotiated(
                rs,
                wrong_key_type,
                b"\x42" * 32,
                attrs=attrs,
                purpose=f"{entry.mech_name} wrong-key negative setup",
            ),
            key_type=wrong_key_type,
            size=32,
            attrs=attrs,
        )
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            _WRONG_KEY_SETUP_REJECTS,
            f"{entry.mech_name}: wrong-key setup import rejected",
        )
        raise


class _KeyUse(NamedTuple):
    """A call that takes a key."""

    #: The mechanism to use, or a skip.
    mechanism: Callable[[RawSession], PackedMechanism]
    #: The permissions that a real key needs.
    allowed: tuple[int, ...]
    #: Sends the call with the object to judge. A real key is there for the other argument.
    send: Callable[[RawSession, PackedMechanism, int, int], int]


def _start(function: str) -> Callable[[RawSession, PackedMechanism, int, int], int]:
    def send(rs: RawSession, mech: PackedMechanism, key: int, _real: int) -> int:
        return int(getattr(rs.raw, function)(rs.sh, mech.byref(), key))

    return send


def _mechanism(name: str, number: int, flag: int) -> Callable[[RawSession], PackedMechanism]:
    def choose(rs: RawSession) -> PackedMechanism:
        skip_unless_mechanism_flag(rs, name, flag)
        return mech_simple(number)

    return choose


def _send_wrap(rs: RawSession, mech: PackedMechanism, key: int, real: int) -> int:
    return wrap_key_rv(rs.raw, rs.sh, mech, key, real)


def _send_wrapped(rs: RawSession, mech: PackedMechanism, key: int, real: int) -> int:
    return wrap_key_rv(rs.raw, rs.sh, mech, real, key)


def _made_by(rs: RawSession, make: Callable[[], int]) -> int:
    try:
        destroy_quietly(rs.raw, rs.sh, make())
    except CkrAssertionError as exc:
        return int(exc.rv)
    return int(CKR_OK)


def _send_unwrap(rs: RawSession, mech: PackedMechanism, key: int, real: int) -> int:
    number = int(mech.ck.mechanism)
    # Some modules let no key wrap itself.
    other = gen_aes_key_or_xfail(rs, attrs={CKA_TOKEN: False, CKA_EXTRACTABLE: True})
    try:
        blob = wrap_key(rs.raw, rs.sh, real, other, number)
    finally:
        destroy_quietly(rs.raw, rs.sh, other)
    attrs = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, CKA_TOKEN: False}
    return _made_by(rs, lambda: unwrap_key(rs.raw, rs.sh, key, blob, number, attrs))


def _send_derive(rs: RawSession, mech: PackedMechanism, key: int, _real: int) -> int:
    attrs = _DERIVED_GENERIC_SECRET_ATTRS
    number = int(mech.ck.mechanism)
    return _made_by(rs, lambda: derive_key(rs.raw, rs.sh, key, number, attrs, mech_param=mech))


def _derivation(rs: RawSession) -> PackedMechanism:
    skip_unless_mechanism_flag(rs, "AES_ECB_ENCRYPT_DATA", int(CKF_DERIVE))
    return mech_string_data(CKM_AES_ECB_ENCRYPT_DATA, bytes(16))


_KEY_USES = {
    "C_EncryptInit": _KeyUse(
        lambda rs: block_cipher_or_skip(rs, int(CKF_ENCRYPT)).packed(),
        (CKA_ENCRYPT,),
        _start("C_EncryptInit"),
    ),
    "C_DecryptInit": _KeyUse(
        lambda rs: block_cipher_or_skip(rs, int(CKF_DECRYPT)).packed(),
        (CKA_DECRYPT,),
        _start("C_DecryptInit"),
    ),
    "C_SignInit": _KeyUse(
        _mechanism("AES_CMAC", CKM_AES_CMAC, int(CKF_SIGN)), (CKA_SIGN,), _start("C_SignInit")
    ),
    "C_VerifyInit": _KeyUse(
        _mechanism("AES_CMAC", CKM_AES_CMAC, int(CKF_VERIFY)),
        (CKA_VERIFY,),
        _start("C_VerifyInit"),
    ),
    "C_WrapKey": _KeyUse(
        _mechanism("AES_KEY_WRAP", CKM_AES_KEY_WRAP, int(CKF_WRAP)), (CKA_WRAP,), _send_wrap
    ),
    "C_WrapKey (key to wrap)": _KeyUse(
        _mechanism("AES_KEY_WRAP", CKM_AES_KEY_WRAP, int(CKF_WRAP)), (CKA_WRAP,), _send_wrapped
    ),
    "C_UnwrapKey": _KeyUse(
        _mechanism("AES_KEY_WRAP", CKM_AES_KEY_WRAP, int(CKF_UNWRAP)),
        (CKA_WRAP, CKA_UNWRAP),
        _send_unwrap,
    ),
    "C_DeriveKey": _KeyUse(_derivation, (CKA_DERIVE,), _send_derive),
}


_CURVE_GENERATORS = {
    "x25519": ("EC_MONTGOMERY_KEY_PAIR_GEN", CKM_EC_MONTGOMERY_KEY_PAIR_GEN),
    "ed25519": ("EC_EDWARDS_KEY_PAIR_GEN", CKM_EC_EDWARDS_KEY_PAIR_GEN),
    "secp256r1": ("EC_KEY_PAIR_GEN", CKM_EC_KEY_PAIR_GEN),
}
#: Public keys of the other side: the base points, which are on their curves.
_X25519_POINT = bytes([9]) + bytes(31)
_P256_POINT = bytes.fromhex(
    "04"
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)


def _curve_pair(rs: RawSession, curve: str, use: int) -> tuple[int, int]:
    """A key pair whose private key has the permission ``use``, or a skip.

    Without it the module would only refuse the use, and not look at the curve.
    """
    listed, mechanism = _CURVE_GENERATORS[curve]
    skip_unless_mechanism(rs, listed)
    try:
        return gen_keypair(
            rs.raw,
            rs.sh,
            mechanism,
            [attr_bytes(CKA_EC_PARAMS, encode_named_curve_parameters(curve))],
            [],
            {CKA_TOKEN: False},
            {CKA_TOKEN: False, use: True},
        )
    except CkrAssertionError as exc:
        skip_refused(
            exc.rv,
            f"the token makes no key on {curve} with the permission that this test needs",
            label=f"key pair on {curve}",
            operation="C_GenerateKeyPair",
            mechanism=f"CKM_{listed}",
        )


def _after_the_start(rv: int) -> int:
    """The answer of C_Sign after a C_SignInit with CKR_OK.

    That nothing began would contradict C_SignInit, so it is a failure and no refusal.
    """
    if rv == CKR_OPERATION_NOT_INITIALIZED:
        expect_rv(rv, CKR_OK, operation="C_Sign")
    return int(rv)


def _sign_with(rs: RawSession, key: int, mechanism: int) -> int:
    """The first error of C_SignInit and C_Sign: a module may look at the key only there."""
    rv = int(rs.raw.C_SignInit(rs.sh, mech_simple(mechanism).byref(), key))
    if rv != CKR_OK:
        return rv
    out, size = (ctypes.c_ubyte * 256)(), CK_ULONG(256)
    data = (ctypes.c_ubyte * 32)(*range(32))
    return _after_the_start(rs.raw.C_Sign(rs.sh, data, 32, out, byref(size)))


def _derive_with(rs: RawSession, key: int, point: bytes) -> int:
    mech = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=point)
    attrs = _DERIVED_GENERIC_SECRET_ATTRS
    return _made_by(
        rs,
        lambda: derive_key(rs.raw, rs.sh, key, CKM_ECDH1_DERIVE, attrs, mech_param=mech),
    )


class TestWrongKeyType:
    """EncryptInit/SignInit with wrong key type must be rejected.

    Each runs on a function-scoped session so an accepted Init cannot
    contaminate later rows as ``CKR_OPERATION_ACTIVE`` (fw#38).
    """

    def test_aes_ecb_with_rsa_key_rejected(self, p11_raw_session: RawSession) -> None:
        """CKM_AES_ECB with an RSA private key must fail EncryptInit."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_ECB"):
            pytest.skip("CKM_AES_ECB not supported")
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")

        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.DECRYPT)
        try:
            mech = mech_simple(CKM_AES_ECB)
            # Use the RSA private key handle with an AES mechanism
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), priv)
            classify_refusal(
                rv,
                (CKR_KEY_TYPE_INCONSISTENT,),
                label="C_EncryptInit(CKM_AES_ECB, RSA_priv)",
                operation="C_EncryptInit",
                mechanism="CKM_AES_ECB",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_pkcs_with_aes_key_rejected(self, p11_raw_session: RawSession) -> None:
        """CKM_RSA_PKCS with an AES key must fail EncryptInit."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS"):
            pytest.skip("CKM_RSA_PKCS not supported")
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES keygen not supported")

        key = gen_aes_key_or_xfail(rs, 256, purpose="wrong-key negative test setup")
        try:
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            classify_refusal(
                rv,
                (CKR_KEY_TYPE_INCONSISTENT,),
                label="C_EncryptInit(CKM_RSA_PKCS, AES_key)",
                operation="C_EncryptInit",
                mechanism="CKM_RSA_PKCS",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_ecdsa_with_rsa_key_rejected(self, p11_raw_session: RawSession) -> None:
        """CKM_ECDSA with an RSA key must fail SignInit."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("CKM_ECDSA not supported")
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")

        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            mech = mech_simple(CKM_ECDSA)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), priv)
            classify_refusal(
                rv,
                (CKR_KEY_TYPE_INCONSISTENT,),
                label="C_SignInit(CKM_ECDSA, RSA_priv)",
                operation="C_SignInit",
                mechanism="CKM_ECDSA",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_hmac_sha256_with_rsa_key_rejected(self, p11_raw_session: RawSession) -> None:
        """CKM_SHA256_HMAC with an RSA key must fail SignInit."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_HMAC"):
            pytest.skip("CKM_SHA256_HMAC not supported")
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")

        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            mech = mech_simple(CKM_SHA256_HMAC)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), priv)
            classify_refusal(
                rv,
                (CKR_KEY_TYPE_INCONSISTENT,),
                label="C_SignInit(CKM_SHA256_HMAC, RSA_priv)",
                operation="C_SignInit",
                mechanism="CKM_SHA256_HMAC",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_aes_cmac_with_rsa_key_rejected(self, p11_raw_session: RawSession) -> None:
        """CKM_AES_CMAC takes only CKK_AES. An AES key is tried too, so that a refusal counts."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, "AES_CMAC", int(CKF_SIGN))
        handles = [*gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)]
        try:
            handles.append(gen_aes_key_or_xfail(rs, attrs={CKA_SIGN: True}))
            rv = _sign_with(rs, handles[1], CKM_AES_CMAC)
            classify_refusal(
                rv,
                (CKR_KEY_TYPE_INCONSISTENT,),
                label="C_SignInit(CKM_AES_CMAC, RSA_priv)",
                kind="crypto",
                operation="C_SignInit",
                mechanism="CKM_AES_CMAC",
            )
            rv = _sign_with(rs, handles[2], CKM_AES_CMAC)
            judge_valid_start(rs, rv, "C_SignInit", CKM_AES_CMAC)
        finally:
            for handle in handles:
                destroy_quietly(rs.raw, rs.sh, handle)

    def test_aes_ecb_with_ec_key_rejected(self, p11_raw_session: RawSession) -> None:
        """CKM_AES_ECB with an EC private key must fail EncryptInit."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_ECB"):
            pytest.skip("CKM_AES_ECB not supported")
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("EC keygen not supported")

        pub, priv = gen_nist_keypair_or_xfail(rs)
        try:
            mech = mech_simple(CKM_AES_ECB)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), priv)
            classify_refusal(
                rv,
                (CKR_KEY_TYPE_INCONSISTENT,),
                label="C_EncryptInit(CKM_AES_ECB, EC_priv)",
                operation="C_EncryptInit",
                mechanism="CKM_AES_ECB",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize(
        ("name", "curve"),
        [
            ("EDDSA", "x25519"),
            ("EDDSA", "secp256r1"),
            ("ECDSA", "ed25519"),
            ("ECDSA", "x25519"),
            ("ECDH1_DERIVE", "ed25519"),
            ("ECDH1_DERIVE", "x25519"),
        ],
    )
    def test_key_of_another_kind_of_curve(
        self, p11_raw_session: RawSession, name: str, curve: str
    ) -> None:
        """PKCS#11 v3.2, section 6.3: each mechanism is for certain kinds of curves.

        The X25519 key of the last case is right for the mechanism, but the point of the other
        side is on P-256.
        """
        rs = p11_raw_session
        derives = name == "ECDH1_DERIVE"
        skip_unless_mechanism_flag(rs, name, int(CKF_DERIVE if derives else CKF_SIGN))
        pair = _curve_pair(rs, curve, CKA_DERIVE if derives else CKA_SIGN)
        try:
            if derives:
                rv = _derive_with(rs, pair[1], _P256_POINT if curve == "x25519" else _X25519_POINT)
            else:
                rv = _sign_with(rs, pair[1], CKM_EDDSA if name == "EDDSA" else CKM_ECDSA)
            classify_refusal(
                rv,
                (CKR_KEY_TYPE_INCONSISTENT,),
                label=f"CKM_{name} with a key on {curve}"
                + (" and a point on P-256" if derives and curve == "x25519" else ""),
                kind="crypto",
                operation="C_DeriveKey" if derives else "C_SignInit",
                mechanism=f"CKM_{name}",
            )
        finally:
            for handle in pair:
                destroy_quietly(rs.raw, rs.sh, handle)

    @pytest.mark.parametrize("function", list(_KEY_USES))
    def test_data_object_is_no_key(self, p11_raw_session: RawSession, function: str) -> None:
        """An object of CKO_DATA has a CKA_VALUE, but it is no key.

        The same call with a real key follows, because a module that always refuses shows nothing.
        """
        rs = p11_raw_session
        use = _KEY_USES[function]
        call = function.split(" ")[0]
        mechanism = use.mechanism(rs)
        attrs = {CKA_TOKEN: False, CKA_EXTRACTABLE: True, **dict.fromkeys(use.allowed, True)}
        real = gen_aes_key_or_xfail(rs, attrs=attrs)
        data = 0
        try:
            data = create_object(
                rs.raw,
                rs.sh,
                {CKA_CLASS: CKO_DATA, CKA_TOKEN: False, CKA_VALUE: bytes(range(16))},
            )
            rv = use.send(rs, mechanism, data, real)
            classify_refusal(
                rv,
                (CKR_KEY_HANDLE_INVALID,),
                label=f"{function}: a data object as the key",
                operation=call,
            )
            control = use.send(rs, mechanism, real, real)
            judge_valid_start(rs, control, call, int(mechanism.ck.mechanism))
        finally:
            for handle in (real, data):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)

    def test_registry_encrypt_wrong_key_type(
        self, p11_raw_session: RawSession, mech_encrypt_entry: MechEntry
    ) -> None:
        """Registry-driven wrong-secret-key-type check for advertised encrypt mechanisms."""
        rs = p11_raw_session
        entry = mech_encrypt_entry
        _skip_if_not_secret_key_registry_case(entry)

        key = _import_wrong_secret_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        )
        label = f"{entry.mech_name} encrypt with wrong key type"
        try:
            mech_param = make_mech_param_or_skip(entry)
            exc: AssertionError | None = None
            try:
                encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    entry.mech_id,
                    b"\x00" * 32,
                    mech_param=mech_param,
                    output_overhead=16,
                    retry_on_buffer_too_small=True,
                )
            except AssertionError as caught:
                exc = caught
            reject_or_classify(exc, (CKR_KEY_TYPE_INCONSISTENT,), label=label, kind="crypto")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_registry_decrypt_wrong_key_type(
        self, p11_raw_session: RawSession, mech_encrypt_entry: MechEntry
    ) -> None:
        """Registry-driven wrong-secret-key-type check for advertised decrypt mechanisms."""
        rs = p11_raw_session
        entry = mech_encrypt_entry
        _skip_if_not_secret_key_registry_case(entry)

        key = _import_wrong_secret_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        )
        label = f"{entry.mech_name} decrypt with wrong key type"
        try:
            mech_param = make_mech_param_or_skip(entry)
            mech = mech_param if mech_param is not None else mech_simple(entry.mech_id)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            classify_negative_rv(rv, (CKR_KEY_TYPE_INCONSISTENT,), label=label, kind="crypto")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_registry_sign_wrong_key_type(
        self, p11_raw_session: RawSession, mech_sign_entry: MechEntry
    ) -> None:
        """Registry-driven wrong-secret-key-type check for advertised sign mechanisms."""
        rs = p11_raw_session
        entry = mech_sign_entry
        _skip_if_not_secret_key_registry_case(entry)

        key = _import_wrong_secret_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_SIGN: True, CKA_VERIFY: True},
        )
        label = f"{entry.mech_name} sign with wrong key type"
        try:
            mech_param = make_mech_param_or_skip(entry)
            exc: AssertionError | None = None
            try:
                sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    entry.mech_id,
                    b"\x00" * 32,
                    mech_param=mech_param,
                )
            except AssertionError as caught:
                exc = caught
            reject_or_classify(exc, (CKR_KEY_TYPE_INCONSISTENT,), label=label, kind="crypto")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_registry_verify_wrong_key_type(
        self, p11_raw_session: RawSession, mech_sign_entry: MechEntry
    ) -> None:
        """Registry-driven wrong-secret-key-type check for advertised verify mechanisms."""
        rs = p11_raw_session
        entry = mech_sign_entry
        _skip_if_not_secret_key_registry_case(entry)

        key = _import_wrong_secret_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_SIGN: True, CKA_VERIFY: True},
        )
        label = f"{entry.mech_name} verify with wrong key type"
        try:
            mech_param = make_mech_param_or_skip(entry)
            mech = mech_param if mech_param is not None else mech_simple(entry.mech_id)
            rv = rs.raw.C_VerifyInit(rs.sh, mech.byref(), key)
            classify_negative_rv(rv, (CKR_KEY_TYPE_INCONSISTENT,), label=label, kind="crypto")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_registry_wrap_wrong_key_type(
        self, p11_raw_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven wrong-secret-key-type check for advertised wrap mechanisms."""
        rs = p11_raw_session
        entry = mech_wrap_entry
        _skip_if_not_secret_key_registry_case(entry)

        wrapping_key = _import_wrong_secret_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: True},
        )
        target_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
            purpose="registry wrap wrong-key target setup",
        )
        label = f"{entry.mech_name} wrap with wrong key type"
        try:
            mech_param = make_mech_param_or_skip(entry, data_len=aes_len(target_key))
            mech = mech_param if mech_param is not None else mech_simple(entry.mech_id)
            rv = wrap_key_rv(rs.raw, rs.sh, mech, wrapping_key, target_key)
            classify_negative_rv(
                rv, (CKR_WRAPPING_KEY_TYPE_INCONSISTENT,), label=label, kind="crypto"
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, wrapping_key)
            destroy_quietly(rs.raw, rs.sh, target_key)

    def test_registry_unwrap_wrong_key_type(
        self, p11_raw_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven wrong-secret-key-type check for advertised unwrap mechanisms."""
        rs = p11_raw_session
        entry = mech_wrap_entry
        _skip_if_not_secret_key_registry_case(entry)
        config = entry.config
        assert config is not None

        wrapping_key = gen_symmetric_key(
            rs,
            entry,
            config,
            extra_attrs={CKA_WRAP: True, CKA_UNWRAP: True, CKA_TOKEN: False},
        )
        unwrapping_key = _import_wrong_secret_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: True},
        )
        target_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
            purpose="registry unwrap wrong-key target setup",
        )
        unwrapped_key = 0
        label = f"{entry.mech_name} unwrap with wrong key type"
        try:
            mech_param = make_mech_param_or_skip(entry, data_len=aes_len(target_key))
            try:
                wrapped = wrap_key(
                    rs.raw,
                    rs.sh,
                    wrapping_key,
                    target_key,
                    entry.mech_id,
                    mech_param=mech_param,
                    output_size_hint=_wrap_output_size_hint(entry),
                )
            except AssertionError as setup_exc:
                xfail_if_known_ckr(
                    setup_exc,
                    _WRAP_SETUP_REJECT_RVS,
                    f"{entry.mech_name} wrap setup not operational",
                )
                raise

            unwrap_exc: AssertionError | None = None
            try:
                unwrapped_key = unwrap_key(
                    rs.raw,
                    rs.sh,
                    unwrapping_key,
                    wrapped,
                    entry.mech_id,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_AES,
                        CKA_TOKEN: False,
                    },
                    mech_param=mech_param,
                )
            except AssertionError as caught:
                unwrap_exc = caught
            reject_or_classify(
                unwrap_exc,
                (CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,),
                label=label,
                kind="crypto",
            )
        finally:
            if unwrapped_key != 0:
                destroy_quietly(rs.raw, rs.sh, unwrapped_key)
            destroy_quietly(rs.raw, rs.sh, wrapping_key)
            destroy_quietly(rs.raw, rs.sh, unwrapping_key)
            destroy_quietly(rs.raw, rs.sh, target_key)

    def test_registry_derive_wrong_key_type(
        self, p11_raw_session: RawSession, mech_derive_entry: MechEntry
    ) -> None:
        """Registry-driven wrong-key-type check for advertised derive mechanisms.

        A mechanism that derives from any secret key gets an EC private key instead, and so
        does HKDF: no module has a reason to take that one.
        """
        rs = p11_raw_session
        entry = mech_derive_entry
        _skip_if_not_secret_key_registry_case(entry)
        needs_private_key = entry.mech_id in {*DERIVES_FROM_ANY_SECRET_KEY, int(CKM_HKDF_DERIVE)}

        base_key = 0
        derived_key = 0
        param_handles: list[int] = []
        label = f"{entry.mech_name} derive with wrong key type"
        try:
            mech_param, param_handles = _derive_negative_param_or_skip(rs, entry)
            if needs_private_key:
                public_key, base_key = gen_nist_keypair_or_xfail(
                    rs, private_attrs={CKA_DERIVE: True}, needs=KeyUse.DERIVE
                )
                param_handles.append(public_key)
            else:
                base_key = _import_wrong_secret_key_or_xfail(
                    rs,
                    entry,
                    attrs={CKA_TOKEN: False, CKA_DERIVE: True},
                )

            derive_exc: AssertionError | None = None
            try:
                derived_key = derive_key(
                    rs.raw,
                    rs.sh,
                    base_key,
                    entry.mech_id,
                    attrs=_DERIVED_GENERIC_SECRET_ATTRS,
                    mech_param=mech_param,
                )
            except AssertionError as caught:
                derive_exc = caught
            reject_or_classify(derive_exc, (CKR_KEY_TYPE_INCONSISTENT,), label=label, kind="policy")
        finally:
            if derived_key != 0:
                destroy_quietly(rs.raw, rs.sh, derived_key)
            if base_key != 0:
                destroy_quietly(rs.raw, rs.sh, base_key)
            for handle in param_handles:
                destroy_quietly(rs.raw, rs.sh, handle)


class TestBadParameters:
    """Mechanisms requiring params must reject missing or malformed mechanism parameters.

    Each runs on a function-scoped session so an accepted Init cannot
    contaminate later rows as ``CKR_OPERATION_ACTIVE`` (fw#38).
    """

    def test_registry_encrypt_missing_required_param(
        self, p11_raw_session: RawSession, mech_encrypt_entry: MechEntry
    ) -> None:
        """Registry-driven missing-required-param check for advertised encrypt mechanisms."""
        rs = p11_raw_session
        entry = mech_encrypt_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None

        encrypt_key = 0
        decrypt_key: int | None = None
        label = f"{entry.mech_name} C_EncryptInit with missing required params"
        try:
            encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
            mech = mech_simple(entry.mech_id)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), encrypt_key)
            classify_negative_rv(rv, _MISSING_REQUIRED_PARAM_RVS, label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None and decrypt_key != encrypt_key:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    def test_registry_encrypt_malformed_required_param(
        self, p11_raw_session: RawSession, mech_encrypt_entry: MechEntry
    ) -> None:
        """Registry-driven malformed-param check for advertised encrypt mechanisms."""
        rs = p11_raw_session
        entry = mech_encrypt_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None

        encrypt_key = 0
        decrypt_key: int | None = None
        label = f"{entry.mech_name} C_EncryptInit with malformed non-NULL params"
        try:
            encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
            mech = mech_bytes(entry.mech_id, b"\x00")
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), encrypt_key)
            classify_negative_rv(rv, _MALFORMED_REQUIRED_PARAM_RVS, label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None and decrypt_key != encrypt_key:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    def test_registry_decrypt_missing_required_param(
        self, p11_raw_session: RawSession, mech_encrypt_entry: MechEntry
    ) -> None:
        """Registry-driven missing-required-param check for advertised decrypt mechanisms."""
        rs = p11_raw_session
        entry = mech_encrypt_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None

        encrypt_key = 0
        decrypt_key: int | None = None
        label = f"{entry.mech_name} C_DecryptInit with missing required params"
        try:
            encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
            key = decrypt_key if decrypt_key is not None else encrypt_key
            mech = mech_simple(entry.mech_id)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            classify_negative_rv(rv, _MISSING_REQUIRED_PARAM_RVS, label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None and decrypt_key != encrypt_key:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    def test_registry_decrypt_malformed_required_param(
        self, p11_raw_session: RawSession, mech_encrypt_entry: MechEntry
    ) -> None:
        """Registry-driven malformed-param check for advertised decrypt mechanisms."""
        rs = p11_raw_session
        entry = mech_encrypt_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None

        encrypt_key = 0
        decrypt_key: int | None = None
        label = f"{entry.mech_name} C_DecryptInit with malformed non-NULL params"
        try:
            encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
            key = decrypt_key if decrypt_key is not None else encrypt_key
            mech = mech_bytes(entry.mech_id, b"\x00")
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            classify_negative_rv(rv, _MALFORMED_REQUIRED_PARAM_RVS, label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None and decrypt_key != encrypt_key:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    def test_registry_sign_missing_required_param(
        self, p11_raw_session: RawSession, mech_sign_entry: MechEntry
    ) -> None:
        """Registry-driven missing-required-param check for advertised sign mechanisms."""
        rs = p11_raw_session
        entry = mech_sign_entry
        _skip_if_not_required_param_registry_case(entry)
        _skip_if_null_param_is_not_refusable(entry)
        config = entry.config
        assert config is not None

        sign_key = 0
        verify_key: int | None = None
        label = f"{entry.mech_name} C_SignInit with missing required params"
        try:
            sign_key, verify_key = generate_key_for_sign(rs, entry, config)
            mech = mech_simple(entry.mech_id)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), sign_key)
            classify_negative_rv(rv, _MISSING_REQUIRED_PARAM_RVS, label=label, kind="crypto")
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None and verify_key != sign_key:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    def test_registry_sign_malformed_required_param(
        self, p11_raw_session: RawSession, mech_sign_entry: MechEntry
    ) -> None:
        """Registry-driven malformed-param check for advertised sign mechanisms."""
        rs = p11_raw_session
        entry = mech_sign_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None

        sign_key = 0
        verify_key: int | None = None
        label = f"{entry.mech_name} C_SignInit with malformed non-NULL params"
        try:
            sign_key, verify_key = generate_key_for_sign(rs, entry, config)
            mech = mech_bytes(entry.mech_id, b"\x00")
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), sign_key)
            classify_negative_rv(rv, _MALFORMED_REQUIRED_PARAM_RVS, label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None and verify_key != sign_key:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    @pytest.mark.parametrize("length", [0, 33])
    def test_general_hmac_length(self, p11_raw_session: RawSession, length: int) -> None:
        """PKCS#11 v3.2, section 6.22.3: the output "should be in the range 1-32"."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, "SHA256_HMAC_GENERAL", int(CKF_SIGN))
        attrs = {CKA_KEY_TYPE: CKK_GENERIC_SECRET, CKA_SIGN: True, CKA_TOKEN: False}
        label = f"CKM_SHA256_HMAC_GENERAL with an output of {length} bytes"

        def sign(size: int) -> int:
            """The first error of C_SignInit and C_Sign: the length may be looked at in both."""
            mech = mech_ulong(CKM_SHA256_HMAC_GENERAL, size)
            rv = int(rs.raw.C_SignInit(rs.sh, mech.byref(), key))
            if rv != CKR_OK:
                return rv
            data, out, given = (ctypes.c_ubyte * 4)(), (ctypes.c_ubyte * 64)(), CK_ULONG(64)
            return _after_the_start(rs.raw.C_Sign(rs.sh, data, 4, out, byref(given)))

        skip_unless_mechanism(rs, "GENERIC_SECRET_KEY_GEN")
        key = gen_aes_key(rs.raw, rs.sh, 256, attrs=attrs, mechanism=CKM_GENERIC_SECRET_KEY_GEN)
        try:
            judge_valid_start(rs, sign(32), "C_SignInit", CKM_SHA256_HMAC_GENERAL)
            rv = sign(length)
            if rv == CKR_OK:
                xfail_as(
                    "honest_deviation",
                    kind="crypto",
                    label=label,
                    operation="C_SignInit",
                    mechanism="CKM_SHA256_HMAC_GENERAL",
                    actual=rv,
                    summary=f"{label} was accepted",
                )
            classify_refusal(
                rv,
                (CKR_MECHANISM_PARAM_INVALID,),
                label=label,
                operation="C_SignInit",
                mechanism="CKM_SHA256_HMAC_GENERAL",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_registry_verify_missing_required_param(
        self, p11_raw_session: RawSession, mech_sign_entry: MechEntry
    ) -> None:
        """Registry-driven missing-required-param check for advertised verify mechanisms."""
        rs = p11_raw_session
        entry = mech_sign_entry
        _skip_if_not_required_param_registry_case(entry)
        _skip_if_null_param_is_not_refusable(entry)
        config = entry.config
        assert config is not None

        sign_key = 0
        verify_key: int | None = None
        label = f"{entry.mech_name} C_VerifyInit with missing required params"
        try:
            sign_key, verify_key = generate_key_for_sign(rs, entry, config)
            key = verify_key if verify_key is not None else sign_key
            mech = mech_simple(entry.mech_id)
            rv = rs.raw.C_VerifyInit(rs.sh, mech.byref(), key)
            classify_negative_rv(rv, _MISSING_REQUIRED_PARAM_RVS, label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None and verify_key != sign_key:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    def test_registry_verify_malformed_required_param(
        self, p11_raw_session: RawSession, mech_sign_entry: MechEntry
    ) -> None:
        """Registry-driven malformed-param check for advertised verify mechanisms."""
        rs = p11_raw_session
        entry = mech_sign_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None

        sign_key = 0
        verify_key: int | None = None
        label = f"{entry.mech_name} C_VerifyInit with malformed non-NULL params"
        try:
            sign_key, verify_key = generate_key_for_sign(rs, entry, config)
            key = verify_key if verify_key is not None else sign_key
            mech = mech_bytes(entry.mech_id, b"\x00")
            rv = rs.raw.C_VerifyInit(rs.sh, mech.byref(), key)
            classify_negative_rv(rv, _MALFORMED_REQUIRED_PARAM_RVS, label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None and verify_key != sign_key:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    def _wrap_required_param_must_reject(
        self,
        rs: RawSession,
        entry: MechEntry,
        *,
        mech_param: Any,
        expected_rvs: tuple[int, ...],
        label_suffix: str,
    ) -> None:
        _skip_if_not_required_param_registry_case(entry)
        _skip_if_not_secret_key_registry_case(entry)
        config = entry.config
        assert config is not None

        wrapping_key = gen_symmetric_key(
            rs,
            entry,
            config,
            extra_attrs={CKA_WRAP: True, CKA_UNWRAP: True, CKA_TOKEN: False},
        )
        target_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
            purpose="registry wrap required-param target setup",
        )
        label = f"{entry.mech_name} C_WrapKey with {label_suffix}"
        try:
            rv = wrap_key_rv(rs.raw, rs.sh, mech_param, wrapping_key, target_key)
            classify_negative_rv(rv, expected_rvs, label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, wrapping_key)
            destroy_quietly(rs.raw, rs.sh, target_key)

    def test_registry_wrap_missing_required_param(
        self, p11_raw_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven missing-required-param check for advertised wrap mechanisms."""
        self._wrap_required_param_must_reject(
            p11_raw_session,
            mech_wrap_entry,
            mech_param=mech_simple(mech_wrap_entry.mech_id),
            expected_rvs=_MISSING_REQUIRED_PARAM_RVS,
            label_suffix="missing required params",
        )

    def test_registry_wrap_malformed_required_param(
        self, p11_raw_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven malformed-param check for advertised wrap mechanisms."""
        self._wrap_required_param_must_reject(
            p11_raw_session,
            mech_wrap_entry,
            mech_param=mech_bytes(mech_wrap_entry.mech_id, b"\x00"),
            expected_rvs=_MALFORMED_REQUIRED_PARAM_RVS,
            label_suffix="malformed non-NULL params",
        )

    def _unwrap_required_param_must_reject(
        self,
        rs: RawSession,
        entry: MechEntry,
        *,
        mech_param: Any,
        expected_rvs: tuple[int, ...],
        label_suffix: str,
    ) -> None:
        _skip_if_not_required_param_registry_case(entry)
        _skip_if_not_secret_key_registry_case(entry)
        config = entry.config
        assert config is not None

        wrapping_key = gen_symmetric_key(
            rs,
            entry,
            config,
            extra_attrs={CKA_WRAP: True, CKA_UNWRAP: True, CKA_TOKEN: False},
        )
        target_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
            purpose="registry unwrap required-param target setup",
        )
        unwrapped_key = 0
        label = f"{entry.mech_name} C_UnwrapKey with {label_suffix}"
        try:
            valid_param = make_mech_param_or_skip(entry, data_len=aes_len(target_key))
            try:
                wrapped = wrap_key(
                    rs.raw,
                    rs.sh,
                    wrapping_key,
                    target_key,
                    entry.mech_id,
                    mech_param=valid_param,
                    output_size_hint=_wrap_output_size_hint(entry),
                )
            except AssertionError as setup_exc:
                xfail_if_known_ckr(
                    setup_exc,
                    _WRAP_SETUP_REJECT_RVS,
                    f"{entry.mech_name} unwrap required-param setup not operational",
                )
                raise

            unwrap_exc: AssertionError | None = None
            try:
                unwrapped_key = unwrap_key(
                    rs.raw,
                    rs.sh,
                    wrapping_key,
                    wrapped,
                    entry.mech_id,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_AES,
                        CKA_TOKEN: False,
                    },
                    mech_param=mech_param,
                )
            except AssertionError as caught:
                unwrap_exc = caught
            if unwrap_exc is None and unwrapped_key != 0:
                destroy_quietly(rs.raw, rs.sh, unwrapped_key)
                unwrapped_key = 0
            reject_or_classify(unwrap_exc, expected_rvs, label=label)
        finally:
            if unwrapped_key != 0:
                destroy_quietly(rs.raw, rs.sh, unwrapped_key)
            destroy_quietly(rs.raw, rs.sh, wrapping_key)
            destroy_quietly(rs.raw, rs.sh, target_key)

    def test_registry_unwrap_missing_required_param(
        self, p11_raw_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven missing-required-param check for advertised unwrap mechanisms."""
        self._unwrap_required_param_must_reject(
            p11_raw_session,
            mech_wrap_entry,
            mech_param=mech_simple(mech_wrap_entry.mech_id),
            expected_rvs=_MISSING_REQUIRED_PARAM_RVS,
            label_suffix="missing required params",
        )

    def test_registry_unwrap_malformed_required_param(
        self, p11_raw_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven malformed-param check for advertised unwrap mechanisms."""
        self._unwrap_required_param_must_reject(
            p11_raw_session,
            mech_wrap_entry,
            mech_param=mech_bytes(mech_wrap_entry.mech_id, b"\x00"),
            expected_rvs=_MALFORMED_REQUIRED_PARAM_RVS,
            label_suffix="malformed non-NULL params",
        )

    def test_registry_digest_missing_required_param(
        self, p11_raw_session: RawSession, mech_digest_entry: MechEntry
    ) -> None:
        """Registry-driven missing-required-param check for advertised digest mechanisms."""
        rs = p11_raw_session
        entry = mech_digest_entry
        _skip_if_not_required_param_registry_case(entry)

        label = f"{entry.mech_name} C_DigestInit with missing required params"
        mech = mech_simple(entry.mech_id)
        rv = rs.raw.C_DigestInit(rs.sh, mech.byref())
        if rv == CKR_OK:
            _finish_digest_after_unexpected_ok(rs)
        classify_negative_rv(rv, _MISSING_REQUIRED_PARAM_RVS, label=label)

    def test_registry_digest_malformed_required_param(
        self, p11_raw_session: RawSession, mech_digest_entry: MechEntry
    ) -> None:
        """Registry-driven malformed-param check for advertised digest mechanisms."""
        rs = p11_raw_session
        entry = mech_digest_entry
        _skip_if_not_required_param_registry_case(entry)

        label = f"{entry.mech_name} C_DigestInit with malformed non-NULL params"
        mech = mech_bytes(entry.mech_id, b"\x00")
        rv = rs.raw.C_DigestInit(rs.sh, mech.byref())
        if rv == CKR_OK:
            _finish_digest_after_unexpected_ok(rs)
        classify_negative_rv(rv, _MALFORMED_REQUIRED_PARAM_RVS, label=label)

    def test_registry_derive_missing_required_param(
        self, p11_raw_session: RawSession, mech_derive_entry: MechEntry
    ) -> None:
        """Registry-driven missing-required-param check for simple advertised derive mechanisms."""
        rs = p11_raw_session
        entry = mech_derive_entry
        _skip_if_not_required_param_registry_case(entry)
        _skip_if_not_secret_key_registry_case(entry)
        config = entry.config
        assert config is not None

        base_key = 0
        derived_key = 0
        param_handles: list[int] = []
        label = f"{entry.mech_name} C_DeriveKey with missing required params"
        try:
            _valid_param, param_handles = _derive_negative_param_or_skip(rs, entry)
            base_key = gen_symmetric_key(
                rs,
                entry,
                config,
                extra_attrs={CKA_DERIVE: True, CKA_TOKEN: False},
            )

            derive_exc: AssertionError | None = None
            try:
                derived_key = derive_key(
                    rs.raw,
                    rs.sh,
                    base_key,
                    entry.mech_id,
                    attrs=_DERIVED_GENERIC_SECRET_ATTRS,
                )
            except AssertionError as caught:
                derive_exc = caught
            if derive_exc is None and derived_key != 0:
                destroy_quietly(rs.raw, rs.sh, derived_key)
                derived_key = 0
            reject_or_classify(
                derive_exc,
                _MISSING_REQUIRED_PARAM_RVS,
                label=label,
            )
        finally:
            if derived_key != 0:
                destroy_quietly(rs.raw, rs.sh, derived_key)
            if base_key != 0:
                destroy_quietly(rs.raw, rs.sh, base_key)
            for handle in param_handles:
                destroy_quietly(rs.raw, rs.sh, handle)

    def test_registry_derive_malformed_required_param(
        self, p11_raw_session: RawSession, mech_derive_entry: MechEntry
    ) -> None:
        """Registry-driven malformed-param check for simple advertised derive mechanisms."""
        rs = p11_raw_session
        entry = mech_derive_entry
        _skip_if_not_required_param_registry_case(entry)
        _skip_if_not_secret_key_registry_case(entry)
        config = entry.config
        assert config is not None

        base_key = 0
        derived_key = 0
        param_handles: list[int] = []
        label = f"{entry.mech_name} C_DeriveKey with malformed non-NULL params"
        try:
            _valid_param, param_handles = _derive_negative_param_or_skip(rs, entry)
            base_key = gen_symmetric_key(
                rs,
                entry,
                config,
                extra_attrs={CKA_DERIVE: True, CKA_TOKEN: False},
            )

            derive_exc: AssertionError | None = None
            try:
                derived_key = derive_key(
                    rs.raw,
                    rs.sh,
                    base_key,
                    entry.mech_id,
                    attrs=_DERIVED_GENERIC_SECRET_ATTRS,
                    mech_param=mech_bytes(entry.mech_id, b"\x00"),
                )
            except AssertionError as caught:
                derive_exc = caught
            if derive_exc is None and derived_key != 0:
                destroy_quietly(rs.raw, rs.sh, derived_key)
                derived_key = 0
            reject_or_classify(
                derive_exc,
                _MALFORMED_REQUIRED_PARAM_RVS,
                label=label,
            )
        finally:
            if derived_key != 0:
                destroy_quietly(rs.raw, rs.sh, derived_key)
            if base_key != 0:
                destroy_quietly(rs.raw, rs.sh, base_key)
            for handle in param_handles:
                destroy_quietly(rs.raw, rs.sh, handle)


_EDWARDS448_CURVE_NAME: bytes = encode_edwards_curve_name_parameters("edwards448")


def _gen_edwards448_curve_name_keypair(rs: RawSession) -> tuple[int, int]:
    """Generate an RFC8032 edwards448 keypair; skip when the profile is unsupported."""
    try:
        return gen_keypair(
            rs.raw,
            rs.sh,
            int(CKM_EC_EDWARDS_KEY_PAIR_GEN),
            pub_base=[attr_bytes(CKA_EC_PARAMS, _EDWARDS448_CURVE_NAME)],
            priv_base=[],
            public_attrs={CKA_VERIFY: True, CKA_TOKEN: False},
            private_attrs={CKA_SIGN: True, CKA_TOKEN: False},
            pub_skip={CKA_EC_PARAMS},
        )
    except CkrAssertionError as exc:
        if is_known_error(exc, EC_CURVE_UNSUPPORTED_RVS):
            pytest.skip("edwards448 curveName profile not supported")
        xfail_if_known_ckr(
            exc,
            KEYPAIR_RUNTIME_REJECT_RVS,
            "edwards448 curveName key generation advertised but not operational",
        )
        raise


def _require_eddsa(rs: RawSession) -> None:
    if not rs.has_mechanism("EDDSA"):
        pytest.skip("EDDSA mechanism not supported")


class TestEdDSAParameters:
    """EdDSA parameter-profile negatives on an RFC8032 edwards448 key.

    The default RFC8410 pure profile takes NULL, so the generic registry
    missing/malformed tests skip EDDSA; these explicit tests retain the prior
    ``[EDDSA]`` sign/verify coverage against a mode that truly requires a
    structure. Each runs on a function-scoped session so an accepted Init
    cannot contaminate later rows as ``CKR_OPERATION_ACTIVE``.
    """

    def test_eddsa_edwards448_sign_missing_required_param(
        self, p11_raw_session: RawSession
    ) -> None:
        """Ed448 sign must reject NULL params; the mode requires a structure."""
        rs = p11_raw_session
        _require_eddsa(rs)
        pub, priv = _gen_edwards448_curve_name_keypair(rs)
        try:
            rv = rs.raw.C_SignInit(rs.sh, mech_simple(CKM_EDDSA).byref(), priv)
            classify_negative_rv(
                rv,
                _MISSING_REQUIRED_PARAM_RVS,
                label="C_SignInit with CKM_EDDSA and an Ed448 key, but no CK_EDDSA_PARAMS",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_eddsa_edwards448_sign_malformed_required_param(
        self, p11_raw_session: RawSession
    ) -> None:
        """Ed448 sign must reject a malformed non-NULL parameter structure."""
        rs = p11_raw_session
        _require_eddsa(rs)
        pub, priv = _gen_edwards448_curve_name_keypair(rs)
        try:
            rv = rs.raw.C_SignInit(rs.sh, mech_bytes(CKM_EDDSA, b"\x00").byref(), priv)
            classify_negative_rv(
                rv,
                _EDDSA_MALFORMED_PARAM_RVS,
                label="C_SignInit with CKM_EDDSA and an Ed448 key, but 1 byte as CK_EDDSA_PARAMS",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_eddsa_edwards448_verify_missing_required_param(
        self, p11_raw_session: RawSession
    ) -> None:
        """Ed448 verify must reject NULL params; the mode requires a structure."""
        rs = p11_raw_session
        _require_eddsa(rs)
        pub, priv = _gen_edwards448_curve_name_keypair(rs)
        try:
            rv = rs.raw.C_VerifyInit(rs.sh, mech_simple(CKM_EDDSA).byref(), pub)
            classify_negative_rv(
                rv,
                _MISSING_REQUIRED_PARAM_RVS,
                label="C_VerifyInit with CKM_EDDSA and an Ed448 key, but no CK_EDDSA_PARAMS",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_eddsa_edwards448_verify_malformed_required_param(
        self, p11_raw_session: RawSession
    ) -> None:
        """Ed448 verify must reject a malformed non-NULL parameter structure."""
        rs = p11_raw_session
        _require_eddsa(rs)
        pub, priv = _gen_edwards448_curve_name_keypair(rs)
        try:
            rv = rs.raw.C_VerifyInit(rs.sh, mech_bytes(CKM_EDDSA, b"\x00").byref(), pub)
            classify_negative_rv(
                rv,
                _EDDSA_MALFORMED_PARAM_RVS,
                label="C_VerifyInit with CKM_EDDSA and an Ed448 key, but 1 byte as CK_EDDSA_PARAMS",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestMalformedWrappedBlob:
    """C_UnwrapKey must reject malformed wrapped-key bytes."""

    def _registry_unwrap_rejects_literal_blob(
        self,
        rs: RawSession,
        entry: MechEntry,
        wrapped_blob: bytes,
        label_suffix: str,
    ) -> None:
        _skip_if_not_secret_key_registry_case(entry)
        config = entry.config
        assert config is not None

        wrapping_key = gen_symmetric_key(
            rs,
            entry,
            config,
            extra_attrs={CKA_WRAP: True, CKA_UNWRAP: True, CKA_TOKEN: False},
        )
        unwrapped_key = 0
        label = f"{entry.mech_name} C_UnwrapKey with {label_suffix} wrapped blob"
        try:
            mech_param = make_mech_param_or_skip(entry)
            unwrap_exc: AssertionError | None = None
            try:
                unwrapped_key = unwrap_key(
                    rs.raw,
                    rs.sh,
                    wrapping_key,
                    wrapped_blob,
                    entry.mech_id,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_AES,
                        CKA_TOKEN: False,
                    },
                    mech_param=mech_param,
                )
            except AssertionError as caught:
                unwrap_exc = caught
            if unwrap_exc is None and unwrapped_key != 0:
                destroy_quietly(rs.raw, rs.sh, unwrapped_key)
                unwrapped_key = 0
            reject_or_classify(
                unwrap_exc,
                _MALFORMED_WRAPPED_BLOB_RVS,
                label=label,
            )
        finally:
            if unwrapped_key != 0:
                destroy_quietly(rs.raw, rs.sh, unwrapped_key)
            destroy_quietly(rs.raw, rs.sh, wrapping_key)

    def test_registry_unwrap_rejects_empty_blob(
        self, p11_module_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven empty wrapped-blob check for advertised unwrap mechanisms."""
        self._registry_unwrap_rejects_literal_blob(
            p11_module_session,
            mech_wrap_entry,
            b"",
            "empty",
        )

    def test_registry_unwrap_rejects_one_byte_blob(
        self, p11_module_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven one-byte wrapped-blob check for advertised unwrap mechanisms."""
        self._registry_unwrap_rejects_literal_blob(
            p11_module_session,
            mech_wrap_entry,
            b"\x00",
            "one-byte",
        )

    def test_registry_unwrap_rejects_truncated_blob(
        self, p11_module_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven truncated wrapped-blob check for advertised unwrap mechanisms."""
        rs = p11_module_session
        entry = mech_wrap_entry
        _skip_if_not_secret_key_registry_case(entry)
        config = entry.config
        assert config is not None

        wrapping_key = gen_symmetric_key(
            rs,
            entry,
            config,
            extra_attrs={CKA_WRAP: True, CKA_UNWRAP: True, CKA_TOKEN: False},
        )
        target_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
            purpose="registry unwrap truncated-blob target setup",
        )
        unwrapped_key = 0
        label = f"{entry.mech_name} C_UnwrapKey with truncated wrapped blob"
        try:
            mech_param = make_mech_param_or_skip(entry, data_len=aes_len(target_key))
            try:
                wrapped = wrap_key(
                    rs.raw,
                    rs.sh,
                    wrapping_key,
                    target_key,
                    entry.mech_id,
                    mech_param=mech_param,
                    output_size_hint=_wrap_output_size_hint(entry),
                )
            except AssertionError as setup_exc:
                xfail_if_known_ckr(
                    setup_exc,
                    _WRAP_SETUP_REJECT_RVS,
                    f"{entry.mech_name} wrap setup not operational",
                )
                raise
            if len(wrapped) < 2:
                classify(
                    "honest_deviation",
                    kind="crypto",
                    label=label,
                    operation="C_WrapKey",
                    mechanism=entry.mech_name,
                    summary=f"{entry.mech_name}: wrap output too short to truncate",
                )

            unwrap_exc: AssertionError | None = None
            try:
                unwrapped_key = unwrap_key(
                    rs.raw,
                    rs.sh,
                    wrapping_key,
                    cut_short(wrapped, len(wrapped) - 1),
                    entry.mech_id,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_AES,
                        CKA_TOKEN: False,
                    },
                    mech_param=mech_param,
                )
            except AssertionError as caught:
                unwrap_exc = caught
            if unwrap_exc is None and unwrapped_key != 0:
                destroy_quietly(rs.raw, rs.sh, unwrapped_key)
                unwrapped_key = 0
            reject_or_classify(
                unwrap_exc,
                _MALFORMED_WRAPPED_BLOB_RVS,
                label=label,
            )
        finally:
            if unwrapped_key != 0:
                destroy_quietly(rs.raw, rs.sh, unwrapped_key)
            destroy_quietly(rs.raw, rs.sh, wrapping_key)
            destroy_quietly(rs.raw, rs.sh, target_key)


class TestMissingPermission:
    """Keys with required CKA flags set to False must be rejected.

    Each runs on a function-scoped session so an accepted Init cannot
    contaminate later rows as ``CKR_OPERATION_ACTIVE`` (fw#38).
    """

    def test_registry_encrypt_without_flag(
        self, p11_raw_session: RawSession, mech_encrypt_entry: MechEntry
    ) -> None:
        """Registry-driven CKA_ENCRYPT=False check for advertised encrypt mechanisms."""
        rs = p11_raw_session
        entry = mech_encrypt_entry
        _skip_if_not_secret_key_registry_case(entry)

        key = _gen_claimed_false_secret_key(
            rs,
            entry,
            CKA_ENCRYPT,
            companion_attrs={CKA_DECRYPT: True},
        )
        label = f"{entry.mech_name} C_EncryptInit with CKA_ENCRYPT=False"
        try:
            _claim_false_or_xfail(rs, key, CKA_ENCRYPT, label)
            mech_param = make_mech_param_or_skip(entry)
            mech = mech_param if mech_param is not None else mech_simple(entry.mech_id)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify_policy_enforcement(claimed=True, violated=True, label=label)
            classify_negative_rv(rv, (CKR_KEY_FUNCTION_NOT_PERMITTED,), label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_registry_decrypt_without_flag(
        self, p11_raw_session: RawSession, mech_encrypt_entry: MechEntry
    ) -> None:
        """Registry-driven CKA_DECRYPT=False check for advertised decrypt mechanisms."""
        rs = p11_raw_session
        entry = mech_encrypt_entry
        _skip_if_not_secret_key_registry_case(entry)

        key = _gen_claimed_false_secret_key(
            rs,
            entry,
            CKA_DECRYPT,
            companion_attrs={CKA_ENCRYPT: True},
        )
        label = f"{entry.mech_name} C_DecryptInit with CKA_DECRYPT=False"
        try:
            _claim_false_or_xfail(rs, key, CKA_DECRYPT, label)
            mech_param = make_mech_param_or_skip(entry)
            mech = mech_param if mech_param is not None else mech_simple(entry.mech_id)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify_policy_enforcement(claimed=True, violated=True, label=label)
            classify_negative_rv(rv, (CKR_KEY_FUNCTION_NOT_PERMITTED,), label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_registry_sign_without_flag(
        self, p11_raw_session: RawSession, mech_sign_entry: MechEntry
    ) -> None:
        """Registry-driven CKA_SIGN=False check for advertised sign mechanisms."""
        rs = p11_raw_session
        entry = mech_sign_entry
        _skip_if_not_secret_key_registry_case(entry)

        key = _gen_claimed_false_secret_key(
            rs,
            entry,
            CKA_SIGN,
            companion_attrs={CKA_VERIFY: True},
        )
        label = f"{entry.mech_name} C_SignInit with CKA_SIGN=False"
        try:
            _claim_false_or_xfail(rs, key, CKA_SIGN, label)
            mech_param = make_mech_param_or_skip(entry)
            mech = mech_param if mech_param is not None else mech_simple(entry.mech_id)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify_policy_enforcement(claimed=True, violated=True, label=label)
            classify_negative_rv(rv, (CKR_KEY_FUNCTION_NOT_PERMITTED,), label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_registry_verify_without_flag(
        self, p11_raw_session: RawSession, mech_sign_entry: MechEntry
    ) -> None:
        """Registry-driven CKA_VERIFY=False check for advertised verify mechanisms."""
        rs = p11_raw_session
        entry = mech_sign_entry
        _skip_if_not_secret_key_registry_case(entry)

        key = _gen_claimed_false_secret_key(
            rs,
            entry,
            CKA_VERIFY,
            companion_attrs={CKA_SIGN: True},
        )
        label = f"{entry.mech_name} C_VerifyInit with CKA_VERIFY=False"
        try:
            _claim_false_or_xfail(rs, key, CKA_VERIFY, label)
            mech_param = make_mech_param_or_skip(entry)
            mech = mech_param if mech_param is not None else mech_simple(entry.mech_id)
            rv = rs.raw.C_VerifyInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify_policy_enforcement(claimed=True, violated=True, label=label)
            classify_negative_rv(rv, (CKR_KEY_FUNCTION_NOT_PERMITTED,), label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_registry_wrap_without_flag(
        self, p11_raw_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven CKA_WRAP=False check for advertised wrap mechanisms."""
        rs = p11_raw_session
        entry = mech_wrap_entry
        _skip_if_not_secret_key_registry_case(entry)

        wrapping_key = _gen_claimed_false_secret_key(
            rs,
            entry,
            CKA_WRAP,
            companion_attrs={CKA_UNWRAP: True},
        )
        target_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
            purpose="registry wrap-permission target setup",
        )
        label = f"{entry.mech_name} C_WrapKey with CKA_WRAP=False"
        try:
            _claim_false_or_xfail(rs, wrapping_key, CKA_WRAP, label)
            mech_param = make_mech_param_or_skip(entry, data_len=aes_len(target_key))
            mech = mech_param if mech_param is not None else mech_simple(entry.mech_id)
            rv = wrap_key_rv(rs.raw, rs.sh, mech, wrapping_key, target_key)
            if rv == CKR_OK:
                classify_policy_enforcement(claimed=True, violated=True, label=label)
            classify_negative_rv(rv, (CKR_KEY_FUNCTION_NOT_PERMITTED,), label=label)
        finally:
            destroy_quietly(rs.raw, rs.sh, wrapping_key)
            destroy_quietly(rs.raw, rs.sh, target_key)

    def test_registry_wrap_of_a_key_that_must_stay(
        self, p11_raw_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """No mechanism that wraps may give a key with CKA_EXTRACTABLE=False.

        PKCS#11 v3.2, section 5.18.3. An ordinary key has to be wrapped with the same mechanism.
        """
        rs = p11_raw_session
        entry = mech_wrap_entry
        _skip_if_not_secret_key_registry_case(entry)
        config = entry.config
        assert config is not None
        label = f"{entry.mech_name} C_WrapKey of a key with CKA_EXTRACTABLE=False"
        wrapping_key = gen_symmetric_key(
            rs, entry, config, extra_attrs={CKA_WRAP: True, CKA_TOKEN: False}
        )
        targets: dict[bool, int] = {}
        try:
            for extractable in (False, True):
                targets[extractable] = gen_aes_key_or_xfail(
                    rs,
                    128,
                    attrs={CKA_EXTRACTABLE: extractable, CKA_TOKEN: False},
                    purpose="key to wrap",
                )
            _claim_false_or_xfail(rs, targets[False], CKA_EXTRACTABLE, label)
            mech = make_mech_param_or_skip(entry, data_len=aes_len(targets[False])) or mech_simple(
                entry.mech_id
            )
            rv = wrap_key_rv(rs.raw, rs.sh, mech, wrapping_key, targets[False])
            if rv == CKR_OK:
                classify_policy_enforcement(claimed=True, violated=True, label=label)
            control = wrap_key_rv(rs.raw, rs.sh, mech, wrapping_key, targets[True])
            judge_valid_start(rs, control, "C_WrapKey", int(entry.mech_id))
            classify_negative_rv(
                rv, _MUST_STAY_RVS, label=label, operation="C_WrapKey", mechanism=entry.mech_name
            )
        finally:
            for handle in (wrapping_key, *targets.values()):
                destroy_quietly(rs.raw, rs.sh, handle)

    def test_registry_unwrap_without_flag(
        self, p11_raw_session: RawSession, mech_wrap_entry: MechEntry
    ) -> None:
        """Registry-driven CKA_UNWRAP=False check for advertised unwrap mechanisms."""
        rs = p11_raw_session
        entry = mech_wrap_entry
        _skip_if_not_secret_key_registry_case(entry)

        unwrapping_key = _gen_claimed_false_secret_key(
            rs,
            entry,
            CKA_UNWRAP,
            companion_attrs={CKA_WRAP: True},
        )
        target_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
            purpose="registry unwrap-permission target setup",
        )
        unwrapped_key = 0
        label = f"{entry.mech_name} C_UnwrapKey with CKA_UNWRAP=False"
        try:
            _claim_false_or_xfail(rs, unwrapping_key, CKA_UNWRAP, label)
            mech_param = make_mech_param_or_skip(entry, data_len=aes_len(target_key))
            try:
                wrapped = wrap_key(
                    rs.raw,
                    rs.sh,
                    unwrapping_key,
                    target_key,
                    entry.mech_id,
                    mech_param=mech_param,
                    output_size_hint=_wrap_output_size_hint(entry),
                )
            except AssertionError as setup_exc:
                xfail_if_known_ckr(
                    setup_exc,
                    _WRAP_SETUP_REJECT_RVS,
                    f"{entry.mech_name} wrap setup not operational",
                )
                raise

            unwrap_exc: AssertionError | None = None
            try:
                unwrapped_key = unwrap_key(
                    rs.raw,
                    rs.sh,
                    unwrapping_key,
                    wrapped,
                    entry.mech_id,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_AES,
                        CKA_TOKEN: False,
                    },
                    mech_param=mech_param,
                )
            except AssertionError as caught:
                unwrap_exc = caught
            if unwrap_exc is None:
                classify_policy_enforcement(claimed=True, violated=True, label=label)
            reject_or_classify(
                unwrap_exc,
                (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                label=label,
            )
        finally:
            if unwrapped_key != 0:
                destroy_quietly(rs.raw, rs.sh, unwrapped_key)
            destroy_quietly(rs.raw, rs.sh, unwrapping_key)
            destroy_quietly(rs.raw, rs.sh, target_key)

    def test_registry_derive_without_flag(
        self, p11_raw_session: RawSession, mech_derive_entry: MechEntry
    ) -> None:
        """Registry-driven CKA_DERIVE=False check for advertised derive mechanisms."""
        rs = p11_raw_session
        entry = mech_derive_entry
        _skip_if_not_secret_key_registry_case(entry)

        base_key = 0
        derived_key = 0
        param_handles: list[int] = []
        label = f"{entry.mech_name} C_DeriveKey with CKA_DERIVE=False"
        try:
            mech_param, param_handles = _derive_negative_param_or_skip(rs, entry)
            base_key = _gen_claimed_false_secret_key(rs, entry, CKA_DERIVE)
            _claim_false_or_xfail(rs, base_key, CKA_DERIVE, label)

            derive_exc: AssertionError | None = None
            try:
                derived_key = derive_key(
                    rs.raw,
                    rs.sh,
                    base_key,
                    entry.mech_id,
                    attrs=_DERIVED_GENERIC_SECRET_ATTRS,
                    mech_param=mech_param,
                )
            except AssertionError as caught:
                derive_exc = caught
            if derive_exc is None:
                classify_policy_enforcement(claimed=True, violated=True, label=label)
            reject_or_classify(
                derive_exc,
                (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                label=label,
            )
        finally:
            if derived_key != 0:
                destroy_quietly(rs.raw, rs.sh, derived_key)
            if base_key != 0:
                destroy_quietly(rs.raw, rs.sh, base_key)
            for handle in param_handles:
                destroy_quietly(rs.raw, rs.sh, handle)

    def test_encrypt_without_flag(self, p11_raw_session: RawSession) -> None:
        """Key with CKA_ENCRYPT=False cannot EncryptInit."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)

        key = gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_ENCRYPT: False, CKA_DECRYPT: True, CKA_TOKEN: False},
            purpose="encrypt-permission negative test setup",
        )
        try:
            mech = cipher.packed()
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                fail_if_made_differently(rs, key, CKA_ENCRYPT, False, "C_GenerateKey")
            classify_refusal(
                rv,
                (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                label="C_EncryptInit with CKA_ENCRYPT=False",
                operation="C_EncryptInit",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_decrypt_without_flag(self, p11_raw_session: RawSession) -> None:
        """Key with CKA_DECRYPT=False cannot DecryptInit."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)

        key = gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_DECRYPT: False, CKA_ENCRYPT: True, CKA_TOKEN: False},
            purpose="decrypt-permission negative test setup",
        )
        try:
            mech = cipher.packed()
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                fail_if_made_differently(rs, key, CKA_DECRYPT, False, "C_GenerateKey")
            classify_refusal(
                rv,
                (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                label="C_DecryptInit with CKA_DECRYPT=False",
                operation="C_DecryptInit",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_sign_without_flag(self, p11_raw_session: RawSession) -> None:
        """Key with CKA_SIGN=False cannot SignInit."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_HMAC"):
            pytest.skip("CKM_SHA256_HMAC not supported")
        if not rs.has_mechanism("GENERIC_SECRET_KEY_GEN"):
            pytest.skip("CKM_GENERIC_SECRET_KEY_GEN not supported")

        # Generate a key explicitly without CKA_SIGN
        attrs: dict[int, Any] = {
            CKA_KEY_TYPE: CKK_GENERIC_SECRET,
            CKA_SIGN: False,
            CKA_VERIFY: True,
            CKA_TOKEN: False,
        }
        attrs[CKA_VALUE_LEN] = 32
        key = gen_secret_key(rs.raw, rs.sh, CKM_GENERIC_SECRET_KEY_GEN, attrs)
        try:
            sign_mech = mech_simple(CKM_SHA256_HMAC)
            rv2 = rs.raw.C_SignInit(rs.sh, sign_mech.byref(), key)
            if rv2 == CKR_OK:
                fail_if_made_differently(rs, key, CKA_SIGN, False, "C_GenerateKey")
            classify_refusal(
                rv2,
                (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                label="C_SignInit with CKA_SIGN=False",
                operation="C_SignInit",
                mechanism="CKM_SHA256_HMAC",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_verify_without_flag(self, p11_raw_session: RawSession) -> None:
        """Key with CKA_VERIFY=False cannot VerifyInit."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_HMAC"):
            pytest.skip("CKM_SHA256_HMAC not supported")
        if not rs.has_mechanism("GENERIC_SECRET_KEY_GEN"):
            pytest.skip("CKM_GENERIC_SECRET_KEY_GEN not supported")

        attrs: dict[int, Any] = {
            CKA_KEY_TYPE: CKK_GENERIC_SECRET,
            CKA_SIGN: True,
            CKA_VERIFY: False,
            CKA_TOKEN: False,
        }
        attrs[CKA_VALUE_LEN] = 32
        key = gen_secret_key(rs.raw, rs.sh, CKM_GENERIC_SECRET_KEY_GEN, attrs)
        try:
            verify_mech = mech_simple(CKM_SHA256_HMAC)
            rv2 = rs.raw.C_VerifyInit(rs.sh, verify_mech.byref(), key)
            if rv2 == CKR_OK:
                fail_if_made_differently(rs, key, CKA_VERIFY, False, "C_GenerateKey")
            classify_refusal(
                rv2,
                (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                label="C_VerifyInit with CKA_VERIFY=False",
                operation="C_VerifyInit",
                mechanism="CKM_SHA256_HMAC",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_wrap_without_flag(self, p11_raw_session: RawSession) -> None:
        """Wrapping key with CKA_WRAP=False must fail C_WrapKey."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("CKM_AES_KEY_WRAP not supported")
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")

        try:
            from pkcs11_check.raw.types_std import CKM_AES_KEY_WRAP
        except ImportError:
            pytest.skip("CKM_AES_KEY_WRAP not in types_std")

        wrapping_key = gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_WRAP: False, CKA_UNWRAP: True, CKA_ENCRYPT: True, CKA_TOKEN: False},
            purpose="wrap-permission negative test setup",
        )
        target_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
            purpose="wrap target negative test setup",
        )
        try:
            wrap_mech = mech_simple(CKM_AES_KEY_WRAP)
            rv = wrap_key_rv(rs.raw, rs.sh, wrap_mech, wrapping_key, target_key)
            if rv == CKR_OK:
                fail_if_made_differently(rs, wrapping_key, CKA_WRAP, False, "C_GenerateKey")
            classify_refusal(
                rv,
                (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                label="C_WrapKey with CKA_WRAP=False",
                operation="C_WrapKey",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, wrapping_key)
            destroy_quietly(rs.raw, rs.sh, target_key)

    def test_derive_without_flag(self, p11_raw_session: RawSession) -> None:
        """Key with CKA_DERIVE=False cannot be used as derive base key."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_KEY_DERIVATION"):
            pytest.skip("CKM_SHA256_KEY_DERIVATION not supported")
        if not rs.has_mechanism("GENERIC_SECRET_KEY_GEN"):
            pytest.skip("CKM_GENERIC_SECRET_KEY_GEN not supported")

        try:
            from pkcs11_check.raw.types_std import CKM_SHA256_KEY_DERIVATION
        except ImportError:
            pytest.skip("CKM_SHA256_KEY_DERIVATION not in types_std")

        # Generate a generic secret key with CKA_DERIVE=False
        attrs: dict[int, Any] = {
            CKA_KEY_TYPE: CKK_GENERIC_SECRET,
            CKA_DERIVE: False,
            CKA_TOKEN: False,
        }
        attrs[CKA_VALUE_LEN] = 32
        base_key = gen_secret_key(rs.raw, rs.sh, CKM_GENERIC_SECRET_KEY_GEN, attrs)

        derived_key = CK_OBJECT_HANDLE(0)
        try:
            derive_mech = mech_simple(CKM_SHA256_KEY_DERIVATION)

            # Derived key template
            derived_attrs: dict[int, Any] = {
                CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                CKA_TOKEN: False,
            }
            d_packed = [attr_ulong(CKA_VALUE_LEN, 16)]
            d_packed.extend(pack_attrs(derived_attrs, skip={CKA_VALUE_LEN}))
            d_tmpl = template(*d_packed)

            rv2 = rs.raw.C_DeriveKey(
                rs.sh,
                derive_mech.byref(),
                base_key,
                d_tmpl.ptr,
                d_tmpl.count,
                byref(derived_key),
            )
            if rv2 == CKR_OK:
                fail_if_made_differently(rs, base_key, CKA_DERIVE, False, "C_GenerateKey")
            classify_refusal(
                rv2,
                (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                label="C_DeriveKey with CKA_DERIVE=False",
                operation="C_DeriveKey",
                mechanism="CKM_SHA256_KEY_DERIVATION",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, base_key)
            if derived_key.value != 0:
                destroy_quietly(rs.raw, rs.sh, derived_key.value)
