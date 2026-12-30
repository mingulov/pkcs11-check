"""Mechanism-driven wrap/unwrap tests.

Parametrized by mech_wrap_entry -- tests every wrap mechanism advertised
by the module that also has a registry config.

Key types covered:
- AES key-wrap mechanisms (AES_KEY_WRAP, AES_KEY_WRAP_KWP, AES_KEY_WRAP_PAD,
  AES_KEY_WRAP_PKCS7): wrapping key is AES, target is AES-128
- AES block/stream encrypt mechanisms with CKF_WRAP (AES_ECB, AES_CBC, etc.):
  wrapping key is AES, target is AES-128
- RSA mechanisms (RSA_PKCS, RSA_PKCS_OAEP): wrapping key is RSA

Mechanisms not covered here (skipped with clear message):
- ChaCha20-Poly1305 wrap style -- needs a separate wrap/unwrap parameter
  semantics check
- hybrid wraps covered by dedicated tests (RSA_AES, ECDH_AES family)
"""

from __future__ import annotations

import ctypes
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.pack import (
    PackedMechanism,
    mech_bytes,
    mech_ccm,
    mech_ccm_wrap,
    mech_ctr,
    mech_gcm,
    mech_gcm_wrap,
)
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    read_attributes,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_CCM_WRAP_PARAMS,
    CK_GCM_WRAP_PARAMS,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKF_WRAP,
    CKG_MGF1_SHA1,
    CKK_AES,
    CKK_DES,
    CKK_DES2,
    CKK_DES3,
    CKK_RSA,
    CKM,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
    CKM_GOST28147_KEY_GEN,
    CKM_GOSTR3410_KEY_WRAP,
    CKM_KEY_WRAP_SET_OAEP,
    CKM_KIP_WRAP,
    CKM_SHA_1,
    CKM_SKIPJACK_PRIVATE_WRAP,
    CKM_SKIPJACK_RELAYX,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_WRAPPING_KEY_SIZE_RANGE,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._genuine_data import valid_key_inside
from pkcs11_check.testcases._gost_keys import gost_key
from pkcs11_check.testcases._key_forms import gen_secret_key
from pkcs11_check.testcases._key_pairs import gen_rsa_keypair
from pkcs11_check.testcases._local_verify import read_value_if_given
from pkcs11_check.testcases._mechanism_requirements import skip_unless_mechanism_flag
from pkcs11_check.testcases._named_length import output_after_a_query
from pkcs11_check.testcases._oaep import with_usable_param
from pkcs11_check.testcases._usable_sizes import aes_len, gen_aes_key
from pkcs11_check.testcases._wrap_keys import open_with_ccm_length
from pkcs11_check.testcases._wrong_refusal import refuses_the_request
from pkcs11_check.testcases.conftest import (
    assert_correct,
    reject_or_classify,
    unwrap_key_for_mechanism_roundtrip,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MechConfig, get_config

# Integer value for CKK_AES -- used for dispatch in the wrapping-key builder.
_AES_KEY_TYPE: int = int(CKK_AES)

# Explicit AES-KW IV for the default/explicit matrix row. RFC 3394 NULL params
# mean the default IV A6A6A6A6A6A6A6A6; this value is deliberately different
# so an honored IV always produces a distinct blob.
_AES_KEY_WRAP_EXPLICIT_IV = b"\x01\x02\x03\x04\x05\x06\x07\x08"

# Wrong-IV unwrap rejects: an explicit-IV blob opened under the default IV is
# an integrity failure, the same family as a malformed wrapped blob (mirrors
# the malformed-blob set used by the registry unwrap negatives).
_WRONG_IV_BLOB_REJECT_RVS = (
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_WRAPPED_KEY_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ARGUMENTS_BAD,
)

pytestmark = [pytest.mark.mechanism_coverage, pytest.mark.wrap, pytest.mark.key_is_a_means]

# Setup-stage keygen duty only -- op-stage wrap/unwrap routes through claim_refusal_passes.
_WRAP_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPING_KEY_SIZE_RANGE,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)


def _xfail_wrap_runtime_reject(exc: AssertionError, entry: MechEntry, phase: str) -> None:
    xfail_if_known_ckr(
        exc,
        _WRAP_RUNTIME_REJECT_RVS,
        f"{entry.mech_name} {phase} rejected at runtime",
    )


# Hybrid wrap mechanisms that need ECDH parameter construction -- skipped here
_HYBRID_WRAP_MECH_IDS: set[int] = set()
try:
    from pkcs11_check.raw.types_std import (
        CKM_ECDH_AES_KEY_WRAP,
        CKM_ECDH_COF_AES_KEY_WRAP,
        CKM_ECDH_X_AES_KEY_WRAP,
    )

    _HYBRID_WRAP_MECH_IDS = {
        int(CKM_ECDH_AES_KEY_WRAP),
        int(CKM_ECDH_COF_AES_KEY_WRAP),
        int(CKM_ECDH_X_AES_KEY_WRAP),
    }
except ImportError:
    pass

# RSA mechanisms that use RSA key pair for wrap/unwrap
_RSA_KEY_WRAP_MECHS: set[int] = set()
try:
    from pkcs11_check.raw.types_std import CKM_RSA_PKCS, CKM_RSA_PKCS_OAEP

    _RSA_KEY_WRAP_MECHS = {int(CKM_RSA_PKCS), int(CKM_RSA_PKCS_OAEP)}
except ImportError:
    pass

# RSA_AES hybrid -- needs CK_RSA_AES_KEY_WRAP_PARAMS which is beyond this test's scope
_RSA_AES_KEY_WRAP_MECH_ID: int = 0
try:
    from pkcs11_check.raw.types_std import CKM_RSA_AES_KEY_WRAP

    _RSA_AES_KEY_WRAP_MECH_ID = int(CKM_RSA_AES_KEY_WRAP)
except ImportError:
    pass

# The standard demands a parameter from these, and the test does not build it. Without it the
# right answer of a module is a refusal, which says nothing about the module's wrapping.
_UNBUILT_PARAMETERS: dict[int, str] = {
    int(CKM_GOSTR3410_KEY_WRAP): "CK_GOSTR3410_KEY_WRAP_PARAMS",
    int(CKM_SKIPJACK_PRIVATE_WRAP): "CK_SKIPJACK_PRIVATE_WRAP_PARAMS",
    int(CKM_SKIPJACK_RELAYX): "CK_SKIPJACK_RELAYX_PARAMS",
    int(CKM_KEY_WRAP_SET_OAEP): "CK_KEY_WRAP_SET_OAEP_PARAMS",
    int(CKM_KIP_WRAP): "CK_KIP_PARAMS",
}

# DES/3DES key types -- these mechanisms need a DES key, not an AES key, as the wrapping key
_DES_KEY_TYPES: set[int] = {int(CKK_DES), int(CKK_DES2), int(CKK_DES3)}

# Block cipher mechanisms (AES, Camellia, ARIA, SEED) that have CKF_WRAP and
# require a 16-byte IV passed as raw bytes to mech_bytes().
_IV16_WRAP_MECHS: set[int] = set()
try:
    from pkcs11_check.raw.types_std import (
        CKM_AES_CBC,
        CKM_AES_CBC_PAD,
        CKM_AES_CFB1,
        CKM_AES_CFB8,
        CKM_AES_CFB64,
        CKM_AES_CFB128,
        CKM_AES_OFB,
    )

    _IV16_WRAP_MECHS = {
        int(CKM_AES_CBC),
        int(CKM_AES_CBC_PAD),
        int(CKM_AES_OFB),
        int(CKM_AES_CFB8),
        int(CKM_AES_CFB64),
        int(CKM_AES_CFB128),
        int(CKM_AES_CFB1),
    }
except ImportError:
    pass

try:
    from pkcs11_check.raw.types_std import (
        CKM_CAMELLIA_CBC,
        CKM_CAMELLIA_CBC_PAD,
    )

    _IV16_WRAP_MECHS |= {int(CKM_CAMELLIA_CBC), int(CKM_CAMELLIA_CBC_PAD)}
except ImportError:
    pass

try:
    from pkcs11_check.raw.types_std import (
        CKM_ARIA_CBC,
        CKM_ARIA_CBC_PAD,
    )

    _IV16_WRAP_MECHS |= {int(CKM_ARIA_CBC), int(CKM_ARIA_CBC_PAD)}
except ImportError:
    pass

try:
    from pkcs11_check.raw.types_std import CKM_AES_CTS, CKM_AES_XTS

    _IV16_WRAP_MECHS |= {int(CKM_AES_XTS), int(CKM_AES_CTS)}
except ImportError:
    pass

try:
    from pkcs11_check.raw.types_std import (
        CKM_SEED_CBC,
        CKM_SEED_CBC_PAD,
    )

    _IV16_WRAP_MECHS |= {int(CKM_SEED_CBC), int(CKM_SEED_CBC_PAD)}
except ImportError:
    pass

# Keep the old name as an alias so _make_wrap_mech_param() still works
_AES_IV_WRAP_MECHS = _IV16_WRAP_MECHS

# DES/3DES/CDMF block cipher mechanisms that have CKF_WRAP and require an 8-byte IV param.
_DES_IV_WRAP_MECHS: set[int] = set()
try:
    from pkcs11_check.raw.types_std import (
        CKM_DES3_CBC,
        CKM_DES3_CBC_PAD,
        CKM_DES_CBC,
        CKM_DES_CBC_PAD,
    )

    _DES_IV_WRAP_MECHS = {
        int(CKM_DES_CBC),
        int(CKM_DES_CBC_PAD),
        int(CKM_DES3_CBC),
        int(CKM_DES3_CBC_PAD),
    }
except ImportError:
    pass

try:
    from pkcs11_check.raw.types_std import (
        CKM_CDMF_CBC,
        CKM_CDMF_CBC_PAD,
    )

    _DES_IV_WRAP_MECHS |= {int(CKM_CDMF_CBC), int(CKM_CDMF_CBC_PAD)}
except ImportError:
    pass

# AES CTR uses CK_AES_CTR_PARAMS. Registry-backed entries normally reach this
# through the shared "ctr" ParamRecipe; keep an explicit fallback for bare entries.
_AES_CTR_MECH_ID: int = 0
try:
    from pkcs11_check.raw.types_std import CKM_AES_CTR

    _AES_CTR_MECH_ID = int(CKM_AES_CTR)
except ImportError:
    pass

_AES_KEY_WRAP_KWP_MECH_ID: int = 0
try:
    from pkcs11_check.raw.types_std import CKM_AES_KEY_WRAP_KWP

    _AES_KEY_WRAP_KWP_MECH_ID = int(CKM_AES_KEY_WRAP_KWP)
except ImportError:
    pass


def _make_wrap_mech_param(entry: MechEntry, target: int = 0) -> Any:
    """Return a mechanism parameter for the wrap mechanism, or None if not needed.

    CCM states the length of ``target``, the key to wrap, or 16 bytes if there is no key.

    Returns None for no-param mechanisms (e.g. AES_ECB, AES_KEY_WRAP).
    Skips for mechanisms whose param construction is not yet implemented here.
    """
    mech_id = entry.mech_id

    if mech_id in _UNBUILT_PARAMETERS:
        pytest.skip(
            f"{entry.mech_name}: this test does not call this mechanism, because it needs a "
            f"parameter ({_UNBUILT_PARAMETERS[mech_id]}) that the framework does not build"
        )

    # RSA_AES hybrid requires CK_RSA_AES_KEY_WRAP_PARAMS -- not covered here
    if _RSA_AES_KEY_WRAP_MECH_ID and mech_id == _RSA_AES_KEY_WRAP_MECH_ID:
        pytest.skip(f"{entry.mech_name}: RSA_AES hybrid wrap needs CK_RSA_AES_KEY_WRAP_PARAMS")

    config = entry.config
    if config is not None:
        style = config.param_recipe.style
        defaults = config.param_recipe.defaults
        if style == "gcm":
            return mech_gcm_wrap(
                CKM(mech_id),
                os.urandom(defaults.get("iv_len", 12)),
                tag_bits=defaults.get("tag_bits", 128),
            )
        if style == "ccm":
            return mech_ccm_wrap(
                CKM(mech_id),
                os.urandom(defaults.get("nonce_len", 12)),
                data_len=aes_len(target) if target else 16,
                mac_len=defaults.get("mac_len", 16),
            )
        if style == "chacha20_poly1305":
            pytest.skip(
                f"{entry.mech_name}: ChaCha20-Poly1305 wrap parameter semantics not covered here"
            )

    if config is not None and config.param_required:
        from pkcs11_check.testcases.mechanism_helpers import build_test_params

        result = build_test_params(mech_id, config.param_recipe)
        if result == "SKIP":
            pytest.skip(
                f"{entry.mech_name}: wrap parameter recipe "
                f"{config.param_recipe.style!r} needs runtime data"
            )
        return result

    if mech_id in _AES_IV_WRAP_MECHS:
        iv = os.urandom(16)
        return mech_bytes(CKM(mech_id), iv)

    if mech_id in _DES_IV_WRAP_MECHS:
        iv = os.urandom(8)
        return mech_bytes(CKM(mech_id), iv)

    if _AES_CTR_MECH_ID and mech_id == _AES_CTR_MECH_ID:
        return mech_ctr(CKM(mech_id))

    # RSA OAEP
    try:
        from pkcs11_check.raw.types_std import CKM_RSA_PKCS_OAEP

        if mech_id == int(CKM_RSA_PKCS_OAEP):
            from pkcs11_check.raw.pack_mechanisms import mech_oaep

            return mech_oaep(CKM(mech_id), hash_mech=CKM_SHA_1, mgf=CKG_MGF1_SHA1)
    except ImportError:
        pass

    return None


def _structure_before_3_2(param: PackedMechanism | None) -> PackedMechanism | None:
    """The same request with the structure for encryption, which was the only one before v3.2."""
    if param is None:
        return None
    given, mechanism = param.params, CKM(param.ck.mechanism)
    if isinstance(given, CK_GCM_WRAP_PARAMS):
        iv = ctypes.string_at(given.pIv, given.ulIvLen)
        return mech_gcm(mechanism, iv, tag_bits=int(given.ulTagBits))
    if isinstance(given, CK_CCM_WRAP_PARAMS):
        nonce = ctypes.string_at(given.pNonce, given.ulNonceLen)
        data_len, mac_len = int(given.ulDataLen), int(given.ulMACLen)
        return mech_ccm(mechanism, nonce, data_len=data_len, mac_len=mac_len)
    return None


def _wrap_with(
    entry: MechEntry, param: Any, wrap: Callable[[Any], bytes]
) -> tuple[PackedMechanism | None, bytes]:
    """``wrap`` with ``param``, or with the structure of older versions after a refusal of it."""
    try:
        return with_usable_param(entry.mech_id, param, wrap, asked="wrapping")
    except CkrAssertionError as exc:
        older = _structure_before_3_2(param)
        if older is None or exc.rv not in (CKR_ARGUMENTS_BAD, CKR_MECHANISM_PARAM_INVALID):
            raise
        first = exc
    try:
        blob = wrap(older)
    except CkrAssertionError as exc:
        if not refuses_the_request(exc.rv):
            raise  # the token is broken, whatever it said before
        raise first from None
    note(
        f"C_WrapKey with {entry.mech_name} refuses the parameter structure for wrapping and takes "
        "the one for encryption, as in older versions of the standard",
        ComplianceLevel.STANDARD,
    )
    return older, blob


def _open_with(entry: MechEntry, wrapped_with: Any, unwrap: Callable[[Any], int]) -> int:
    """``unwrap`` with the parameter that wrapped the key, for CCM with the length it wants."""
    if entry.config is None or entry.config.param_recipe.style != "ccm":
        return unwrap(wrapped_with)
    params = wrapped_with.params
    nonce = ctypes.string_at(params.pNonce, params.ulNonceLen)
    mac_len = int(params.ulMACLen)
    pack = mech_ccm_wrap if isinstance(params, CK_CCM_WRAP_PARAMS) else mech_ccm
    return open_with_ccm_length(
        int(params.ulDataLen),
        lambda length: unwrap(pack(CKM(entry.mech_id), nonce, data_len=length, mac_len=mac_len)),
    )


def _wrap_output_size_hint(entry: MechEntry) -> int:
    if _AES_KEY_WRAP_KWP_MECH_ID and int(entry.mech_id) == _AES_KEY_WRAP_KWP_MECH_ID:
        return 64
    return 0


def _build_rsa_wrap_pair(rs: RawSession, entry: MechEntry) -> tuple[int, int]:
    """Build an RSA-2048 wrap/unwrap keypair. Returns (pub_handle, priv_handle)."""
    try:
        return gen_rsa_keypair(
            rs.raw,
            rs.sh,
            2048,
            public_attrs={
                CKA_WRAP: True,
                CKA_ENCRYPT: True,
                CKA_TOKEN: False,
            },
            private_attrs={
                CKA_UNWRAP: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
            },
        )
    except AssertionError as exc:
        _xfail_wrap_runtime_reject(exc, entry, "RSA wrapping-key generation")
        raise


def _build_aes_wrap_key(rs: RawSession, entry: MechEntry, config: MechConfig) -> int:
    """Generate an AES wrap/unwrap key sized for the mechanism."""
    from pkcs11_check.testcases.mechanism_helpers import pick_key_size

    key_size = pick_key_size(entry, config) or 256
    try:
        return gen_aes_key(
            rs.raw,
            rs.sh,
            key_size,
            attrs={CKA_WRAP: True, CKA_UNWRAP: True, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        )
    except AssertionError as exc:
        _xfail_wrap_runtime_reject(exc, entry, "AES wrapping-key generation")
        raise


def _build_des_wrap_key(rs: RawSession, entry: MechEntry, config: MechConfig) -> int:
    """Generate a DES/3DES wrap/unwrap key matching the mechanism's key type.

    DES mechanisms require a DES key as the wrapping key, not AES.
    Uses fixed-length keygen (no CKA_VALUE_LEN needed).
    """

    from pkcs11_check.raw.types_std import (
        CKM_DES2_KEY_GEN,
        CKM_DES3_KEY_GEN,
        CKM_DES_KEY_GEN,
    )

    key_type = config.key_type
    kt = int(key_type) if key_type is not None else int(CKK_DES3)

    if kt == int(CKK_DES):
        keygen_id = int(CKM_DES_KEY_GEN)
    elif kt == int(CKK_DES2):
        keygen_id = int(CKM_DES2_KEY_GEN)
    else:
        keygen_id = int(CKM_DES3_KEY_GEN)

    attrs: dict[int, Any] = {
        CKA_KEY_TYPE: key_type,
        CKA_WRAP: True,
        CKA_UNWRAP: True,
        CKA_ENCRYPT: True,
        CKA_DECRYPT: True,
        CKA_TOKEN: False,
    }
    try:
        return gen_secret_key(rs.raw, rs.sh, keygen_id, attrs)
    except AssertionError as exc:
        _xfail_wrap_runtime_reject(exc, entry, "DES wrapping-key generation")
        raise


def _build_generic_cipher_wrap_key(rs: RawSession, entry: MechEntry, config: MechConfig) -> int:
    """Generate a wrapping key for non-AES, non-DES, non-RSA cipher mechanisms.

    Uses config.keygen_mech and config.key_type from the registry to produce the
    correct key type (e.g. CKK_CAMELLIA, CKK_ARIA, CKK_SEED, CKK_CDMF).
    Handles both variable-length (symmetric: Camellia, ARIA) and fixed-length
    (fixed_length: SEED, CDMF) key types.
    """

    from pkcs11_check.testcases.mechanism_helpers import (
        FIXED_LENGTH_KEY_TYPES,
        pick_key_size,
    )

    keygen_mech = config.keygen_mech
    if keygen_mech is None:
        pytest.skip(f"{entry.mech_name}: no keygen_mech in registry config for wrapping key")

    key_type = config.key_type
    kt = int(key_type) if key_type is not None else 0
    is_fixed = config.keygen_recipe.style == "fixed_length" or kt in FIXED_LENGTH_KEY_TYPES

    attrs: dict[int, Any] = {
        CKA_KEY_TYPE: key_type,
        CKA_WRAP: True,
        CKA_UNWRAP: True,
        CKA_ENCRYPT: True,
        CKA_DECRYPT: True,
        CKA_TOKEN: False,
    }

    if not is_fixed:
        key_size = pick_key_size(entry, config) or 128
        attrs = {CKA_VALUE_LEN: key_size // 8, **attrs}

    try:
        if keygen_mech == CKM_GOST28147_KEY_GEN:
            return gost_key(rs.raw, rs.sh, attrs)
        return gen_secret_key(rs.raw, rs.sh, keygen_mech, attrs)
    except AssertionError as exc:
        _xfail_wrap_runtime_reject(exc, entry, "wrapping-key generation")
        raise


def _build_target_aes_key(rs: RawSession, entry: MechEntry) -> int:
    """Generate an extractable AES-128 target key for wrapping."""
    try:
        return gen_aes_key(
            rs.raw,
            rs.sh,
            128,
            attrs={
                CKA_EXTRACTABLE: True,
                CKA_SENSITIVE: False,
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
            },
        )
    except AssertionError as exc:
        _xfail_wrap_runtime_reject(exc, entry, "target-key generation")
        raise


def _target_unwrap_attrs(entry: MechEntry, target: int = 0) -> dict[int, Any]:
    """Build the unwrap template for the AES key ``target``, or for one of 16 bytes.

    CKA_VALUE_LEN is there only if the wrapped key does not tell the length. Raw RSA has zeros in
    front of the key. ECB and CBC without a padding put zeros behind it, which makes 24 bytes to
    32, and those are an AES key too.
    """
    attrs: dict[int, Any] = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_AES,
        CKA_DECRYPT: True,
        CKA_ENCRYPT: True,
        CKA_TOKEN: False,
    }
    config = entry.config
    size = aes_len(target) if target else 16
    raw_block = config is not None and config.input_constraint == "raw_block"
    if raw_block or (size % 16 and entry.mech_name.endswith(("_ECB", "_CBC", "_CTS"))):
        attrs[CKA_VALUE_LEN] = size
    return attrs


def _check_same_key(rs: Any, entry: MechEntry, key: int, value: bytes) -> None:
    """The unwrapped ``key`` has the ``value`` that was wrapped, if the module gives it."""
    label = f"{entry.mech_name}: key after wrapping and unwrapping"
    after = read_value_if_given(rs, key, label=label, secret=True)
    if after is not None:
        assert_correct(
            actual=after,
            expected=value,
            label=label,
            operation="C_UnwrapKey",
            mechanism=ckm_name(entry.mech_id),
        )


@contextmanager
def _perhaps_another_key() -> Iterator[None]:
    """The original key worked here. If the unwrapped one is refused, the unwrapping is in doubt."""
    try:
        yield
    except CkrAssertionError as exc:
        exc.did_before = (
            "the key worked here before it was wrapped, so C_UnwrapKey may have made another one"
        )
        raise


def _check_with_encryption(
    rs: Any, entry: MechEntry, key: int, wrapped: bytes, value: bytes | None, mech_param: Any
) -> None:
    """The wrapped key is what C_Encrypt makes of its value with the same parameter.

    The round trip only shows that both functions for wrapping agree, and C_Encrypt has vectors.
    AES and RSA are compared in test_wrap_with_another_implementation.
    """
    config = entry.config
    if value is None or config is None or config.key_type in (None, CKK_AES, CKK_RSA):
        return
    if not ckm_name(entry.mech_id).endswith(("_ECB", "_CBC", "_CBC_PAD")):
        return
    mechanism = CKM(entry.mech_id)
    try:
        encrypted = encrypt_single(rs.raw, rs.sh, key, mechanism, value, mech_param=mech_param)
    except CkrAssertionError as exc:
        if not refuses_the_request(exc.rv):
            raise
        return  # audit-ok: the tests of the encryption judge its refusal
    if encrypted != wrapped:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{entry.mech_name}: wrapped key",
            operation="C_WrapKey",
            mechanism=ckm_name(entry.mech_id),
            expected=encrypted,
            actual=wrapped,
            summary=f"C_WrapKey with {entry.mech_name} gives other bytes than C_Encrypt gives "
            "for the value of the key, so nobody else can open the wrapped key",
        )


def _raw_rsa_unwrap_hint(
    original_value: bytes,
    decrypted_block: bytes,
    unwrapped_value: bytes | None,
) -> str:
    """Diagnose modules that unwrap CKM_RSA_X_509 from the wrong end of the block."""
    key_len = len(original_value)
    if key_len == 0 or len(decrypted_block) < key_len:
        return ""

    trailing = decrypted_block[-key_len:]
    if trailing != original_value:
        return ""

    leading = decrypted_block[:key_len]
    if unwrapped_value is None:
        return (
            " Raw RSA unwrap hint: the decrypted RSA block ends with the original key "
            "bytes. CKM_RSA_X_509 requires deriving the key from the trailing bytes."
        )

    if unwrapped_value == leading and unwrapped_value != trailing:
        return (
            " Raw RSA unwrap hint: the module appears to derive the unwrapped key from "
            "the leading bytes of the decrypted RSA block, but CKM_RSA_X_509 requires "
            "the trailing bytes."
        )

    return ""


def _raw_rsa_diagnosis(
    rs: Any,
    entry: MechEntry,
    unwrapping: int,
    wrapped: bytes,
    mech_param: Any,
    key: int,
    original: bytes,
) -> str:
    """The hint for a wrong ``key``. It is only a help: a refusal here says nothing about it."""
    try:
        block = decrypt_single(
            rs.raw, rs.sh, unwrapping, CKM(entry.mech_id), wrapped, mech_param=mech_param
        )
        told = read_attributes(rs.raw, rs.sh, key, [CKA_VALUE])
    except CkrAssertionError as exc:
        return f" There is no hint for raw RSA: {exc}"
    value = attr_or_record(
        told,
        CKA_VALUE,
        label=f"{entry.mech_name}: unwrapped key CKA_VALUE readback",
        reason="honest_deviation",
        kind="metadata",
        inherit_mechanism=False,
    )
    if value is MISSING_ATTRIBUTE:
        return _raw_rsa_unwrap_hint(original, block, None)
    return _raw_rsa_unwrap_hint(original, block, value if isinstance(value, bytes) else None)


class TestMechWrapRoundtrip:
    """Wrap/unwrap roundtrip for every advertised wrap mechanism with a registry config."""

    def test_wrap_unwrap_aes_key(
        self, p11_module_session: RawSession, p11_config: Any, mech_wrap_entry: MechEntry
    ) -> None:
        """Wrap an AES key, unwrap it, verify it works for encryption.

        Steps:
        1. Generate wrapping key (AES or RSA depending on mechanism)
        2. Generate target AES-128 key with CKA_EXTRACTABLE=True
        3. Encrypt some data with target key
        4. Wrap target key
        5. Destroy target key
        6. Unwrap to get new key
        7. Decrypt data with unwrapped key
        8. Verify plaintext matches
        """
        rs = p11_module_session
        entry = mech_wrap_entry
        config = entry.config
        mech_id = entry.mech_id

        assert config is not None

        # Skip hybrid wraps (ECDH-AES) -- need ECDH parameter construction
        if mech_id in _HYBRID_WRAP_MECH_IDS:
            pytest.skip(f"{entry.mech_name}: hybrid ECDH-AES wrap not covered here")

        # Check that the module actually supports this mechanism
        mech_short = ckm_name(mech_id).removeprefix("CKM_")
        if not rs.has_mechanism(mech_short):
            pytest.skip(f"{entry.mech_name}: mechanism not available")
        cipher = block_cipher_or_skip(rs)

        mech_param = _make_wrap_mech_param(entry)

        # Build the wrapping key(s)
        is_rsa = config.key_type is not None and int(config.key_type) == int(CKK_RSA)
        is_des = config.key_type is not None and int(config.key_type) in _DES_KEY_TYPES

        is_aes = config.key_type is not None and int(config.key_type) == _AES_KEY_TYPE

        if is_rsa:
            wrap_pub, wrap_priv = _build_rsa_wrap_pair(rs, entry)
            wrap_handle = wrap_pub
            unwrap_handle = wrap_priv
        elif is_des:
            # DES/3DES mechanisms need a DES key as the wrapping key, not AES
            wrap_handle = _build_des_wrap_key(rs, entry, config)
            unwrap_handle = wrap_handle
            wrap_priv = None
        elif is_aes or config.key_type is None:
            # AES wrapping key (or unknown key type -- fall back to AES)
            wrap_handle = _build_aes_wrap_key(rs, entry, config)
            unwrap_handle = wrap_handle
            wrap_priv = None
        else:
            # Generic cipher wrapping key: Camellia, ARIA, SEED, CDMF, etc.
            # Use config.keygen_mech and config.key_type to generate the correct type.
            wrap_handle = _build_generic_cipher_wrap_key(rs, entry, config)
            unwrap_handle = wrap_handle
            wrap_priv = None

        target_key = _build_target_aes_key(rs, entry)
        # Again, because CCM states the length of the target, which is known only now.
        mech_param = _make_wrap_mech_param(entry, target_key)
        unwrap_attrs = _target_unwrap_attrs(entry, target_key)
        unwrapped_key: int = 0
        original_value: bytes | None = None

        try:
            # Encrypt some data with the target key
            plaintext = b"\x5a\xa5\x5a\xa5" * 4  # 16 bytes, one AES block
            original_attrs = read_attributes(rs.raw, rs.sh, target_key, [CKA_VALUE])
            original_candidate = attr_or_record(
                original_attrs,
                CKA_VALUE,
                label=f"{entry.mech_name}: wrap target CKA_VALUE readback",
                reason="honest_deviation",
                kind="metadata",
                inherit_mechanism=False,
            )
            if original_candidate is not MISSING_ATTRIBUTE and isinstance(
                original_candidate, bytes
            ):
                original_value = original_candidate
            ciphertext = cipher.encrypt(rs, target_key, plaintext)

            # Wrap the target key
            try:
                mech_param, wrapped_blob = _wrap_with(
                    entry,
                    mech_param,
                    lambda param: wrap_key(
                        rs.raw,
                        rs.sh,
                        wrap_handle,
                        target_key,
                        CKM(mech_id),
                        mech_param=param,
                        output_size_hint=_wrap_output_size_hint(entry),
                    ),
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:wrap"):
                    return
            assert len(wrapped_blob) > 0, f"{entry.mech_name}: wrap produced empty blob"
            _check_with_encryption(rs, entry, wrap_handle, wrapped_blob, original_value, mech_param)

            # Destroy the original target key -- unwrapped copy must still work
            destroy_quietly(rs.raw, rs.sh, target_key)
            target_key = 0

            # Unwrap to get a new key handle.
            # Raw RSA unwrap needs the key length supplied in the template
            # because CKM_RSA_X_509 wraps only the raw key value bytes.
            try:
                purpose = f"{entry.mech_name} wrap/unwrap roundtrip"
                with valid_key_inside(purpose):
                    unwrapped_key = _open_with(
                        entry,
                        mech_param,
                        lambda param: unwrap_key_for_mechanism_roundtrip(
                            rs,
                            p11_config,
                            unwrapping_key=unwrap_handle,
                            wrapped_key=wrapped_blob,
                            mechanism=CKM(mech_id),
                            attrs=unwrap_attrs,
                            mech_param=param,
                            purpose=purpose,
                            holds_valid_key=False,  # judged here, after the last try
                        ),
                    )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:unwrap"):
                    return
            assert unwrapped_key != 0, f"{entry.mech_name}: unwrap returned handle 0"
            # A raw RSA block has the zeros in front too, see `_raw_rsa_unwrap_hint`.
            if original_value is not None and config.input_constraint != "raw_block":
                _check_same_key(rs, entry, unwrapped_key, original_value)

            # Decrypt with the unwrapped key -- must recover original plaintext
            with _perhaps_another_key():
                recovered = cipher.decrypt(rs, unwrapped_key, ciphertext)
            if recovered != plaintext:
                hint = ""
                if config.input_constraint == "raw_block" and original_value is not None:
                    hint = _raw_rsa_diagnosis(
                        rs,
                        entry,
                        unwrap_handle,
                        wrapped_blob,
                        mech_param,
                        unwrapped_key,
                        original_value,
                    )
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=f"{entry.mech_name}: decryption with the unwrapped key",
                    operation="C_UnwrapKey",
                    mechanism=ckm_name(mech_id),
                    expected=plaintext.hex(),
                    actual=recovered.hex(),
                    summary=f"{entry.mech_name}: the unwrapped key does not decrypt what the "
                    f"original key encrypted.{hint}",
                )

        finally:
            if target_key != 0:
                destroy_quietly(rs.raw, rs.sh, target_key)
            if unwrapped_key != 0:
                destroy_quietly(rs.raw, rs.sh, unwrapped_key)
            if is_rsa:
                destroy_quietly(rs.raw, rs.sh, wrap_pub)
                if wrap_priv is not None:
                    destroy_quietly(rs.raw, rs.sh, wrap_priv)
            else:
                destroy_quietly(rs.raw, rs.sh, wrap_handle)

    def test_aes_key_wrap_explicit_iv_roundtrip(
        self, p11_module_session: RawSession, p11_config: Any
    ) -> None:
        """AES-KW honors an explicit 8-byte IV: distinct blob, roundtrips, binds unwrap.

        Wraps the same target key once with NULL params (default IV) and once
        with an explicit IV; KW is deterministic, so identical blobs prove the
        IV was ignored. The explicit-IV blob must unwrap with the explicit IV
        and decrypt-equivalent to the original, and unwrapping it with the
        default IV must fail (integrity binding).
        """
        rs = p11_module_session
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("CKM_AES_KEY_WRAP not supported")
        cipher = block_cipher_or_skip(rs)
        config = get_config(int(CKM_AES_KEY_WRAP))
        assert config is not None
        entry = MechEntry(
            mech_id=int(CKM_AES_KEY_WRAP),
            mech_name="AES_KEY_WRAP",
            flags=0,
            min_key_size=0,
            max_key_size=0,
            config=config,
        )

        wrap_handle = _build_aes_wrap_key(rs, entry, config)
        target_key = _build_target_aes_key(rs, entry)
        unwrapped_key: int = 0
        control_key: int = 0
        try:
            plaintext = b"\x5a\xa5\x5a\xa5" * 4  # 16 bytes, one AES block
            ciphertext = cipher.encrypt(rs, target_key, plaintext)

            default_blob = wrap_key(
                rs.raw,
                rs.sh,
                wrap_handle,
                target_key,
                CKM_AES_KEY_WRAP,
                mech_param=None,
            )
            assert len(default_blob) > 0, "AES_KEY_WRAP: default-IV wrap produced empty blob"

            try:
                explicit_blob = wrap_key(
                    rs.raw,
                    rs.sh,
                    wrap_handle,
                    target_key,
                    CKM_AES_KEY_WRAP,
                    mech_param=mech_bytes(CKM_AES_KEY_WRAP, _AES_KEY_WRAP_EXPLICIT_IV),
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key="AES_KEY_WRAP:explicit-iv-wrap"):
                    return
            assert len(explicit_blob) > 0, "AES_KEY_WRAP: explicit-IV wrap produced empty blob"
            assert explicit_blob != default_blob, (
                "AES_KEY_WRAP: module ignored the explicit IV (identical blob)"
            )

            unwrapped_key = unwrap_key_for_mechanism_roundtrip(
                rs,
                p11_config,
                unwrapping_key=wrap_handle,
                wrapped_key=explicit_blob,
                mechanism=CKM_AES_KEY_WRAP,
                attrs=_target_unwrap_attrs(entry, target_key),
                mech_param=mech_bytes(CKM_AES_KEY_WRAP, _AES_KEY_WRAP_EXPLICIT_IV),
                purpose="AES_KEY_WRAP explicit-IV roundtrip",
            )
            assert unwrapped_key != 0, "AES_KEY_WRAP: explicit-IV unwrap returned handle 0"
            recovered = cipher.decrypt(rs, unwrapped_key, ciphertext)
            assert recovered == plaintext, (
                "AES_KEY_WRAP: decrypt mismatch after explicit-IV unwrap -- "
                f"expected {plaintext.hex()!r}, got {recovered.hex()!r}"
            )

            # Negative control: the explicit-IV blob must not unwrap under the
            # default IV. Any success here means the module ignores the KW IV.
            control_exc: AssertionError | None = None
            try:
                control_key = unwrap_key_for_mechanism_roundtrip(
                    rs,
                    p11_config,
                    unwrapping_key=wrap_handle,
                    wrapped_key=explicit_blob,
                    mechanism=CKM_AES_KEY_WRAP,
                    attrs=_target_unwrap_attrs(entry, target_key),
                    mech_param=None,
                    purpose="AES_KEY_WRAP explicit-IV blob under default IV",
                    holds_valid_key=False,
                )
            except AssertionError as caught:
                control_exc = caught
            if control_exc is None and control_key != 0:
                destroy_quietly(rs.raw, rs.sh, control_key)
                control_key = 0
            reject_or_classify(
                control_exc,
                _WRONG_IV_BLOB_REJECT_RVS,
                label="AES_KEY_WRAP:explicit-IV blob under default IV",
                kind="crypto",
            )
        finally:
            for handle in (target_key, unwrapped_key, control_key, wrap_handle):
                if handle != 0:
                    destroy_quietly(rs.raw, rs.sh, handle)


class TestKwpLengthQuery:
    """C_WrapKey with NULL_PTR names a length that has room for the padding (section 5.2).

    The round trip gives the room for it and never asks. It asks for every other mechanism.
    """

    def test_query_names_enough(self, p11_module_session: RawSession) -> None:
        """Wrap with enough room, then ask for the length and give exactly that much."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_KEY_WRAP_KWP"):
            pytest.skip("CKM_AES_KEY_WRAP_KWP not supported")
        skip_unless_mechanism_flag(rs, CKM_AES_KEY_WRAP_KWP, int(CKF_WRAP))
        config = get_config(int(CKM_AES_KEY_WRAP_KWP))
        assert config is not None
        entry = MechEntry(
            mech_id=int(CKM_AES_KEY_WRAP_KWP),
            mech_name="AES_KEY_WRAP_KWP",
            flags=0,
            min_key_size=0,
            max_key_size=0,
            config=config,
        )
        wrapping_key = _build_aes_wrap_key(rs, entry, config)
        target = 0
        try:
            target = _build_target_aes_key(rs, entry)

            def wrap(room: int) -> bytes:
                return wrap_key(
                    rs.raw,
                    rs.sh,
                    wrapping_key,
                    target,
                    CKM_AES_KEY_WRAP_KWP,
                    output_size_hint=room,
                )

            try:
                needed = len(wrap(_wrap_output_size_hint(entry)))
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key="AES_KEY_WRAP_KWP:wrap"):
                    return
            output_after_a_query(
                lambda: wrap(0),
                needed,
                operation="C_WrapKey",
                mechanism="CKM_AES_KEY_WRAP_KWP",
            )
        finally:
            if target:
                destroy_quietly(rs.raw, rs.sh, target)
            destroy_quietly(rs.raw, rs.sh, wrapping_key)
