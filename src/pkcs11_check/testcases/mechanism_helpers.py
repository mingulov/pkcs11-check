"""Shared helpers for mechanism-driven parametrized tests.

Provides parameter factories, key generators, and test data helpers
used by all test_mech_*.py files. Avoids duplicating logic across files.
"""

from __future__ import annotations

import ctypes
import os
from collections.abc import Callable, Mapping, Sequence
from ctypes import byref
from dataclasses import replace
from typing import Any

from pkcs11_check.core._durability_io import CounterPersistenceError
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.pack import (
    PackedMechanism,
    _mech_struct,
    attr_bytes,
    mech_bytes,
    mech_simple,
    mech_ulong,
)
from pkcs11_check.raw.pack_mechanisms import (
    mech_ccm,
    mech_chacha20,
    mech_chacha20_poly1305,
    mech_ctr,
    mech_eddsa,
    mech_gcm,
    mech_hash_sign_context,
    mech_oaep,
    mech_pbe,
    mech_pss,
    mech_rc2,
    mech_rc2_cbc,
    mech_rc2_mac_general,
    mech_rc5,
    mech_rc5_cbc,
    mech_rc5_mac_general,
    mech_salsa20,
    mech_salsa20_poly1305,
    mech_tls_mac,
)
from pkcs11_check.raw.recipes import (
    describe_call,
    describe_request,
    get_mechanism_info,
    pack_attrs,
    sign_multipart,
    sign_single,
    verify_multipart,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_OTP_COUNTER,
    CK_OTP_PARAM,
    CK_OTP_PARAMS,
    CK_VOID_PTR,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKF_GENERATE,
    CKF_GENERATE_KEY_PAIR,
    CKK_AES,
    CKK_CDMF,
    CKK_DES,
    CKK_DES2,
    CKK_DES3,
    CKK_EC,
    CKK_EC_EDWARDS,
    CKK_EC_MONTGOMERY,
    CKK_GENERIC_SECRET,
    CKK_IDEA,
    CKK_RSA,
    CKK_SEED,
    CKM,
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKM_AES_KEY_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_GOST28147_KEY_GEN,
    CKM_HOTP,
    CKM_PKCS5_PBKD2,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256_KEY_GEN,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases._gost_keys import KEY_FORMS, OTHER_TEMPLATE_RVS
from pkcs11_check.testcases._key_forms import (
    ask_in_a_form,
    gen_keypair,
    gen_secret_key,
    key_is_a_means,
    make_in_a_form,
)
from pkcs11_check.testcases._key_pairs import (
    KeyUse,
    gen_pqc_keypair,
    gen_rsa_keypair,
    with_usable_curve,
)
from pkcs11_check.testcases._usable_sizes import AES, SIZES, ask_for_aes_key
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import KeygenRecipe, MechConfig, ParamRecipe

# Optional types that may not exist in all PKCS#11 versions
_CKK_AES_XTS_VAL: int = -1
_CKM_AES_XTS_KEY_GEN_VAL: int = -1
try:
    from pkcs11_check.raw.types_std import CKK_AES_XTS  # noqa: E402

    _CKK_AES_XTS_VAL = int(CKK_AES_XTS)
except ImportError:
    pass
try:
    from pkcs11_check.raw.types_std import CKM_AES_XTS_KEY_GEN  # noqa: E402

    _CKM_AES_XTS_KEY_GEN_VAL = int(CKM_AES_XTS_KEY_GEN)
except ImportError:
    pass

# Fixed-length symmetric key types: CKA_VALUE_LEN must NOT be set.
FIXED_LENGTH_KEY_TYPES: frozenset[int] = frozenset(
    [int(CKK_DES), int(CKK_DES2), int(CKK_DES3), int(CKK_IDEA), int(CKK_CDMF), int(CKK_SEED)]
)

# EC key types that need CKA_EC_PARAMS
EC_KEY_TYPES: frozenset[int] = frozenset([int(CKK_EC), int(CKK_EC_EDWARDS), int(CKK_EC_MONTGOMERY)])

# Mechanisms whose CK_MECHANISM_INFO key-size range is expressed in bytes.
# Registry key_sizes are bits, so the selector converts these ranges to bits
# before comparing (OASIS PKCS#11 v3.2: AES key generation, ECB, CBC and
# XTS key generation all state byte ranges). Mechanisms absent here keep the
# legacy raw comparison (bits assumed); their units need independent checks
# before they may join this set.
_MECH_INFO_BYTES_UNIT: frozenset[int] = frozenset(
    [
        int(CKM_AES_KEY_GEN),
        int(CKM_AES_ECB),
        int(CKM_AES_CBC),
        *([_CKM_AES_XTS_KEY_GEN_VAL] if _CKM_AES_XTS_KEY_GEN_VAL != -1 else []),
    ]
)


def _byte_range_in_bits(mechanism: int, low: int, high: int) -> tuple[int, int] | None:
    """A range of CK_MECHANISM_INFO in bits, or None if it cannot be a range in bytes.

    A range without the size of any AES key, such as 128..256 from a module that counts bits,
    says nothing about the sizes the module takes. The test then runs without it.
    """
    bits = (low * 8, high * 8 if high else 0xFFFFFFFF)
    sizes = (256, 512) if mechanism == _CKM_AES_XTS_KEY_GEN_VAL else (128, 192, 256)
    return bits if any(bits[0] <= size <= bits[1] for size in sizes) else None


def _entry_bit_range(entry: MechEntry) -> tuple[int, int] | None:
    """Setup search interval in bits, or None when the unit is unknown.

    A zero ulMaxKeySize keeps the historical open-ended reading (matching
    pick_key_size). A missing bound contributes no constraint to setup.
    Keep those search defaults out of measured metadata.
    """
    if int(entry.mech_id) not in _MECH_INFO_BYTES_UNIT:
        return None
    return _byte_range_in_bits(int(entry.mech_id), entry.min_key_size or 0, entry.max_key_size or 0)


def _generator_bit_range(rs: Any, keygen_mech: int) -> tuple[int, int] | None:
    """Live generator key-size range in bits, or None when not knowable.

    None covers unknown units, an unreachable session/raw handle, and any
    info-query failure; callers fall back to the operation entry range. A
    refused or unreadable generator record never skips the test here --
    absence is handled downstream by _skip_if_keygen_mechanism_absent and
    the keygen-reject guards. Counter accounting failures are the one
    exception: they propagate so no provider call runs unrecorded.
    """
    if int(keygen_mech) not in _MECH_INFO_BYTES_UNIT:
        return None
    slot_id = getattr(rs, "slot_id", None)
    raw = getattr(rs, "raw", None)
    if slot_id is None or raw is None:
        return None
    try:
        info = get_mechanism_info(raw, slot_id, int(keygen_mech))
    except CounterPersistenceError:
        raise
    except Exception:  # noqa: BLE001 - any query failure means "unknown range"
        return None
    return _byte_range_in_bits(int(keygen_mech), info["min_key_size"], info["max_key_size"])


def _pick_generated_key_size(
    rs: Any, entry: MechEntry, config: MechConfig, keygen_mech: int
) -> int | None:
    """Pick registry bits for a generated setup key on the operation path.

    Where the operation range and the live generator range are both known
    (same unit table), the choice is constrained to their intersection so
    the request fits the route that will actually generate it. Disjoint
    known ranges skip as a setup constraint (not exercised): withholding
    the request is not a provider failure and claims no missing support.
    Unknown generator metadata falls back to the operation entry range.
    """
    import pytest

    if int(entry.mech_id) not in _MECH_INFO_BYTES_UNIT or int(keygen_mech) == int(entry.mech_id):
        return pick_key_size(entry, config)
    gen_range = _generator_bit_range(rs, int(keygen_mech))
    if gen_range is None:
        return pick_key_size(entry, config)
    op_range = _entry_bit_range(entry)
    if op_range is None:
        # Not a range in bytes: read it as bits, or leave the choice to the generator.
        op_range = (entry.min_key_size or 0, entry.max_key_size or 0xFFFFFFFF)
        if not any(op_range[0] <= size <= op_range[1] for size in config.key_sizes):
            op_range = (0, 0xFFFFFFFF)
    low = max(op_range[0], gen_range[0])
    high = min(op_range[1], gen_range[1])
    gen_name = MECHANISM_NAMES.get(int(keygen_mech), f"0x{int(keygen_mech):x}")
    if low > high:
        pytest.skip(
            f"{entry.mech_name}: no common key size between operation range "
            f"{op_range[0]}-{op_range[1]} bits and {gen_name} range "
            f"{gen_range[0]}-{gen_range[1]} bits (setup constraint; not exercised)"
        )
    for size in sorted(config.key_sizes):
        if low <= size <= high:
            return size
    if not config.key_sizes:
        # Open-ended registry (e.g. variable-length secrets): the caller
        # derives the request from the advertised range instead of skipping
        # advertised coverage.
        return pick_key_size(entry, config)
    # Overlapping intervals without a common discrete candidate: withholding
    # the request is a setup constraint, not a provider failure. Falling back
    # to the operation range here would request a size the generator never
    # advertised.
    pytest.skip(
        f"{entry.mech_name}: operation range {op_range[0]}-{op_range[1]} bits and "
        f"{gen_name} range {gen_range[0]}-{gen_range[1]} bits overlap but share "
        "no registry key size (setup constraint; not exercised)"
    )


def _fallback_generator_key_size(entry: MechEntry) -> int:
    """Whole-byte key size in bits for open-ended generator registries.

    Some variable-length secret-key generators intentionally leave registry
    sizes open-ended; the request then derives from the advertised range
    instead of self-skipping advertised coverage. GENERIC_SECRET limits are
    bits (v3.2 section 6.8.3) while its CKA_VALUE_LEN is bytes (Table 103);
    SHA256_KEY_GEN limits and length are both bytes (section 6.22.6). For
    these two, convert to bytes (minimum rounded up, maximum down), prefer
    32 bytes inside the interval, else take the nearer bound. A range with
    no whole-byte length skips as a setup constraint. A single measured
    limit constrains setup independently of the unconfirmed endpoint.
    """
    import pytest

    if int(entry.mech_id) == int(CKM_GENERIC_SECRET_KEY_GEN):
        scale = 1
    elif int(entry.mech_id) == int(CKM_SHA256_KEY_GEN):
        scale = 8
    else:
        scale = 0
    low, high = entry.min_key_size, entry.max_key_size
    if scale and high is None and low is not None:
        return max(32, -(-low * scale // 8)) * 8
    if scale and high is not None and high > 0 and (low is None or 0 < low <= high):
        min_bytes = -(-low * scale // 8) if low is not None else 1
        max_bytes = high * scale // 8
        if min_bytes > max_bytes:
            pytest.skip(
                f"{entry.mech_name}: no whole-byte CKA_VALUE_LEN within "
                f"advertised range {entry.min_key_size}-{entry.max_key_size} "
                "(setup constraint; not exercised)"
            )
        if min_bytes <= 32 <= max_bytes:
            return 256
        if max_bytes < 32:
            return max_bytes * 8
        return min_bytes * 8
    min_bits = (low or 0) * 8
    return max(256, min_bits)


_KEYGEN_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_KEYPAIR_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

# Default curve OIDs
_P256_OID: bytes | None = None
_ED25519_OID: bytes | None = None
_X25519_OID: bytes | None = None


def _mechanism_name_variants(mechanism: int) -> tuple[str, ...]:
    name = MECHANISM_NAMES.get(int(mechanism))
    if not name:
        return ()
    if name.startswith("CKM_"):
        return (name, name[4:])
    return (name,)


def _session_has_mechanism(rs: Any, mechanism: int) -> bool:
    has_mechanism = getattr(rs, "has_mechanism", None)
    if not callable(has_mechanism):
        return True
    variants = _mechanism_name_variants(mechanism)
    if not variants:
        return True
    return any(bool(has_mechanism(name)) for name in variants)


def _skip_if_keygen_mechanism_absent(rs: Any, keygen_mech: int, mech_name: str) -> None:
    if _session_has_mechanism(rs, keygen_mech):
        return
    import pytest

    display = MECHANISM_NAMES.get(int(keygen_mech), f"0x{int(keygen_mech):x}")
    if display.startswith("CKM_"):
        display = display[4:]
    pytest.skip(f"{mech_name}: {display} not supported")


def _xfail_if_keygen_runtime_reject(rv: int, mech_name: str) -> None:
    if not lists_refusal(rv, _KEYGEN_RUNTIME_REJECT_RVS):
        return
    from pkcs11_check.classification import classify

    classify(
        "not_operational",
        label=f"{mech_name}:keygen",
        operation="C_GenerateKey",
        actual=rv,
        summary=f"{mech_name} keygen rejected at runtime: {ckr_name(rv)}",
    )


def _pbkdf2_keygen_mechanism() -> Any:
    from pkcs11_check.raw.pack_mechanisms import mech_pbkdf2
    from pkcs11_check.raw.types_std import CKP_PKCS5_PBKD2_HMAC_SHA256

    return mech_pbkdf2(
        CKM_PKCS5_PBKD2,
        salt=b"pkcs11-check-test-salt",
        iterations=10000,
        prf=CKP_PKCS5_PBKD2_HMAC_SHA256,
        password=b"test-password",
    )


def _xfail_if_keypair_runtime_reject(
    exc: CkrAssertionError, mech_name: str, keygen_mech: int
) -> None:
    from pkcs11_check.classification import classify

    if not lists_refusal(exc.rv, _KEYPAIR_RUNTIME_REJECT_RVS):
        return
    classify(
        "not_operational",
        label=f"{mech_name}:keypair",
        operation="C_GenerateKeyPair",
        mechanism=ckm_name(keygen_mech),
        actual=exc.rv,
        summary=(
            f"C_GenerateKeyPair with {ckm_name(keygen_mech)} returned {ckr_name(exc.rv)}: "
            f"no key pair for {mech_name}"
        ),
    )


def _generate_keypair_or_xfail(
    rs: Any,
    entry: MechEntry,
    keygen_mech: int,
    generate: Callable[[Mapping[Any, Any]], tuple[int, int]],
    *,
    is_a_means: bool = False,
) -> tuple[int, int]:
    """``generate`` gets the attributes for both keys, besides their uses.

    ``is_a_means``: the test is not about the generation, so another form will do. A test may
    also say so for all its keys, with the mark ``key_is_a_means``.
    """
    _skip_if_keygen_mechanism_absent(rs, keygen_mech, entry.mech_name)
    usual = {CKA_TOKEN: False}
    try:
        if not (is_a_means or key_is_a_means()):
            return generate(usual)
        return make_in_a_form(
            lambda more: generate({**usual, **more}),
            usual,
            mechanism=int(keygen_mech),
            function="C_GenerateKeyPair",
            on_token=True,
        )
    except CkrAssertionError as exc:
        _xfail_if_keypair_runtime_reject(exc, entry.mech_name, keygen_mech)
        raise


def _get_curve_oids() -> tuple[bytes, bytes, bytes]:
    """Lazy-load curve OIDs (avoids import cost at module level)."""
    global _P256_OID, _ED25519_OID, _X25519_OID
    if _P256_OID is None:
        from pkcs11_check.raw.ec import encode_named_curve_parameters

        _P256_OID = encode_named_curve_parameters("secp256r1")
        _ED25519_OID = encode_named_curve_parameters("ed25519")
        _X25519_OID = encode_named_curve_parameters("x25519")
    assert _P256_OID is not None
    assert _ED25519_OID is not None
    assert _X25519_OID is not None
    return _P256_OID, _ED25519_OID, _X25519_OID


# ---------------------------------------------------------------------------
# Test Data
# ---------------------------------------------------------------------------


def test_plaintext(block_size: int | None = None, length: int = 32) -> bytes:
    """Generate test plaintext, block-aligned if needed."""
    data = os.urandom(length)
    if block_size and len(data) % block_size != 0:
        pad = block_size - (len(data) % block_size)
        data += b"\x00" * pad
    return data


# ---------------------------------------------------------------------------
# Mechanism Parameter Factories
# ---------------------------------------------------------------------------


def make_mech_param(entry: MechEntry) -> Any:
    """Create appropriate mechanism parameters for a MechEntry.

    Returns None for mechanisms that don't need params,
    a PackedMechanism for those that do, or the string "SKIP"
    if params cannot be built generically for this mechanism.

    Delegates to build_test_params() using the entry's param_recipe.
    """
    config = entry.config
    if config is None or not config.param_required:
        return None
    return build_test_params(entry.mech_id, config.param_recipe)


# ---------------------------------------------------------------------------
# Recipe-based Parameter Builder
# ---------------------------------------------------------------------------


def _resolve_const(name: str) -> int:
    """Resolve a CKM_*/CKG_* constant name to its integer value."""
    from pkcs11_check.raw import types_std

    val = getattr(types_std, name, None)
    if val is not None:
        return int(val)
    raise ValueError(f"Unknown constant: {name}")


def mech_otp(mechanism: int, given: Sequence[tuple[int, bytes]]) -> PackedMechanism:
    """A CK_OTP_PARAMS with these entries (type and value)."""
    keepalive: list[Any] = []
    entries = (CK_OTP_PARAM * len(given))()
    for entry, (kind, value) in zip(entries, given, strict=True):
        data = (ctypes.c_ubyte * len(value)).from_buffer_copy(value)
        keepalive.append(data)
        entry.type = kind
        entry.pValue, entry.ulValueLen = ctypes.cast(data, CK_VOID_PTR), len(value)
    keepalive.append(entries)
    params = CK_OTP_PARAMS()
    if given:
        params.pParams = ctypes.cast(entries, CK_VOID_PTR)
    params.ulCount = len(given)
    return _mech_struct(mechanism, params, "mech_otp", keepalive)


def build_test_params(mech_id: int, recipe: ParamRecipe) -> Any:
    """Build mechanism parameters from a ParamRecipe.

    Returns None for "none" style, a PackedMechanism for concrete styles,
    or the string "SKIP" if the recipe needs runtime data (ECDH peer key, etc.)
    """
    style = recipe.style
    d = recipe.defaults

    if style == "none":
        return None
    elif style == "iv":
        iv_len = d.get("iv_len", 16)
        return mech_bytes(CKM(mech_id), os.urandom(iv_len))
    elif style == "gcm":
        return mech_gcm(
            CKM(mech_id),
            iv=os.urandom(d.get("iv_len", 12)),
            tag_bits=d.get("tag_bits", 128),
        )
    elif style == "ccm":
        return mech_ccm(
            CKM(mech_id),
            nonce=os.urandom(d.get("nonce_len", 12)),
            data_len=d.get("data_len", 32),
            mac_len=d.get("mac_len", 16),
        )
    elif style == "ctr":
        return mech_ctr(CKM(mech_id), bits=d.get("counter_bits", 128))
    elif style == "pss":
        return mech_pss(
            CKM(mech_id),
            hash_mech=_resolve_const(d.get("hash_mech", "CKM_SHA256")),
            mgf=_resolve_const(d.get("mgf", "CKG_MGF1_SHA256")),
            salt_len=d.get("salt_len", 32),
        )
    elif style == "oaep":
        return mech_oaep(
            CKM(mech_id),
            hash_mech=_resolve_const(d.get("hash_mech", "CKM_SHA256")),
            mgf=_resolve_const(d.get("mgf", "CKG_MGF1_SHA256")),
        )
    elif style == "hash_sign_context":
        return mech_hash_sign_context(
            CKM(mech_id),
            hash_mech=_resolve_const(d.get("hash_mech", "CKM_SHA256")),
        )
    elif style == "chacha20":
        nonce = os.urandom(12)
        return mech_chacha20(CKM(mech_id), nonce=nonce)
    elif style == "chacha20_poly1305":
        nonce = os.urandom(12)
        return mech_chacha20_poly1305(CKM(mech_id), nonce=nonce)
    elif style == "salsa20":
        nonce = os.urandom(d.get("nonce_len", 8))
        return mech_salsa20(CKM(mech_id), nonce=nonce, counter=d.get("counter", 0))
    elif style == "salsa20_poly1305":
        nonce = os.urandom(d.get("nonce_len", 8))
        aad = os.urandom(d.get("aad_len", 0)) if d.get("aad_len", 0) else None
        return mech_salsa20_poly1305(CKM(mech_id), nonce=nonce, aad=aad)
    elif style == "rc2":
        effective_bits = d.get("effective_bits", 128)
        return mech_rc2(CKM(mech_id), effective_bits=effective_bits)
    elif style == "rc2_cbc":
        effective_bits = d.get("effective_bits", 128)
        iv = os.urandom(8)
        return mech_rc2_cbc(CKM(mech_id), effective_bits=effective_bits, iv=iv)
    elif style == "rc2_mac_general":
        effective_bits = d.get("effective_bits", 128)
        mac_len = d.get("mac_len", 8)
        return mech_rc2_mac_general(CKM(mech_id), effective_bits=effective_bits, mac_len=mac_len)
    elif style == "rc5":
        return mech_rc5(
            CKM(mech_id),
            word_bits=d.get("word_bits", 32),
            rounds=d.get("rounds", 12),
        )
    elif style == "rc5_cbc":
        return mech_rc5_cbc(
            CKM(mech_id),
            word_bits=d.get("word_bits", 32),
            rounds=d.get("rounds", 12),
            iv=os.urandom((d.get("word_bits", 32) * 2 + 7) // 8),
        )
    elif style == "rc5_mac_general":
        return mech_rc5_mac_general(
            CKM(mech_id),
            word_bits=d.get("word_bits", 32),
            rounds=d.get("rounds", 12),
            mac_len=d.get("mac_len", 8),
        )
    elif style == "eddsa":
        return mech_eddsa(CKM(mech_id))
    elif style == "xedds":
        # CK_XEDDSA_PARAMS is one CK_ULONG hash identifier; zero is not a
        # defined value (OS v3.2 section 6.3.16, Table 76), so the recipe
        # default names an explicit hash instead of leaving NULL/zero.
        return mech_ulong(CKM(mech_id), _resolve_const(d.get("hash_mech", "CKM_SHA512")))
    elif style == "mac_general":
        mac_len = d.get("mac_len", 8)
        return mech_ulong(CKM(mech_id), mac_len)
    elif style == "t_bits":
        # SHA-512/t: CK_MAC_GENERAL_PARAMS holds t in bits, not an output length.
        return mech_ulong(CKM(mech_id), d["t_bits"])
    elif style == "bytes":
        # A fixed small structure, e.g. CK_VERSION or a WTLS version byte.
        return mech_bytes(CKM(mech_id), d["value"])
    elif style == "otp":
        # HOTP works with "the current internal counter, or a provided counter".
        return mech_otp(mech_id, [(CK_OTP_COUNTER, bytes(8))] if mech_id == CKM_HOTP else [])
    elif style == "tls_mac":
        return mech_tls_mac(
            CKM(mech_id),
            _resolve_const(d["prf_hash"]),
            d["mac_len"],
            1,  # server
        )
    elif style == "pbe":
        password = b"test1234"
        salt = os.urandom(8)
        iteration = d.get("iteration", 1000)
        return mech_pbe(CKM(mech_id), password=password, salt=salt, iteration=iteration)
    elif style in ("ecdh", "hkdf", "string_data", "pbkdf2", "tls", "sp800_108"):
        return "SKIP"  # Needs runtime data
    # Unknown style
    return "SKIP"


def run_legacy_null_parameter_sequence(
    raw: Any,
    session: int,
    sign_key: int,
    verify_key: int,
    mechanism: CKM | int,
    chain: str,
) -> dict[str, Any]:
    """Run a preserved registry sequence with an intentionally NULL parameter.

    This family-neutral runner only dispatches existing raw recipes and returns their
    effects. The owning testcase supplies key lifecycle, trace interpretation, and
    classification; provider exceptions are intentionally allowed to propagate.
    """
    progress: list[dict[str, Any]] = []

    def _remember(exc: CkrAssertionError) -> None:
        # Preserve the original typed provider exception while making the
        # completed prefix available to the caller.  In particular, a later
        # multipart refusal must not erase an earlier successful malformed
        # one-shot Sign.
        setattr(exc, "_pkcs11_legacy_progress", list(progress))

    def _verify_rv(phase: str, verified: bool) -> int | None:
        # verify_single/verify_multipart return False for two distinct CK_RVs.
        # Never describe that effect as CKR_OK; the wrapper enables the raw
        # trace, while an untraced fake leaves the RV explicitly unknown.
        entries = getattr(raw, "rv_trace", [])
        if entries and entries[-1].get("fn") == phase:
            rv = entries[-1].get("rv")
            return int(rv) if rv is not None else None
        return int(CKR_OK) if verified else None

    if chain == "roundtrip-44":
        data = b"hello pkcs11 sign test" * 2
        try:
            signature = sign_single(raw, session, sign_key, mechanism, data)
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {"phase": "C_Sign", "effect": "completed", "rv": int(CKR_OK), "signature": signature}
        )
        try:
            verified = verify_single(raw, session, verify_key, mechanism, data, signature)
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {
                "phase": "C_Verify",
                "effect": "completed",
                "rv": _verify_rv("C_Verify", verified),
                "verified": verified,
            }
        )
        return {"payload": data, "signature": signature, "verify": verified, "events": progress}
    if chain == "tamper-25":
        data = b"original data for signing"
        changed = b"tampered data XXXXXXXXXXX"
        try:
            signature = sign_single(raw, session, sign_key, mechanism, data)
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {"phase": "C_Sign", "effect": "completed", "rv": int(CKR_OK), "signature": signature}
        )
        try:
            verified = verify_single(raw, session, verify_key, mechanism, changed, signature)
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {
                "phase": "C_Verify",
                "effect": "completed",
                "rv": _verify_rv("C_Verify", verified),
                "verified": verified,
            }
        )
        return {
            "payload": data,
            "verify_payload": changed,
            "signature": signature,
            "verify": verified,
            "events": progress,
        }
    if chain == "multipart-136":
        data = b"multipart signing test input data " * 4
        chunk_size = len(data) // 4
        chunks = [
            data[:chunk_size],
            data[chunk_size : 2 * chunk_size],
            data[2 * chunk_size : 3 * chunk_size],
            data[3 * chunk_size :],
        ]
        try:
            signature = sign_multipart(raw, session, sign_key, mechanism, chunks)
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {
                "phase": "C_SignFinal",
                "effect": "completed",
                "rv": int(CKR_OK),
                "signature": signature,
            }
        )
        try:
            verified = verify_multipart(raw, session, verify_key, mechanism, chunks, signature)
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {
                "phase": "C_VerifyFinal",
                "effect": "completed",
                "rv": _verify_rv("C_VerifyFinal", verified),
                "verified": verified,
            }
        )
        return {
            "payload": data,
            "chunks": chunks,
            "signature": signature,
            "verify": verified,
            "events": progress,
        }
    if chain == "streaming-96":
        data = b"multipart sign equivalence test " * 3
        chunk_size = len(data) // 3
        chunks = [data[:chunk_size], data[chunk_size : 2 * chunk_size], data[2 * chunk_size :]]
        try:
            single_signature = sign_single(raw, session, sign_key, mechanism, data)
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {
                "phase": "C_Sign",
                "effect": "completed",
                "rv": int(CKR_OK),
                "signature": single_signature,
            }
        )
        try:
            multipart_signature = sign_multipart(raw, session, sign_key, mechanism, chunks)
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {
                "phase": "C_SignFinal",
                "effect": "completed",
                "rv": int(CKR_OK),
                "signature": multipart_signature,
            }
        )
        try:
            single_verify = verify_multipart(
                raw, session, verify_key, mechanism, [data], single_signature
            )
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {
                "phase": "C_VerifyFinal",
                "effect": "completed",
                "rv": _verify_rv("C_VerifyFinal", single_verify),
                "verified": single_verify,
            }
        )
        try:
            multipart_verify = verify_multipart(
                raw, session, verify_key, mechanism, chunks, multipart_signature
            )
        except CkrAssertionError as exc:
            _remember(exc)
            raise
        progress.append(
            {
                "phase": "C_VerifyFinal",
                "effect": "completed",
                "rv": _verify_rv("C_VerifyFinal", multipart_verify),
                "verified": multipart_verify,
            }
        )
        return {
            "payload": data,
            "chunks": chunks,
            "single_signature": single_signature,
            "multipart_signature": multipart_signature,
            "single_verify": single_verify,
            "multipart_verify": multipart_verify,
            "events": progress,
        }
    raise ValueError(f"unknown legacy NULL-parameter chain: {chain!r}")


# ---------------------------------------------------------------------------
# Key Size Helpers
# ---------------------------------------------------------------------------


def pick_key_size(entry: MechEntry, config: MechConfig) -> int | None:
    """Pick a key size (bits) within the module's reported range.

    Returns None for fixed-length key types (DES/SEED), curve-based or
    parameter-set types with no bit sizes defined, or when no registry
    size fits the module's reported range.

    Registry sizes are bits; ranges listed in _MECH_INFO_BYTES_UNIT are
    converted to bits before comparing. All other mechanisms keep the
    legacy raw comparison.
    """
    if config.key_type is not None and int(config.key_type) in FIXED_LENGTH_KEY_TYPES:
        return None
    if not config.key_sizes:
        return None
    bit_range = _entry_bit_range(entry)
    if bit_range is not None:
        min_size, max_size = bit_range
    else:
        min_size = entry.min_key_size or 0
        max_size = entry.max_key_size or 0xFFFFFFFF
    for size in sorted(config.key_sizes):
        if min_size <= size <= max_size:
            return size
    # Fallback: use first registry size even if out of module range
    return config.key_sizes[0]


def needs_domain_params(config: MechConfig) -> bool:
    """Return True if this mechanism requires external domain parameters (DSA/DH/KEA/GOSTR)."""
    try:
        from pkcs11_check.raw.types_std import (
            CKK_DH,
            CKK_DSA,
            CKK_GOSTR3410,
            CKK_KEA,
            CKK_X9_42_DH,
        )

        domain_param_types: frozenset[int] = frozenset(
            [int(CKK_DSA), int(CKK_DH), int(CKK_X9_42_DH), int(CKK_KEA), int(CKK_GOSTR3410)]
        )
    except ImportError:
        return False
    return config.key_type is not None and int(config.key_type) in domain_param_types


# ---------------------------------------------------------------------------
# Symmetric Key Generation
# ---------------------------------------------------------------------------


def _generates_own_key(entry: MechEntry, config: MechConfig) -> bool:
    """True when the mechanism in ``entry`` is the generator of its own key."""
    if config.keygen_mech is not None:
        return int(config.keygen_mech) == int(entry.mech_id)
    return not config.expected_flags or bool(config.expected_flags & CKF_GENERATE)


def skip_if_judged_with_the_generator(rs: Any, entry: MechEntry, config: MechConfig) -> None:
    """Skip a property of generated keys for a mechanism that generates none.

    A module may set a generate flag for a mechanism such as CKM_ECDSA. The key then comes from
    the generator of the registry, and one fault of that would count for each such mechanism.
    """
    import pytest

    maker = config.keygen_mech
    if maker is None or _generates_own_key(entry, config) or not _session_has_mechanism(rs, maker):
        return
    # The generator has a case only if it has its flag.
    flag = CKF_GENERATE_KEY_PAIR if config.is_keypair else CKF_GENERATE
    if not rs.has_mechanism_flag(ckm_name(maker), flag):
        return
    pytest.skip(f"{entry.mech_name}: its keys come from {ckm_name(maker)}, which has a case here")


def gen_symmetric_key(
    rs: Any,
    entry: MechEntry,
    config: MechConfig,
    *,
    extra_attrs: dict[int, Any] | None = None,
) -> int:
    """Generate a symmetric (secret) key for the mechanism in ``entry``.

    A key generation mechanism generates its own key. Every other mechanism takes the
    key from the registry's generator: the mechanism under test is not a generator.
    Handles both fixed-length (DES, SEED) and variable-length (AES, Camellia)
    key types. Returns the key handle. Asserts CKR_OK.

    Raises pytest.skip if key size cannot be determined.
    """
    if not _generates_own_key(entry, config):
        handle_value, private = generate_key_from_recipe(rs, entry, config, extra_attrs=extra_attrs)
        assert private is None, f"{entry.mech_name}: setup needs a secret key"
        return handle_value

    given = extra_attrs or {}

    def ask(more: Mapping[Any, Any]) -> tuple[int, int]:
        return ask_for_symmetric_key(rs, entry, config, extra_attrs={**given, **more})

    if key_is_a_means():
        usual = {CKA_TOKEN: False, **given}
        rv, handle_value = ask_in_a_form(ask, usual, mechanism=int(entry.mech_id))
    else:
        rv, handle_value = ask({})
    _xfail_if_keygen_runtime_reject(rv, entry.mech_name)
    expect_rv(rv, CKR_OK, context=entry.mech_name, operation="C_GenerateKey")
    return handle_value


def ask_for_symmetric_key(
    rs: Any,
    entry: MechEntry,
    config: MechConfig,
    *,
    extra_attrs: dict[int, Any] | None = None,
) -> tuple[int, int]:
    """Send C_GenerateKey for the generator in ``entry``: its answer and the handle."""
    key_type = config.key_type
    is_fixed = config.keygen_recipe.style == "fixed_length" or (
        key_type is not None and int(key_type) in FIXED_LENGTH_KEY_TYPES
    )

    attrs: dict[int, Any] = {CKA_TOKEN: False}
    if key_type is not None:
        attrs[CKA_KEY_TYPE] = key_type
    if extra_attrs:
        attrs.update(extra_attrs)

    key_size: int | None = None
    if not is_fixed:
        key_size = pick_key_size(entry, config) or _fallback_generator_key_size(entry)

    import pytest

    if int(entry.mech_id) == int(CKM_PKCS5_PBKD2):
        mech = _pbkdf2_keygen_mechanism()
    elif config.param_required:
        mech_param_result = make_mech_param(entry)
        if mech_param_result == "SKIP":
            pytest.skip(f"{entry.mech_name} requires runtime parameters for keygen")
        mech = (
            mech_param_result if mech_param_result is not None else mech_simple(CKM(entry.mech_id))
        )
    else:
        mech = mech_simple(CKM(entry.mech_id))
    _skip_if_keygen_mechanism_absent(rs, int(entry.mech_id), entry.mech_name)
    return _generate_key(rs, int(entry.mech_id), mech, attrs, key_size, config.key_sizes)


def _generate_key(
    rs: Any,
    generator: int,
    mech: PackedMechanism,
    attrs: dict[int, Any],
    bits: int | None,
    sizes: tuple[int, ...],
) -> tuple[int, int]:
    """C_GenerateKey: its answer and the handle.

    A GOST key is asked for with each of its templates until the module takes one.
    An AES key has another size than ``bits`` if the token does not make that one and the
    mechanism takes more than one of ``sizes``.
    """
    from pkcs11_check.raw.pack import attr_ulong

    if generator == int(CKM_GOST28147_KEY_GEN):
        answers = []
        for form in KEY_FORMS:
            answers.append(_ask_for_key(rs, mech, pack_attrs({**form, **attrs})))
            if answers[-1][0] not in OTHER_TEMPLATE_RVS:
                return answers[-1]
        return answers[0]
    packed = pack_attrs(attrs, skip=None if bits is None else {CKA_VALUE_LEN})
    if bits in SIZES[AES] and generator == int(CKM_AES_KEY_GEN) and len(sizes) > 1:
        assert bits is not None
        return ask_for_aes_key(rs.raw, rs.sh, bits, *packed)
    if bits is not None:
        packed = [attr_ulong(CKA_VALUE_LEN, bits // 8), *packed]
    return _ask_for_key(rs, mech, packed)


def _ask_for_key(rs: Any, mech: PackedMechanism, packed: list[Any]) -> tuple[int, int]:
    from pkcs11_check.raw.pack import template
    from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE

    tmpl = template(*packed)
    handle = CK_OBJECT_HANDLE(0)
    rv = rs.raw.C_GenerateKey(rs.sh, mech.byref(), tmpl.ptr, tmpl.count, byref(handle))
    return int(rv), handle.value


# ---------------------------------------------------------------------------
# Asymmetric Key Generation
# ---------------------------------------------------------------------------


def gen_keypair_for_mech(
    rs: Any,
    entry: MechEntry,
    config: MechConfig,
    *,
    needs: KeyUse | None = None,
) -> tuple[int, int]:
    """Generate an asymmetric key pair for the given mechanism.

    Returns (pub_handle, priv_handle). Calls pytest.skip for
    unsupported key types or domain-param mechanisms.
    Uses sensible defaults for key usage flags (sign/verify, encrypt/decrypt).
    ``needs``: the only use the test needs, see ``_key_pairs``.
    """
    import pytest

    if config.key_type is None:
        pytest.skip(f"{entry.mech_name}: no key_type in registry config")

    if needs_domain_params(config):
        pytest.skip(
            f"{entry.mech_name}: requires external domain parameters "
            "(DSA/DH/GOSTR/KEA -- not covered by this test)"
        )

    kt = int(config.key_type)

    if kt == int(CKK_RSA):
        key_size = pick_key_size(entry, config) or 2048
        keygen_mech = (
            int(config.keygen_mech)
            if config.keygen_mech is not None
            else int(CKM_RSA_PKCS_KEY_PAIR_GEN)
        )
        return _generate_keypair_or_xfail(
            rs,
            entry,
            keygen_mech,
            lambda place: gen_rsa_keypair(
                rs.raw,
                rs.sh,
                key_size,
                needs,
                public_attrs={CKA_VERIFY: True, CKA_ENCRYPT: True, **place},
                private_attrs={CKA_SIGN: True, CKA_DECRYPT: True, **place},
                mechanism=CKM(keygen_mech),
            ),
            is_a_means=needs is not None,
        )

    if kt in EC_KEY_TYPES:
        p256_oid, ed25519_oid, x25519_oid = _get_curve_oids()
        if kt == int(CKK_EC_EDWARDS):
            curve_oid = ed25519_oid
        elif kt == int(CKK_EC_MONTGOMERY):
            curve_oid = x25519_oid
        else:
            curve_oid = p256_oid
        # Use the keygen mechanism from the registry: Weierstrass uses
        # CKM_EC_KEY_PAIR_GEN, Edwards uses CKM_EC_EDWARDS_KEY_PAIR_GEN,
        # Montgomery uses CKM_EC_MONTGOMERY_KEY_PAIR_GEN.
        keygen_mech = (
            int(config.keygen_mech) if config.keygen_mech is not None else int(CKM_EC_KEY_PAIR_GEN)
        )

        def usable(place: Mapping[Any, Any]) -> tuple[int, int]:
            verifies, signs = {CKA_VERIFY: True, **place}, {CKA_SIGN: True, **place}
            if kt == int(CKK_EC_MONTGOMERY):  # these curves are for ECDH only
                verifies, signs = {**place}, {CKA_DERIVE: True, **place}

            def generate(oid: bytes) -> tuple[int, int]:
                return gen_keypair(
                    rs.raw,
                    rs.sh,
                    keygen_mech,
                    pub_base=[attr_bytes(CKA_EC_PARAMS, oid)],
                    priv_base=[],
                    public_attrs=verifies,
                    private_attrs=signs,
                    pub_skip={int(CKA_EC_PARAMS)},
                )

            if curve_oid != p256_oid:
                return generate(curve_oid)
            asked = describe_request(verifies, signs)
            return with_usable_curve(rs.raw, rs.sh, generate, asked)

        return _generate_keypair_or_xfail(
            rs, entry, keygen_mech, usable, is_a_means=needs is not None
        )

    # PQC key types
    try:
        from pkcs11_check.raw.types_std import (
            CKK_ML_DSA,
            CKK_ML_KEM,
            CKK_SLH_DSA,
            CKM_ML_DSA_KEY_PAIR_GEN,
            CKM_ML_KEM_KEY_PAIR_GEN,
            CKM_SLH_DSA_KEY_PAIR_GEN,
            CKP_ML_DSA_65,
            CKP_ML_KEM_768,
            CKP_SLH_DSA_SHA2_128S,
        )

        if kt == int(CKK_ML_KEM):
            keygen_mech = (
                int(config.keygen_mech)
                if config.keygen_mech is not None
                else int(CKM_ML_KEM_KEY_PAIR_GEN)
            )
            return _generate_keypair_or_xfail(
                rs,
                entry,
                keygen_mech,
                lambda place: gen_pqc_keypair(
                    rs.raw, rs.sh, keygen_mech, CKP_ML_KEM_768, place, place
                ),
                is_a_means=needs is not None,
            )
        if kt == int(CKK_ML_DSA):
            keygen_mech = (
                int(config.keygen_mech)
                if config.keygen_mech is not None
                else int(CKM_ML_DSA_KEY_PAIR_GEN)
            )
            return _generate_keypair_or_xfail(
                rs,
                entry,
                keygen_mech,
                lambda place: gen_pqc_keypair(
                    rs.raw,
                    rs.sh,
                    keygen_mech,
                    CKP_ML_DSA_65,
                    {CKA_VERIFY: True, **place},
                    {CKA_SIGN: True, **place},
                ),
                is_a_means=needs is not None,
            )
        if kt == int(CKK_SLH_DSA):
            keygen_mech = (
                int(config.keygen_mech)
                if config.keygen_mech is not None
                else int(CKM_SLH_DSA_KEY_PAIR_GEN)
            )
            return _generate_keypair_or_xfail(
                rs,
                entry,
                keygen_mech,
                lambda place: gen_pqc_keypair(
                    rs.raw,
                    rs.sh,
                    keygen_mech,
                    CKP_SLH_DSA_SHA2_128S,
                    {CKA_VERIFY: True, **place},
                    {CKA_SIGN: True, **place},
                ),
                is_a_means=needs is not None,
            )
    except ImportError:
        pass

    pytest.skip(
        f"{entry.mech_name}: keypair generation for key type {config.key_type!r} not yet covered"
    )


# ---------------------------------------------------------------------------
# Test Plaintext
# ---------------------------------------------------------------------------


def get_test_plaintext_bytes() -> bytes:
    """Return 32 bytes of fixed test plaintext for encrypt/sign tests."""
    return b"\xab\xcd\xef\x01" * 8


# ---------------------------------------------------------------------------
# Encrypt Key Generation
# ---------------------------------------------------------------------------


def generate_key_from_recipe(
    rs: Any,
    entry: MechEntry,
    config: MechConfig,
    *,
    extra_attrs: dict[int, Any] | None = None,
    needs: KeyUse | None = None,
) -> tuple[int, int | None]:
    """Generate key(s) using KeygenRecipe style dispatch.

    Returns (key_or_pub, priv_or_None).
    For symmetric/fixed_length/generic: (key_handle, None).
    For asymmetric (rsa/ec/ec_edwards/ec_montgomery/pqc): (pub_handle, priv_handle).

    Raises pytest.skip for:
    - DSA/DH styles (require external domain parameters)
    - Unknown styles
    - Missing keygen_mech for symmetric styles
    """
    import pytest

    recipe: KeygenRecipe = config.keygen_recipe
    style = recipe.style

    if style in ("dsa", "dh"):
        pytest.skip(f"{entry.mech_name}: {style} requires external domain parameters")

    if style in ("symmetric", "fixed_length", "generic"):
        if config.key_type is None:
            pytest.skip(f"{entry.mech_name}: no key_type in registry config")
        kt = int(config.key_type)

        keygen_mech = config.keygen_mech
        if keygen_mech is None:
            if kt == int(CKK_AES):
                keygen_mech = int(CKM_AES_KEY_GEN)
            else:
                keygen_mech = int(CKM_GENERIC_SECRET_KEY_GEN)

        is_fixed = style == "fixed_length" or kt in FIXED_LENGTH_KEY_TYPES

        # CKM_GENERIC_SECRET_KEY_GEN only produces CKK_GENERIC_SECRET keys.
        # Module-specific HMAC key types (e.g. CKK_SHA256_HMAC) are correct for
        # import/KAT operations but incompatible with this keygen mechanism --
        # passing them in the template causes CKR_TEMPLATE_INCONSISTENT.
        actual_key_type: Any = config.key_type
        if int(keygen_mech) == int(CKM_GENERIC_SECRET_KEY_GEN):
            actual_key_type = CKK_GENERIC_SECRET

        attrs: dict[int, Any] = {CKA_TOKEN: False, CKA_KEY_TYPE: actual_key_type}
        if extra_attrs:
            attrs.update(extra_attrs)

        key_size: int | None = None
        if not is_fixed:
            # The operation entry range constrains the choice; where the
            # generator range is also known it is intersected, and disjoint
            # known ranges skip as a setup constraint (not exercised).
            key_size = _pick_generated_key_size(rs, entry, config, int(keygen_mech))
            if key_size is None:
                if style in ("symmetric", "generic"):
                    # Use at least the module's reported minimum key size.
                    # entry.min_key_size is in bytes (from CK_MECHANISM_INFO.ulMinKeySize);
                    # convert to bits and take the max with 256 as a floor.
                    min_bits = (entry.min_key_size or 0) * 8
                    key_size = max(256, min_bits)
                else:
                    pytest.skip(f"{entry.mech_name}: no usable key size in registry")

        if keygen_mech == CKM_PKCS5_PBKD2:
            mech = _pbkdf2_keygen_mechanism()
        else:
            mech = mech_simple(CKM(keygen_mech))
        _skip_if_keygen_mechanism_absent(rs, int(keygen_mech), entry.mech_name)

        def make(more: Mapping[Any, Any]) -> int:
            wanted = {**attrs, **more}
            length = {} if key_size is None else {CKA_VALUE_LEN: key_size // 8}
            request = describe_call("C_GenerateKey", mech, {**length, **wanted})
            rv, key = _generate_key(rs, int(keygen_mech), mech, wanted, key_size, config.key_sizes)
            expect_rv(
                rv,
                CKR_OK,
                context=entry.mech_name,
                operation="C_GenerateKey",
                request=request,
                details=mech.describe(),
            )
            return key

        try:
            if needs is None and not key_is_a_means():
                return make({}), None
            return make_in_a_form(make, attrs, mechanism=int(keygen_mech), on_token=True), None
        except CkrAssertionError as exc:
            _xfail_if_keygen_runtime_reject(exc.rv, entry.mech_name)
            raise

    if style in ("rsa", "ec", "ec_edwards", "ec_montgomery", "pqc"):
        pub, priv = gen_keypair_for_mech(rs, entry, config, needs=needs)
        return pub, priv

    pytest.skip(f"{entry.mech_name}: unknown keygen_recipe style {style!r}")
    return 0, None  # unreachable


def generate_key_for_encrypt(
    rs: Any,
    entry: MechEntry,
    config: MechConfig,
) -> tuple[int, int | None]:
    """Generate a key suitable for encrypt+decrypt operations.

    Returns (encrypt_key_or_pub, decrypt_key_or_priv).
    For symmetric: both are the same handle, second value is None.
    For asymmetric (RSA): (pub_handle, priv_handle).
    """
    import pytest

    if config.key_type is None:
        pytest.skip(f"{entry.mech_name}: no key_type in registry config")

    kt = int(config.key_type)

    # AES-XTS needs a special double-length key via its own keygen mechanism
    if _CKK_AES_XTS_VAL != -1 and kt == _CKK_AES_XTS_VAL:
        keygen = config.keygen_mech or (
            _CKM_AES_XTS_KEY_GEN_VAL if _CKM_AES_XTS_KEY_GEN_VAL != -1 else None
        )
        if keygen is None:
            pytest.skip(f"{entry.mech_name}: no keygen_mech for AES-XTS")
        xts_key_size = pick_key_size(entry, config)
        if xts_key_size is None:
            pytest.skip(f"{entry.mech_name}: no usable key size")
        attrs: dict[int, Any] = {
            CKA_ENCRYPT: True,
            CKA_DECRYPT: True,
            CKA_TOKEN: False,
            CKA_KEY_TYPE: config.key_type,
            CKA_VALUE_LEN: xts_key_size // 8,
        }
        _skip_if_keygen_mechanism_absent(rs, int(keygen), entry.mech_name)
        try:
            return gen_secret_key(rs.raw, rs.sh, CKM(keygen), attrs, context=entry.mech_name), None
        except CkrAssertionError as exc:
            _xfail_if_keygen_runtime_reject(exc.rv, entry.mech_name)
            raise

    # Delegate all other styles to generate_key_from_recipe
    encrypt_attrs: dict[int, Any] = {CKA_ENCRYPT: True, CKA_DECRYPT: True}
    return generate_key_from_recipe(
        rs, entry, config, extra_attrs=encrypt_attrs, needs=KeyUse.DECRYPT
    )


# ---------------------------------------------------------------------------
# Sign Key Generation
# ---------------------------------------------------------------------------


def generate_key_for_sign(
    rs: Any,
    entry: MechEntry,
    config: MechConfig,
) -> tuple[int, int | None]:
    """Generate key(s) for sign/verify.

    Returns (sign_key, verify_key).
    For symmetric: same handle; verify_key is None.
    For asymmetric: (priv_handle, pub_handle).
    """
    import pytest

    if config.key_type is None:
        pytest.skip(f"{entry.mech_name}: no key_type in registry config")

    sign_attrs: dict[int, Any] = {CKA_SIGN: True, CKA_VERIFY: True}
    pub, priv = generate_key_from_recipe(
        rs, entry, config, extra_attrs=sign_attrs, needs=KeyUse.SIGN
    )

    if priv is not None:
        # Asymmetric: sign with private, verify with public
        return priv, pub

    return pub, None


# ---------------------------------------------------------------------------
# Vector-based Parameter Builder
# ---------------------------------------------------------------------------


def build_params_from_vector(mech_id: int, recipe: ParamRecipe, vec: dict[str, Any]) -> Any:
    """Build mechanism parameters from a KAT vector entry.

    Reads the ``params`` sub-dict from *vec* and constructs the PKCS#11
    mechanism parameter struct using values from the vector rather than
    random data.  When a required field is absent from the vector params,
    the function falls back to ``build_test_params`` (random generation).

    Styles handled:
        ``"none"``   -- returns None regardless of vector contents.
        ``"iv"``     -- uses ``params["iv_hex"]`` decoded to bytes.
        ``"gcm"``    -- uses ``iv_hex``, ``aad_hex`` (optional), ``tag_bits``.
        ``"ctr"``    -- uses ``params["iv_hex"]`` as the 16-byte counter block.
        ``"ccm"``    -- uses ``iv_hex`` (nonce), ``aad_hex``, ``tag_bits``, ``data_len``.
        ``"pss"``    -- uses ``params["hash_mech_hex"]`` as CKM constant name.
        ``"oaep"``   -- uses ``params["hash_mech_hex"]`` as CKM constant name.
        ``"rc2"``    -- uses ``params["effective_bits"]``.
        ``"rc2_cbc"`` -- uses ``effective_bits`` and ``iv_hex``.
        ``"rc2_mac_general"`` -- uses ``effective_bits`` and ``mac_len``.
        ``"rc5"``    -- uses ``word_bits`` and ``rounds``.
        ``"rc5_cbc"`` -- uses ``word_bits``, ``rounds``, and ``iv_hex``.
        ``"rc5_mac_general"`` -- uses ``word_bits``, ``rounds``, and ``mac_len``.

    For all other styles the function delegates to ``build_test_params``.

    Returns the same types as ``build_test_params``: None, a PackedMechanism,
    or the string ``"SKIP"`` for runtime-data recipes.
    """
    style = recipe.style
    vp: dict[str, Any] = vec.get("params", {})
    d = recipe.defaults

    if style == "none":
        return None

    if style == "iv":
        iv_hex: str | None = vp.get("iv_hex")
        if iv_hex is None:
            return build_test_params(mech_id, recipe)
        return mech_bytes(CKM(mech_id), bytes.fromhex(iv_hex))

    if style == "gcm":
        iv_hex_gcm: str | None = vp.get("iv_hex")
        if iv_hex_gcm is None:
            return build_test_params(mech_id, recipe)
        iv = bytes.fromhex(iv_hex_gcm)
        aad_hex: str | None = vp.get("aad_hex")
        aad: bytes | None = bytes.fromhex(aad_hex) if aad_hex else None
        tag_bits: int = vp.get("tag_bits", d.get("tag_bits", 128))
        return mech_gcm(CKM(mech_id), iv=iv, aad=aad, tag_bits=tag_bits)

    if style == "ctr":
        iv_hex_ctr: str | None = vp.get("iv_hex")
        if iv_hex_ctr is None:
            return build_test_params(mech_id, recipe)
        # Build a CTR PackedMechanism, then overwrite cb with the vector's counter block.
        # mech_ctr always zeroes cb; we patch it afterwards to match the KAT vector.
        pm_ctr = mech_ctr(CKM(mech_id), bits=d.get("counter_bits", 128))
        cb_raw = bytes.fromhex(iv_hex_ctr)
        cb_bytes = (cb_raw[:16]).ljust(16, b"\x00")
        if pm_ctr.params is not None:
            for i, b in enumerate(cb_bytes):
                pm_ctr.params.cb[i] = b
        return pm_ctr

    if style == "ccm":
        iv_hex_ccm: str | None = vp.get("iv_hex")
        if iv_hex_ccm is None:
            return build_test_params(mech_id, recipe)
        nonce = bytes.fromhex(iv_hex_ccm)
        aad_hex_ccm: str | None = vp.get("aad_hex")
        aad_ccm: bytes | None = bytes.fromhex(aad_hex_ccm) if aad_hex_ccm else None
        tag_bits_ccm: int = vp.get("tag_bits", d.get("mac_len", 16) * 8)
        data_len: int = vp.get("data_len", d.get("data_len", 32))
        return mech_ccm(
            CKM(mech_id),
            nonce=nonce,
            data_len=data_len,
            aad=aad_ccm,
            mac_len=tag_bits_ccm // 8,
        )

    if style == "pss":
        hash_mech_name: str | None = vp.get("hash_mech_hex")
        if hash_mech_name is None:
            return build_test_params(mech_id, recipe)
        return mech_pss(
            CKM(mech_id),
            hash_mech=_resolve_const(hash_mech_name),
            mgf=_resolve_const(d.get("mgf", "CKG_MGF1_SHA256")),
            salt_len=d.get("salt_len", 32),
        )

    if style == "oaep":
        hash_mech_name_oaep: str | None = vp.get("hash_mech_hex")
        if hash_mech_name_oaep is None:
            return build_test_params(mech_id, recipe)
        return mech_oaep(
            CKM(mech_id),
            hash_mech=_resolve_const(hash_mech_name_oaep),
            mgf=_resolve_const(d.get("mgf", "CKG_MGF1_SHA256")),
        )

    if style == "rc2":
        effective_bits_rc2: int = vp.get("effective_bits", d.get("effective_bits", 128))
        return mech_rc2(CKM(mech_id), effective_bits=effective_bits_rc2)

    if style == "rc2_cbc":
        iv_hex_rc2: str | None = vp.get("iv_hex")
        if iv_hex_rc2 is None:
            return build_test_params(mech_id, recipe)
        effective_bits_rc2_cbc: int = vp.get("effective_bits", d.get("effective_bits", 128))
        return mech_rc2_cbc(
            CKM(mech_id),
            effective_bits=effective_bits_rc2_cbc,
            iv=bytes.fromhex(iv_hex_rc2),
        )

    if style == "rc2_mac_general":
        effective_bits_rc2_mac_general: int = vp.get("effective_bits", d.get("effective_bits", 128))
        mac_len_rc2_mac_general: int = vp.get("mac_len", d.get("mac_len", 8))
        return mech_rc2_mac_general(
            CKM(mech_id),
            effective_bits=effective_bits_rc2_mac_general,
            mac_len=mac_len_rc2_mac_general,
        )

    if style == "rc5":
        word_bits_rc5: int = vp.get("word_bits", d.get("word_bits", 32))
        rounds_rc5: int = vp.get("rounds", d.get("rounds", 12))
        return mech_rc5(CKM(mech_id), word_bits=word_bits_rc5, rounds=rounds_rc5)

    if style == "rc5_cbc":
        iv_hex_rc5: str | None = vp.get("iv_hex")
        if iv_hex_rc5 is None:
            return build_test_params(mech_id, recipe)
        word_bits_rc5_cbc: int = vp.get("word_bits", d.get("word_bits", 32))
        rounds_rc5_cbc: int = vp.get("rounds", d.get("rounds", 12))
        return mech_rc5_cbc(
            CKM(mech_id),
            word_bits=word_bits_rc5_cbc,
            rounds=rounds_rc5_cbc,
            iv=bytes.fromhex(iv_hex_rc5),
        )

    if style == "rc5_mac_general":
        word_bits_rc5_mac_general: int = vp.get("word_bits", d.get("word_bits", 32))
        rounds_rc5_mac_general: int = vp.get("rounds", d.get("rounds", 12))
        mac_len_rc5_mac_general: int = vp.get("mac_len", d.get("mac_len", 8))
        return mech_rc5_mac_general(
            CKM(mech_id),
            word_bits=word_bits_rc5_mac_general,
            rounds=rounds_rc5_mac_general,
            mac_len=mac_len_rc5_mac_general,
        )

    if style == "mac_general":
        mac_len_general: int = vp.get("mac_len", d.get("mac_len", 8))
        return mech_ulong(CKM(mech_id), mac_len_general)

    if style in ("chacha20", "salsa20"):
        # IETF 96/32 and classic Salsa20 64/64 (nonce/counter in bits):
        # fixed widths, validated on the decoded bytes before integer
        # conversion (S161 check 3, tier-2 R1 F6). Only a wholly ABSENT
        # pair keeps the ordinary round-trip recipe; a present key --
        # even null -- selects the deterministic path, and null or
        # non-string values are local data issues (tier-2 R2).
        if "iv_hex" not in vp and "counter_le_hex" not in vp:
            return build_test_params(mech_id, recipe)

        def _hex_field(label: str, value: object) -> str:
            if value is None:
                raise ValueError(
                    f"{style} vector stream metadata is incomplete "
                    f"({label} is missing or null); refusing to randomize"
                )
            if not isinstance(value, str):
                raise ValueError(
                    f"{style} vector {label} must be a hex string, "
                    f"got {type(value).__name__}; refusing to randomize"
                )
            return value

        iv_hex_stream = _hex_field("iv_hex", vp.get("iv_hex"))
        counter_hex = _hex_field("counter_le_hex", vp.get("counter_le_hex"))
        nonce_bytes = bytes.fromhex(iv_hex_stream)
        counter_bytes = bytes.fromhex(counter_hex)
        expected_nonce, expected_counter = (12, 4) if style == "chacha20" else (8, 8)
        if len(nonce_bytes) != expected_nonce or len(counter_bytes) != expected_counter:
            raise ValueError(
                f"{style} vector widths are nonce {len(nonce_bytes)} / counter "
                f"{len(counter_bytes)} bytes; style needs {expected_nonce} / "
                f"{expected_counter} (IETF 96/32, classic Salsa20 64/64)"
            )
        # Spec-mandated LE decode (NOT a CK_ULONG): stream counter words
        # are little-endian (RFC 8439 s2.3; S161 counter_le_hex contract).
        counter_value = int.from_bytes(counter_bytes, "little")  # spec-mandated-le: pinned
        if style == "chacha20":
            return mech_chacha20(
                CKM(mech_id),
                nonce=nonce_bytes,
                counter=counter_value,
            )
        return mech_salsa20(
            CKM(mech_id),
            nonce=nonce_bytes,
            counter=counter_value,
        )

    if style == "chacha20_poly1305":
        iv_hex_cp: str | None = vp.get("iv_hex")
        if iv_hex_cp is None:
            return build_test_params(mech_id, recipe)
        nonce_cp = bytes.fromhex(iv_hex_cp)
        aad_hex_cp: str | None = vp.get("aad_hex")
        aad_cp: bytes | None = bytes.fromhex(aad_hex_cp) if aad_hex_cp else None
        return mech_chacha20_poly1305(CKM(mech_id), nonce=nonce_cp, aad=aad_cp)

    # All other styles (eddsa, ecdh, hkdf, etc.) delegate to random generation
    return build_test_params(mech_id, recipe)


# ---------------------------------------------------------------------------
# Mechanism Parameter Wrapper (with skip)
# ---------------------------------------------------------------------------


def make_mech_param_or_skip(entry: MechEntry, *, data_len: int | None = None) -> Any:
    """Build mechanism params or skip if not possible.

    ``data_len`` is the length of the data, for the mechanisms that state it, such as CCM.

    Returns None for mechanisms that take no parameters or have no registry config.
    Calls pytest.skip() for param recipes that need runtime data (ECDH peer key, etc.).
    """
    import pytest

    config = entry.config
    if config is None or not config.param_required:
        return None
    recipe = config.param_recipe
    if data_len is not None and "data_len" in recipe.defaults:
        recipe = replace(recipe, defaults={**recipe.defaults, "data_len": data_len})
    result = build_test_params(entry.mech_id, recipe)
    if result == "SKIP":
        pytest.skip(
            f"{entry.mech_name}: param recipe '{config.param_recipe.style}' needs runtime data"
        )
    return result


# ---------------------------------------------------------------------------
# Generic Secret Key Generation
# ---------------------------------------------------------------------------


def gen_generic_secret(
    rs: Any,
    bits: int = 256,
    extra_attrs: dict[int, Any] | None = None,
) -> int:
    """Generate a generic secret key.

    Creates a CKK_GENERIC_SECRET key of the given bit size. Callers supply
    extra_attrs to set the permissions needed for their use-case, e.g.:
      - sign/verify tests: {CKA_SIGN: True, CKA_VERIFY: True}
      - derive tests:      {CKA_DERIVE: True}

    Base attrs (CKA_KEY_TYPE, CKA_TOKEN, CKA_EXTRACTABLE, CKA_SENSITIVE) are
    always set; extra_attrs override or extend them.

    Returns the key handle. Asserts CKR_OK.
    """

    attrs: dict[int, Any] = {
        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
        CKA_TOKEN: False,
        CKA_EXTRACTABLE: True,
        CKA_SENSITIVE: False,
    }
    if extra_attrs:
        attrs.update(extra_attrs)

    attrs = {**attrs, CKA_VALUE_LEN: bits // 8}
    return gen_secret_key(
        rs.raw, rs.sh, CKM_GENERIC_SECRET_KEY_GEN, attrs, context="Generic secret key gen"
    )
