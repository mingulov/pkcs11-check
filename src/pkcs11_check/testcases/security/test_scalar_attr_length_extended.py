"""Scalar attribute declared-length-mismatch probes (Wave 3).

Broaden the existing declared-length-mismatch coverage in
``ckr/test_ckr_object.py`` / ``ckr/test_ckr_keygen.py`` (which covers
``CKA_TOKEN`` bool, ``CKA_CLASS`` / ``CKA_KEY_TYPE`` / ``CKA_VALUE_LEN`` /
``CKA_PARAMETER_SET`` ulong) to the remaining security-relevant matrix:

- Operation-permission booleans (ENCRYPT/DECRYPT/SIGN/VERIFY/WRAP/UNWRAP/DERIVE)
- Sensitivity booleans (SENSITIVE/EXTRACTABLE/ALWAYS_SENSITIVE/NEVER_EXTRACTABLE)
- ``CKA_MODULUS_BITS`` (mechanism-specific integer) in ``C_GenerateKeyPair(RSA)``
- ``CKA_PUBLIC_EXPONENT`` / ``CKA_MODULUS`` wild-oversized in ``C_CreateObject``
- ``CKA_VALUE_LEN`` in ``C_DeriveKey(HKDF)`` (previously zero declared-length coverage)
- Wild-oversized (``ulValueLen=0xFFFFFFFF``) declared length on bool/ulong

Each probe declares a value with an impossible length, and has memory for all of it;
crash or accept-invalid = fail, spec-correct reject = pass, other clean
reject = xfail (nonspec).
"""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import byref, cast, memmove, memset, sizeof, string_at
from typing import Any

import pytest

from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import (
    attr_bool,
    attr_bytes,
    attr_ulong,
    mech_ecdh,
    mech_simple,
    template,
)
from pkcs11_check.raw.pack_mechanisms import mech_hkdf
from pkcs11_check.raw.recipes import destroy_quietly, wrap_key
from pkcs11_check.raw.rv import SizeAsked
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CK_VOID_PTR,
    CKA_ALWAYS_SENSITIVE,
    CKA_CLASS,
    CKA_COEFFICIENT,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_EXPONENT_1,
    CKA_EXPONENT_2,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_MODULUS_BITS,
    CKA_NEVER_EXTRACTABLE,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_PRIVATE,
    CKA_PRIVATE_EXPONENT,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKA_WRAP,
    CKD_NULL,
    CKF_EC_COMPRESS,
    CKF_EC_UNCOMPRESS,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_RSA,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_ECDH1_DERIVE,
    CKM_HKDF_DERIVE,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKO_DATA,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._announced_sizes import skip_if_never_offered
from pkcs11_check.testcases._ec_export import (
    nist_curve,
    read_conventional_ec_point_or_xfail,
    select_ecdh_point_form,
)
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS, TEMPLATE_ERRORS
from pkcs11_check.testcases._hkdf_base import make_hkdf_base
from pkcs11_check.testcases._key_pairs import KeyUse, gen_nist_keypair
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._probes.free_memory import free_memory
from pkcs11_check.testcases._probes.honeypot import HoneypotUnavailable, demand_zero_region
from pkcs11_check.testcases._usable_sizes import AES, RSA, normal_size
from pkcs11_check.testcases._well_formed import (
    DATA_OBJECT,
    RSA_PUBLIC_KEY,
    aes_key,
    judge_valid_request,
    require_import,
)
from pkcs11_check.testcases._wrong_refusal import fail_if_left_over
from pkcs11_check.testcases.ckr._malformed_attrs import (
    make_bool_attr_overlong,
    make_ulong_attr_with_length,
)
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    gen_aes_key_or_xfail,
    skip_unless_create_object_supported,
)

pytestmark = pytest.mark.security


# Wild-oversized declared length: no attribute here can have so many bytes.
# This is the "impossible claimed length" probe class distinct from the
# moderate overlong (CK_ULONG-sized for bool, sizeof+1 for ulong) used by
# the existing make_bool_attr_overlong / make_ulong_attr_with_length helpers.
_WILD_OVERSIZED_LENGTH = 0xFFFFFFFF
#: TEMPLATE_ERRORS, or that there is no memory for a part of an RSA key of this length. A
#: CK_BBOOL or a CK_ULONG has one size, so a lack of memory is no answer there.
_WILD_OVERSIZED_RVS = (*TEMPLATE_ERRORS, *NO_ROOM_RVS)
#: The zeros of the caller take no memory, but each copy that the module makes does. A call with
#: such a modulus took 21 GB in one module.
_MEMORY_FOR_COPIES = 24 << 30


@contextmanager
def _claims_too_much(tmpl: Any, attribute: int) -> Iterator[None]:
    """``attribute`` of ``tmpl`` has 0xFFFFFFFF bytes: its value, and then zeros.

    All of them can be read. A module may copy a value before it looks at the size, and with less
    memory than claimed its crash would be the fault of the test (docs/probe-soundness.md). The
    same is true if the system ends the process because the copies took all memory.
    """
    free = free_memory()
    if free is not None and free < _MEMORY_FOR_COPIES:
        pytest.skip(
            f"needs {_MEMORY_FOR_COPIES >> 30} GiB of free memory, because a module may copy a "
            f"value of 4 GiB several times before it looks at the size. {free >> 30} GiB are free"
        )
    (each,) = [each for each in tmpl.array if each.type == attribute]
    value = string_at(each.pValue, each.ulValueLen)
    try:
        memory = demand_zero_region(_WILD_OVERSIZED_LENGTH).ptr
    except HoneypotUnavailable as exc:
        pytest.skip(f"needs {_WILD_OVERSIZED_LENGTH} bytes of memory for the claimed length: {exc}")
    memmove(memory, value, len(value))
    each.pValue, each.ulValueLen = cast(memory, CK_VOID_PTR), _WILD_OVERSIZED_LENGTH
    try:
        yield
    finally:
        memset(memory, 0, len(value))


# ---------------------------------------------------------------------------
# Task 1: Operation-permission booleans (7 attrs) overlong in C_CreateObject
# ---------------------------------------------------------------------------


class TestOperationPermissionBoolOverlong:
    """Operation-permission booleans declared with CK_ULONG-sized storage
    instead of CK_BBOOL must be rejected by ``C_CreateObject``."""

    @pytest.mark.parametrize(
        "attr_type",
        [
            CKA_ENCRYPT,
            CKA_DECRYPT,
            CKA_SIGN,
            CKA_VERIFY,
            CKA_WRAP,
            CKA_UNWRAP,
            CKA_DERIVE,
        ],
        ids=[
            "encrypt",
            "decrypt",
            "sign",
            "verify",
            "wrap",
            "unwrap",
            "derive",
        ],
    )
    def test_op_permission_bool_overlong_in_create(
        self,
        p11_raw_session: Any,
        attr_type: int,
    ) -> None:
        """C_CreateObject must reject a CK_ULONG-sized operation-permission bool."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_DATA),
            attr_bytes(CKA_LABEL, own := new_label()),
            attr_bytes(CKA_VALUE, b"value"),
            attr_bool(attr_type, False),
        )
        _storage = make_bool_attr_overlong(tmpl, 3)
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs, rv, own, asked=f"C_CreateObject with a {ATTR_NAMES[attr_type]} of CK_ULONG size"
        )
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=(f"C_CreateObject with CK_ULONG-sized {ATTR_NAMES[attr_type]} boolean attribute"),
        )
        require_import(rs, rv, DATA_OBJECT, "data object")


# ---------------------------------------------------------------------------
# Task 2: Sensitivity booleans (4 attrs) overlong in C_CreateObject
# ---------------------------------------------------------------------------


class TestSensitivityBoolOverlong:
    """Sensitivity booleans declared with CK_ULONG-sized storage instead of
    CK_BBOOL must be rejected by ``C_CreateObject``."""

    @pytest.mark.parametrize(
        "attr_type",
        [
            CKA_SENSITIVE,
            CKA_EXTRACTABLE,
            CKA_ALWAYS_SENSITIVE,
            CKA_NEVER_EXTRACTABLE,
        ],
        ids=[
            "sensitive",
            "extractable",
            "always_sensitive",
            "never_extractable",
        ],
    )
    def test_sensitivity_bool_overlong_in_create(
        self,
        p11_raw_session: Any,
        attr_type: int,
    ) -> None:
        """C_CreateObject must reject a CK_ULONG-sized sensitivity bool."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_DATA),
            attr_bytes(CKA_LABEL, own := new_label()),
            attr_bytes(CKA_VALUE, b"value"),
            attr_bool(attr_type, False),
        )
        _storage = make_bool_attr_overlong(tmpl, 3)
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs, rv, own, asked=f"C_CreateObject with a {ATTR_NAMES[attr_type]} of CK_ULONG size"
        )
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=(f"C_CreateObject with CK_ULONG-sized {ATTR_NAMES[attr_type]} boolean attribute"),
        )
        require_import(rs, rv, DATA_OBJECT, "data object")


# ---------------------------------------------------------------------------
# Task 3: CKA_MODULUS_BITS (mechanism-specific integer) malformed in
#         C_GenerateKeyPair(RSA) public template
# ---------------------------------------------------------------------------


class TestRsaModulusBitsInKeygen:
    """``CKA_MODULUS_BITS`` in ``C_GenerateKeyPair(RSA)`` public template must
    reject when declared with a non-CK_ULONG-sized storage. Closes the gap
    left by ``test_ckr_keygen.py`` whose keygen malformed-length coverage is
    limited to ``CKA_TOKEN`` / ``CKA_VALUE_LEN`` / ``CKA_PARAMETER_SET``."""

    @pytest.mark.parametrize(
        ("attr_len", "case_name"),
        [
            pytest.param(1, "underlong", id="underlong"),
            pytest.param(sizeof(CK_ULONG) + 1, "overlong", id="overlong"),
        ],
    )
    def test_rsa_modulus_bits_malformed_length(
        self,
        p11_raw_session: Any,
        attr_len: int,
        case_name: str,
    ) -> None:
        """C_GenerateKeyPair(RSA) must reject malformed CKA_MODULUS_BITS."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not advertised")
        bits = normal_size(rs, RSA)
        mech = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)
        pub_tmpl = template(
            attr_ulong(CKA_MODULUS_BITS, bits),
            attr_bool(CKA_TOKEN, False),
        )
        priv_tmpl = template(
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_PRIVATE, True),
        )
        _storage = make_ulong_attr_with_length(pub_tmpl, 0, bits, attr_len)
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=(f"C_GenerateKeyPair(RSA) with {case_name} CKA_MODULUS_BITS CK_ULONG attribute"),
        )


# ---------------------------------------------------------------------------
# Task 4: CKA_PUBLIC_EXPONENT / CKA_MODULUS wild-oversized in C_CreateObject
# ---------------------------------------------------------------------------


class TestRsaPublicKeyAttrOverlong:
    """``CKA_PUBLIC_EXPONENT`` and ``CKA_MODULUS`` (byte arrays) declared with
    wildly oversized ``ulValueLen`` (``0xFFFFFFFF``, with so much memory) in
    ``C_CreateObject`` must be rejected cleanly."""

    @pytest.mark.parametrize(
        ("attr_type", "attr_name"),
        [
            pytest.param(CKA_PUBLIC_EXPONENT, "public_exponent", id="public-exponent"),
            pytest.param(CKA_MODULUS, "modulus", id="modulus"),
        ],
    )
    def test_rsa_pub_attr_wild_oversized_in_create(
        self,
        p11_raw_session: Any,
        attr_type: int,
        attr_name: str,
    ) -> None:
        """C_CreateObject must reject a wildly oversized RSA public-key attr."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_RSA),
            attr_bytes(CKA_LABEL, own := new_label()),
            attr_bytes(attr_type, b"\x01\x00\x01"),
        )
        handle = CK_OBJECT_HANDLE(0)
        with _claims_too_much(tmpl, attr_type):
            rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs,
            rv,
            own,
            asked=f"C_CreateObject with a much too large length for CKA_{attr_name.upper()}",
        )
        classify_negative_rv(
            rv,
            _WILD_OVERSIZED_RVS,
            label=(f"C_CreateObject with wildly oversized CKA_{attr_name.upper()} bytes attribute"),
        )
        require_import(rs, rv, RSA_PUBLIC_KEY, "RSA public key")


# ---------------------------------------------------------------------------
# Task 5: CKA_VALUE_LEN in C_DeriveKey(HKDF) output template (NEW CONTEXT)
# ---------------------------------------------------------------------------


class TestDeriveKeyAttrLengthMismatch:
    """``CKA_VALUE_LEN`` in ``C_DeriveKey(HKDF)`` output template must reject
    when declared with a non-CK_ULONG-sized storage. ``C_DeriveKey`` previously
    had zero declared-length-mismatch coverage."""

    @pytest.mark.parametrize(
        ("attr_len", "case_name"),
        [
            pytest.param(1, "underlong", id="underlong"),
            pytest.param(sizeof(CK_ULONG) + 1, "overlong", id="overlong"),
        ],
    )
    def test_derive_value_len_malformed_length(
        self,
        p11_raw_session: Any,
        attr_len: int,
        case_name: str,
    ) -> None:
        """C_DeriveKey(HKDF) must reject malformed CKA_VALUE_LEN."""
        rs = p11_raw_session
        if not rs.has_mechanism("HKDF_DERIVE"):
            pytest.skip("CKM_HKDF_DERIVE not advertised")
        base_key = make_hkdf_base(rs, {CKA_DERIVE: True, CKA_TOKEN: False})
        try:
            out_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_ulong(CKA_VALUE_LEN, 32),
            )
            _storage = make_ulong_attr_with_length(out_tmpl, 2, 32, attr_len)
            mech = mech_hkdf(CKM_HKDF_DERIVE, hash_mech=CKM_SHA256)
            derived = CK_OBJECT_HANDLE(0)
            rv = rs.raw.C_DeriveKey(
                rs.sh,
                mech.byref(),
                base_key,
                out_tmpl.ptr,
                out_tmpl.count,
                byref(derived),
            )
            if rv == CKR_OK:
                destroy_quietly(rs.raw, rs.sh, derived.value)
            classify_negative_rv(
                rv,
                TEMPLATE_ERRORS,
                label=(f"C_DeriveKey(HKDF) with {case_name} CKA_VALUE_LEN CK_ULONG attribute"),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, base_key)


# ---------------------------------------------------------------------------
# Task 6: Wild-oversized (ulValueLen=0xFFFFFFFF) bool/ulong in C_CreateObject
# ---------------------------------------------------------------------------


class TestWildOversizedAttrInCreate:
    """Attr declared length = ``0xFFFFFFFF`` (with so much memory) in
    ``C_CreateObject`` template must be rejected without crash. Distinct from
    the moderate overlong probes in :class:`TestOperationPermissionBoolOverlong`
    / :class:`TestSensitivityBoolOverlong` (which use ``CK_ULONG``-sized storage
    for a bool) — this probes the wild-oversized class where the declared
    length is far larger than any legitimate value."""

    def test_wild_oversized_bool_attr(self, p11_raw_session: Any) -> None:
        """CKA_ENCRYPT bool with ulValueLen=0xFFFFFFFF must reject cleanly."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_DATA),
            attr_bytes(CKA_LABEL, own := new_label()),
            attr_bytes(CKA_VALUE, b"value"),
            attr_bool(CKA_ENCRYPT, False),
        )
        handle = CK_OBJECT_HANDLE(0)
        with _claims_too_much(tmpl, CKA_ENCRYPT):
            rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs, rv, own, asked="C_CreateObject with a much too large length for CKA_ENCRYPT"
        )
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_CreateObject with wildly oversized CKA_ENCRYPT bool attribute",
        )
        require_import(rs, rv, DATA_OBJECT, "data object")

    def test_wild_oversized_ulong_attr(self, p11_raw_session: Any) -> None:
        """CKA_VALUE_LEN ulong with ulValueLen=0xFFFFFFFF must reject cleanly."""
        rs = p11_raw_session
        value = aes_key(rs)[CKA_VALUE]
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
            attr_bytes(CKA_VALUE, value),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_SENSITIVE, False),
            attr_ulong(CKA_VALUE_LEN, len(value)),
            attr_bytes(CKA_LABEL, own := new_label()),
        )
        handle = CK_OBJECT_HANDLE(0)
        with _claims_too_much(tmpl, CKA_VALUE_LEN):
            rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs, rv, own, asked="C_CreateObject with a much too large length for CKA_VALUE_LEN"
        )
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_CreateObject with wildly oversized CKA_VALUE_LEN ulong attribute",
        )
        require_import(rs, rv, {**aes_key(rs), CKA_SENSITIVE: False}, "AES key")


# ---------------------------------------------------------------------------
# Bool-overlong in C_CopyObject + C_UnwrapKey (new contexts)
# ---------------------------------------------------------------------------


class TestBoolOverlongInUnwrapCopy:
    """A CK_ULONG-sized boolean in unwrap/copy templates must be rejected."""

    def test_op_permission_bool_overlong_in_copy(self, p11_raw_session: Any) -> None:
        """C_CopyObject must reject a CK_ULONG-sized CKA_ENCRYPT boolean."""
        rs = p11_raw_session
        base = template(
            attr_ulong(CKA_CLASS, CKO_DATA),
            attr_bytes(CKA_LABEL, b"copy-bool-overlong"),
            attr_bytes(CKA_VALUE, b"value"),
        )
        src_h = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, base.ptr, base.count, byref(src_h))
        if rv != CKR_OK:
            # Nothing is wrong with this template, so its refusal is not the one looked for.
            judge_valid_request(rv, "import of a data object to copy", "C_CreateObject")
        try:
            new_attrs = template(attr_bool(CKA_ENCRYPT, False))
            # new_attrs has a single attribute (CKA_ENCRYPT) at slot 0; corrupt that.
            _storage = make_bool_attr_overlong(new_attrs, 0)
            dst_h = CK_OBJECT_HANDLE(0)
            rv = rs.raw.C_CopyObject(
                rs.sh, src_h.value, new_attrs.ptr, new_attrs.count, byref(dst_h)
            )
            if rv == CKR_OK:
                destroy_quietly(rs.raw, rs.sh, dst_h.value)
            classify_negative_rv(
                rv,
                TEMPLATE_ERRORS,
                label="C_CopyObject with CK_ULONG-sized CKA_ENCRYPT boolean",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, src_h.value)

    def test_op_permission_bool_overlong_in_unwrap(self, p11_raw_session: Any) -> None:
        """C_UnwrapKey must reject a CK_ULONG-sized CKA_ENCRYPT boolean in the key template."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("CKM_AES_KEY_WRAP not advertised")
        kek = gen_aes_key_or_xfail(
            rs, 256, attrs={CKA_WRAP: True, CKA_UNWRAP: True}, purpose="unwrap-bool-overlong KEK"
        )
        target = gen_aes_key_or_xfail(
            rs, 128, attrs={CKA_EXTRACTABLE: True}, purpose="unwrap-bool-overlong target"
        )
        wrapped = wrap_key(rs.raw, rs.sh, kek, target, CKM_AES_KEY_WRAP)
        key_tmpl = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
            attr_bool(CKA_ENCRYPT, False),
        )
        _storage = make_bool_attr_overlong(key_tmpl, 2)
        out_h = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_UnwrapKey(
            rs.sh,
            mech_simple(CKM_AES_KEY_WRAP).byref(),
            kek,
            (ctypes.c_ubyte * len(wrapped))(*wrapped),
            len(wrapped),
            key_tmpl.ptr,
            key_tmpl.count,
            byref(out_h),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, out_h.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_UnwrapKey with CK_ULONG-sized CKA_ENCRYPT boolean in key template",
        )


# ---------------------------------------------------------------------------
# Phase 1 (C2 matrix): Bool-overlong in C_GenerateKey / C_GenerateKeyPair /
# C_DeriveKey  — the 3 remaining template contexts not yet covered by MVP.
# ---------------------------------------------------------------------------


class TestBoolOverlongInGenerateDerive:
    """A CK_ULONG-sized boolean in generate / generate-keypair / derive
    templates must be rejected; accepting it (CKR_OK) is the finding
    (accepted_invalid).  Mirrors :class:`TestBoolOverlongInUnwrapCopy`.
    """

    # ------------------------------------------------------------------
    # 1. C_GenerateKey (AES)
    # ------------------------------------------------------------------

    @pytest.mark.parametrize(
        "attr_type",
        [
            CKA_ENCRYPT,
            CKA_SENSITIVE,
        ],
        ids=["encrypt", "sensitive"],
    )
    def test_bool_overlong_in_generate_aes_key(
        self,
        p11_raw_session: Any,
        attr_type: int,
    ) -> None:
        """C_GenerateKey(AES) must reject a CK_ULONG-sized operation bool."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not advertised")
        mech = mech_simple(CKM_AES_KEY_GEN)
        keygen_tmpl = template(
            attr_ulong(CKA_VALUE_LEN, normal_size(rs, AES) // 8),
            attr_bool(CKA_TOKEN, False),
            attr_bool(attr_type, False),
        )
        # Corrupt slot 2 (the attr_type bool) to CK_ULONG-sized storage.
        _storage = make_bool_attr_overlong(keygen_tmpl, 2)
        out_h = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh, mech.byref(), keygen_tmpl.ptr, keygen_tmpl.count, byref(out_h)
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, out_h.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=(
                f"C_GenerateKey(AES) with CK_ULONG-sized {ATTR_NAMES[attr_type]} boolean attribute"
            ),
        )

    # ------------------------------------------------------------------
    # 2. C_GenerateKeyPair (RSA) — overlong bool in private-key template
    # ------------------------------------------------------------------

    @pytest.mark.parametrize(
        "attr_type",
        [
            CKA_SIGN,
            CKA_SENSITIVE,
        ],
        ids=["sign", "sensitive"],
    )
    def test_bool_overlong_in_generate_rsa_keypair(
        self,
        p11_raw_session: Any,
        attr_type: int,
    ) -> None:
        """C_GenerateKeyPair(RSA) must reject a CK_ULONG-sized bool in the priv template."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not advertised")
        mech = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)
        pub_tmpl = template(
            attr_ulong(CKA_MODULUS_BITS, normal_size(rs, RSA)),
            attr_bytes(CKA_PUBLIC_EXPONENT, b"\x01\x00\x01"),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_VERIFY, True),
        )
        priv_tmpl = template(
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_PRIVATE, True),
            attr_bool(attr_type, False),
        )
        # Corrupt slot 2 (attr_type bool) in the private template.
        _storage = make_bool_attr_overlong(priv_tmpl, 2)
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=(
                f"C_GenerateKeyPair(RSA) priv-tmpl with CK_ULONG-sized"
                f" {ATTR_NAMES[attr_type]} boolean attribute"
            ),
        )

    # ------------------------------------------------------------------
    # 3. C_DeriveKey (ECDH1) — overlong bool in the derived-key template
    # ------------------------------------------------------------------

    @pytest.mark.parametrize(
        "attr_type",
        [
            CKA_ENCRYPT,
            CKA_SENSITIVE,
        ],
        ids=["encrypt", "sensitive"],
    )
    def test_bool_overlong_in_derive_ecdh(
        self,
        p11_raw_session: Any,
        attr_type: int,
    ) -> None:
        """C_DeriveKey(ECDH1) must reject a CK_ULONG-sized bool in the derived-key template."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDH1_DERIVE"):
            pytest.skip("CKM_ECDH1_DERIVE not advertised")
        if not (rs.has_mechanism("EC_KEY_PAIR_GEN") or rs.has_mechanism("ECDSA_KEY_PAIR_GEN")):
            pytest.skip("EC_KEY_PAIR_GEN not advertised — cannot set up ECDH base key")
        pub_a = priv_a = pub_b = priv_b = 0
        try:
            pub_a, priv_a = gen_nist_keypair(
                rs.raw,
                rs.sh,
                private_attrs={CKA_DERIVE: True, CKA_TOKEN: False},
                public_attrs={CKA_TOKEN: False},
                needs=KeyUse.DERIVE,
            )
            pub_b, priv_b = gen_nist_keypair(
                rs.raw,
                rs.sh,
                private_attrs={CKA_DERIVE: True, CKA_TOKEN: False},
                public_attrs={CKA_TOKEN: False},
                needs=KeyUse.DERIVE,
            )
            peer = read_conventional_ec_point_or_xfail(
                rs,
                pub_b,
                nist_curve(pub_b).host,
                label="C_DeriveKey(ECDH1): malformed-template peer public key",
            )
            peer_point = select_ecdh_point_form(
                peer,
                supports_compressed=rs.has_mechanism_flag(CKM_ECDH1_DERIVE, int(CKF_EC_COMPRESS)),
                supports_uncompressed=rs.has_mechanism_flag(
                    CKM_ECDH1_DERIVE, int(CKF_EC_UNCOMPRESS)
                ),
            )
            ecdh_mech = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=peer_point)
            out_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                attr_ulong(CKA_VALUE_LEN, 32),
                attr_bool(attr_type, False),
            )
            # Corrupt slot 3 (attr_type bool) in the derived-key template.
            _storage = make_bool_attr_overlong(out_tmpl, 3)
            derived = CK_OBJECT_HANDLE(0)
            rv = rs.raw.C_DeriveKey(
                rs.sh,
                ecdh_mech.byref(),
                priv_a,
                out_tmpl.ptr,
                out_tmpl.count,
                byref(derived),
            )
            if rv == CKR_OK:
                destroy_quietly(rs.raw, rs.sh, derived.value)
            classify_negative_rv(
                rv,
                TEMPLATE_ERRORS,
                label=(
                    f"C_DeriveKey(ECDH1) with CK_ULONG-sized"
                    f" {ATTR_NAMES[attr_type]} boolean attribute in derived-key template"
                ),
            )
        finally:
            if pub_a:
                destroy_quietly(rs.raw, rs.sh, pub_a)
            if priv_a:
                destroy_quietly(rs.raw, rs.sh, priv_a)
            if pub_b:
                destroy_quietly(rs.raw, rs.sh, pub_b)
            if priv_b:
                destroy_quietly(rs.raw, rs.sh, priv_b)


# ---------------------------------------------------------------------------
# Phase 2 (C2 matrix): RSA private-part oversize (CKA_PRIME_1/2, CKA_EXPONENT_1)
# in C_CreateObject — completes the C2 attribute-width matrix.
# ---------------------------------------------------------------------------


def _rsa_crt_components() -> dict[str, bytes]:
    """Generate a fresh RSA-2048 key and return its CRT components as bytes.

    Uses the ``cryptography`` library (already a framework dependency via
    Wycheproof / cross-verify tests) so no static vectors need maintaining.
    The key is generated once per probe call; probe isolation ensures each
    parametrize variant gets its own key.
    """
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa

    key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_numbers()
    pub = priv.public_numbers
    # Export each component as big-endian bytes; 256 bytes for 2048-bit modulus/d,
    # 128 bytes for the 1024-bit CRT halves.
    return {
        "n": pub.n.to_bytes(256, "big"),
        "e": pub.e.to_bytes(3, "big"),
        "d": priv.d.to_bytes(256, "big"),
        "p": priv.p.to_bytes(128, "big"),
        "q": priv.q.to_bytes(128, "big"),
        "dmp1": priv.dmp1.to_bytes(128, "big"),
        "dmq1": priv.dmq1.to_bytes(128, "big"),
        "iqmp": priv.iqmp.to_bytes(128, "big"),
    }


class TestRsaPrivatePartOversize:
    """RSA CRT private-part attributes (CKA_PRIME_1, CKA_PRIME_2, CKA_EXPONENT_1)
    declared with a wildly oversized ``ulValueLen`` in a ``C_CreateObject``
    (RSA private-key import) template must be rejected cleanly.

    Each probe builds an otherwise-valid RSA-2048 private-key import template
    and corrupts exactly ONE CRT component's declared length to
    ``0xFFFFFFFF``: the actual component bytes, and zeros behind them.
    ``CKR_OK`` on a malformed declared length is the finding (accepted_invalid).
    """

    @pytest.mark.parametrize(
        ("target_attr", "attr_name"),
        [
            pytest.param(CKA_PRIME_1, "prime_1", id="prime-1"),
            pytest.param(CKA_PRIME_2, "prime_2", id="prime-2"),
            pytest.param(CKA_EXPONENT_1, "exponent_1", id="exponent-1"),
        ],
    )
    def test_rsa_private_part_wild_oversized_in_create(
        self,
        p11_raw_session: Any,
        target_attr: int,
        attr_name: str,
    ) -> None:
        """C_CreateObject must reject an RSA private-key template with a wildly
        oversized declared ulValueLen on one of the CRT private-part attributes."""
        rs = p11_raw_session
        skip_unless_create_object_supported(rs)

        k = _rsa_crt_components()

        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_PRIVATE_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_RSA),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_SENSITIVE, False),
            attr_bool(CKA_EXTRACTABLE, True),
            attr_bytes(CKA_MODULUS, k["n"]),
            attr_bytes(CKA_PUBLIC_EXPONENT, k["e"]),
            attr_bytes(CKA_PRIVATE_EXPONENT, k["d"]),
            attr_bytes(CKA_PRIME_1, k["p"]),
            attr_bytes(CKA_PRIME_2, k["q"]),
            attr_bytes(CKA_EXPONENT_1, k["dmp1"]),
            attr_bytes(CKA_EXPONENT_2, k["dmq1"]),
            attr_bytes(CKA_COEFFICIENT, k["iqmp"]),
            attr_bytes(CKA_LABEL, own := new_label()),
        )
        handle = CK_OBJECT_HANDLE(0)
        with _claims_too_much(tmpl, target_attr):
            rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs,
            rv,
            own,
            asked="C_CreateObject of an RSA private key with a much too large length for "
            f"CKA_{attr_name.upper()}",
        )
        if rv not in _WILD_OVERSIZED_RVS:
            bits = int.from_bytes(k["n"]).bit_length()
            skip_if_never_offered(rs, rv, SizeAsked("C_CreateObject", None, CKK_RSA, bits))
        classify_negative_rv(
            rv,
            _WILD_OVERSIZED_RVS,
            label=(
                f"C_CreateObject(RSA private key) with wildly oversized"
                f" CKA_{attr_name.upper()} ulValueLen"
            ),
        )
        well_formed = {
            CKA_CLASS: CKO_PRIVATE_KEY,
            CKA_KEY_TYPE: CKK_RSA,
            CKA_TOKEN: False,
            CKA_SENSITIVE: False,
            CKA_EXTRACTABLE: True,
            CKA_MODULUS: k["n"],
            CKA_PUBLIC_EXPONENT: k["e"],
            CKA_PRIVATE_EXPONENT: k["d"],
            CKA_PRIME_1: k["p"],
            CKA_PRIME_2: k["q"],
            CKA_EXPONENT_1: k["dmp1"],
            CKA_EXPONENT_2: k["dmq1"],
            CKA_COEFFICIENT: k["iqmp"],
        }
        require_import(rs, rv, well_formed, "RSA private key")
