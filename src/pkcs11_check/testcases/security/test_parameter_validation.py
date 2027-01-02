"""Security probes for weak or invalid mechanism parameters.

Tests invalid parameters and records allowed-but-risky choices:
- GCM with weak tag sizes, empty/short IVs, IV reuse, NULL AAD pointer
- PSS with zero or excessive salt length
- XTS with identical key halves
- RSA with weak public exponents
- EC with invalid points (off-curve, infinity, truncated)
- OAEP with SHA-1 MGF, PSS with MD5 hash
- CBC with all-zero IV
- ECB pattern leakage confirmation
"""

from __future__ import annotations

import ctypes
import hashlib
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.classification import classify, fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import (
    PackedMechanism,
    attr_bool,
    attr_bytes,
    attr_ulong,
    mech_bytes,
    template,
)
from pkcs11_check.raw.pack_mechanisms import (
    mech_ccm,
    mech_ecdh,
    mech_gcm,
    mech_oaep,
    mech_pss,
)
from pkcs11_check.raw.recipes import (
    decrypt_single,
    derive_key,
    destroy_quietly,
    encrypt_single,
    find_objects,
    gen_keypair,
    output_of,
    read_attributes,
    sign_single,
    to_ubyte_buf,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv, is_refusal, is_undefined_ckr
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKD_NULL,
    CKF_DECRYPT,
    CKF_EC_COMPRESS,
    CKF_EC_UNCOMPRESS,
    CKF_ENCRYPT,
    CKG_MGF1_SHA1,
    CKG_MGF1_SHA256,
    CKK_AES,
    CKK_AES_XTS,
    CKK_GENERIC_SECRET,
    CKM_AES_CBC,
    CKM_AES_CCM,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKM_AES_XTS,
    CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
    CKM_ECDH1_DERIVE,
    CKM_MD5,
    CKM_RSA_PKCS_OAEP,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA_1,
    CKO_SECRET_KEY,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_PUBLIC_KEY_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attempts import Attempts
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._ec_export import (
    nist_curve,
    read_conventional_ec_point_or_xfail,
    select_ecdh_point_form,
)
from pkcs11_check.testcases._error_tuples import TEMPLATE_ERRORS
from pkcs11_check.testcases._key_pairs import gen_nist_keypair, gen_rsa_keypair
from pkcs11_check.testcases._local_verify import rsa_pss_local
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._unverified_plaintext import note_unverified_plaintext
from pkcs11_check.testcases._usable_sizes import RSA, SIZES, gen_aes_key, normal_size, rsa_len
from pkcs11_check.testcases._well_formed import (
    aes_key,
    is_device_or_general_error,
    judge_valid_request,
    judge_valid_start,
    require_import,
    require_mechanism,
)
from pkcs11_check.testcases.ckr._malformed_attrs import make_attr_null_pointer
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_lifecycle_effect,
    classify_negative_rv,
    classify_refusal,
    gen_aes_key_or_xfail,
    import_secret_key_negotiated,
    reject_or_classify,
    skip_if_start_not_offered,
    skip_unless_create_object_supported,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.security._normal_keys import require_rsa_generation
from pkcs11_check.testcases.security.conftest import (
    assert_subprocess_no_crash,
    judge_bad_argument,
)

pytestmark = [pytest.mark.security, pytest.mark.subprocess_per_test]

# Expected spec-correct rejection codes for insecure/invalid mechanism
# parameters. A module that rejects with one of these is spec-correct (pass);
# any other clean reject code is a noted non-spec deviation (xfail); accepting
# the insecure/invalid parameter is a crypto-correctness break (fail).
_WEAK_PARAM_REJECT_RVS = (
    CKR_MECHANISM_PARAM_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_DATA_LEN_RANGE,
    CKR_ARGUMENTS_BAD,
    CKR_TEMPLATE_INCONSISTENT,
)

#: The same for the public key of the other party, which has a code of its own.
_BAD_POINT_REJECT_RVS = (*_WEAK_PARAM_REJECT_RVS, CKR_PUBLIC_KEY_INVALID)

#: Answers about the key of the test, and not about its parameters.
_ABOUT_THE_KEY_RVS = (
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
)

# A refused key pair is not judged in the tests below: the mechanism is listed and the
# request is valid, so the common rule judges it (see testcases/_unjudged_refusal.py).

# ---------------------------------------------------------------------------
# GCM tag size validation
# ---------------------------------------------------------------------------

# Each entry is (tag_bits, category) where category is one of:
#   "invalid"  -- structurally impossible for GCM (>128 bits); accept = fail
#   "weak"     -- below NIST SP 800-38D 96-bit floor, but PKCS#11 allows it: ulTagBits
#                 "can be any value between 0 and 128", so also 0 bits;
#                 accept = pass with a note; reject = pass / nonspec_reject xfail
#   "valid"    -- within NIST SP 800-38D (96 or 128 bits); accept = pass;
#                 reject = nonspec_reject xfail (module declining valid params)
_GCM_TAG_CASES = [
    pytest.param((0, "weak"), id="tag-0-bits"),
    pytest.param((8, "weak"), id="tag-8-bits"),
    pytest.param((32, "weak"), id="tag-32-bits"),
    pytest.param((64, "weak"), id="tag-64-bits"),
    pytest.param((96, "valid"), id="tag-96-bits"),
    pytest.param((128, "valid"), id="tag-128-bits"),
    pytest.param((256, "invalid"), id="tag-256-bits"),
]


class TestGcmTagSize:
    """Probe GCM authentication tag size handling across valid, weak, and invalid lengths.

    NIST SP 800-38D §5.2.1.2 permits tag lengths of 96, 104, 112, 120, or 128 bits
    and restricts 32- and 64-bit tags to special applications. PKCS#11 allows any
    length from 0 to 128 bits (CK_GCM_PARAMS), and 0 bits is encryption without
    authentication. More than 128 bits are structurally invalid for GCM.

    Classification per category:
    - invalid (>128 bits): accept → fail (accepted_invalid); reject → pass or xfail.
    - weak (0, 8, 32, 64 bits), which PKCS#11 allows: accept → note; reject → pass or xfail.
    - valid (96, 128 bits): accept → pass; reject → xfail (honest_deviation).
    A tag shorter than the one that was asked for is a wrong result, and so is a tag
    of another length instead of a valid one.
    """

    @pytest.mark.parametrize("tag_case", _GCM_TAG_CASES)
    def test_gcm_weak_tag_size(self, p11_raw_session: Any, tag_case: tuple[int, str]) -> None:
        tag_bits, category = tag_case
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("AES_GCM not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            iv = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
            pt = b"A" * 32
            mech = mech_gcm(CKM_AES_GCM, iv, tag_bits=tag_bits)
            overhead = tag_bits // 8 if tag_bits > 0 else 0
            ct: bytes | None = None
            rv_on_reject: int | None = None
            try:
                ct = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_GCM,
                    pt,
                    mech_param=mech,
                    output_overhead=overhead,
                )
            except AssertionError as exc:
                rv_on_reject = getattr(exc, "rv", None)
                if rv_on_reject is None:
                    raise
                if rv_on_reject in _ABOUT_THE_KEY_RVS:
                    # The answer is about the key, so it says nothing about the tag length.
                    xfail_as(
                        "not_operational",
                        kind="crypto",
                        label="AES-GCM encryption with a new AES-256 key",
                        operation=getattr(exc, "operation", None),
                        mechanism="CKM_AES_GCM",
                        actual=rv_on_reject,
                    )

            if ct is not None:
                # Measure the tag the module actually produced. encrypt_single does
                # an adaptive 2-call size query, so acceptance alone does NOT prove
                # the requested tag length was honored: a lenient module may accept
                # an out-of-range ulTagBits and default to a full tag.
                tag_len = len(ct) - len(pt)
                if category == "invalid":
                    if tag_len <= 0:
                        # Genuinely unauthenticated output (no tag) — a crypto break.
                        fail_as(
                            "accepted_invalid",
                            kind="crypto",
                            label=(
                                f"AES-GCM accepted a structurally-invalid tag length "
                                f"({tag_bits} bits) and produced an UNAUTHENTICATED "
                                f"({tag_len}-byte tag) output"
                            ),
                        )
                    else:
                        # Module ignored the invalid request and still produced a tag;
                        # lenient input handling, not an authentication break.
                        xfail_as(
                            "honest_deviation",
                            kind="crypto",
                            label=(
                                f"AES-GCM accepted an out-of-range tag length "
                                f"({tag_bits} bits) but produced a {tag_len}-byte tag "
                                f"(lenient input handling, not unauthenticated)"
                            ),
                        )
                elif tag_len < overhead or (category == "valid" and tag_len != overhead):
                    fail_as(
                        "wrong_result",
                        kind="crypto",
                        label=f"AES-GCM with a {tag_bits}-bit tag",
                        operation="C_Encrypt",
                        mechanism="CKM_AES_GCM",
                        expected=f"a {overhead}-byte tag",
                        actual=f"a {tag_len}-byte tag",
                        summary=(
                            f"AES-GCM was asked for a {tag_bits}-bit tag and produced a "
                            f"{tag_len}-byte tag"
                        ),
                    )
                elif tag_len != overhead:
                    xfail_as(
                        "honest_deviation",
                        kind="crypto",
                        label=f"AES-GCM accepted a sub-96-bit tag ({tag_bits} bits), but "
                        f"produced a {tag_len}-byte tag instead",
                    )
                elif category == "weak":
                    note(
                        f"AES-GCM gives a tag of {tag_bits} bits if it is asked for it"
                        + (": no authentication" if tag_bits == 0 else ""),
                        ComplianceLevel.NOT_RECOMMENDED,
                        'PKCS#11 v3.2, section 6.13.7: "any value between 0 and 128"; '
                        "NIST SP 800-38D, section 5.2.1.2",
                    )
                # valid: accepting a valid tag length is correct → pass (fall through)
            else:
                assert rv_on_reject is not None
                if category == "valid":
                    # A module that rejects a NIST-permitted tag length deviates from
                    # the spec; a module declining valid GCM params is an honest
                    # deviation — recorded as xfail, never a hard fail.
                    xfail_as(
                        "honest_deviation",
                        kind="crypto",
                        label=(f"AES-GCM rejected a NIST-permitted tag length ({tag_bits} bits)"),
                        actual=rv_on_reject,
                    )
                else:
                    # invalid or weak: reject is expected — classify via rv.
                    suffix = (
                        "structurally invalid"
                        if category == "invalid"
                        else "below 96-bit NIST floor"
                    )
                    classify_negative_rv(
                        rv_on_reject,
                        _WEAK_PARAM_REJECT_RVS,
                        label=f"AES-GCM with {tag_bits}-bit tag ({suffix})",
                        kind="crypto",
                    )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


# ---------------------------------------------------------------------------
# GCM full-tag enforcement on decryption (hardening G2.4)
# ---------------------------------------------------------------------------

# CKRs that a conformant module returns when GCM tag verification fails.
# v3.2 names CKR_AEAD_DECRYPT_FAILED for this in the message functions.
_GCM_TAG_VERIFY_REJECT_RVS = (
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
)


class TestGcmFullTagEnforcedOnVerify:
    """Probe whether the module verifies the full GCM tag on decryption.

    A conformant AES-GCM implementation must recompute and compare all 128 bits
    of the tag. A module that verifies only a prefix of the tag will accept
    ciphertext whose trailing tag bytes have been corrupted, enabling authentication
    bypass. This probe encrypts with a 128-bit tag, corrupts the trailing 4 bytes
    of the tag, and asserts that decryption is rejected.

    References: NIST SP 800-38D §7.2 (decryption); PKCS#11 v3.2 section 6.13.
    """

    def test_gcm_full_tag_enforced_on_verify(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("AES_GCM not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            iv = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
            pt = b"F" * 32
            # Encrypt with a 128-bit tag; output = ciphertext || 16-byte tag.
            mech_enc = mech_gcm(CKM_AES_GCM, iv, tag_bits=128)
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_GCM,
                pt,
                mech_param=mech_enc,
                output_overhead=16,
            )
            # Corrupt the trailing 4 bytes of the tag (the suffix of the 16-byte tag).
            # A full-tag-verifying module will always reject this; a prefix-only
            # verifier may accept it.
            tampered = ct[:-4] + bytes(b ^ 0xFF for b in ct[-4:])
            # Decrypt with the same 128-bit tag spec — do NOT lower to 96 bits.
            mech_dec = mech_gcm(CKM_AES_GCM, iv, tag_bits=128)
            rv_on_reject: int | None = None
            try:
                decrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_GCM,
                    tampered,
                    mech_param=mech_dec,
                    output_size_hint=len(ct) + 16,
                    retry_on_buffer_too_small=True,
                )
            except AssertionError as exc:
                note_unverified_plaintext(exc, pt, mechanism="CKM_AES_GCM", function="C_Decrypt")
                rv_on_reject = getattr(exc, "rv", None)
                if rv_on_reject is None:
                    raise
            if rv_on_reject is None:
                # Decryption succeeded despite corrupted trailing tag bytes.
                fail_as(
                    "accepted_invalid",
                    kind="crypto",
                    label=(
                        "AES-GCM verified only a tag prefix — "
                        "accepted ciphertext with corrupted trailing tag bytes"
                    ),
                    operation="C_Decrypt",
                    mechanism="CKM_AES_GCM",
                )
            else:
                # Rejection is the correct outcome — classify via rv.
                classify_negative_rv(
                    rv_on_reject,
                    _GCM_TAG_VERIFY_REJECT_RVS,
                    label="AES-GCM decryption rejection of corrupted trailing tag bytes",
                    kind="crypto",
                )
                # A module that refuses every message refuses the changed one too.
                rv, function = int(CKR_OK), "C_Decrypt"
                try:
                    decrypt_single(
                        rs.raw,
                        rs.sh,
                        key,
                        CKM_AES_GCM,
                        ct,
                        mech_param=mech_gcm(CKM_AES_GCM, iv, tag_bits=128),
                        output_size_hint=len(ct) + 16,
                        retry_on_buffer_too_small=True,
                    )
                except CkrAssertionError as exc:
                    rv, function = exc.rv, exc.operation or function
                judge_valid_request(rv, "CKM_AES_GCM decryption of the unchanged message", function)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


# ---------------------------------------------------------------------------
# CCM NULL nonce with non-zero length (subprocess -- crash risk) (hardening G2.5)
# ---------------------------------------------------------------------------


class TestCcmNullNonceWithLength:
    """Test CCM with NULL nonce pointer but non-zero ulNonceLen.

    This NULL-pointer + non-zero-length mismatch can cause a NULL dereference
    crash in modules that use ulNonceLen without first checking whether
    pNonce is non-NULL. The probe asserts that C_EncryptInit either returns a
    clean error or initialises successfully without crashing.

    References: NIST SP 800-38C §A.1 (nonce requirements); PKCS#11 v3.2 section 6.13.
    """

    def test_ccm_null_nonce_with_length(self, p11_raw_session: Any, p11_config: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CCM"):
            pytest.skip("AES_CCM not supported")
        result = run_probe(
            "parameter_validation",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "ccm_null_nonce",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, stdout, stderr = result.returncode, result.stdout, result.stderr
        assert_subprocess_no_crash(
            rc,
            stdout,
            stderr,
            context="CCM NULL nonce pointer with nonzero ulNonceLen",
        )


# ---------------------------------------------------------------------------
# CCM oversize (16-byte) nonce
# ---------------------------------------------------------------------------


class TestCcmOversizeNonce:
    """Probe CCM encrypt setup with a genuine 16-byte nonce.

    CCM nonces are 7..13 bytes (NIST SP 800-38C App. A); a 16-byte nonce is
    structurally invalid and encrypt setup must reject it. This standalone
    negative probe is independent of the ECMA KATs, whose 16-byte source field
    is a formatted ``B_0`` block (positive vectors, translated by the ACVP
    loader) rather than a nonce.
    """

    def test_ccm_16byte_nonce_rejected(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CCM"):
            pytest.skip("AES_CCM not supported")
        key = gen_aes_key(rs.raw, rs.sh, 128)
        try:
            pt = b"C" * 32
            mech = mech_ccm(
                CKM_AES_CCM,
                bytes(range(16)),
                data_len=len(pt),
                aad=None,
                mac_len=16,
            )
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            classify_negative_rv(
                rv,
                (CKR_MECHANISM_PARAM_INVALID,),
                label="AES-CCM with 16-byte nonce",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


# ---------------------------------------------------------------------------
# Lengths just outside of the range
# ---------------------------------------------------------------------------


def _aead(name: str, lengths: dict[str, int], first: int = 1) -> Any:
    """The parameters of AES-GCM or AES-CCM for `_AEAD_TEXT`, with other ``lengths``.

    ``first`` is the first byte of the IV.
    """
    iv = bytes(range(first, first + lengths.get("nonce bytes", 12)))
    if name == "AES_GCM":
        return mech_gcm(CKM_AES_GCM, iv, tag_bits=lengths.get("tag bits", 128))
    size = lengths.get("MAC bytes", 16)
    return mech_ccm(CKM_AES_CCM, iv, data_len=len(_AEAD_TEXT), aad=None, mac_len=size)


_AEAD_TEXT = bytes(range(32))


class TestAeadLengthsOutOfRange:
    """The lengths next to the allowed ones, and the operation after the refusal.

    PKCS#11 v3.2, section 6.13.7: ulTagBits is "any value between 0 and 128", the nonce of CCM
    has 7 to 13 bytes, and its MAC 4, 6, 8, 10, 12, 14 or 16.
    """

    @pytest.mark.parametrize(
        ("name", "lengths"),
        [
            pytest.param("AES_GCM", {"tag bits": 136}, id="gcm-tag-136-bits"),
            pytest.param("AES_CCM", {"nonce bytes": 6}, id="ccm-nonce-6"),
            pytest.param("AES_CCM", {"nonce bytes": 14}, id="ccm-nonce-14"),
            pytest.param("AES_CCM", {"MAC bytes": 2}, id="ccm-mac-2"),
            pytest.param("AES_CCM", {"MAC bytes": 5}, id="ccm-mac-5"),
            pytest.param("AES_CCM", {"MAC bytes": 18}, id="ccm-mac-18"),
        ],
    )
    def test_refused_and_the_next_one_works(
        self, p11_raw_session: Any, name: str, lengths: dict[str, int]
    ) -> None:
        rs = p11_raw_session
        for flag in (CKF_ENCRYPT, CKF_DECRYPT):
            skip_unless_mechanism_flag(rs, name, int(flag))
        attrs = {CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True}
        key = gen_aes_key_or_xfail(rs, attrs=attrs)
        try:
            sealed = self._run(rs, name, key, "Encrypt", _AEAD_TEXT, {}, 1)
            judge_valid_request(sealed[0], f"{name} encryption", "C_Encrypt")
            works: dict[str, tuple[int, bytes]] = {}
            # A module may take each IV for one encryption only.
            steps = (("Encrypt", _AEAD_TEXT, 2, 3), ("Decrypt", sealed[1], 1, 1))
            with Attempts() as attempts:
                for function, data, bad_iv, iv in steps:
                    refusal = self._run(rs, name, key, function, data, lengths, bad_iv)[0]
                    with attempts.one():
                        classify_negative_rv(
                            refusal,
                            _WEAK_PARAM_REJECT_RVS,
                            label=f"C_{function} with {name}, "
                            + ", ".join(f"{what} {size}" for what, size in lengths.items()),
                            kind="crypto",
                            operation=f"C_{function}Init",
                            mechanism=f"CKM_{name}",
                        )
                    works[function] = self._run(rs, name, key, function, data, {}, iv)
                    self._judge_the_next(function, name, refusal, works[function][0])
                works["Encrypt"] = self._run(rs, name, key, "Decrypt", works["Encrypt"][1], {}, 3)
                for function in ("Decrypt", "Encrypt"):
                    expect_rv(works[function][0], CKR_OK, operation="C_Decrypt")
                    assert_correct(
                        actual=works[function][1],
                        expected=_AEAD_TEXT,
                        label=f"C_{function} after refused {name} parameters",
                        operation=f"C_{function}",
                        mechanism=f"CKM_{name}",
                    )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @staticmethod
    def _run(
        rs: Any,
        name: str,
        key: int,
        function: str,
        data: bytes,
        lengths: dict[str, int],
        first: int,
    ) -> tuple[int, bytes]:
        """The first error of Init and the call after it, or CKR_OK and the output."""
        mech = _aead(name, lengths, first)
        rv = int(getattr(rs.raw, f"C_{function}Init")(rs.sh, mech.byref(), key))
        if rv != CKR_OK:
            return rv, b""
        out, size = (ctypes.c_ubyte * 128)(), ctypes.c_ulong(128)
        call = getattr(rs.raw, f"C_{function}")
        rv = int(call(rs.sh, to_ubyte_buf(data), len(data), out, ctypes.byref(size)))
        return rv, output_of(f"C_{function}", rv, out, size.value)

    @staticmethod
    def _judge_the_next(function: str, name: str, refusal: int, rv: int) -> None:
        if rv == CKR_OPERATION_ACTIVE:
            classify_lifecycle_effect(
                claimed_success=True,
                effect_observed=True,
                label=f"C_{function}Init or C_{function} refused {name} parameters with "
                f"{ckr_name(refusal)} but left the operation active",
                label_tells_all=True,
            )
        # The same request, but for the IV, was accepted before.
        expect_rv(rv, CKR_OK, operation=f"C_{function}")


# ---------------------------------------------------------------------------
# GCM IV weakness
# ---------------------------------------------------------------------------

_WEAK_GCM_IVS = [
    pytest.param(b"", id="empty-iv"),
    pytest.param(b"\x00", id="single-zero-byte-iv"),
    pytest.param(b"\x00" * 4, id="4-zero-bytes-iv"),
]


class TestGcmIvWeakness:
    """Probe whether the module accepts empty/short GCM IVs.

    An empty IV is outside the NIST SP 800-38D input requirements and must be
    rejected. Every nonempty IV length is representable in PKCS #11, so
    acceptance of a short nonempty IV passes and clean rejection xfails.
    """

    @pytest.mark.parametrize("iv", _WEAK_GCM_IVS)
    def test_gcm_weak_iv(self, p11_raw_session: Any, iv: bytes) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("AES_GCM not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            pt = b"B" * 32
            mech = mech_gcm(CKM_AES_GCM, iv, tag_bits=128)
            reject_exc: AssertionError | None = None
            try:
                encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_GCM,
                    pt,
                    mech_param=mech,
                    output_overhead=16,
                )
            except AssertionError as exc:
                reject_exc = exc
            label = f"AES-GCM with {len(iv)}-byte IV"
            if not iv:
                reject_or_classify(reject_exc, _WEAK_PARAM_REJECT_RVS, label=label)
            elif reject_exc is not None:
                if not isinstance(reject_exc, CkrAssertionError):
                    raise reject_exc
                reject_or_classify(reject_exc, (CKR_OK,), label=label, kind="crypto")
            # else: a nonempty IV is representable input; acceptance passes.
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


# ---------------------------------------------------------------------------
# GCM IV reuse
# ---------------------------------------------------------------------------


def _require_plaintext(
    rs: Any,
    key: int,
    mechanism: int,
    ciphertext: bytes,
    plaintext: bytes,
    param: PackedMechanism,
    label: str,
) -> None:
    """The module took a weak parameter, so its own ciphertext must give the data back."""
    back = decrypt_single(rs.raw, rs.sh, key, mechanism, ciphertext, mech_param=param)
    assert_correct(
        actual=back,
        expected=plaintext,
        label=label,
        operation="C_Decrypt",
        mechanism=ckm_name(mechanism),
    )


class TestGcmIvReuse:
    """Record module posture when the caller reuses an IV with the same key.

    Reusing an IV with the same key in GCM completely breaks confidentiality
    and authenticity. NIST SP 800-38D places that uniqueness requirement on the
    authenticated-encryption system; PKCS#11 accepts a caller-supplied IV and
    does not require modules to retain per-key IV history.
    """

    def test_gcm_iv_reuse_same_key(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("AES_GCM not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            iv = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
            pt1 = b"A" * 32
            pt2 = b"B" * 32
            mech1 = mech_gcm(CKM_AES_GCM, iv, tag_bits=128)
            ct1 = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_GCM,
                pt1,
                mech_param=mech1,
                output_overhead=16,
            )
            # Second encrypt with SAME key + SAME IV.
            mech2 = mech_gcm(CKM_AES_GCM, iv, tag_bits=128)
            reject_exc: AssertionError | None = None
            try:
                ct2 = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_GCM,
                    pt2,
                    mech_param=mech2,
                    output_overhead=16,
                )
            except AssertionError as exc:
                reject_exc = exc
            if reject_exc is not None:
                reject_or_classify(
                    reject_exc,
                    _WEAK_PARAM_REJECT_RVS,
                    label="AES-GCM caller-supplied IV reuse with the same key",
                )
            else:
                for mech, ciphertext, plaintext in ((mech1, ct1, pt1), (mech2, ct2, pt2)):
                    _require_plaintext(
                        rs, key, CKM_AES_GCM, ciphertext, plaintext, mech, "AES-GCM with a used IV"
                    )
                note(
                    "The caller reused an AES-GCM IV with the same key; PKCS#11 does not "
                    "require the module to track caller-supplied IV history",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="NIST SP 800-38D §8.3; PKCS#11 CK_GCM_PARAMS",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


# ---------------------------------------------------------------------------
# GCM NULL AAD pointer with non-zero length (subprocess -- crash risk)
# ---------------------------------------------------------------------------


class TestGcmAadNullWithLength:
    """Test GCM and CCM with NULL AAD pointer but non-zero AAD length.

    This NULL-pointer + non-zero-length mismatch can cause crashes in
    modules that dereference pAAD without checking ulAADLen first. PKCS#11 v3.2 allows it
    only "if ulAADLen is 0". A module that encrypts anyway says that it authenticated
    16 bytes that it never got.
    """

    def test_gcm_null_aad_pointer_nonzero_length(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        param = mech_gcm(CKM_AES_GCM, bytes(range(12)), aad=bytes(16))
        self._judge(p11_raw_session, p11_config, "GCM", param)

    def test_ccm_null_aad_pointer_nonzero_length(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        param = mech_ccm(CKM_AES_CCM, bytes(range(12)), data_len=16, aad=bytes(16))
        self._judge(p11_raw_session, p11_config, "CCM", param)

    @staticmethod
    def _judge(rs: Any, p11_config: Any, mode: str, with_aad: PackedMechanism) -> None:
        """``with_aad`` is the same request with an AAD: it shows whether a refusal counts."""
        mechanism = int(with_aad.ck.mechanism)
        if not rs.has_mechanism(f"AES_{mode}"):
            pytest.skip(f"AES_{mode} not supported")
        result = run_probe(
            "parameter_validation",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": f"{mode.lower()}_null_aad",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, stdout, stderr = result.returncode, result.stdout, result.stderr
        label = f"{mode} NULL AAD pointer with nonzero ulAADLen"
        assert_subprocess_no_crash(rc, stdout, stderr, context=label)
        judge_bad_argument(stdout, "C_EncryptInit", (CKR_MECHANISM_PARAM_INVALID,), context=label)
        key = gen_aes_key_or_xfail(rs, 256)
        rv = int(CKR_OK)
        try:
            encrypt_single(rs.raw, rs.sh, key, mechanism, bytes(16), mech_param=with_aad)
        except CkrAssertionError as exc:
            rv = exc.rv
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        judge_valid_start(rs, rv, "C_EncryptInit", mechanism)


# ---------------------------------------------------------------------------
# PSS salt length validation
# ---------------------------------------------------------------------------

_PSS_SALT_LENGTHS = [
    pytest.param(0, id="sLen-0-deterministic"),
]

_PSS_ZERO_SALT_RUNTIME_REJECT_RVS = (
    *_WEAK_PARAM_REJECT_RVS,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
)


class TestPssSaltLength:
    """Probe RSA-PSS salt length edge cases.

    sLen=0 makes PSS deterministic, but it is a STANDARDIZED variant (RFC 8017
    §9.1 / FIPS 186-5) that yields correct, verifiable, non-forgeable signatures
    -- accepting it is NOT a crypto-correctness break. So a module that signs
    sLen=0 and the signature verifies is correct (pass); one that cleanly
    declines deterministic PSS is exercising a policy choice (xfail); only a
    module that accepts sLen=0 yet produces a signature that does NOT verify has
    a real break (fail). (sLen > modLen/8 - hLen - 2 IS invalid and is covered
    by test_pss_excessive_salt_length.)
    """

    @pytest.mark.parametrize("salt_len", _PSS_SALT_LENGTHS)
    def test_pss_zero_salt_length(self, p11_raw_session: Any, salt_len: int) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")
        if not rs.has_mechanism("SHA256_RSA_PKCS_PSS"):
            pytest.skip("SHA256_RSA_PKCS_PSS not supported")
        pub, priv = gen_rsa_keypair(
            rs.raw,
            rs.sh,
            2048,
            private_attrs={CKA_SIGN: True, CKA_TOKEN: False},
            public_attrs={CKA_VERIFY: True, CKA_TOKEN: False},
        )
        try:
            pss = mech_pss(
                CKM_SHA256_RSA_PKCS_PSS,
                hash_mech=CKM_SHA256,
                mgf=CKG_MGF1_SHA256,
                salt_len=salt_len,
            )
            data = b"PSS salt length test"
            # sLen=0 is a VALID deterministic PSS variant (RFC 8017 §9.1 /
            # FIPS 186-5). The finding is NOT "the module accepted it" -- that is
            # correct -- but only "the module produced a signature that does not
            # verify". Sign, then verify the result with the same sLen.
            signature: bytes | None = None
            try:
                signature = sign_single(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_SHA256_RSA_PKCS_PSS,
                    data,
                    mech_param=pss,
                )
            except AssertionError as exc:
                # A module/policy may decline deterministic PSS with a clean
                # reject -- a recorded capability/policy deviation, not a finding.
                xfail_if_known_ckr(
                    exc,
                    _PSS_ZERO_SALT_RUNTIME_REJECT_RVS,
                    f"RSA-PSS sLen={salt_len} (deterministic, RFC 8017 §9.1) declined by module",
                )
                raise
            label = f"RSA-PSS sLen={salt_len} deterministic signature"
            local_public_key = read_rsa_public_key_or_xfail(rs, pub, label=label)
            if not rsa_pss_local(
                local_public_key,
                data,
                signature,
                hashes.SHA256(),
                hashes.SHA256(),
                salt_len,
            ):
                classify(
                    "wrong_result",
                    kind="crypto",
                    label=label,
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS_PSS",
                    summary=(
                        f"RSA-PSS sLen={salt_len}: module accepted the deterministic-PSS "
                        "sign operation but its signature fails exact-salt local cross-verify"
                    ),
                )
            pss_verify = mech_pss(
                CKM_SHA256_RSA_PKCS_PSS,
                hash_mech=CKM_SHA256,
                mgf=CKG_MGF1_SHA256,
                salt_len=salt_len,
            )
            try:
                verified = verify_single(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKM_SHA256_RSA_PKCS_PSS,
                    data,
                    signature,
                    mech_param=pss_verify,
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _PSS_ZERO_SALT_RUNTIME_REJECT_RVS,
                    f"RSA-PSS sLen={salt_len} verify is not operational",
                )
                raise
            if not verified:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label=label,
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS_PSS",
                    summary=f"RSA-PSS sLen={salt_len}: module accepted the deterministic-PSS sign "
                    f"operation but the produced signature does not verify (invalid signature)",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_pss_excessive_salt_length(self, p11_raw_session: Any) -> None:
        """PSS with salt exceeding maximum: sLen > (modLen/8 - hashLen - 2).

        For 2048-bit RSA with SHA-256 (32-byte hash):
        max sLen = 256 - 32 - 2 = 222 bytes.
        We use one byte less than the modulus has, which exceeds the limit.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")
        if not rs.has_mechanism("SHA256_RSA_PKCS_PSS"):
            pytest.skip("SHA256_RSA_PKCS_PSS not supported")
        pub, priv = gen_rsa_keypair(
            rs.raw,
            rs.sh,
            2048,
            private_attrs={CKA_SIGN: True, CKA_TOKEN: False},
            public_attrs={CKA_VERIFY: True, CKA_TOKEN: False},
        )
        try:
            most, salt_len = rsa_len(pub) - 32 - 2, rsa_len(pub) - 1
            pss = mech_pss(
                CKM_SHA256_RSA_PKCS_PSS,
                hash_mech=CKM_SHA256,
                mgf=CKG_MGF1_SHA256,
                salt_len=salt_len,
            )
            data = b"PSS excessive salt test"
            try:
                sign_single(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_SHA256_RSA_PKCS_PSS,
                    data,
                    mech_param=pss,
                )
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    (CKR_MECHANISM_PARAM_INVALID,),
                    label=f"RSA-PSS sLen={salt_len} exceeds the SHA-256 maximum of {most}",
                    kind="crypto",
                )
                return
            classify(
                "accepted_invalid",
                kind="crypto",
                label=f"RSA-PSS sLen={salt_len} exceeds the SHA-256 maximum of {most}",
                operation="C_Sign",
                mechanism="CKM_SHA256_RSA_PKCS_PSS",
                actual="CKR_OK",
                expected=CKR_MECHANISM_PARAM_INVALID,
                summary=f"RSA-PSS accepted invalid sLen={salt_len} above the maximum of {most}",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


# ---------------------------------------------------------------------------
# XTS identical key halves
# ---------------------------------------------------------------------------


class TestXtsKeyValidation:
    """An AES-XTS key whose two halves are identical.

    XTS uses one half for the data and the other one for the tweak. If they are the same,
    chosen ciphertexts tell an attacker more than they should. The FIPS 140 implementation
    guidance therefore asks for different halves. PKCS#11 does not, and the ciphertext is the
    one that XTS defines: a module may refuse such a key, when it is imported or used, or take it.
    Every refusal is right, also CKR_FUNCTION_FAILED: a library below may refuse the key itself.
    """

    def test_xts_identical_keys(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_XTS"):
            pytest.skip("AES_XTS not supported")
        # A module may take keys of one size only. The second one is tried only if it refused
        # every key of the first one.
        for size in (16, 32):
            half, other = _XTS_HALF[:size], _XTS_OTHER_HALF[:size]
            refused = _xts_refusal(rs, half, half)
            if refused is None:
                note(
                    "Module encrypts with an AES-XTS key that has two identical halves",
                    ComplianceLevel.VENDOR,
                    reference="FIPS 140-3 IG C.I: the two halves of an XTS key have to differ. "
                    "PKCS#11 has no such rule",
                )
                return
            # The refusal is about the halves only if the module takes different ones.
            control = _xts_refusal(rs, half, other)
            operation = refused.called or refused.operation
            if control is None and is_device_or_general_error(refused.rv):
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label="AES-XTS key with identical halves",
                    operation=operation,
                    mechanism="CKM_AES_XTS",
                    actual=refused.rv,
                    summary=f"{operation} returned {ckr_name(refused.rv)} for an AES-XTS key with "
                    "two identical halves. That is an error of the module and no refusal of the "
                    "key; the same request with two different halves works",
                )
            classify_refusal(
                refused.rv,
                label="AES-XTS key with identical halves",
                operation=operation,
                mechanism="CKM_AES_XTS",
                any_reason=True,
            )
            if control is None:
                return
            if size == 16 and is_refusal(control.rv) and control.rv not in _NOT_ABOUT_A_SIZE:
                continue
            skip_if_start_not_offered(rs, control, int(CKM_AES_XTS))
            judge_valid_request(
                control.rv,
                "AES-XTS encryption with two different halves",
                control.called or control.operation or "C_EncryptInit",
            )
            return


_XTS_HALF = bytes.fromhex("3c4f1b9e72d805a6e1935dc84a07bf62d57a08e3b61c4f92870de9355bc1a64e")
_XTS_OTHER_HALF = bytes.fromhex("a95e07d3168bf24cc97036e1bd528f146ef3409b2dc85a71fb16843ea0d97c25")
_NOT_ABOUT_A_SIZE = (CKR_MECHANISM_INVALID, CKR_FUNCTION_NOT_SUPPORTED)


def _xts_refusal(rs: Any, data_half: bytes, tweak_half: bytes) -> CkrAssertionError | None:
    """Import an AES-XTS key and encrypt two blocks; the refusal, if there is one.

    A ciphertext has to be the right one.
    """
    data_unit, plaintext = bytes(16), b"C" * 32  # the data unit sequence number, two blocks
    key = 0
    try:
        key = import_secret_key_negotiated(
            rs,
            CKK_AES_XTS,
            data_half + tweak_half,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
            purpose="AES-XTS key import",
        )
        made = encrypt_single(
            rs.raw,
            rs.sh,
            key,
            CKM_AES_XTS,
            plaintext,
            mech_param=mech_bytes(CKM_AES_XTS, data_unit),
        )
    except CkrAssertionError as exc:
        return exc
    finally:
        if key:
            destroy_quietly(rs.raw, rs.sh, key)
    halves = "identical" if data_half == tweak_half else "different"
    assert_correct(
        actual=made,
        expected=_xts_encrypt(data_half, tweak_half, data_unit, plaintext),
        label=f"AES-XTS encryption with two {halves} halves",
        operation="C_Encrypt",
        mechanism="CKM_AES_XTS",
        source="AES-ECB of the cryptography package",
    )
    return None


def _xts_encrypt(data_half: bytes, tweak_half: bytes, data_unit: bytes, plaintext: bytes) -> bytes:
    """AES-XTS of whole blocks (IEEE 1619), from single AES blocks.

    The XTS mode of the cryptography package takes no key with two identical halves.
    """

    def number(block: bytes) -> int:
        return int.from_bytes(block, "little")  # spec-mandated-le: IEEE 1619

    def encrypt_block(key: bytes, block: int) -> int:
        cipher = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # nosec B305
        return number(cipher.update(block.to_bytes(16, "little")))

    mask = encrypt_block(tweak_half, number(data_unit))
    made = b""
    for start in range(0, len(plaintext), 16):
        block = number(plaintext[start : start + 16])
        made += (encrypt_block(data_half, block ^ mask) ^ mask).to_bytes(16, "little")
        mask <<= 1  # times x in GF(2^128)
        if mask >> 128:
            mask ^= (1 << 128) | 0x87
    return made


# ---------------------------------------------------------------------------
# RSA weak public exponent
# ---------------------------------------------------------------------------

_WEAK_RSA_EXPONENTS = [
    pytest.param(0, id="e=0"),
    pytest.param(1, id="e=1"),
    pytest.param(2, id="e=2"),
    pytest.param(3, id="e=3-low"),
    pytest.param(4, id="e=4"),
]

# Cryptographically invalid public exponents (no usable RSA key exists): e=0
# (no inverse), e=1 (identity -- no encryption), and even exponents e=2/e=4
# (no inverse modulo phi(n)). Accepting one of these is a
# crypto-correctness break (fail). e=3 is a valid (if low) odd exponent that a
# conformant module may legitimately accept, so it stays a posture note.
_CRYPTO_INVALID_RSA_EXPONENTS = {0, 1, 2, 4}


class TestRsaExponent:
    """Probe whether the module rejects weak RSA public exponents.

    e=0 is invalid, e=1 produces identity encryption (m^1 mod n = m), e=2/e=4
    are even, and e=3 is a historically common but weak low public exponent.
    The cryptographically invalid exponents (e in {0, 1, 2, 4}) must be
    rejected; e=3 is weak-but-valid posture.
    """

    @pytest.mark.parametrize("exponent", _WEAK_RSA_EXPONENTS)
    def test_rsa_weak_public_exponent(self, p11_raw_session: Any, exponent: int) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")
        # Encode exponent as big-endian bytes
        byte_len = max(1, (exponent.bit_length() + 7) // 8)
        exp_bytes = exponent.to_bytes(byte_len, "big")
        attrs = {CKA_PUBLIC_EXPONENT: exp_bytes}
        reject_exc: AssertionError | None = None
        pub = priv = 0
        try:
            pub, priv = gen_rsa_keypair(
                rs.raw, rs.sh, SIZES[RSA][0], public_attrs=attrs, exact=True
            )
        except AssertionError as exc:
            reject_exc = exc
        # Only these codes can mean the size. Any other one is judged as the answer it is.
        where = ""
        if isinstance(reject_exc, CkrAssertionError) and reject_exc.rv in _WEAK_PARAM_REJECT_RVS:
            size = normal_size(rs, RSA)
            if size != SIZES[RSA][0]:
                refused = f"{SIZES[RSA][0]} bits: {ckr_name(reject_exc.rv)}"
                where = f" and {size} bits ({refused})"
                note(
                    f"RSA keygen with public exponent e={exponent} was sent with {size} bits, "
                    f"because the token does not offer the first size ({refused})",
                    ComplianceLevel.STANDARD,
                )
                try:
                    pub, priv = gen_rsa_keypair(rs.raw, rs.sh, size, public_attrs=attrs, exact=True)
                    reject_exc = None
                except AssertionError as exc:
                    reject_exc = exc

        if exponent in _CRYPTO_INVALID_RSA_EXPONENTS:
            # crypto-correctness: no usable RSA key exists for this
            # exponent; acceptance is a break (fail).
            try:
                reject_or_classify(
                    reject_exc,
                    _WEAK_PARAM_REJECT_RVS,
                    label=f"RSA keygen with cryptographically invalid exponent e={exponent}{where}",
                )
            finally:
                destroy_quietly(rs.raw, rs.sh, pub)
                destroy_quietly(rs.raw, rs.sh, priv)
            assert isinstance(reject_exc, CkrAssertionError)  # anything else has ended the test
            require_rsa_generation(rs, reject_exc.rv)
            return

        # e=3: valid-but-weak low exponent -- posture choice, not a break.
        if reject_exc is not None:
            # A refusal of the low exponent is acceptable, an error of the module is none.
            if not isinstance(reject_exc, CkrAssertionError):
                raise reject_exc
            classify_refusal(
                reject_exc.rv,
                label=f"RSA keygen with the low exponent e={exponent}{where}",
                operation="C_GenerateKeyPair",
                mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                any_reason=True,
            )
            require_rsa_generation(rs, reject_exc.rv)
            return
        try:
            note(
                f"Module accepts RSA keygen with public exponent e={exponent}",
                ComplianceLevel.VENDOR,
                reference="FIPS 186-5: public exponent must be odd and >= 65537 for key generation",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


# ---------------------------------------------------------------------------
# EC point validation for ECDH
# ---------------------------------------------------------------------------

_INVALID_EC_POINTS = [
    pytest.param("off_curve", id="off-curve-point"),
    pytest.param("infinity", id="point-at-infinity"),
    pytest.param("truncated", id="truncated-point"),
    pytest.param("der_length", id="der-length-too-long"),
]

# Low-order u-coordinates for Montgomery curves (raw little-endian, no DER wrapper).
# For X25519: u=0 is definitively low-order; X25519(k, 0) == 0 for all k.
# For X448: u=0 is definitively low-order; X448(k, 0) == 0 for all k.
# RFC 7748 §6.1 defines the all-zero shared secret as the low-order / small-subgroup
# result and makes the contributory-behaviour check OPTIONAL.
_MONTGOMERY_LOW_ORDER_POINTS = [
    pytest.param(
        "x25519",
        b"\x00" * 32,  # u=0 (little-endian), low-order point
        32,
        id="x25519-u0",
    ),
    pytest.param(
        "x448",
        b"\x00" * 56,  # u=0 (little-endian), low-order point
        56,
        id="x448-u0",
    ),
]


class TestEcPointValidation:
    """Probe whether the module validates EC public keys in ECDH derive.

    Invalid points (off-curve, infinity, truncated) used in ECDH can leak
    the private key through invalid-curve attacks. Modules must validate
    incoming public keys per NIST SP 800-56A.
    """

    @pytest.mark.parametrize("point_type", _INVALID_EC_POINTS)
    def test_ecdh_invalid_point(self, p11_raw_session: Any, point_type: str) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("EC key generation not supported")
        if not rs.has_mechanism("ECDH1_DERIVE"):
            pytest.skip("ECDH1_DERIVE not supported")

        pub, priv = gen_nist_keypair(
            rs.raw,
            rs.sh,
            private_attrs={CKA_DERIVE: True, CKA_TOKEN: False},
        )
        try:
            # Validate the provider's conventional point before selecting the raw
            # form advertised by CKM_ECDH1_DERIVE. The crafted invalid bytes below
            # must never be parsed or normalized again: they are the exact negative
            # evidence sent to the provider mechanism.
            valid_point = read_conventional_ec_point_or_xfail(
                rs,
                pub,
                nist_curve(pub).host,
                label="CKM_ECDH1_DERIVE: invalid-point baseline",
            )
            selected_point = select_ecdh_point_form(
                valid_point,
                supports_compressed=rs.has_mechanism_flag(CKM_ECDH1_DERIVE, int(CKF_EC_COMPRESS)),
                supports_uncompressed=rs.has_mechanism_flag(
                    CKM_ECDH1_DERIVE, int(CKF_EC_UNCOMPRESS)
                ),
            )
            invalid_point = self._craft_invalid_point(
                selected_point, point_type, nist_curve(pub).host
            )

            # crypto-correctness: deriving a shared secret from an
            # off-curve / infinity / truncated public point enables an
            # invalid-curve attack that can leak the private key (NIST SP
            # 800-56A requires full public-key validation). Accepting the
            # derive is a break (fail); an expected reject is pass; another
            # clean reject is xfail.
            def derive(point: bytes) -> int:
                return derive_key(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_ECDH1_DERIVE,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                        CKA_TOKEN: False,
                        CKA_VALUE_LEN: 32,
                    },
                    mech_param=mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=point),
                )

            derived = 0
            reject_exc: AssertionError | None = None
            try:
                derived = derive(invalid_point)
            except AssertionError as exc:
                reject_exc = exc

            try:
                if point_type == "der_length" and isinstance(reject_exc, CkrAssertionError):
                    # A token need not read DER, and as a raw point these bytes are no point
                    # either. So every reason is right, if it takes the point itself.
                    label = "ECDH derive with a DER length that is longer than the point"
                    classify_refusal(reject_exc.rv, label=label, kind="crypto")

                    def send() -> int:
                        nonlocal derived
                        try:
                            derived = derive(selected_point)
                        except CkrAssertionError as exc:
                            return exc.rv
                        return int(CKR_OK)

                    require_mechanism(rs, reject_exc.rv, "C_DeriveKey", CKM_ECDH1_DERIVE, send)
                    return
                reject_or_classify(
                    reject_exc,
                    _BAD_POINT_REJECT_RVS,
                    label=f"ECDH derive with {point_type} EC public point (invalid-curve attack)",
                    kind="crypto",
                )
            finally:
                if derived:
                    destroy_quietly(rs.raw, rs.sh, derived)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize("curve_name,low_order_point,secret_len", _MONTGOMERY_LOW_ORDER_POINTS)
    def test_ecdh_montgomery_low_order_point(
        self,
        p11_raw_session: Any,
        curve_name: str,
        low_order_point: bytes,
        secret_len: int,
    ) -> None:
        """Probe X25519/X448 ECDH with a low-order peer point (u=0).

        A low-order peer public key leads to a degenerate shared secret. RFC 7748
        §6.1 permits -- but does not require -- modules to reject low-order inputs:
        scalar clamping already protects the private key, so a module that produces
        an all-zero shared secret is conformant. The only outright crypto-correctness
        break is a NON-ZERO shared secret from a low-order point (miscomputation on
        a Montgomery ladder).

        Outcomes (RFC 7748 §6.1):
        - Derive rejected cleanly → module enforces contributory-behaviour check
          (optional hardening). Recorded as a compliance note, not a finding.
        - Derive succeeds, shared secret is all-zero → permitted per RFC 7748 §6.1.
          Recorded as a compliance note.
        - Derive succeeds, shared secret is non-zero → miscomputation; X(k,0)==0
          for all k by definition of the Montgomery ladder. Hard-fail (crypto kind).
        - Derive succeeds but secret is unreadable → xfail (not_operational).
        """
        rs = p11_raw_session
        if not rs.has_mechanism("EC_MONTGOMERY_KEY_PAIR_GEN"):
            pytest.skip(f"EC_MONTGOMERY_KEY_PAIR_GEN not supported ({curve_name} probe skipped)")
        if not rs.has_mechanism("ECDH1_DERIVE"):
            pytest.skip(f"CKM_ECDH1_DERIVE not supported ({curve_name} probe skipped)")

        curve_oid = encode_named_curve_parameters(curve_name)
        pub = 0
        priv = 0
        derived = 0
        try:
            pub, priv = gen_keypair(
                rs.raw,
                rs.sh,
                CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
                pub_base=[attr_bytes(CKA_EC_PARAMS, curve_oid)],
                priv_base=[],
                public_attrs={CKA_TOKEN: False},
                private_attrs={CKA_SENSITIVE: True, CKA_TOKEN: False, CKA_DERIVE: True},
                pub_skip={CKA_EC_PARAMS},
            )

            reject_exc: CkrAssertionError | None = None
            try:
                derived = derive_key(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_ECDH1_DERIVE,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                        CKA_TOKEN: False,
                        CKA_VALUE_LEN: secret_len,
                    },
                    mech_param=mech_ecdh(
                        CKM_ECDH1_DERIVE,
                        kdf=CKD_NULL,
                        public_data=low_order_point,
                    ),
                )
            except CkrAssertionError as exc:
                reject_exc = exc

            if reject_exc is not None:
                if is_undefined_ckr(reject_exc.rv):
                    raise reject_exc
                # Module rejected the low-order peer point -- contributory-behaviour
                # check is present (RFC 7748 §6.1 permits this; it is good hygiene).
                note(
                    f"{curve_name} ECDH derive rejected a low-order peer point (u=0) "
                    f"with {ckr_name(reject_exc.rv)} — "
                    "contributory-behaviour check present (RFC 7748 §6.1, optional)",
                    ComplianceLevel.EXTENDED,
                    reference="RFC 7748 §6.1",
                )
                return

            # Derive succeeded -- read the shared secret value.
            try:
                result = read_attributes(rs.raw, rs.sh, derived, [CKA_VALUE])
            except AssertionError:
                xfail_as(
                    "not_operational",
                    kind="crypto",
                    label=(
                        f"{curve_name} ECDH low-order point: derive returned CKR_OK "
                        "but shared secret is unreadable"
                    ),
                )

            secret = attr_or_record(
                result,
                CKA_VALUE,
                label=(
                    f"{curve_name} ECDH low-order point: derive returned CKR_OK "
                    "but shared secret is unreadable"
                ),
                reason="not_operational",
                kind="crypto",
                inherit_mechanism=False,
            )
            if secret is MISSING_ATTRIBUTE:
                return

            assert isinstance(secret, bytes)
            if secret == b"\x00" * len(secret):
                # All-zero shared secret: correct behaviour for a low-order point.
                note(
                    f"{curve_name} ECDH derive accepted a low-order peer point (u=0) "
                    "and produced an all-zero shared secret — "
                    "contributory-behaviour check not enforced (permitted, RFC 7748 §6.1)",
                    ComplianceLevel.EXTENDED,
                    reference="RFC 7748 §6.1",
                )
            else:
                # Non-zero secret from a low-order point: definitive miscomputation.
                # A correct Montgomery ladder satisfies X(k, 0) == 0 for all k.
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=(
                        f"{curve_name} ECDH low-order point (u=0) produced a non-zero "
                        "shared secret — miscomputation: a correct Montgomery ladder "
                        "must yield all-zero for u=0 (RFC 7748 §5)"
                    ),
                )
        finally:
            if derived:
                destroy_quietly(rs.raw, rs.sh, derived)
            if priv:
                destroy_quietly(rs.raw, rs.sh, priv)
            if pub:
                destroy_quietly(rs.raw, rs.sh, pub)

    @staticmethod
    def _craft_invalid_point(valid_point: bytes, point_type: str, curve: ec.EllipticCurve) -> bytes:
        """Craft an invalid EC point while preserving the selected SEC1 form.

        Args:
            valid_point: Valid raw SEC1 point (compressed or uncompressed).
            point_type: Type of invalidity to introduce.
            curve: The curve of the point.

        Returns:
            Invalid point bytes.
        """
        if point_type == "off_curve":
            if len(valid_point) < 2 or valid_point[0] not in (0x02, 0x03, 0x04):
                raise ValueError("Cannot craft an off-curve point from an invalid SEC1 form")
            # A one-byte mutation can accidentally remain on the curve, especially
            # for compressed points. Search deterministically while preserving the
            # SEC1 prefix and exact selected length, and prove local invalidity before
            # returning the bytes to the provider.
            for index in range(len(valid_point) - 1, 0, -1):
                original = valid_point[index]
                for delta in range(1, 256):
                    modified = bytearray(valid_point)
                    modified[index] = original ^ delta
                    candidate = bytes(modified)
                    try:
                        ec.EllipticCurvePublicKey.from_encoded_point(curve, candidate)
                    except ValueError:
                        return candidate
            raise ValueError("Unable to find a locally invalid mutation of the EC point")
        elif point_type == "infinity":
            # Point at infinity encoded as a single 0x00 byte
            return b"\x00"
        elif point_type == "truncated":
            # Cut the point short -- missing half of Y coordinate
            return valid_point[: len(valid_point) // 2]
        elif point_type == "der_length":
            # An OCTET STRING that says one byte more than there is.
            long_form = b"\x81" if len(valid_point) > 126 else b""
            return b"\x04" + long_form + bytes([len(valid_point) + 1]) + valid_point
        else:
            raise ValueError(f"Unknown point type: {point_type}")


# ---------------------------------------------------------------------------
# Standalone weakness probes
# ---------------------------------------------------------------------------


class TestRsaOaepSha1Mgf:
    """Probe whether RSA-OAEP with SHA-1 MGF is accepted."""

    def test_rsa_oaep_sha1_mgf(self, p11_raw_session: Any) -> None:
        """RSA-OAEP with SHA-1 as MGF hash -- weakness report.

        SHA-1 is deprecated for collision resistance (SHAttered, 2017).
        While OAEP does not directly rely on collision resistance,
        using SHA-1 in MGF is a cryptographic hygiene concern.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")
        if not rs.has_mechanism("RSA_PKCS_OAEP"):
            pytest.skip("RSA_PKCS_OAEP not supported")
        pub, priv = gen_rsa_keypair(
            rs.raw,
            rs.sh,
            2048,
            public_attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
            private_attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
        )
        try:
            oaep = mech_oaep(
                CKM_RSA_PKCS_OAEP,
                hash_mech=CKM_SHA_1,
                mgf=CKG_MGF1_SHA1,
            )
            pt = b"OAEP SHA-1 MGF test"
            try:
                ct = encrypt_single(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKM_RSA_PKCS_OAEP,
                    pt,
                    mech_param=oaep,
                )
            except CkrAssertionError as exc:
                skip_if_start_not_offered(rs, exc, int(CKM_RSA_PKCS_OAEP))
                reject_or_classify(
                    exc,
                    _WEAK_PARAM_REJECT_RVS,
                    label="RSA-OAEP with SHA-1 MGF",
                    kind="crypto",
                )
                return
            _require_plaintext(rs, priv, CKM_RSA_PKCS_OAEP, ct, pt, oaep, "RSA-OAEP with SHA-1 MGF")
            note(
                "RSA-OAEP accepts SHA-1 as MGF hash function",
                ComplianceLevel.VENDOR,
                reference="SHA-1 deprecated per NIST SP 800-131A Rev.2; "
                "prefer SHA-256 or stronger for new applications",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestRsaPssMd5Hash:
    """Probe whether RSA-PSS with MD5 hash is accepted."""

    def test_rsa_pss_md5_hash(self, p11_raw_session: Any) -> None:
        """RSA-PSS with MD5 as hash -- weakness report.

        MD5 has been broken for collision resistance since 2004.
        Using MD5 in PSS signatures enables forgery attacks.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")
        if not rs.has_mechanism("RSA_PKCS_PSS"):
            pytest.skip("RSA_PKCS_PSS not supported")
        pub, priv = gen_rsa_keypair(
            rs.raw,
            rs.sh,
            2048,
            private_attrs={CKA_SIGN: True, CKA_TOKEN: False},
            public_attrs={CKA_VERIFY: True, CKA_TOKEN: False},
        )
        try:
            # MD5 hash with SHA-256 MGF -- intentionally mismatched
            # to specifically test whether MD5 hash is accepted
            pss = mech_pss(
                CKM_RSA_PKCS_PSS,
                hash_mech=CKM_MD5,
                mgf=CKG_MGF1_SHA256,
                salt_len=16,  # MD5 digest length
            )
            # CKM_RSA_PKCS_PSS signs a hash value: other data is refused for its length alone.
            data = hashlib.md5(b"PSS MD5 hash test", usedforsecurity=False).digest()
            try:
                sig = sign_single(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_RSA_PKCS_PSS,
                    data,
                    mech_param=pss,
                )
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    _WEAK_PARAM_REJECT_RVS,
                    label="RSA-PSS with MD5 hash",
                    kind="crypto",
                )
                return
            label = "RSA-PSS with MD5 hash"
            public_key = read_rsa_public_key_or_xfail(rs, pub, label=label)
            md5 = utils.Prehashed(hashes.MD5())  # nosec B303
            if not rsa_pss_local(public_key, data, sig, md5, hashes.SHA256(), 16):
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=label,
                    operation="C_Sign",
                    mechanism="CKM_RSA_PKCS_PSS",
                    actual=sig.hex(),
                    summary=f"{label} gave a signature that the public key does not verify",
                )
            note(
                "RSA-PSS accepts MD5 as hash algorithm",
                ComplianceLevel.VENDOR,
                reference="MD5 collision attacks are practical since 2004; "
                "NIST SP 800-131A Rev.2 disallows MD5 for digital signatures",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestCbcIvAllZeros:
    """Probe whether AES-CBC accepts an all-zero IV."""

    def test_cbc_iv_all_zeros(self, p11_raw_session: Any) -> None:
        """AES-CBC with an all-zero IV of the caller: the first block is then the one of ECB."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC"):
            pytest.skip("AES_CBC not supported")
        key = gen_aes_key_or_xfail(rs, 256)
        try:
            zero_iv = b"\x00" * 16  # 128-bit all-zero IV
            pt = b"D" * 16  # Single AES block
            try:
                ct = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CBC,
                    pt,
                    mech_param=mech_bytes(CKM_AES_CBC, zero_iv),
                )
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    _WEAK_PARAM_REJECT_RVS,
                    label="AES-CBC with an all-zero IV",
                    kind="crypto",
                )
                return
            label = "AES-CBC with an all-zero IV"
            iv_param = mech_bytes(CKM_AES_CBC, zero_iv)
            _require_plaintext(rs, key, CKM_AES_CBC, ct, pt, iv_param, label)
            if rs.has_mechanism_flag("AES_ECB", CKF_ENCRYPT):
                assert_correct(
                    actual=ct,
                    expected=encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, pt),
                    label=label,
                    operation="C_Encrypt",
                    mechanism="CKM_AES_CBC",
                )
            note(
                "AES-CBC takes an all-zero IV from the caller",
                ComplianceLevel.VENDOR,
                reference="CWE-329: not using a random IV for CBC makes "
                "the first block equivalent to ECB",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestEcbPatternLeakage:
    """ECB encrypts each block by itself, so equal blocks give equal ciphertext: a note."""

    def test_ecb_pattern_leakage(self, p11_raw_session: Any) -> None:
        """Encrypt two identical blocks and verify identical ciphertext."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_ECB"):
            pytest.skip("AES_ECB not supported")
        key = gen_aes_key_or_xfail(rs, 256)
        try:
            # Two identical 16-byte blocks
            block = b"E" * 16
            pt = block + block  # 32 bytes = 2 identical blocks
            ct = encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, pt)
            ct_block1 = ct[:16]
            assert_correct(
                actual=ct,
                expected=ct_block1 + ct_block1,
                label="AES-ECB of two equal blocks",
                operation="C_Encrypt",
                mechanism="CKM_AES_ECB",
            )
            note(
                "AES-ECB produces identical ciphertext for identical plaintext blocks "
                "-- expected pattern leakage confirmed",
                ComplianceLevel.VENDOR,
                reference="NIST SP 800-38A: ECB mode does not provide "
                "semantic security; avoid for multi-block data",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


# ---------------------------------------------------------------------------
# Attributes with a length and no value
# ---------------------------------------------------------------------------


class TestAttributeWithoutValue:
    """An attribute whose pValue is NULL_PTR, but whose ulValueLen is not zero."""

    @pytest.mark.parametrize("attribute", ["CKA_VALUE", "CKA_TOKEN"])
    def test_create_object(self, p11_raw_session: Any, attribute: str) -> None:
        """No object can come from it. ckr/test_ckr_object.py has CKA_ALLOWED_MECHANISMS."""
        rs = p11_raw_session
        skip_unless_create_object_supported(rs)
        made = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
            attr_bytes(CKA_VALUE, aes_key(rs)[CKA_VALUE]),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_SENSITIVE, False),
            attr_bool(CKA_ENCRYPT, True),
        )
        index = 2 if attribute == "CKA_VALUE" else 3
        make_attr_null_pointer(made, index, made.array[index].ulValueLen)
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, made.ptr, made.count, ctypes.byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=f"C_CreateObject with {attribute} of NULL_PTR and a length",
            operation="C_CreateObject",
        )
        require_import(rs, rv, {**aes_key(rs), CKA_SENSITIVE: False}, "AES key")

    def test_search(self, p11_raw_session: Any) -> None:
        """Nothing matches it. C_FindObjectsInit can refuse it, but "is not required to" (5.7.7)."""
        rs = p11_raw_session
        key = 0
        if rs.has_mechanism("AES_KEY_GEN"):  # an object that the search must not find
            key = gen_aes_key_or_xfail(rs, 256, attrs={CKA_LABEL: b"no value"})
        made = template(attr_bytes(CKA_LABEL, b"no value"))
        make_attr_null_pointer(made, 0, 8)
        label = "C_FindObjectsInit with CKA_LABEL of NULL_PTR and a length"
        try:
            if find_objects(rs.raw, rs.sh, made):
                xfail_as(
                    "honest_deviation",
                    kind="metadata",
                    label=label,
                    operation="C_FindObjects",
                    inherit_mechanism=False,
                    summary=f"{label} was accepted, and the search found objects",
                )
        except CkrAssertionError as exc:
            classify_negative_rv(exc.rv, TEMPLATE_ERRORS, label=label, operation=exc.operation)
        finally:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)
