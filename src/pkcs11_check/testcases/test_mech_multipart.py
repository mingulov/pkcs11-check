"""Multi-part streaming operation tests.

Parametrized by mech_multipart_encrypt_entry / mech_multipart_sign_entry /
mech_digest_entry -- verifies that multi-part operations produce the same
result as the equivalent single-part operation.

Test patterns:
- Deterministic, no parameters: compare multipart and one-shot encryption.
- Other supported modes: multipart decryption recovers the one-shot input, and one-shot
  decryption recovers the multipart input.
- Sign: C_SignUpdate chunks -> C_SignFinal, result matches C_Sign (deterministic mechs)
- Verify: C_VerifyUpdate chunks -> C_VerifyFinal, validates multipart sig and refuses a wrong one
- Digest: C_DigestUpdate chunks -> C_DigestFinal, result matches C_Digest

Selector-backed multipart fixtures cover multi-part capability. Runtime guards
remain only for helper coverage gaps and operation-specific limitations such as
AES-XTS multipart, XOF digest APIs, and unbuildable parameter recipes.
"""

from __future__ import annotations

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import (
    decrypt_multipart,
    decrypt_single,
    destroy_quietly,
    digest_multipart,
    digest_single,
    encrypt_multipart,
    encrypt_single,
    sign_multipart,
    sign_single,
    verify_multipart,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKM
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._mechanism_requirements import skip_otp
from pkcs11_check.testcases._signature_policy import require_rejected, signature_rejected_or_xfail
from pkcs11_check.testcases.conftest import assert_correct
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    generate_key_for_encrypt,
    generate_key_for_sign,
    make_mech_param,
    make_mech_param_or_skip,
)

# Standalone SHAKE-128/256 are XOF digests (C_DigestXof*, not standard multipart digest) and
# are unnumbered in the current spec, so they are detected by NAME rather than a made-up ID.
_XOF_DIGEST_NAMES = frozenset({"CKM_SHAKE_128", "CKM_SHAKE_256"})

pytestmark = [
    pytest.mark.mechanism_coverage,
    pytest.mark.multipart,
    pytest.mark.multipart_candidate,
]


# AES-XTS key type (doesn't support multipart on most implementations)
_CKK_AES_XTS_ID: int = 0
try:
    from pkcs11_check.raw.types_std import CKK_AES_XTS

    _CKK_AES_XTS_ID = int(CKK_AES_XTS)
except ImportError:
    pass


#: Four blocks of 16 bytes, no two alike.
_PLAINTEXT = bytes(range(64))


def _in_parts(data: bytes) -> list[bytes]:
    """``data`` in parts of one block of 16 bytes: some modules are wrong from the third part on.

    `test_cipher_in_parts` has parts of other sizes, which not every module takes.
    """
    return [data[start : start + 16] for start in range(0, len(data), 16)]


class TestMultipartEncrypt:
    """Compare multipart and one-shot operations of each supported recipe."""

    def test_streaming_equals_single(
        self,
        p11_module_session: RawSession,
        mech_multipart_encrypt_entry: MechEntry,
        request: pytest.FixtureRequest,
    ) -> None:
        """Compare ciphertexts or check multipart decryption after one-shot encryption."""
        rs = p11_module_session
        entry = mech_multipart_encrypt_entry
        config = entry.config
        assert config is not None

        # XTS: multipart unsupported on most modules, skip
        if config.key_type is not None and int(config.key_type) == _CKK_AES_XTS_ID:
            pytest.skip(f"{entry.mech_name}: AES-XTS multipart not widely supported")

        enc_key, dec_key = generate_key_for_encrypt(rs, entry, config)
        dec_key_handle = dec_key if dec_key is not None else enc_key

        try:
            plaintext = _PLAINTEXT
            mech_param = make_mech_param(entry)
            if mech_param == "SKIP":
                pytest.skip(f"{entry.mech_name}: cannot build mech param generically")

            mech_id = CKM(entry.mech_id)
            compare_encrypt = config.deterministic and mech_param is None
            direction = "encrypt" if compare_encrypt else "decrypt"
            # A refusal here says nothing about Update/Final availability.
            setup = f"{entry.mech_name}:one-shot-encrypt-setup-for-multipart-{direction}"
            try:
                ct_single = encrypt_single(
                    rs.raw, rs.sh, enc_key, mech_id, plaintext, mech_param=mech_param
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=setup):
                    return

            if compare_encrypt:
                # Multi-part must produce identical ciphertext
                chunks = _in_parts(plaintext)
                try:
                    ct_multi = encrypt_multipart(
                        rs.raw, rs.sh, enc_key, mech_id, chunks, mech_param=mech_param
                    )
                except AssertionError as exc:
                    if claim_refusal_passes(
                        exc, rs, probe_key=f"{entry.mech_name}:multipart-encrypt"
                    ):
                        return
                actual, expected = ct_multi, ct_single
                mismatch = f"{entry.mech_name}: multipart ciphertext differs from single-part"
            else:
                # Preserve both one-shot controls, including the AEAD sizing policy.
                overhead = 16 if config.auth_tag_included else 0
                try:
                    one_shot_ct = encrypt_single(
                        rs.raw,
                        rs.sh,
                        enc_key,
                        mech_id,
                        plaintext,
                        mech_param=mech_param,
                        output_overhead=overhead,
                        retry_on_buffer_too_small=config.auth_tag_included,
                    )
                except AssertionError as exc:
                    if claim_refusal_passes(exc, rs, probe_key=setup):
                        return
                try:
                    pt = decrypt_multipart(
                        rs.raw,
                        rs.sh,
                        dec_key_handle,
                        mech_id,
                        _in_parts(one_shot_ct),
                        mech_param=mech_param,
                    )
                except AssertionError as exc:
                    if claim_refusal_passes(
                        exc, rs, probe_key=f"{entry.mech_name}:multipart-decrypt"
                    ):
                        return
                actual, expected = pt, plaintext
                mismatch = f"{entry.mech_name}: multipart decrypt mismatch after encrypt"

            # Record completed comparisons, including mismatches, before
            # asserting. The property is not a verdict on the whole case.
            request.node.user_properties.append(
                (
                    "pkcs11_multipart",
                    {
                        "schema": 1,
                        "direction": direction,
                        "comparison": "ciphertext-equality"
                        if compare_encrypt
                        else "plaintext-roundtrip",
                        "matched": actual == expected,
                    },
                )
            )
            assert actual == expected, mismatch
        finally:
            destroy_quietly(rs.raw, rs.sh, enc_key)
            if dec_key is not None:
                destroy_quietly(rs.raw, rs.sh, dec_key)

    def test_multipart_ciphertext_decrypts(
        self, p11_module_session: RawSession, mech_multipart_encrypt_entry: MechEntry
    ) -> None:
        """What C_EncryptUpdate and C_EncryptFinal return must decrypt to the input."""
        rs, entry = p11_module_session, mech_multipart_encrypt_entry
        config, name = entry.config, entry.mech_name
        assert config is not None
        if config.key_type is not None and int(config.key_type) == _CKK_AES_XTS_ID:
            pytest.skip(f"{name}: AES-XTS multipart not widely supported")
        mech_param = make_mech_param(entry)
        if mech_param == "SKIP":
            pytest.skip(f"{name}: cannot build mech param generically")
        if config.deterministic and mech_param is None:
            pytest.skip(f"{name}: test_streaming_equals_single compares the ciphertext")

        enc_key, dec_key = generate_key_for_encrypt(rs, entry, config)
        mech, plaintext = CKM(entry.mech_id), _PLAINTEXT

        def decrypt(ciphertext: bytes) -> bytes:
            key = enc_key if dec_key is None else dec_key
            return decrypt_single(rs.raw, rs.sh, key, mech, ciphertext, mech_param=mech_param)

        try:
            try:
                ciphertext = encrypt_multipart(
                    rs.raw,
                    rs.sh,
                    enc_key,
                    mech,
                    _in_parts(plaintext),
                    mech_param=mech_param,
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{name}:multipart-encrypt"):
                    return
            try:
                recovered = decrypt(ciphertext)
            except CkrAssertionError as refused:
                # The mechanism may not decrypt at all; then its own ciphertext is refused too.
                try:
                    control = decrypt(
                        encrypt_single(
                            rs.raw,
                            rs.sh,
                            enc_key,
                            mech,
                            plaintext,
                            mech_param=mech_param,
                            output_overhead=16 if config.auth_tag_included else 0,
                            retry_on_buffer_too_small=config.auth_tag_included,
                        )
                    )
                except AssertionError as exc:
                    if claim_refusal_passes(exc, rs, probe_key=f"{name}:one-shot-control"):
                        return
                assert control == plaintext, f"{name}: one-shot round trip mismatch"
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=f"{name}: multipart ciphertext",
                    operation="C_EncryptUpdate",
                    mechanism=name,
                    actual=refused.rv,
                    summary=(
                        f"{name}: C_Decrypt takes one-shot ciphertext, but refuses the multipart "
                        f"ciphertext of the same input with {ckr_name(refused.rv)}"
                    ),
                )
            assert recovered == plaintext, f"{name}: multipart ciphertext decrypts to other data"
        finally:
            destroy_quietly(rs.raw, rs.sh, enc_key)
            if dec_key is not None:
                destroy_quietly(rs.raw, rs.sh, dec_key)


class TestMultipartDigest:
    """C_DigestUpdate chunks -> C_DigestFinal matches C_Digest."""

    def test_streaming_equals_single(
        self, p11_module_session: RawSession, mech_digest_entry: MechEntry
    ) -> None:
        """Multi-part digest must match single-part digest for the same input."""
        rs = p11_module_session
        entry = mech_digest_entry
        config = entry.config
        if config is None:
            pytest.skip(f"{entry.mech_name}: no registry config")

        # XOF digests (SHAKE-128/256) use a different API (C_DigestXof*) and are unnumbered
        # in the current spec, so detect them by NAME rather than a made-up ID.
        if entry.mech_name in _XOF_DIGEST_NAMES:
            pytest.skip(f"{entry.mech_name}: XOF mechanism requires C_DigestXof*")

        # Parameterised digests (SHA-512/t) without a buildable recipe
        if config.param_required and config.param_recipe.style == "none":
            pytest.skip(
                f"{entry.mech_name}: param_required but recipe style 'none' -- cannot build params"
            )

        data = b"multipart digest test input data" * 3  # 96 bytes
        mech_id, parameter = CKM(entry.mech_id), make_mech_param_or_skip(entry)

        # Single-part reference -- multipart-digest probe key is intentional:
        # the test's claim is the multipart capability; single-part is gating setup.
        try:
            single = digest_single(rs.raw, rs.sh, mech_id, data, mech_param=parameter)
        except AssertionError as exc:
            if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:multipart-digest"):
                return
        assert len(single) > 0

        # Multi-part (3 chunks)
        chunk_size = len(data) // 3
        chunks = [data[:chunk_size], data[chunk_size : 2 * chunk_size], data[2 * chunk_size :]]
        try:
            multi = digest_multipart(rs.raw, rs.sh, mech_id, chunks, mech_param=parameter)
        except AssertionError as exc:
            if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:multipart-digest"):
                return

        assert multi == single, (
            f"{entry.mech_name}: multipart digest {multi.hex()!r} != "
            f"single-part digest {single.hex()!r}"
        )

    def test_streaming_single_chunk_equals_single(
        self, p11_module_session: RawSession, mech_digest_entry: MechEntry
    ) -> None:
        """Multi-part with one chunk must equal single-part digest."""
        rs = p11_module_session
        entry = mech_digest_entry
        config = entry.config
        if config is None:
            pytest.skip(f"{entry.mech_name}: no registry config")

        if entry.mech_name in _XOF_DIGEST_NAMES:
            pytest.skip(f"{entry.mech_name}: XOF mechanism requires C_DigestXof*")

        if config.param_required and config.param_recipe.style == "none":
            pytest.skip(
                f"{entry.mech_name}: param_required but recipe style 'none' -- cannot build params"
            )

        data = b"single chunk multipart test"
        mech_id, parameter = CKM(entry.mech_id), make_mech_param_or_skip(entry)

        # Single-part reference -- multipart-digest probe key is intentional.
        try:
            single = digest_single(rs.raw, rs.sh, mech_id, data, mech_param=parameter)
        except AssertionError as exc:
            if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:multipart-digest"):
                return
        try:
            multi = digest_multipart(rs.raw, rs.sh, mech_id, [data], mech_param=parameter)
        except AssertionError as exc:
            if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:multipart-digest"):
                return

        assert multi == single, f"{entry.mech_name}: 1-chunk multipart digest != single-part"


class TestMultipartSign:
    """C_SignUpdate chunks -> C_SignFinal -- multipart signature verifies."""

    def test_multipart_sign_verify(
        self, p11_module_session: RawSession, mech_multipart_sign_entry: MechEntry
    ) -> None:
        """Multi-part sign then verify with the same multi-part verify."""
        rs = p11_module_session
        entry = mech_multipart_sign_entry
        skip_otp(entry)
        config = entry.config
        assert config is not None

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        verify_key_handle = verify_key if verify_key is not None else sign_key

        try:
            mech_param = make_mech_param_or_skip(entry)

            data = b"multipart signing test input data " * 4
            chunk_size = len(data) // 4
            chunks = [
                data[:chunk_size],
                data[chunk_size : 2 * chunk_size],
                data[2 * chunk_size : 3 * chunk_size],
                data[3 * chunk_size :],
            ]
            mech_id = CKM(entry.mech_id)

            try:
                sig = sign_multipart(
                    rs.raw, rs.sh, sign_key, mech_id, chunks, mech_param=mech_param
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:multipart-sign"):
                    return
            try:
                ok = verify_multipart(
                    rs.raw,
                    rs.sh,
                    verify_key_handle,
                    mech_id,
                    chunks,
                    sig,
                    mech_param=mech_param,
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:multipart-verify"):
                    return
            require_verified(
                ok,
                mechanism=mech_id,
                operation="C_VerifyFinal",
                made_by="C_SignFinal of this module",
                detail={"signature": sig.hex()},
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    def test_wrong_multipart_signature_is_refused(
        self, p11_module_session: RawSession, mech_multipart_sign_entry: MechEntry
    ) -> None:
        """C_VerifyFinal looks at the signature and at each part of the data.

        The genuine signature is first, so the refusal of the others is not for another reason.
        """
        rs, entry = p11_module_session, mech_multipart_sign_entry
        skip_otp(entry)
        assert entry.config is not None
        mech_id, name = CKM(entry.mech_id), entry.mech_name
        sign_key, verify_key = generate_key_for_sign(rs, entry, entry.config)
        try:
            mech_param = make_mech_param_or_skip(entry)
            parts = [bytes([number]) * 32 for number in range(4)]
            try:
                signature = sign_multipart(
                    rs.raw, rs.sh, sign_key, mech_id, parts, mech_param=mech_param
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{name}:multipart-sign"):
                    return

            def verify(data: list[bytes], signature: bytes) -> bool:
                key = sign_key if verify_key is None else verify_key
                return verify_multipart(
                    rs.raw, rs.sh, key, mech_id, data, signature, mech_param=mech_param
                )

            try:
                genuine = verify(parts, signature)
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{name}:multipart-verify"):
                    return
            require_verified(
                genuine,
                mechanism=mech_id,
                operation="C_VerifyFinal",
                made_by="C_SignFinal of this module",
            )
            changed = signature[:-1] + bytes([signature[-1] ^ 1])
            wrong = {"a signature with one other bit": (parts, changed)}
            for number in range(len(parts)):
                data = list(parts)
                data[number] = data[number][:-1] + b"\xff"
                wrong[f"a signature for data with another part {number + 1}"] = data, signature
            poor: dict[int | None, BaseException] = {}  # refused, but the code does not fit
            for what, (data, given) in wrong.items():
                try:
                    accepted = verify(data, given)
                except AssertionError as exc:
                    if (rv := getattr(exc, "rv", None)) in poor:
                        continue
                    try:
                        accepted = signature_rejected_or_xfail(exc, f"{name}: {what}")
                    except pytest.xfail.Exception as expected:
                        poor[rv] = expected
                        continue  # the module may still accept the next one
                require_rejected(
                    accepted, what=what, mechanism=f"CKM_{name}", operation="C_VerifyFinal"
                )
            if poor:
                raise next(iter(poor.values()))
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    def test_streaming_equals_single(
        self, p11_module_session: RawSession, mech_multipart_sign_entry: MechEntry
    ) -> None:
        """Multi-part sign output must be equivalent to single-part sign for the same input.

        For deterministic mechanisms (HMAC, EdDSA, RSA-PKCS without PSS) the signature
        bytes must be identical. For non-deterministic mechanisms (ECDSA, RSA-PSS, DSA)
        both the single-part and multi-part signatures must verify successfully, which
        confirms they produce valid signatures over the same data without requiring
        byte equality on randomised outputs.

        A deterministic mismatch or a verification failure is a crypto-correctness break
        per PKCS#11 multi-part sign semantics.
        """
        rs = p11_module_session
        entry = mech_multipart_sign_entry
        skip_otp(entry)
        config = entry.config
        assert config is not None

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        verify_key_handle = verify_key if verify_key is not None else sign_key

        try:
            mech_param = make_mech_param_or_skip(entry)

            data = b"multipart sign equivalence test " * 3  # 96 bytes
            chunk_size = len(data) // 3
            chunks = [
                data[:chunk_size],
                data[chunk_size : 2 * chunk_size],
                data[2 * chunk_size :],
            ]
            mech_id = CKM(entry.mech_id)

            # Single-part reference -- the multipart-sign probe key is intentional:
            # this test's claim is the multipart equivalence; single-part is gating setup.
            try:
                sig_single = sign_single(
                    rs.raw, rs.sh, sign_key, mech_id, data, mech_param=mech_param
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:multipart-sign"):
                    return

            # Multi-part sign
            try:
                sig_multi = sign_multipart(
                    rs.raw, rs.sh, sign_key, mech_id, chunks, mech_param=mech_param
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:multipart-sign"):
                    return

            # Determinism split: mechanisms that must produce identical bytes vs those
            # that use randomised signing (ECDSA, PSS, DSA, …).
            mech_name = entry.mech_name
            is_deterministic = (
                "HMAC" in mech_name
                or "EDDSA" in mech_name
                or "ED25519" in mech_name
                or "ED448" in mech_name
                or ("RSA_PKCS" in mech_name and "PSS" not in mech_name)
            )

            if is_deterministic:
                # Byte-identical output is required for deterministic families.
                assert_correct(
                    actual=sig_multi,
                    expected=sig_single,
                    label="multipart sign equals one-shot",
                    operation="C_Sign",
                    mechanism=mech_name,
                )
            else:
                # Non-deterministic: verify that both signatures are valid over the data.
                try:
                    ok_single = verify_multipart(
                        rs.raw,
                        rs.sh,
                        verify_key_handle,
                        mech_id,
                        [data],
                        sig_single,
                        mech_param=mech_param,
                    )
                except AssertionError as exc:
                    if claim_refusal_passes(
                        exc, rs, probe_key=f"{entry.mech_name}:multipart-verify"
                    ):
                        return
                try:
                    ok_multi = verify_multipart(
                        rs.raw,
                        rs.sh,
                        verify_key_handle,
                        mech_id,
                        chunks,
                        sig_multi,
                        mech_param=mech_param,
                    )
                except AssertionError as exc:
                    if claim_refusal_passes(
                        exc, rs, probe_key=f"{entry.mech_name}:multipart-verify"
                    ):
                        return
                signed = {"in one call": ok_single, "in several parts": ok_multi}
                if wrong := " and that made ".join(how for how, ok in signed.items() if not ok):
                    fail_as(
                        "wrong_result",
                        kind="crypto",
                        label=f"C_Verify refused the signature that C_Sign made {wrong}",
                        operation="C_Sign",
                        mechanism=mech_name,
                    )
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)
